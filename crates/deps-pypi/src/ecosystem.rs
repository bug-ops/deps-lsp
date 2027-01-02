//! PyPI ecosystem implementation for deps-lsp.
//!
//! This module implements the `Ecosystem` trait for Python projects,
//! providing LSP functionality for `pyproject.toml` files and for
//! `requirements.txt`/`constraints.txt` files (pip's requirements file
//! format).

use std::collections::HashMap;
use std::sync::Arc;
#[cfg(feature = "lsp-responses")]
use tower_lsp_server::ls_types::{CompletionItem, DocumentLink, Range, Uri};
use url::Url;

#[cfg(feature = "lsp-responses")]
use deps_core::ParsedView;
#[cfg(feature = "lsp-responses")]
use deps_core::completion::Completions;
use deps_core::{
    ConfigReach, EcosystemBase, PackageName, Registry, RegistryLookup, Result, TypedEcosystem,
    WatchedConfig, WatchedConfigEffect,
};

use deps_core::ecosystem::{DynamicWatch, DynamicWatchScope};
use deps_core::operator_routing::UnreadSource;
use deps_core::operator_routing::pip_files::{PipIncludes, PipOrigin, PipSource};
use deps_core::operator_routing::{IndexReach, OperatorRoute, PublicIndex};
use deps_core::parser::DependencySource;
use deps_core::policy_config::{AtomicToggle, NativeCooldownMode};

use crate::config::{IndexDeclaration, UnreadDeclarations};
use crate::formatter::PypiFormatter;
use crate::hatch::{self, HatchFiles};
use crate::native::UvConfigCache;
use crate::parser::PypiParser;
use crate::registry::{PypiRegistry, is_public_registry_url};
use crate::types::PypiIndexRoute;

#[cfg(feature = "lsp-responses")]
use deps_core::fs_probe::{LeadingParent, lexically_fold};
#[cfg(feature = "lsp-responses")]
mod lsp;
#[cfg(feature = "lsp-responses")]
use lsp::{VERSION_OPERATOR_CHARS, is_absolute_document_link_target, is_safe_document_link_target};

/// Which manifest shape a URI's basename identifies, so `parse_manifest` can
/// dispatch to the right parser method and report the right `file_type` on
/// error.
#[derive(Clone, Copy)]
enum PypiManifestKind {
    PyProject,
    Pipfile,
    Requirements,
}

impl PypiManifestKind {
    fn from_uri(uri: &Url) -> Self {
        let basename = uri.path().rsplit('/').next().unwrap_or_default();
        if basename == "pyproject.toml" {
            Self::PyProject
        } else if basename == "Pipfile" {
            Self::Pipfile
        } else {
            Self::Requirements
        }
    }

    const fn file_type(self) -> &'static str {
        match self {
            Self::PyProject => "pyproject.toml",
            Self::Pipfile => "Pipfile",
            Self::Requirements => "requirements.txt",
        }
    }
}

/// PyPI ecosystem implementation.
///
/// Provides LSP functionality for pyproject.toml files, including:
/// - Dependency parsing with position tracking
/// - Version information from PyPI registry
/// - Inlay hints for latest versions
/// - Hover tooltips with package metadata
/// - Code actions for version updates
/// - Diagnostics for unknown/yanked packages
pub struct PypiEcosystem {
    registry: Arc<PypiRegistry>,
    parser: PypiParser,
    formatter: PypiFormatter,
    /// The reachability policy every `parse_manifest` call threads through to
    /// [`PypiParser::parse_content_with_policy`]/[`PypiParser::parse_requirements_with_policy`]
    /// (spec FR-008). Defaulted to `RegistryAccessPolicy::default()` by [`Self::new`]; set
    /// explicitly by [`Self::with_policy`] so `deps_engine::setup::register_ecosystems`-equivalent
    /// wiring in `deps-lsp` can share one process-wide `Arc<RegistryAccessPolicy>` handle
    /// with `ServerState`, mirroring `deps_npm::ecosystem::NpmEcosystem`'s identical `context`
    /// field.
    policy: Arc<deps_core::net_policy::RegistryAccessPolicy>,
    /// Whether uv's native `exclude-newer` windows are read; shared live with the server's
    /// configuration so a toggle applies to the next parse.
    native_cooldown: Arc<AtomicToggle<NativeCooldownMode>>,
    uv_config: UvConfigCache,
    hatch_files: HatchFiles,
    operator_routes: deps_core::operator_routing::OperatorRoutes,
}

impl PypiEcosystem {
    /// Creates a new PyPI ecosystem with the given HTTP cache, using a fresh, default
    /// (`public_only`) [`deps_core::net_policy::RegistryAccessPolicy`] private to this
    /// ecosystem instance. Production use goes through [`Self::with_policy`] instead.
    pub fn new(cache: Arc<deps_core::HttpCache>) -> Self {
        Self::with_policy(
            Arc::new(PypiRegistry::new(cache)),
            Arc::new(deps_core::net_policy::RegistryAccessPolicy::default()),
        )
    }

    /// Shares the live native release-age mode (uv `exclude-newer`) with this ecosystem.
    #[must_use]
    pub fn with_native_cooldown_toggle(
        mut self,
        toggle: Arc<AtomicToggle<NativeCooldownMode>>,
    ) -> Self {
        self.native_cooldown = toggle;
        self
    }

    /// Creates a new PyPI ecosystem around an existing [`PypiRegistry`] instance, sharing
    /// `policy`'s live reachability setting — the production constructor, used by
    /// `deps_engine::setup::register_ecosystems` so `initialize`/`workspace/didChangeConfiguration`
    /// updating the same `Arc<RegistryAccessPolicy>` takes effect immediately, with no need
    /// to reconstruct the ecosystem.
    #[must_use]
    pub fn with_policy(
        registry: Arc<PypiRegistry>,
        policy: Arc<deps_core::net_policy::RegistryAccessPolicy>,
    ) -> Self {
        Self {
            registry,
            parser: PypiParser::new(),
            formatter: PypiFormatter,
            policy,
            native_cooldown: Arc::new(AtomicToggle::new(NativeCooldownMode::default())),
            uv_config: UvConfigCache::default(),
            hatch_files: HatchFiles::default(),
            operator_routes: deps_core::operator_routing::OperatorRoutes::default(),
        }
    }

    /// Keeps packages the operator's settings reroute away from the public registry: parsed
    /// registry dependencies become unresolved when `routes` says so (#2614).
    #[must_use]
    pub fn with_operator_routing(
        mut self,
        routes: deps_core::operator_routing::OperatorRoutes,
    ) -> Self {
        self.operator_routes = routes;
        self
    }

    /// Attaches uv's `exclude-newer`/`exclude-newer-package` window to every registry
    /// dependency of a `pyproject.toml` (spec 099); a no-op while native windows are ignored.
    fn apply_uv_native_cooldown(
        &self,
        result: &mut crate::parser::ParseResult,
        content: &str,
        uri: &Url,
    ) {
        if self.native_cooldown.get() == NativeCooldownMode::Ignore {
            return;
        }
        let Some(manifest_dir) = deps_core::lockfile::resolve_manifest_file_path(uri)
            .and_then(|path| path.parent().map(std::path::Path::to_path_buf))
        else {
            return;
        };
        let config = self.uv_config.resolve(&manifest_dir, content);
        for dependency in &mut result.dependencies {
            // uv applies `exclude-newer` to every index, so a dependency routed to a private
            // index is gated like a public one; direct URL, git and path sources are not.
            if matches!(
                dependency.source,
                DependencySource::Registry
                    | DependencySource::CustomRegistry { .. }
                    | DependencySource::AlternateRegistry { .. }
            ) {
                dependency.native_cooldown = config.cooldown_for(
                    &crate::name::normalize(dependency.name.as_str()),
                    dependency.uv_index.as_ref(),
                );
            }
        }
    }

    /// Registers the index or search `route` sends packages to.
    fn operator_target(&self, route: &OperatorRoute) -> OperatorTarget {
        let ecosystem = deps_core::EcosystemId::Pypi;
        match route {
            OperatorRoute::Index(index) => OperatorTarget {
                index: PypiRegistry::register_operator_index(
                    &self.registry,
                    index,
                    &self.policy,
                    self.operator_routes.index_reporter(ecosystem, index),
                )
                .map(|key| (key, PypiIndexRoute::ReplacesPublic)),
                reaches: index.reaches().collect(),
            },
            OperatorRoute::Search(search) => {
                let index_route = match search.public() {
                    PublicIndex::Member => PypiIndexRoute::SupplementsPublic,
                    PublicIndex::Absent => PypiIndexRoute::ReplacesPublic,
                };
                OperatorTarget {
                    index: PypiRegistry::register_operator_search(
                        &self.registry,
                        search,
                        &self.policy,
                        |member| self.operator_routes.index_reporter(ecosystem, member),
                    )
                    .map(|key| (key, index_route)),
                    reaches: search.reaches().collect(),
                }
            }
            OperatorRoute::Default | OperatorRoute::NotPublic(_) => OperatorTarget::default(),
        }
    }

    /// Applies the operator's settings, and the index declarations the parser does not read, to
    /// the dependencies that would ask pypi.org.
    ///
    /// Where the settings only replace the default index, a plain dependency of a manifest
    /// their tool reads moves to the operator's one; every other such dependency becomes
    /// unresolved (#2614, #2631, #2641). Plain means nothing declares anything about it: a
    /// declared chain reaching pypi.org and pypi.org itself stay where the manifest put them,
    /// as does a name the manifest keeps off every index. Only Pipenv's mirror also replaces
    /// a public source a Pipfile names.
    ///
    /// Without a setting, a dependency whose declarations outside its parser name another index
    /// is not asked anywhere (#2660): one of the default source when they add or replace it, and
    /// a chain reaching pypi.org only by the implicit fallback when they replace it. What could
    /// not be read declares nothing, is noticed and is listed in the parse result (#2662); with
    /// a setting it keeps packages unresolved, and the notice of those it alone holds back names
    /// it (#2678).
    fn apply_operator_routing(
        &self,
        result: &mut crate::parser::ParseResult,
        kind: PypiManifestKind,
        content: &str,
        uri: &Url,
    ) {
        let public_chains: HashMap<&str, ChainReach> = result
            .resolved_chains
            .iter()
            .filter_map(|chain| {
                let reach = if chain.hops.iter().any(is_public_registry_url) {
                    ChainReach::Declared
                } else if chain.implicit_public_fallback {
                    ChainReach::ImplicitFallback
                } else {
                    return None;
                };
                Some((chain.key.as_str(), reach))
            })
            .collect();
        let reaches_public = |source: &DependencySource| match source {
            DependencySource::Registry => Some(ChainReach::Declared),
            DependencySource::AlternateRegistry { index, .. } => {
                public_chains.get(index.as_str()).copied()
            }
            _ => None,
        };
        // Left unresolved by the manifest itself: the operator's setting is still reported.
        let unresolved_by_manifest = |dep: &crate::types::PypiDependency| {
            dep.source == DependencySource::UnresolvedRepository
                && dep.index_declaration != IndexDeclaration::Silent
        };
        if !result
            .dependencies
            .iter()
            .any(|dep| reaches_public(&dep.source).is_some() || unresolved_by_manifest(dep))
        {
            return;
        }
        let ecosystem = deps_core::EcosystemId::Pypi;
        let route = self.operator_routes.judge_manifest(ecosystem, uri);
        let setting = route.setting();
        let target = self.operator_target(&route);
        let unread = self.unread_declarations(kind, content, uri);
        let movable = target.reaches.iter().any(|reach| reads(*reach, kind));
        // Pipenv's mirror takes the place of pypi.org even where a Pipfile names it.
        let replaces_public_sources = target.reaches.contains(&IndexReach::Pipenv)
            && matches!(kind, PypiManifestKind::Pipfile);
        let mut unresolved_by_setting = false;
        let mut held_by_unread = false;
        let mut looked_up_publicly = false;
        for dependency in &mut result.dependencies {
            if unresolved_by_manifest(dependency) {
                unresolved_by_setting |= setting.is_some();
                continue;
            }
            let Some(reach) = reaches_public(&dependency.source) else {
                continue;
            };
            let declared =
                unread.declaration_for(&crate::name::normalize(dependency.name.as_str()));
            let default_source = dependency.source == DependencySource::Registry;
            let declarable = if replaces_public_sources {
                dependency.index_declaration <= IndexDeclaration::Public
            } else {
                default_source && dependency.index_declaration == IndexDeclaration::Silent
            };
            if let Some((key, index_route)) = &target.index
                && movable
                && declarable
                && declared == IndexDeclaration::Silent
                && !unread.manifest_names_a_source
            {
                if unread.unread.is_empty() {
                    dependency.source = DependencySource::AlternateRegistry {
                        index: key.clone(),
                        mirrors_public_registry: false,
                    };
                    dependency.index_route = Some(*index_route);
                } else {
                    dependency.source = DependencySource::UnresolvedRepository;
                    held_by_unread = true;
                }
                continue;
            }
            let dropped_by_declaration = match reach {
                _ if default_source => declared >= IndexDeclaration::Adds,
                ChainReach::ImplicitFallback => declared == IndexDeclaration::Replaces,
                ChainReach::Declared => false,
            };
            if setting.is_some() || dropped_by_declaration {
                dependency.source = DependencySource::UnresolvedRepository;
                unresolved_by_setting |= setting.is_some();
            } else {
                looked_up_publicly = true;
            }
        }
        if let Some(setting) = setting {
            if held_by_unread {
                for source in &unread.unread {
                    self.operator_routes
                        .note_index_unread(ecosystem, setting, source.clone());
                }
            }
            if unresolved_by_setting {
                self.operator_routes.note_rerouted(ecosystem, setting);
            }
        } else if looked_up_publicly {
            for source in &unread.unread {
                self.operator_routes.note_unread(ecosystem, source.clone());
            }
            result.unread_index_sources = unread.unread.into_iter().collect();
        }
        result.dynamic_watches = unread
            .inputs
            .into_iter()
            .map(|path| {
                DynamicWatch::new(
                    path,
                    DynamicWatchScope::ExactFile,
                    WatchedConfigEffect::ChangesRouting,
                )
            })
            .collect();
    }

    /// The index declarations for the manifest's dependencies that its parser turns into no
    /// chain: those of included requirements files, of the uv workspace root (#2644), of
    /// `hatch.toml` (#2651) and of `[tool.hatch]`.
    fn unread_declarations(
        &self,
        kind: PypiManifestKind,
        content: &str,
        uri: &Url,
    ) -> UnreadDeclarations {
        let path = deps_core::lockfile::resolve_manifest_file_path(uri);
        match kind {
            PypiManifestKind::Requirements => included_declarations(path.as_deref(), content),
            PypiManifestKind::PyProject => {
                let mut found = path
                    .as_deref()
                    .and_then(std::path::Path::parent)
                    .map(|dir| {
                        let mut found = self.uv_config.workspace_declarations(dir, content);
                        found.merge(self.hatch_files.declarations(dir));
                        found
                    })
                    .unwrap_or_default();
                // The buffer's own tables are read for unsaved text too.
                found.merge(hatch::manifest_declaration(content));
                found
            }
            PypiManifestKind::Pipfile => UnreadDeclarations::default(),
        }
    }

    #[cfg(feature = "lsp-responses")]
    async fn complete_package_names(
        &self,
        query: &deps_core::search_gate::PublicQuery,
        range: Range,
    ) -> Vec<CompletionItem> {
        // #419 S2 / #1289: `filter_text` rewriting for PyPI's PEP 503 normalized search is
        // now handled generically by `complete_package_names_generic` via
        // `Registry::search_normalizes_query` (see `PypiRegistry`'s override) and
        // `deps_core::completion::apply_raw_prefix_filter_text` — no PyPI-local step needed.
        deps_core::completion::complete_package_names_generic(
            self.registry.as_ref(),
            query,
            deps_core::completion::PACKAGE_NAME_COMPLETION_LIMIT,
            range,
        )
        .await
    }

    /// True when `uri`'s basename matches neither an exact
    /// [`EcosystemBase::manifest_filenames`] entry nor a
    /// [`EcosystemBase::manifest_patterns`] glob — i.e. this file was routed to PyPI
    /// purely via the [`EcosystemBase::manifest_directory_patterns`] fallback
    /// (`requirements/*.txt`, matched by `EcosystemRegistry::for_uri` on
    /// directory name alone), not a primary basename match.
    ///
    /// Recomputes the same basename check `EcosystemRegistry::for_uri`
    /// already performed, from the single source of truth (`self`'s own
    /// `manifest_filenames`/`manifest_patterns`) rather than threading a
    /// match-kind flag through `parse_manifest`'s signature — cheap, and
    /// correct as long as this ecosystem's directory-pattern fallback is only
    /// ever reached after both basename stages miss (true by construction in
    /// [`deps_core::EcosystemRegistry::for_uri`]).
    fn matched_only_via_directory_pattern(&self, uri: &Url) -> bool {
        let basename = uri.path().rsplit('/').next().unwrap_or_default();
        if self.manifest_filenames().contains(&basename) {
            return false;
        }
        !self.manifest_patterns().iter().any(|pattern| {
            deps_core::ecosystem_registry::manifest_pattern_matches(basename, pattern)
        })
    }
}

/// Whether the tool a setting of this reach belongs to reads manifests of this kind.
const fn reads(reach: IndexReach, kind: PypiManifestKind) -> bool {
    match (reach, kind) {
        (IndexReach::Every, _)
        | (IndexReach::UvConfig, PypiManifestKind::PyProject | PypiManifestKind::Requirements)
        | (IndexReach::Pdm, PypiManifestKind::PyProject)
        | (IndexReach::Pipenv, PypiManifestKind::Pipfile) => true,
        (IndexReach::CentralRepository, _)
        | (IndexReach::UvConfig, PypiManifestKind::Pipfile)
        | (IndexReach::Pdm, PypiManifestKind::Requirements | PypiManifestKind::Pipfile)
        | (IndexReach::Pipenv, PypiManifestKind::PyProject | PypiManifestKind::Requirements) => {
            false
        }
    }
}

/// Where an operator's settings move a plain dependency.
#[derive(Default)]
struct OperatorTarget {
    /// The registered index or search and how hover describes it.
    index: Option<(String, PypiIndexRoute)>,
    /// The manifests those settings reach.
    reaches: Vec<IndexReach>,
}

/// How a source reaches pypi.org.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChainReach {
    /// The default source, or a chain that names pypi.org as a hop.
    Declared,
    /// Only by the fallback appended after a chain's own indexes.
    ImplicitFallback,
}

/// What the files a requirements file includes declare. A source option of the file itself is
/// noted only as present: its parser reads what it says.
fn included_declarations(path: Option<&std::path::Path>, content: &str) -> UnreadDeclarations {
    let mut includes = PipIncludes::default();
    let mut found = UnreadDeclarations::default();
    let _: Option<()> = includes.walk_with_origin(path, content, &mut |origin, source| {
        let declared = match source {
            PipSource::Index(url) => IndexDeclaration::in_place_of_default(url),
            PipSource::ExtraIndex(url) => IndexDeclaration::beside_default(url),
            PipSource::FindLinks => IndexDeclaration::Adds,
            PipSource::NoIndex => IndexDeclaration::Replaces,
            PipSource::UnreadInclude(target) => {
                found.unread.insert(match origin {
                    PipOrigin::Walked => UnreadSource::new(target),
                    PipOrigin::Included(file) => UnreadSource::included_by(target, file),
                });
                return None;
            }
            PipSource::UnknownOption => {
                match origin {
                    PipOrigin::Walked => found.manifest_names_a_source = true,
                    PipOrigin::Included(file) => {
                        found.unread.insert(UnreadSource::unrecognised_option(file));
                    }
                }
                return None;
            }
        };
        match origin {
            PipOrigin::Walked => found.manifest_names_a_source = true,
            PipOrigin::Included(_) => found.everything = found.everything.max(declared),
        }
        None
    });
    found.inputs = includes.included().to_vec();
    found
}

impl deps_core::ecosystem::private::Sealed for PypiEcosystem {}

/// `uv.toml` carries uv's release-age window, resolved at parse time and invisible to a
/// requirement diff; publish times are already fetched, so a diff-driven reparse is enough.
const WATCHED_CONFIGS: [WatchedConfig; 1] = [WatchedConfig::new(
    "uv.toml",
    WatchedConfigEffect::RewritesRequirements,
    ConfigReach::Subtree,
)];

impl EcosystemBase for PypiEcosystem {
    fn ecosystem_id(&self) -> deps_core::EcosystemId {
        deps_core::EcosystemId::Pypi
    }

    fn display_name(&self) -> &'static str {
        "PyPI (Python)"
    }

    fn manifest_filenames(&self) -> &[&'static str] {
        &["pyproject.toml", "Pipfile"]
    }

    fn manifest_patterns(&self) -> &[&'static str] {
        &[
            "requirements*.txt",
            "*-requirements.txt",
            "*.requirements.txt",
            "constraints*.txt",
        ]
    }

    fn manifest_directory_patterns(&self) -> &[(&'static str, &'static str)] {
        &[("requirements", ".txt")]
    }

    fn lockfile_filenames(&self) -> &[&'static str] {
        &crate::lockfile::PypiLockFormat::FILE_NAMES
    }

    fn watched_configs(&self) -> &[WatchedConfig] {
        &WATCHED_CONFIGS
    }

    fn registry(&self) -> Arc<dyn Registry> {
        self.registry.clone() as Arc<dyn Registry>
    }

    /// Only a setting every `PyPI` tool reads serves a bare name: one of uv, PDM or Pipenv
    /// moves the manifests of its own tool.
    fn operator_lookup(
        &self,
        name: &PackageName,
        project: Option<&std::path::Path>,
    ) -> Option<RegistryLookup> {
        let source = self.operator_routes.index_source(
            deps_core::EcosystemId::Pypi,
            project,
            |index, reporter| {
                index
                    .reaches()
                    .any(|reach| reach == IndexReach::Every)
                    .then(|| {
                        PypiRegistry::register_operator_index(
                            &self.registry,
                            index,
                            &self.policy,
                            reporter,
                        )
                    })
                    .flatten()
            },
        )?;
        Some(RegistryLookup::new(name.clone(), source))
    }

    fn lockfile_provider(&self) -> Option<Arc<dyn deps_core::lockfile::LockFileProvider>> {
        Some(Arc::new(crate::lockfile::PypiLockParser))
    }

    fn package_search_is_incomplete(&self) -> bool {
        // Same unranked, alphabetically-truncated index `PackageName`'s
        // `is_incomplete: true` above covers for the primary path — see
        // `Ecosystem::package_search_is_incomplete`'s doc for why this only
        // matters for `deps-lsp`'s context-less fallback paths.
        true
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
        Some(extract_prefix(line, position.character))
    }

    fn fallback_completion_is_bare(
        &self,
        content: &str,
        position: deps_core::position::Position,
    ) -> bool {
        // A genuinely still-open quoted string — an odd, escape-aware real-quote count
        // via `open_quoted_tail` (the same primitive `extract_prefix` uses below, so
        // the two methods always agree on the same `content`/`position`) — means the
        // opening quote already exists in the manifest: the bare package name is the
        // correct insert there, same as today. Zero real quotes (nothing typed yet, or
        // only an escaped `\"`) means nothing has opened a quote to insert into: e.g.
        // `req` alone on its own line under `dependencies = [...]`.
        // `completion_insert_text` must then supply both quotes itself, or the
        // fallback insert produces an unquoted, invalid TOML array element (#737). An
        // already-closed value (an even, non-zero count, e.g. `"pytest"`) also reports
        // `false` here, but that state is unreachable in practice: `extract_prefix`
        // already collapses it to an empty prefix, which the caller rejects before
        // this method is ever invoked.
        let Some(line) = deps_core::fallback_completion::line_at(content, position) else {
            return false;
        };
        let raw = deps_core::fallback_completion::raw_prefix(line, position.character);
        deps_core::fallback_completion::open_quoted_tail(raw).is_some()
    }

    fn completion_insert_text(&self, metadata: &dyn deps_core::Metadata) -> Option<String> {
        // Only reached when `fallback_completion_is_bare` reports no quote typed at
        // all — see that method. Both real PEP 621 shapes (`dependencies = [...]` and
        // an `[project.optional-dependencies]` group) are TOML string-array elements,
        // not a key=value table entry like Cargo's, so the full insert here is the
        // quoted array element itself rather than a `key = value` pair.
        Some(format!("\"{}\"", metadata.name().as_str()))
    }
}

impl TypedEcosystem for PypiEcosystem {
    type Parsed = crate::parser::ParseResult;
    type Formatter = PypiFormatter;

    fn own_formatter(&self) -> &PypiFormatter {
        &self.formatter
    }

    fn parse<'a>(
        &'a self,
        content: &'a str,
        uri: &'a Url,
    ) -> deps_core::ecosystem::BoxFuture<'a, Result<crate::parser::ParseResult>> {
        Box::pin(async move {
            let kind = PypiManifestKind::from_uri(uri);
            let mut result = match kind {
                PypiManifestKind::PyProject => {
                    self.parser
                        .parse_content_with_policy(content, uri, &self.policy)
                }
                PypiManifestKind::Pipfile => {
                    self.parser
                        .parse_pipfile_with_policy(content, uri, &self.policy)
                }
                PypiManifestKind::Requirements => {
                    let require_strong_signal = self.matched_only_via_directory_pattern(uri);
                    self.parser.parse_requirements_with_policy(
                        content,
                        uri,
                        require_strong_signal,
                        &self.policy,
                    )
                }
            }
            .map_err(|e| {
                deps_core::DepsError::parse_error_of_kind(
                    kind.file_type(),
                    e.parse_failure_kind(),
                    &e,
                )
            })?;
            // Registers every chain this file's --index-url/--extra-index-url/Poetry-source/
            // uv-index declarations imply (spec FR-002/003/005/007/013) into the shared
            // root registry — the only point where a per-document resolution and the
            // long-lived `PypiRegistry` this ecosystem shares across every document ever
            // meet. A file with no such declaration contributes an empty `resolved_chains`
            // (US-004), so this loop is a no-op for the overwhelming majority of projects.
            // `register_alternate` handles both shapes uniformly: a primary/extras chain and
            // a single-hop named-source registration (Poetry `source =`/uv `index =`) are
            // both just `ResolvedChain`s whose hop-tree construction only differs in length —
            // a named source's `key` is already its own literal URL
            // (`ResolvedChain::named_source`), so no separate call is needed here.
            for chain in &result.resolved_chains {
                PypiRegistry::register_alternate(&self.registry, chain);
            }
            if matches!(kind, PypiManifestKind::PyProject) {
                self.apply_uv_native_cooldown(&mut result, content, uri);
            }
            self.apply_operator_routing(&mut result, kind, content, uri);
            Ok(result)
        })
    }

    /// Warms the package-name search index lazily on the first completion request in this
    /// manifest, not just on a package-name completion — so a version completion (or any
    /// other completion in the file) usually has the index ready before the user starts
    /// typing a new package name. Cheap to call unconditionally: a no-op once the index is
    /// ready or while a prior failed build is within backoff. Must run for *every* context
    /// (including `None`), which is why this is `prepare_completions` rather than folded
    /// into `complete_package_name` alone.
    fn prepare_completions(&self) {
        self.registry.warm_search_index();
    }

    /// Serves unranked, alphabetically-truncated prefix matches from `PypiRegistry::search`'s
    /// local index (issue #419): the client must re-query as the user keeps typing rather
    /// than filter its existing (possibly cold-start-empty) list — so this is the one
    /// context that reports `is_incomplete: true`, regardless of whether it currently has
    /// any items (#427).
    #[cfg(feature = "lsp-responses")]
    fn complete_package_name<'a>(
        &'a self,
        _request: deps_core::completion::CompletionRequest<'a, crate::parser::ParseResult>,
        query: deps_core::search_gate::PublicQuery,
        range: Range,
    ) -> deps_core::ecosystem::BoxFuture<'a, Completions> {
        Box::pin(async move {
            Completions::new(self.complete_package_names(&query, range).await).with_incomplete(true)
        })
    }

    #[cfg(feature = "lsp-responses")]
    fn version_operator_chars(&self) -> &'static [char] {
        VERSION_OPERATOR_CHARS
    }

    #[cfg(feature = "lsp-responses")]
    fn document_links(
        &self,
        parsed: ParsedView<'_, crate::parser::ParseResult>,
        uri: &Url,
    ) -> Vec<DocumentLink> {
        let result = parsed.typed();
        if result.document_links.is_empty() {
            return Vec::new();
        }

        // #1090: routed through `resolve_manifest_file_path` rather than a bare
        // `to_file_path()` so a non-`file:` scheme or remote-host URI can't resolve a
        // document-link target against a real local directory.
        let Some(base_dir) = deps_core::lockfile::resolve_manifest_file_path(uri)
            .and_then(|p| p.parent().map(std::path::Path::to_path_buf))
        else {
            return Vec::new();
        };

        // No workspace-root discovery exists for pypi today (`ParseResult::workspace_root`
        // is always `None` — see its field doc), so the containment check below is a no-op
        // until that lands; it activates automatically once a root is ever populated. Only
        // an absolute root is usable: `LeadingParent::Clamp` assumes an absolute input,
        // and a relative root (e.g. `".."`) would normalize to `""`, against
        // which every path spuriously `starts_with` — silently defeating the containment
        // check instead of the intended skip-if-unknown fallback (#937 finding R2).
        //
        // Absoluteness is checked with `is_absolute_document_link_target` (on the root's
        // string form), not `Path::is_absolute()`: that method's notion of "absolute" is
        // platform-dependent, and a POSIX-style root like `/project` is NOT absolute per
        // `Path` on Windows (no drive prefix) — using it here would silently skip
        // containment for exactly this shape on Windows, the same C1-class bug the target
        // check was already written to avoid.
        let workspace_root = result
            .workspace_root
            .as_deref()
            .filter(|root| root.to_str().is_some_and(is_absolute_document_link_target))
            .map(|root| lexically_fold(root, LeadingParent::Clamp));

        result
            .document_links
            .iter()
            .filter_map(|link| {
                // Only local relative/absolute filesystem paths are resolved — an
                // already-absolute URL (`http://...`) is left alone rather than
                // mangled by joining it onto a filesystem directory.
                if link.target.contains("://") {
                    return None;
                }
                if !is_safe_document_link_target(&link.target) {
                    deps_core::lsp_helpers::warn_rejected_value(
                        "is_safe_document_link_target",
                        "pypi requirements -r/-c document link target",
                        &link.target,
                    );
                    return None;
                }
                // An absolute target (`/etc/shadow`, `C:\...`) silently discards
                // `base_dir` on join and is never a meaningful pip relative include
                // (#937) — checked on the raw string, not `Path::is_absolute()`,
                // since that's platform-dependent and a Windows-style prefix must be
                // rejected even when deps-lsp itself runs on a POSIX host.
                if is_absolute_document_link_target(&link.target) {
                    deps_core::lsp_helpers::warn_rejected_value(
                        "is_absolute_document_link_target",
                        "pypi requirements -r/-c document link target",
                        &link.target,
                    );
                    return None;
                }
                let target_path =
                    lexically_fold(&base_dir.join(&link.target), LeadingParent::Clamp);
                // `../requirements-base.txt` is a standard, legitimate pip layout
                // (#937) — only reject once normalization proves the target escaped
                // the workspace root entirely, not merely for containing `..`.
                if let Some(root) = &workspace_root
                    && !target_path.starts_with(root)
                {
                    deps_core::lsp_helpers::warn_rejected_value(
                        "workspace_root_containment",
                        "pypi requirements -r/-c document link target",
                        &link.target,
                    );
                    return None;
                }
                let target_uri = Uri::from_file_path(&target_path)?;
                // Tooltip is derived from the URI's own round-tripped path, not
                // `target_path` directly: on Windows, `Uri::to_file_path` builds its
                // string with forward slashes while `Path::join` inserts the native
                // `\` separator, so the two disagree on separator style for the same
                // path — always resolve through the URI to keep them in sync.
                let tooltip = target_uri.to_file_path()?.display().to_string();
                Some(DocumentLink {
                    range: link.range.into(),
                    target: Some(target_uri),
                    // Resolved absolute path, shown on hover — a bidi/format-character
                    // trick in the rendered line (rejected above) or a merely confusing
                    // relative path still leaves the user a way to verify the real
                    // target before clicking.
                    tooltip: Some(tooltip),
                    data: None,
                })
            })
            .collect()
    }
}

/// Checks if `line_number` of `content` is inside a PyPI dependencies-like section:
/// either a real TOML section header (`[project.optional-dependencies]`) or PEP 621's
/// `dependencies = [...]` array under `[project]`, for `deps-lsp`'s raw-text fallback
/// completion (parse-failure path).
fn is_in_dependencies_section(content: &str, line_number: usize) -> bool {
    deps_core::fallback_completion::is_in_toml_dependencies(content, line_number)
        || is_in_pypi_project_dependencies_array(content, line_number)
}

/// Checks if a line is inside PEP 621's `dependencies = [...]` array under the
/// `[project]` table.
///
/// Unlike `[dependencies]`/`[project.optional-dependencies]`, PEP 621's primary
/// dependency list is a *value* (an array assigned to the `dependencies` key), not a
/// section header — no real `pyproject.toml` ever writes a literal
/// `[project.dependencies]` header — so it needs its own bracket-depth scan rather
/// than [`deps_core::fallback_completion::is_in_toml_dependencies`]'s header-string
/// match.
///
/// The bracket-depth counter has no string awareness, so an unbalanced `[` inside a
/// still-typed extras spec (`"uvicorn[stan`) or a comment would otherwise desync it
/// permanently. TOML forbids a table header inside an array value, so a bare `[...]`
/// header line (checked on every line, not just outside the array) is used as an
/// unambiguous resync point regardless of the counter's state.
fn is_in_pypi_project_dependencies_array(content: &str, line_number: usize) -> bool {
    let mut in_project = false;
    let mut in_array = false;
    let mut depth: i32 = 0;

    for (i, line) in content.lines().enumerate() {
        if i > line_number {
            break;
        }
        let trimmed = strip_trailing_toml_comment(line.trim());

        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_array = false;
            in_project = trimmed == "[project]";
            continue;
        }

        if !in_array && in_project && is_dependencies_array_start(trimmed) {
            in_array = true;
            depth = 0;
        }

        if in_array {
            if i == line_number {
                return true;
            }
            for ch in trimmed.chars() {
                match ch {
                    '[' => depth += 1,
                    ']' => depth -= 1,
                    _ => {}
                }
            }
            if depth <= 0 {
                in_array = false;
            }
        }
    }

    false
}

/// Strips a trailing TOML comment (`# ...`) from `line`, ignoring a `#` that appears
/// inside a quoted string.
///
/// Thin wrapper over the shared [`deps_core::quote_scan::strip_line_comment`] (#1022),
/// which is escape-aware for `"..."` literals (a `\"` inside one no longer ends the
/// string a character early — the bug this module's own hand-rolled scanner had).
fn strip_trailing_toml_comment(line: &str) -> &str {
    deps_core::quote_scan::strip_line_comment(line, deps_core::quote_scan::ScanSyntax::Toml)
        .trim_end()
}

/// Whether `trimmed` opens the `dependencies = [...]` array (`dependencies = [` or
/// the single-line `dependencies = [...]`), used by
/// [`is_in_pypi_project_dependencies_array`].
fn is_dependencies_array_start(trimmed: &str) -> bool {
    trimmed
        .strip_prefix("dependencies")
        .map(str::trim_start)
        .and_then(|rest| rest.strip_prefix('='))
        .is_some_and(|rest| rest.trim_start().starts_with('['))
}

/// Extracts the fallback-completion prefix on `line` up to `character` — PyPI's
/// dependency entries are TOML string-array elements (`"pytes`), a different quoting
/// shape from JSON-quoted keys.
///
/// Returns an empty prefix when the cursor sits right after an already-closed value
/// (`"pytest"`), rather than unconditionally stripping quotes on either side:
/// [`PypiEcosystem::completion_insert_text`]'s fallback arm always bare-inserts the
/// package name, so reporting a prefix for an already-closed value would fire a
/// registry search and bare-insert the result straight into the manifest text next to
/// it, producing invalid TOML (`"pytest"pytest-cov`, #734) — the same defect class as
/// #729 for npm/Composer's JSON keys, just without a key-vs-value split since a TOML
/// array element has no `:` clause to disambiguate.
///
/// Uses [`deps_core::fallback_completion::count_real_quotes`]'s escape-aware
/// quote-parity check directly rather than
/// [`deps_core::fallback_completion::open_quoted_tail`]: a *zero* real-quote count
/// (the opening quote not typed yet — a realistic mid-edit state, since the fallback
/// path only runs on parse failure) must return `prefix` unchanged, matching this
/// function's pre-#734 no-op behavior on unquoted text, not the empty string
/// `open_quoted_tail` returns for that count. Only a non-zero, even count (a genuinely
/// closed value) suppresses the prefix.
///
/// Only tracks `"` (TOML basic strings), not `'` (TOML literal strings, e.g.
/// `'requests'`) — deliberately out of scope: `crate::name::normalize`'s query never
/// strips a `'`, so a prefix containing one never matches a real (apostrophe-free)
/// PyPI project name, and the registry search that would drive a bare/wrapped insert
/// never returns a result to insert in the first place.
fn extract_prefix(line: &str, character: u32) -> &str {
    let prefix = deps_core::fallback_completion::raw_prefix(line, character);
    let (count, last_quote) = deps_core::fallback_completion::count_real_quotes(prefix);
    if count == 0 {
        return prefix;
    }
    if count.is_multiple_of(2) {
        return "";
    }
    // `count` odd (so >= 1) guarantees `count_real_quotes` found a real quote; `"` is
    // a single-byte ASCII char, so `pos + 1` is always a char boundary.
    #[expect(clippy::string_slice, reason = "`pos` is the offset of an ASCII quote")]
    last_quote.map_or("", |pos| &prefix[pos + 1..])
}

#[cfg(test)]
mod tests {
    use super::*;
    use deps_core::{
        ParseResult as ParseResultTrait, ParsedView, VersionData, parser::DependencySource,
    };
    use std::assert_matches;
    use std::collections::HashMap;
    use std::path::PathBuf;

    fn pkg(s: &str) -> deps_core::PackageName {
        deps_core::PackageName::new(s)
    }

    /// Spec 076 FR-026/SC-018 (T005): `fallback_edit_excludes_newer` against PyPI's REAL
    /// formatter and a real `EcosystemReparse`. PyPI's `~=` form renders to `~={truncated}`
    /// (e.g. `~=1.1`, PEP 440 shorthand for `>=1.1,==1.*`), an auto-following range like
    /// Cargo's caret — FR-025's rule is conditional on the fresh version's position, both
    /// sub-cases pinned (round-4 critic M5).
    async fn fallback_edit_outcome(
        fallback: &str,
        available: &[&str],
    ) -> deps_core::lsp_helpers::FallbackEditVerdict {
        let ecosystem = Arc::new(PypiEcosystem::new(Arc::new(deps_core::HttpCache::new())))
            as Arc<dyn deps_core::Ecosystem>;
        let content = "pkg~=0.9\n".to_string();
        let uri = deps_core::test_util::test_uri("/test/requirements.txt");
        deps_core::test_util::fallback_edit_outcome(
            &ecosystem,
            &PypiFormatter,
            &uri,
            &content,
            "pkg",
            fallback,
            available,
        )
        .await
    }

    #[tokio::test]
    async fn test_fallback_edit_excludes_newer_pins_d1_in_range_tilde_admission() {
        // The written edit ("~=1.1") auto-follows into the fresh in-range 1.5.0.
        assert_eq!(
            fallback_edit_outcome("1.1.0", &["1.5.0", "1.1.0", "0.9.0"]).await,
            deps_core::lsp_helpers::FallbackEditVerdict::Rejected(
                deps_core::lsp_helpers::FallbackEditRejection::EditedAdmitsNewer
            )
        );
    }

    #[tokio::test]
    async fn test_fallback_edit_excludes_newer_pins_writable_out_of_range() {
        // The written edit ("~=1.1") excludes the fresh out-of-range (major-bump) 2.5.0.
        assert_eq!(
            fallback_edit_outcome("1.1.0", &["2.5.0", "1.1.0", "0.9.0"]).await,
            deps_core::lsp_helpers::FallbackEditVerdict::Writable
        );
    }

    /// Issue #1571: R0 `>=1.0,!=1.5.0,<2.0` explicitly excludes 1.5.0 via PEP 440's `!=`
    /// operator, but 1.5.0 sits inside the requirement's nominal `[1.0,2.0)` span and 1.6.0
    /// still matches and is strictly newer — a bare floor-position comparison alone cannot see
    /// this hole. The naive fallback candidate must not be approved as `fallback` = 1.5.0.
    #[tokio::test]
    async fn test_fallback_edit_excludes_newer_rejects_not_equal_excluded_fallback() {
        let ecosystem = Arc::new(PypiEcosystem::new(Arc::new(deps_core::HttpCache::new())))
            as Arc<dyn deps_core::Ecosystem>;
        let content = "pkg>=1.0,!=1.5.0,<2.0\n".to_string();
        let uri = deps_core::test_util::test_uri("/test/requirements.txt");
        let verdict = deps_core::test_util::fallback_edit_outcome(
            &ecosystem,
            &PypiFormatter,
            &uri,
            &content,
            "pkg",
            "1.5.0",
            &["1.6.0", "1.5.0", "1.0.0"],
        )
        .await;
        assert_eq!(
            verdict,
            deps_core::lsp_helpers::FallbackEditVerdict::Rejected(
                deps_core::lsp_helpers::FallbackEditRejection::OriginalExcludesFallback
            )
        );
    }

    /// #2230: in a Poetry union a ban in ANY branch rejects the fallback. The non-excluding
    /// branch comes first and nothing newer is listed, so only an any-branch
    /// `explicitly_excludes` rejects it.
    #[tokio::test]
    async fn test_fallback_edit_excludes_newer_rejects_ban_in_a_later_union_branch() {
        let ecosystem = Arc::new(PypiEcosystem::new(Arc::new(deps_core::HttpCache::new())))
            as Arc<dyn deps_core::Ecosystem>;
        let content = "[tool.poetry.dependencies]\npkg = \"^3.0 || ^1.0,!=1.5\"\n".to_string();
        let uri = deps_core::test_util::test_uri("/test/pyproject.toml");
        let verdict = deps_core::test_util::fallback_edit_outcome(
            &ecosystem,
            &PypiFormatter,
            &uri,
            &content,
            "pkg",
            "1.5",
            &["1.5", "1.0"],
        )
        .await;
        assert_eq!(
            verdict,
            deps_core::lsp_helpers::FallbackEditVerdict::Rejected(
                deps_core::lsp_helpers::FallbackEditRejection::OriginalExcludesFallback
            )
        );
    }

    /// Impl-critic fix-cycle S1: NO listed `available` entry strictly newer than the excluded
    /// `fallback` matches R0 here (2.0.0 fails the `<2.0` ceiling too), so a purely structural
    /// "does something newer also match" scan is vacuous — this only rejects because
    /// `Pep440Grammar::explicitly_excludes` asks the `!=` specifier directly.
    #[tokio::test]
    async fn test_fallback_edit_excludes_newer_rejects_not_equal_excluded_fallback_vacuous_case() {
        let ecosystem = Arc::new(PypiEcosystem::new(Arc::new(deps_core::HttpCache::new())))
            as Arc<dyn deps_core::Ecosystem>;
        let content = "pkg>=1.0,!=1.5.0,<2.0\n".to_string();
        let uri = deps_core::test_util::test_uri("/test/requirements.txt");
        let verdict = deps_core::test_util::fallback_edit_outcome(
            &ecosystem,
            &PypiFormatter,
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
    }

    /// #2220: a caret constraint that admits the fix needs only a lock file update, also for
    /// each of Poetry's multiple constraints, which must never be rewritten.
    #[test]
    fn test_multiple_caret_constraints_admitting_the_fix_need_no_rewrite() {
        let content = r#"[tool.poetry.dependencies]
requests = [
  { version = "^2.19.0", python = ">=3.9" },
  { version = "^2.19.0", python = "<3.9" },
]
"#;
        let uri = url::Url::parse("file:///test/pyproject.toml").unwrap();
        let parsed = crate::parser::PypiParser::new()
            .parse_content(content, &uri)
            .unwrap();
        assert_eq!(parsed.dependencies.len(), 2);
        for dep in &parsed.dependencies {
            let current = dep.version_req.as_ref().unwrap().as_str();
            let planned = deps_core::edit::plan_verified_fix(
                dep,
                dep.version_range.unwrap(),
                current,
                "2.33.0",
                &PypiFormatter,
            );
            assert_matches!(
                planned,
                Err(deps_core::edit::VulnFixSkip::RequirementAlreadyResolves)
            );
        }
    }

    fn planned_poetry_fix(declared: &str, fix: &str) -> String {
        let content = format!("[tool.poetry.dependencies]\nrequests = \"{declared}\"\n");
        let uri = url::Url::parse("file:///test/pyproject.toml").unwrap();
        let parsed = crate::parser::PypiParser::new()
            .parse_content(&content, &uri)
            .unwrap();
        let dep = &parsed.dependencies[0];
        deps_core::edit::plan_verified_fix(
            dep,
            dep.version_range.unwrap(),
            dep.version_req.as_ref().unwrap().as_str(),
            fix,
            &PypiFormatter,
        )
        .unwrap_or_else(|skip| panic!("{declared}: {skip:?}"))
        .edit
        .new_text
    }

    #[test]
    fn test_poetry_security_fix_is_planned_for_every_shape_not_admitting_it() {
        for declared in ["2.19.*", ">=2.0 <2.20", "^2.19,<2.20"] {
            assert_eq!(
                planned_poetry_fix(declared, "2.33.0"),
                ">=2.33.0,<3",
                "{declared}"
            );
        }
        // A security target keeps its whole version as the floor.
        assert_eq!(planned_poetry_fix("~1", "2.33.0"), "~2.33.0");
        assert_eq!(planned_poetry_fix("~2.19", "2.33.0"), "~2.33.0");
        assert_eq!(planned_poetry_fix("2.19.0", "2.33.0"), "2.33.0");
    }

    async fn poetry_written_fallback(
        declared: &str,
        fallback: &str,
        available: &[&str],
    ) -> Option<String> {
        let ecosystem = Arc::new(PypiEcosystem::new(Arc::new(deps_core::HttpCache::new())))
            as Arc<dyn deps_core::Ecosystem>;
        let content = format!("[tool.poetry.dependencies]\npkg = \"{declared}\"\n");
        let uri = deps_core::test_util::test_uri("/test/pyproject.toml");
        let parsed = Arc::clone(&ecosystem)
            .parse_manifest(&content, &uri)
            .await
            .unwrap();
        let fallback = deps_core::ConcreteVersion::new(fallback);
        let available: Vec<_> = available
            .iter()
            .map(|v| deps_core::ConcreteVersion::new(*v))
            .collect();
        let reparse = deps_core::edit::EcosystemReparse {
            ecosystem: &ecosystem,
            uri: &uri,
        };

        let mut written = None;
        parsed.for_each_formatted_dependency(&mut |bound| {
            let dep = bound.dependency();
            let current = dep.version_requirement().unwrap().as_str();
            let candidate = deps_core::edit::ManifestEdit {
                range: dep.version_range().unwrap(),
                new_text: bound.replacement_text(&fallback, current).unwrap(),
            };
            written = deps_core::edit::writable_fallback_edit(
                &reparse,
                &content,
                bound,
                &candidate,
                &fallback,
                &available,
                &deps_core::PackageKey::new(dep.name(), &PypiFormatter),
            )
            .map(|edit| edit.new_text);
        });
        written
    }

    /// The held-release substitute names the whole fallback and is dropped if it still admits
    /// the held release.
    #[tokio::test]
    async fn test_poetry_held_substitute_keeps_the_full_version() {
        let outside = ["2.0.0", "1.2.0", "0.9.0"];
        assert_eq!(
            poetry_written_fallback("^0.9", "1.2.0", &outside).await,
            Some("^1.2.0".to_string())
        );
        assert_eq!(
            poetry_written_fallback("~0.9", "1.2.0", &outside).await,
            Some("~1.2.0".to_string())
        );
        assert_eq!(
            poetry_written_fallback("^0.9", "1.2.0", &["1.5.0", "1.2.0", "0.9.0"]).await,
            None
        );
        assert_eq!(
            poetry_written_fallback("~0", "1.2.0", &["1.2.5", "1.2.0", "0.9.0"]).await,
            None
        );
    }

    /// The Poetry shapes the formatter translates must never be read from PEP 621 or
    /// `requirements.txt`, where they are not valid requirements.
    #[test]
    fn test_poetry_shapes_are_not_requirements_outside_poetry() {
        let parser = crate::parser::PypiParser::new();
        let url = url::Url::parse("file:///test/pyproject.toml").unwrap();
        for spec in [
            "requests 2.34.2",
            "requests^2.34",
            "requests~2.34",
            "requests *",
        ] {
            let pep621 = format!("[project]\ndependencies = [\"{spec}\"]\n");
            let parsed = parser.parse_content(&pep621, &url).unwrap();
            assert!(parsed.dependencies.is_empty(), "{spec}");

            let parsed = parser.parse_requirements(spec, &url, false).unwrap();
            assert!(
                parsed.dependencies.iter().all(|d| d.version_req.is_none()),
                "{spec}"
            );
        }
    }

    async fn poetry_fallback_outcome(
        declared: &str,
        fallback: &str,
        available: &[&str],
    ) -> deps_core::lsp_helpers::FallbackEditVerdict {
        let ecosystem = Arc::new(PypiEcosystem::new(Arc::new(deps_core::HttpCache::new())))
            as Arc<dyn deps_core::Ecosystem>;
        let content = format!("[tool.poetry.dependencies]\npkg = \"{declared}\"\n");
        let uri = deps_core::test_util::test_uri("/test/pyproject.toml");
        deps_core::test_util::fallback_edit_outcome(
            &ecosystem,
            &PypiFormatter,
            &uri,
            &content,
            "pkg",
            fallback,
            available,
        )
        .await
    }

    /// A substitute for a held release must not be written in a shape that still admits it.
    #[tokio::test]
    async fn test_poetry_fallback_edit_admitting_the_held_release_is_rejected() {
        use deps_core::lsp_helpers::{FallbackEditRejection, FallbackEditVerdict};

        for (declared, available) in [
            ("^0.9", ["1.5.0", "1.2.0", "0.9.0"]),
            ("~0.9", ["1.2.5", "1.2.0", "0.9.0"]),
        ] {
            assert_eq!(
                poetry_fallback_outcome(declared, "1.2.0", &available).await,
                FallbackEditVerdict::Rejected(FallbackEditRejection::EditedAdmitsNewer),
                "{declared}"
            );
        }
        assert_eq!(
            poetry_fallback_outcome("0.9.0", "1.2.0", &["2.0.0", "1.2.0", "0.9.0"]).await,
            FallbackEditVerdict::Writable
        );
    }

    // #758: exact-value `Ecosystem` conformance, replacing the hand-written
    // test_ecosystem_id/test_ecosystem_display_name/test_ecosystem_manifest_filenames/
    // test_ecosystem_lockfile_filenames/test_as_any/test_registry_returns_arc family.
    // test_ecosystem_manifest_patterns below stays hand-written: `manifest_patterns()` isn't
    // part of the macro's exact-value set.
    deps_core::ecosystem_conformance! {
        mod pypi_ecosystem_conformance;
        build: PypiEcosystem::new(Arc::new(deps_core::HttpCache::new()));
        ty: PypiEcosystem;
        id: "pypi";
        display_name: "PyPI (Python)";
        manifest_filenames: &["pyproject.toml", "Pipfile"];
        lockfile_filenames: &["poetry.lock", "uv.lock", "pdm.lock", "Pipfile.lock"];
        non_registry_fixture: "requirements.txt" => "mylib @ https://example.com/mylib.tar.gz\n";
    }

    // #1354 security audit: PyPI has no `${VAR}`-expansion syntax of its own — an unresolved
    // shell-style placeholder inside a version specifier fails PEP 440 parsing, so
    // `parse_requirements`'s per-line "log and skip" behavior drops the whole line rather than
    // producing a dependency with `version_requirement: None`. This is an even stronger form
    // of "never reaches the gate" than the other `reachable: false` ecosystems.
    deps_core::unresolved_requirement_conformance! {
        mod pypi_unresolved_requirement_conformance;
        build: PypiEcosystem::new(Arc::new(deps_core::HttpCache::new()));
        reachable: false;
        fixture: "requirements.txt" => "known-good-control==1.0.0\nmylib==${VERSION}\n";
    }

    // #1374/#1379/#1391: unlike the PEP 440 `mylib==${VERSION}` requirements.txt/PEP 621 form
    // above, `[tool.poetry.dependencies]`'s string-form entries have no upstream PEP 440/508
    // validation (`PypiParser::parse_table_dependency` takes the raw TOML string value
    // directly) — an unresolved external-templating placeholder there (`$VAR`/`${VAR}`,
    // `{{ }}`, `@VAR@`, `%VAR%`, `<%= %>`) stays a normal `Some(version_requirement)` and
    // reaches `deps_core::edit::plan_vulnerability_fix` directly, depending entirely on
    // `RequirementResolution::bounded_requirement_is_placeholder`'s shared default (`PypiFormatter`
    // has no override).
    deps_core::unresolved_requirement_conformance! {
        mod pypi_poetry_dollar_placeholder_conformance;
        build: PypiEcosystem::new(Arc::new(deps_core::HttpCache::new()));
        reachable: true;
        fixture: "pyproject.toml" =>
            "[tool.poetry.dependencies]\n\
             numpy = \"${NUMPY}\"\n\
             pandas = \"{{ PANDAS_VERSION }}\"\n\
             scipy = \"@SCIPY_VERSION@\"\n\
             requests = \"%REQUESTS_VERSION%\"\n\
             flask = \"<%= FLASK_VERSION %>\"\n\
             django = \"$(DJANGO_VERSION)\"\n\
             gunicorn = \"$(GUNICORN-VERSION)\"\n";
    }

    #[test]
    fn test_ecosystem_manifest_patterns() {
        let cache = Arc::new(deps_core::HttpCache::new());
        let ecosystem = PypiEcosystem::new(cache);
        assert_eq!(
            ecosystem.manifest_patterns(),
            &[
                "requirements*.txt",
                "*-requirements.txt",
                "*.requirements.txt",
                "constraints*.txt",
            ]
        );
    }

    #[test]
    fn test_matched_only_via_directory_pattern() {
        let cache = Arc::new(deps_core::HttpCache::new());
        let ecosystem = PypiEcosystem::new(cache);

        // Directory-pattern-only: no basename filename/pattern match.
        let uri = deps_core::test_util::test_uri("/project/requirements/base.txt");
        assert!(ecosystem.matched_only_via_directory_pattern(&uri));

        // Basename matches (exact `requirements.txt` and a `*-requirements.txt`
        // pattern respectively), even from inside a `requirements/` directory.
        for path in [
            "/project/requirements.txt",
            "/project/requirements/dev-requirements.txt",
        ] {
            let uri = deps_core::test_util::test_uri(path);
            assert!(
                !ecosystem.matched_only_via_directory_pattern(&uri),
                "{path} should be a basename match, not directory-pattern-only"
            );
        }
    }

    #[tokio::test]
    async fn test_parse_manifest_directory_pattern_only_applies_strict_gate() {
        // #452 S6 end-to-end: a `requirements/` docs file with only prose-shaped
        // bare names must not survive the ratio gate through `parse_manifest`.
        let cache = Arc::new(deps_core::HttpCache::new());
        let ecosystem = PypiEcosystem::new(cache);
        let uri = deps_core::test_util::test_uri("/project/requirements/base.txt");

        let result = ecosystem
            .parse(
                "Introduction\n\nScope\n\nThis document defines the requirements.\n",
                &uri,
            )
            .await
            .unwrap();

        assert!(result.dependencies().is_empty());
    }

    #[tokio::test]
    async fn test_parse_manifest_requirements_txt_uri_yields_dependencies() {
        let cache = Arc::new(deps_core::HttpCache::new());
        let ecosystem = PypiEcosystem::new(cache);
        let uri = deps_core::test_util::test_uri("/test/requirements.txt");

        let result = ecosystem
            .parse("requests==2.31.0\nflask>=3.0\n", &uri)
            .await
            .unwrap();

        assert_eq!(result.dependencies().len(), 2);
    }

    #[tokio::test]
    async fn test_parse_manifest_pipfile_uri_yields_dependencies() {
        let ecosystem = PypiEcosystem::new(Arc::new(deps_core::HttpCache::new()));
        let uri = deps_core::test_util::test_uri("/test/Pipfile");
        let parsed = ecosystem
            .parse("[packages]\nrequests = \"*\"\n", &uri)
            .await
            .unwrap();
        assert_eq!(parsed.dependencies.len(), 1);
    }

    #[tokio::test]
    async fn test_parse_manifest_invalid_pipfile_reports_pipfile_file_type() {
        let ecosystem = PypiEcosystem::new(Arc::new(deps_core::HttpCache::new()));
        let uri = deps_core::test_util::test_uri("/test/Pipfile");
        let err = ecosystem.parse("[packages", &uri).await.err().unwrap();
        assert_matches!(
            err,
            deps_core::DepsError::ParseError { file_type, .. } if file_type == "Pipfile"
        );
    }

    #[tokio::test]
    async fn test_parse_manifest_pyproject_toml_unchanged() {
        let cache = Arc::new(deps_core::HttpCache::new());
        let ecosystem = PypiEcosystem::new(cache);
        let uri = deps_core::test_util::test_uri("/test/pyproject.toml");

        let result = ecosystem
            .parse("[project]\ndependencies = [\"requests>=2.0.0\"]\n", &uri)
            .await
            .unwrap();

        assert_eq!(result.dependencies().len(), 1);
    }

    #[test]
    fn test_manifest_kind_file_type_reflects_uri() {
        let requirements_uri = deps_core::test_util::test_uri("/test/requirements.txt");
        assert_eq!(
            PypiManifestKind::from_uri(&requirements_uri).file_type(),
            "requirements.txt"
        );

        let pyproject_uri = deps_core::test_util::test_uri("/test/pyproject.toml");
        assert_eq!(
            PypiManifestKind::from_uri(&pyproject_uri).file_type(),
            "pyproject.toml"
        );
    }

    #[tokio::test]
    async fn test_parse_manifest_pyproject_toml_invalid_reports_pyproject_file_type() {
        let cache = Arc::new(deps_core::HttpCache::new());
        let ecosystem = PypiEcosystem::new(cache);
        let uri = deps_core::test_util::test_uri("/test/pyproject.toml");

        let result = ecosystem.parse("[project\nname = invalid", &uri).await;

        let Err(err) = result else {
            panic!("expected a parse error");
        };
        assert_matches!(
            err,
            deps_core::DepsError::ParseError { file_type, .. } if file_type == "pyproject.toml"
        );
    }

    #[tokio::test]
    async fn test_parse_manifest_valid_content() {
        let cache = Arc::new(deps_core::HttpCache::new());
        let ecosystem = PypiEcosystem::new(cache);
        let uri = deps_core::test_util::test_uri("/test/pyproject.toml");

        let content = r#"[project]
name = "test"
dependencies = ["requests>=2.0.0"]
"#;

        let result = ecosystem.parse(content, &uri).await;
        assert!(result.is_ok());

        let parse_result = result.unwrap();
        assert!(!parse_result.dependencies().is_empty());
    }

    #[tokio::test]
    async fn test_parse_manifest_invalid_toml() {
        let cache = Arc::new(deps_core::HttpCache::new());
        let ecosystem = PypiEcosystem::new(cache);
        let uri = deps_core::test_util::test_uri("/test/pyproject.toml");

        let invalid_content = "[project\nname = invalid";

        let result = ecosystem.parse(invalid_content, &uri).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_parse_manifest_empty_dependencies() {
        let cache = Arc::new(deps_core::HttpCache::new());
        let ecosystem = PypiEcosystem::new(cache);
        let uri = deps_core::test_util::test_uri("/test/pyproject.toml");

        let content = r#"[project]
name = "test"
dependencies = []
"#;

        let result = ecosystem.parse(content, &uri).await;
        assert!(result.is_ok());

        let parse_result = result.unwrap();
        assert!(parse_result.dependencies().is_empty());
    }

    #[tokio::test]
    async fn test_lockfile_provider_returns_some() {
        let cache = Arc::new(deps_core::HttpCache::new());
        let ecosystem = PypiEcosystem::new(cache);

        let provider = ecosystem.lockfile_provider();
        assert!(provider.is_some());
    }

    #[tokio::test]
    async fn test_generate_diagnostics_no_dependencies() {
        let cache = Arc::new(deps_core::HttpCache::new());
        let ecosystem = PypiEcosystem::new(cache);
        let uri = deps_core::test_util::test_uri("/test/pyproject.toml");

        let content = r#"[project]
name = "test"
dependencies = []
"#;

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

    // --- T010: ecosystem wiring — parse_manifest registers resolved chains ---

    fn parsed_dependencies(
        result: &crate::parser::ParseResult,
    ) -> Vec<(String, deps_core::parser::DependencySource)> {
        result
            .dependencies()
            .into_iter()
            .map(|d| (d.name().as_str().to_string(), d.source()))
            .collect()
    }

    #[derive(Debug)]
    struct MovedDefault;

    impl deps_core::operator_routing::OperatorRouting for MovedDefault {
        fn judge(
            &self,
            _: deps_core::EcosystemId,
            _: Option<&std::path::Path>,
        ) -> deps_core::operator_routing::OperatorRoute {
            deps_core::operator_routing::OperatorRoute::NotPublic(
                deps_core::operator_routing::OperatorSetting::PipConfig,
            )
        }
    }

    /// An operator's index replaces pypi.org at the end of a declared chain too, so such a
    /// chain is not asked at all, while one that never reaches pypi.org stays as it is.
    #[tokio::test]
    async fn a_moved_default_index_drops_chains_that_end_at_the_public_one() {
        let routes = deps_core::operator_routing::OperatorRoutes::new(Arc::new(MovedDefault));
        let ecosystem = PypiEcosystem::new(Arc::new(deps_core::HttpCache::new()))
            .with_operator_routing(routes.clone());
        let uri = deps_core::test_util::test_uri("/project/pyproject.toml");
        let manifest = |default: bool| {
            format!(
                "[project]\ndependencies = [\"requests>=2\"]\n\n[[tool.uv.index]]\n\
                 url = \"https://pypi.corp.example/simple\"\ndefault = {default}\n"
            )
        };

        let chained = ecosystem.parse(&manifest(false), &uri).await.unwrap();
        assert_eq!(
            parsed_dependencies(&chained)[0].1,
            DependencySource::UnresolvedRepository
        );
        assert_eq!(routes.take_notices().len(), 1);

        let own = ecosystem.parse(&manifest(true), &uri).await.unwrap();
        assert_matches!(
            parsed_dependencies(&own)[0].1,
            DependencySource::AlternateRegistry { .. }
        );
    }

    #[derive(Debug)]
    struct ReplacedDefault;

    impl deps_core::operator_routing::OperatorRouting for ReplacedDefault {
        fn judge(&self, _: deps_core::EcosystemId, _: Option<&std::path::Path>) -> OperatorRoute {
            let env = deps_core::net_policy::MapEnv::new()
                .with_var("PIP_INDEX_URL", "https://mirror.corp.invalid/simple");
            deps_core::operator_routing::OperatorIndex::from_env(
                &env,
                deps_core::operator_routing::IndexVariable::PipIndexUrl,
            )
            .map(OperatorRoute::Index)
            .unwrap()
        }
    }

    /// #2631: only a plain dependency moves to the operator's index.
    #[tokio::test]
    async fn a_replaced_default_index_takes_plain_dependencies_only() {
        let routes = deps_core::operator_routing::OperatorRoutes::new(Arc::new(ReplacedDefault))
            .with_index_queries();
        let registry = Arc::new(PypiRegistry::new(Arc::new(deps_core::HttpCache::new())));
        let ecosystem = PypiEcosystem::with_policy(
            Arc::clone(&registry),
            Arc::new(deps_core::net_policy::RegistryAccessPolicy::default()),
        )
        .with_operator_routing(routes.clone());
        let uri = deps_core::test_util::test_uri("/project/pyproject.toml");

        let plain = ecosystem
            .parse("[project]\ndependencies = [\"requests>=2\"]\n", &uri)
            .await
            .unwrap();
        let DependencySource::AlternateRegistry { index, .. } = &plain.dependencies[0].source
        else {
            panic!("not moved: {:?}", plain.dependencies[0].source);
        };
        assert!(registry.alternate_client(index).is_some());
        assert_eq!(
            plain.dependencies[0].index_route(),
            Some(PypiIndexRoute::ReplacesPublic)
        );
        assert!(routes.take_notices().is_empty());

        let chained = ecosystem
            .parse(
                "[project]\ndependencies = [\"requests>=2\"]\n\n[[tool.uv.index]]\n\
                 url = \"https://pypi.corp.example/simple\"\n",
                &uri,
            )
            .await
            .unwrap();
        assert_eq!(
            chained.dependencies[0].source,
            DependencySource::UnresolvedRepository
        );
        assert_eq!(routes.take_notices().len(), 1);
    }

    /// A manifest that says where its packages come from keeps saying so, even when it names
    /// pypi.org or no index at all: pip and the lock tools let it override the operator's.
    #[tokio::test]
    async fn a_manifest_declaring_its_index_never_moves_to_the_operator_index() {
        const PEP621: &str = "[project]\ndependencies = [\"requests>=2\"]\n";
        const PUBLIC: &str = "https://pypi.org/simple";
        let manifests = [
            (
                "requirements.txt",
                format!("--index-url {PUBLIC}\nrequests>=2\n"),
            ),
            ("requirements.txt", format!("-i {PUBLIC}\nrequests>=2\n")),
            ("requirements.txt", format!("-i{PUBLIC}\nrequests>=2\n")),
            (
                "requirements.txt",
                format!("--extra-index-url={PUBLIC}\nrequests>=2\n"),
            ),
            ("requirements.txt", "--no-index\nrequests>=2\n".to_owned()),
            (
                "requirements.txt",
                "--find-links ./wheels\nrequests>=2\n".to_owned(),
            ),
            (
                "requirements.txt",
                "-f https://host.invalid/w\nrequests>=2\n".to_owned(),
            ),
            (
                "requirements.txt",
                "--pre --no-index\nrequests>=2\n".to_owned(),
            ),
            (
                "Pipfile",
                format!(
                    "[[source]]\nname = \"pypi\"\nurl = \"{PUBLIC}\"\n[packages]\nrequests = \"*\"\n"
                ),
            ),
            (
                "pyproject.toml",
                format!("{PEP621}[[tool.uv.index]]\nurl = \"{PUBLIC}\"\ndefault = true\n"),
            ),
            (
                "pyproject.toml",
                format!("{PEP621}[[tool.uv.index]]\nurl = \"{PUBLIC}\"\n"),
            ),
            (
                "pyproject.toml",
                format!("{PEP621}[tool.uv]\nindex-url = \"{PUBLIC}\"\n"),
            ),
            (
                "pyproject.toml",
                format!("{PEP621}[tool.uv]\nno-index = true\n"),
            ),
            (
                "pyproject.toml",
                format!("{PEP621}[tool.uv]\nfind-links = [\"./wheels\"]\n"),
            ),
            (
                "pyproject.toml",
                format!(
                    "{PEP621}[[tool.poetry.source]]\nname = \"PyPI\"\npriority = \"primary\"\n"
                ),
            ),
            (
                "pyproject.toml",
                format!("{PEP621}[[tool.poetry.source]]\nname = \"PyPI\"\n"),
            ),
            (
                "pyproject.toml",
                format!("{PEP621}[[tool.pdm.source]]\nname = \"pypi\"\nurl = \"{PUBLIC}\"\n"),
            ),
            (
                "pyproject.toml",
                format!(
                    "{PEP621}[[tool.pdm.source]]\nname = \"w\"\nurl = \"./w\"\ntype = \"find_links\"\n"
                ),
            ),
            (
                "pyproject.toml",
                format!(
                    "{PEP621}[[tool.uv.index]]\nname = \"pub\"\nurl = \"{PUBLIC}\"\nexplicit = true\n[tool.uv.sources]\nrequests = {{ index = \"pub\" }}\n"
                ),
            ),
            (
                "requirements.txt",
                format!("--pypi-url {PUBLIC}\nrequests>=2\n"),
            ),
            (
                "requirements.txt",
                format!("--pypi-url={PUBLIC}\nrequests>=2\n"),
            ),
            (
                "requirements.txt",
                format!("--index {PUBLIC}\nrequests>=2\n"),
            ),
            ("requirements.txt", "--no-ind\nrequests>=2\n".to_owned()),
            (
                "requirements.txt",
                "--pre --find-l ./wheels\nrequests>=2\n".to_owned(),
            ),
            (
                "requirements.txt",
                format!("--pre \"--index-url\" {PUBLIC}\nrequests>=2\n"),
            ),
            (
                "pyproject.toml",
                format!(
                    "{PEP621}[tool.uv.sources]\nrequests = [{{ index = \"pub\", marker = \"sys_platform == 'linux'\" }}]\n"
                ),
            ),
            (
                "pyproject.toml",
                format!("{PEP621}[[tool.uv.sources.requests]]\nindex = \"pub\"\n"),
            ),
            (
                "pyproject.toml",
                format!(
                    "{PEP621}[tool.uv.sources]\nRequests = {{ git = \"https://host.invalid/r\" }}\n"
                ),
            ),
            (
                "pyproject.toml",
                format!("{PEP621}[tool.uv.pip]\nindex-url = \"{PUBLIC}\"\n"),
            ),
            (
                "pyproject.toml",
                format!("{PEP621}[tool.uv.pip]\nno-index = true\n"),
            ),
        ];

        for (file, manifest) in manifests {
            let routes =
                deps_core::operator_routing::OperatorRoutes::new(Arc::new(ReplacedDefault))
                    .with_index_queries();
            let ecosystem = PypiEcosystem::new(Arc::new(deps_core::HttpCache::new()))
                .with_operator_routing(routes.clone());
            let uri = deps_core::test_util::test_uri(&format!("/project/{file}"));

            let parsed = ecosystem.parse(&manifest, &uri).await.unwrap();

            assert_eq!(
                parsed.dependencies[0].source,
                DependencySource::UnresolvedRepository,
                "{manifest}"
            );
            assert_eq!(routes.take_notices().len(), 1, "{manifest}");
        }
    }

    /// What cannot be read declares nothing: without an operator setting the lookup stays and
    /// the source is noticed; under one the package stays unresolved.
    #[tokio::test]
    async fn what_cannot_be_read_stops_lookups_only_under_a_setting() {
        use deps_core::operator_routing::{OperatorNoticeCause, OperatorRoutes, OperatorRouting};

        const PEP621: &str = "[project]\ndependencies = [\"requests>=2\"]\n";
        let requirements = "requirements.txt";
        let member = "app/pyproject.toml";
        let hatch_shape = format!("{PEP621}[tool.hatch]\nenvs = 1\n");
        let cases: [&[(&str, &str)]; 7] = [
            &[(requirements, "-c https://host.invalid/pins.txt\nrequests\n")],
            &[(requirements, "-r ${BASE}/x.txt\nrequests\n")],
            &[(requirements, "-r base\nrequests\n"), ("base/a.txt", "")],
            &[
                (requirements, "-r base.txt\nrequests\n"),
                ("base.txt", "--fancy-option x\n"),
            ],
            &[(member, PEP621), ("pyproject.toml", "not = [toml")],
            &[(member, PEP621), ("hatch.toml", "not = [toml")],
            &[("pyproject.toml", &hatch_shape)],
        ];

        for files in cases {
            let dir = tempfile::tempdir().unwrap();
            for (file, content) in files {
                let path = dir.path().join(file);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(path, content).unwrap();
            }
            let (manifest, content) = files[0];
            let uri = Url::from_file_path(dir.path().join(manifest)).unwrap();
            let parsed_under = async |routing: Option<Arc<dyn OperatorRouting>>| {
                let routes = routing.map_or_else(OperatorRoutes::default, |routing| {
                    OperatorRoutes::new(routing).with_index_queries()
                });
                let ecosystem = PypiEcosystem::new(Arc::new(deps_core::HttpCache::new()))
                    .with_operator_routing(routes.clone());
                let parsed = ecosystem.parse(content, &uri).await.unwrap();
                let causes: Vec<_> = routes
                    .take_notices()
                    .iter()
                    .map(deps_core::operator_routing::OperatorNotice::cause)
                    .collect();
                (parsed.dependencies[0].source.clone(), causes)
            };

            let (source, causes) = parsed_under(None).await;
            assert_eq!(source, DependencySource::Registry, "{files:?}");
            assert_eq!(causes, [OperatorNoticeCause::SourceUnread], "{files:?}");

            for routing in [
                Arc::new(MovedDefault) as Arc<dyn OperatorRouting>,
                Arc::new(ReplacedDefault),
            ] {
                let (source, causes) = parsed_under(Some(routing)).await;
                assert_eq!(source, DependencySource::UnresolvedRepository, "{files:?}");
                assert_eq!(causes, [OperatorNoticeCause::Rerouted], "{files:?}");
            }
        }
    }

    /// Writes `files` below a temporary directory and parses the first one under `routing`.
    async fn parse_files_under(
        files: &[(&str, &str)],
        routing: Option<Arc<dyn deps_core::operator_routing::OperatorRouting>>,
    ) -> (tempfile::TempDir, crate::parser::ParseResult, Vec<String>) {
        use deps_core::operator_routing::OperatorRoutes;

        let dir = tempfile::tempdir().unwrap();
        for (file, content) in files {
            let path = dir.path().join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, content).unwrap();
        }
        let routes = routing.map_or_else(OperatorRoutes::default, |routing| {
            OperatorRoutes::new(routing).with_index_queries()
        });
        let ecosystem = PypiEcosystem::new(Arc::new(deps_core::HttpCache::new()))
            .with_operator_routing(routes.clone());
        let (file, content) = files[0];
        let uri = Url::from_file_path(dir.path().join(file)).unwrap();
        let parsed = ecosystem.parse(content, &uri).await.unwrap();
        let notices = routes
            .take_notices()
            .iter()
            .map(ToString::to_string)
            .collect();
        (dir, parsed, notices)
    }

    fn unread_notice(source: &str) -> String {
        format!(
            "{source} was not read, so the PyPI index set by PIP_INDEX_URL is not queried and \
             packages were not checked"
        )
    }

    /// #2678: under an operator index the notice names what was not read, and a package held
    /// for another reason still raises the generic one.
    #[tokio::test]
    async fn an_operator_index_notice_names_what_was_not_read() {
        let (_dir, parsed, notices) = parse_files_under(
            &[(
                "requirements.txt",
                "-r ${BASE}/x.txt\n-c https://u:hunter2@host.invalid/pins.txt\nrequests\n",
            )],
            Some(Arc::new(ReplacedDefault)),
        )
        .await;
        assert_eq!(
            parsed.dependencies[0].source,
            DependencySource::UnresolvedRepository
        );
        assert_eq!(
            notices,
            [
                unread_notice("${BASE}/x.txt"),
                unread_notice("https://***@host.invalid/pins.txt"),
            ]
        );
        assert!(deps_core::ParseResult::unread_index_sources(&parsed).is_empty());

        let manifest = "[project]\ndependencies = [\"requests>=2\", \"flask>=2\"]\n\n\
             [[tool.uv.index]]\nname = \"pub\"\nurl = \"https://pypi.org/simple\"\nexplicit = true\n\
             [tool.uv.sources]\nflask = { index = \"pub\" }\n[tool.hatch]\nenvs = 1\n";
        let (_dir, _, notices) = parse_files_under(
            &[("pyproject.toml", manifest)],
            Some(Arc::new(ReplacedDefault)),
        )
        .await;
        assert_eq!(
            notices,
            [
                unread_notice("[tool.hatch] of pyproject.toml"),
                "PIP_INDEX_URL may send PyPI packages to another source, so they were not \
                 checked against public registries"
                    .to_owned(),
            ]
        );
    }

    /// #2662: without a setting the parse result lists what was not read, with the file an
    /// include is written in, and its `Debug` shows neither credentials nor that path.
    #[tokio::test]
    async fn the_parse_result_lists_unread_sources_without_a_setting() {
        use deps_core::operator_routing::UnreadPlace;

        const FILES: [(&str, &str); 2] = [
            (
                "requirements.txt",
                "-r pins/base.txt\n-r ${BASE}/x.txt\n-r ${BASE}/x.txt\nrequests\n",
            ),
            (
                "pins/base.txt",
                "-r https://u:hunter2@host.invalid/pins.txt\n",
            ),
        ];
        let (dir, parsed, notices) = parse_files_under(&FILES, None).await;
        let sources = deps_core::ParseResult::unread_index_sources(&parsed);

        assert_eq!(notices.len(), 2, "{notices:?}");
        assert_eq!(
            sources.iter().map(ToString::to_string).collect::<Vec<_>>(),
            ["${BASE}/x.txt", "https://***@host.invalid/pins.txt"]
        );
        assert_eq!(sources[0].place(), UnreadPlace::Manifest);
        assert_eq!(
            sources[1].place(),
            UnreadPlace::IncludedBy(&dir.path().join("pins/base.txt"))
        );
        let shown = format!("{:?}", parsed.unread_index_sources);
        assert!(!shown.contains("hunter2"), "{shown}");
        assert!(!shown.contains("base.txt"), "{shown}");

        let (_dir, parsed, _) = parse_files_under(&FILES, Some(Arc::new(MovedDefault))).await;
        assert!(deps_core::ParseResult::unread_index_sources(&parsed).is_empty());
    }

    /// The name of an included file with an unrecognised option comes from an include, which
    /// may be written outside the workspace, so it is placed as one: an adapter then hides it
    /// when the file is outside (`File` would show its name). The notice does not claim the
    /// file was not read.
    #[tokio::test]
    async fn an_included_file_with_an_unrecognised_option_is_reported_as_such() {
        use deps_core::operator_routing::{UnreadPlace, UnreadSource};

        let (dir, parsed, notices) = parse_files_under(
            &[
                ("requirements.txt", "-r base.txt\nrequests\n"),
                ("base.txt", "-r pins.txt\n"),
                ("pins.txt", "--fancy-option x\n"),
            ],
            None,
        )
        .await;
        let pins = dir.path().join("pins.txt");
        let sources = deps_core::ParseResult::unread_index_sources(&parsed);

        assert_eq!(sources.len(), 1, "{sources:?}");
        assert_eq!(sources[0].place(), UnreadPlace::IncludedBy(&pins));
        assert_eq!(
            sources[0].to_string(),
            UnreadSource::file(&pins).to_string()
        );
        assert_eq!(
            notices,
            [format!(
                "{} has an unrecognised option, so an index it may name is ignored and PyPI \
                 packages were checked as without it",
                sources[0]
            )]
        );
    }

    #[derive(Debug)]
    struct PdmOnly;

    impl deps_core::operator_routing::OperatorRouting for PdmOnly {
        fn judge(
            &self,
            ecosystem: deps_core::EcosystemId,
            project: Option<&std::path::Path>,
        ) -> OperatorRoute {
            match ReplacedDefault.judge(ecosystem, project) {
                OperatorRoute::Index(index) => {
                    OperatorRoute::Index(index.with_reach(IndexReach::Pdm))
                }
                route => route,
            }
        }
    }

    /// #2575: a bare name is served only by an index every tool reads, under the source the
    /// parser gives a plain declaration.
    #[tokio::test]
    async fn operator_lookup_answers_only_an_index_every_tool_reads() {
        use deps_core::operator_routing::{OperatorRoutes, OperatorRouting};

        let lookup = |routes: OperatorRoutes| {
            PypiEcosystem::new(Arc::new(deps_core::HttpCache::new()))
                .with_operator_routing(routes)
                .operator_lookup(&deps_core::PackageName::new("requests"), None)
        };
        let routes = |routing: Arc<dyn OperatorRouting>| OperatorRoutes::new(routing);

        let found = lookup(routes(Arc::new(ReplacedDefault)).with_index_queries()).unwrap();
        let (_dir, parsed, _) = parse_files_under(
            &[("requirements.txt", "requests\n")],
            Some(Arc::new(ReplacedDefault)),
        )
        .await;
        assert_eq!(*found.source(), parsed.dependencies[0].source);
        assert_eq!(found.name().as_str(), "requests");

        for refused in [
            routes(Arc::new(ReplacedDefault)),
            routes(Arc::new(PdmOnly)).with_index_queries(),
            routes(Arc::new(MovedDefault)).with_index_queries(),
            OperatorRoutes::default(),
        ] {
            assert_eq!(lookup(refused), None);
        }
    }

    /// The buffer's own Hatch environments declare for text that is not a file too.
    #[tokio::test]
    async fn an_untitled_pyproject_keeps_its_hatch_declarations() {
        let ecosystem = PypiEcosystem::new(Arc::new(deps_core::HttpCache::new()));
        let uri = Url::parse("untitled:pyproject.toml").unwrap();
        let content = "[project]\ndependencies = [\"requests>=2\"]\n\n\
             [tool.hatch.envs.default.env-vars]\n\
             UV_INDEX_URL = \"https://pypi.corp.invalid/simple\"\n";

        let parsed = ecosystem.parse(content, &uri).await.unwrap();

        assert_eq!(
            parsed.dependencies[0].source,
            DependencySource::UnresolvedRepository
        );
    }

    /// Options that name no source leave a plain dependency to the operator index.
    #[tokio::test]
    async fn options_naming_no_source_leave_the_operator_index_in_use() {
        let manifest = "--pre\n--prefer-binary\n--trusted-host=host.invalid\n--only-binary :all:\nrequests>=2\n";
        let routes = deps_core::operator_routing::OperatorRoutes::new(Arc::new(ReplacedDefault))
            .with_index_queries();
        let ecosystem = PypiEcosystem::new(Arc::new(deps_core::HttpCache::new()))
            .with_operator_routing(routes.clone());
        let uri = deps_core::test_util::test_uri("/project/requirements.txt");

        let parsed = ecosystem.parse(manifest, &uri).await.unwrap();

        assert_ne!(
            parsed.dependencies[0].source,
            DependencySource::UnresolvedRepository
        );
        assert!(routes.take_notices().is_empty());
    }

    /// Parses `files[0]`, written with the other `files` below a temporary directory, under an
    /// operator index.
    async fn parse_under_operator_index(files: &[(&str, &str)]) -> (Vec<bool>, Vec<PathBuf>) {
        let dir = tempfile::tempdir().unwrap();
        for (file, content) in files {
            let path = dir.path().join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, content).unwrap();
        }
        let routes = deps_core::operator_routing::OperatorRoutes::new(Arc::new(ReplacedDefault))
            .with_index_queries();
        let ecosystem = PypiEcosystem::new(Arc::new(deps_core::HttpCache::new()))
            .with_operator_routing(routes.clone());
        let (file, content) = files[0];
        let uri = Url::from_file_path(dir.path().join(file)).unwrap();

        let parsed = ecosystem.parse(content, &uri).await.unwrap();

        let moved: Vec<bool> = parsed
            .dependencies
            .iter()
            .map(|dep| matches!(dep.source, DependencySource::AlternateRegistry { .. }))
            .collect();
        assert_eq!(
            routes.take_notices().len(),
            usize::from(moved.contains(&false))
        );
        let watched = deps_core::ParseResult::dynamic_watched_paths(&parsed)
            .into_iter()
            .map(|watch| {
                watch
                    .path
                    .strip_prefix(dir.path())
                    .unwrap_or(&watch.path)
                    .into()
            })
            .collect();
        (moved, watched)
    }

    #[tokio::test]
    async fn an_index_option_in_an_included_file_is_a_declaration() {
        const ROOT: (&str, &str) = ("requirements.txt", "-r base.txt\nrequests>=2\n");
        let index = "--index-url https://other.corp.invalid/simple\n";
        for (base, moved) in [(index, false), ("# nothing\n", true)] {
            let (result, watched) = parse_under_operator_index(&[ROOT, ("base.txt", base)]).await;

            assert_eq!(result, [moved], "{base:?}");
            assert_eq!(watched, [PathBuf::from("base.txt")]);
        }
    }

    #[tokio::test]
    async fn an_unsaved_document_with_a_relative_include_is_unresolved_under_a_setting() {
        let routes = deps_core::operator_routing::OperatorRoutes::new(Arc::new(ReplacedDefault))
            .with_index_queries();
        let ecosystem =
            PypiEcosystem::new(Arc::new(deps_core::HttpCache::new())).with_operator_routing(routes);
        let uri = Url::parse("untitled:requirements.txt").unwrap();

        let parsed = ecosystem
            .parse("-r base.txt\nrequests>=2\n", &uri)
            .await
            .unwrap();

        assert_eq!(
            parsed.dependencies[0].source,
            DependencySource::UnresolvedRepository
        );
    }

    #[tokio::test]
    async fn the_uv_workspace_root_declares_for_its_members() {
        const MEMBER: (&str, &str) = (
            "pkg/pyproject.toml",
            "[project]\ndependencies = [\"requests>=2\", \"flask>=2\"]\n",
        );
        const URL: &str = "https://other.corp.invalid/simple";
        let workspace = "[tool.uv.workspace]\nmembers = [\"pkg\"]\n";
        for (extra, moved) in [
            (String::new(), [true, true]),
            (
                format!("[[tool.uv.index]]\nurl = \"{URL}\"\nexplicit = true\n"),
                [true, true],
            ),
            (
                format!("[[tool.uv.index]]\nurl = \"{URL}\"\n"),
                [false, false],
            ),
            (
                format!("[tool.uv]\nindex-url = \"{URL}\"\n"),
                [false, false],
            ),
            (
                format!("[tool.uv]\nextra-index-url = [\"{URL}\"]\n"),
                [false, false],
            ),
            ("[tool.uv]\nno-index = true\n".to_string(), [false, false]),
            (
                format!("[tool.uv.pip]\nindex-url = \"{URL}\"\n"),
                [false, false],
            ),
            (
                "[tool.uv.sources]\nFlask = { git = \"https://host.invalid/f\" }\n".to_string(),
                [true, false],
            ),
            ("[[tool.uv.index]\n".to_string(), [false, false]),
            (
                format!("[tool.uv]\nindex-url = [\"{URL}\"]\n"),
                [false, false],
            ),
            (
                format!("[tool.uv]\nextra-index-url = \"{URL}\"\n"),
                [false, false],
            ),
            (
                format!("[tool.uv.index]\nurl = \"{URL}\"\n"),
                [false, false],
            ),
            (
                "[tool.uv]\nno-index = \"true\"\n".to_string(),
                [false, false],
            ),
            ("[tool.uv]\nsources = []\n".to_string(), [false, false]),
            ("[tool.uv]\npip = 5\n".to_string(), [false, false]),
        ] {
            let root = format!("{workspace}{extra}");
            let (result, watched) =
                parse_under_operator_index(&[MEMBER, ("pyproject.toml", &root)]).await;

            assert_eq!(result, moved, "{root}");
            assert_eq!(watched.first(), Some(&PathBuf::from("pyproject.toml")));
        }
        for root in [
            "tool = 1\n",
            "[tool]\nuv = 1\n",
            "[tool.uv]\nworkspace = 1\n",
        ] {
            let (result, _) = parse_under_operator_index(&[MEMBER, ("pyproject.toml", root)]).await;

            assert_eq!(result, [false, false], "{root}");
        }
    }

    #[tokio::test]
    async fn a_workspace_glob_not_read_here_may_have_the_member() {
        const MEMBER: (&str, &str) = (
            "pkg/pyproject.toml",
            "[project]\ndependencies = [\"requests>=2\"]\n",
        );
        const INDEX: &str = "[[tool.uv.index]]\nurl = \"https://other.corp.invalid/simple\"\n";
        for (globs, moved) in [
            ("members = [\"p[jk]g\"]", false),
            ("members = [\"{pkg,lib}\"]", false),
            ("members = [\"pkg\"]\nexclude = [\"p[jk]g\"]", false),
            ("members = [\"p[jk]g\"]\nexclude = [\"pkg\"]", true),
            ("members = [\"lib\"]", true),
        ] {
            let root = format!("[tool.uv.workspace]\n{globs}\n{INDEX}");
            let (result, _) =
                parse_under_operator_index(&[MEMBER, ("pyproject.toml", &root)]).await;

            assert_eq!(result, [moved], "{globs}");
        }
    }

    #[tokio::test]
    async fn an_index_variable_in_hatch_env_vars_is_a_declaration() {
        for (variable, moved) in [("PIP_EXTRA_INDEX_URL", false), ("PIP_TIMEOUT", true)] {
            let manifest = format!(
                "[project]\ndependencies = [\"requests>=2\"]\n\n\
                 [tool.hatch.envs.default.env-vars]\n{variable} = \"x\"\n"
            );
            let (result, _) = parse_under_operator_index(&[("pyproject.toml", &manifest)]).await;

            assert_eq!(result, [moved], "{variable}");
        }
    }

    /// A file with no index declaration anywhere never constructs more than an empty
    /// `PypiIndexConfig` and never calls `register_alternate` (US-004).
    #[tokio::test]
    async fn test_parse_manifest_no_declaration_registers_nothing() {
        let cache = Arc::new(deps_core::HttpCache::new());
        let ecosystem = PypiEcosystem::new(cache);
        let uri = deps_core::test_util::test_uri("/project/requirements.txt");

        let result = ecosystem.parse("requests==2.31.0\n", &uri).await.unwrap();

        for (_, source) in parsed_dependencies(&result) {
            assert_eq!(source, DependencySource::Registry);
        }
    }

    /// **Test A (S6, mixed chain)**: a chain with one policy-blocked hop and one valid hop
    /// still resolves via the valid hop — a blocked extra must not break a chain that still
    /// has a working remaining hop. Uses `public_only` (Global primary, RFC1918 extra) rather
    /// than a literal `off` policy: `Off::allows` is unconditionally `false` for every host
    /// class, so under a real `off` policy the "explicit valid primary" in this scenario
    /// would *also* be blocked (there is no host class `off` ever allows) — `public_only`
    /// exercises the identical code path (one hop blocked by policy, one hop not) without
    /// that contradiction, and is the policy under which this mixed-chain scenario is
    /// actually reachable in production.
    #[tokio::test]
    async fn test_parse_manifest_blocked_extra_does_not_break_chain_with_valid_primary() {
        let cache = Arc::new(deps_core::HttpCache::new());
        let policy = Arc::new(deps_core::net_policy::RegistryAccessPolicy::new(
            deps_core::net_policy::WorkspaceRegistryAccess::PublicOnly,
        ));
        let registry = Arc::new(PypiRegistry::new(Arc::clone(&cache)));
        let ecosystem = PypiEcosystem::with_policy(Arc::clone(&registry), policy);
        let uri = deps_core::test_util::test_uri("/project/requirements.txt");

        let content = "--index-url https://pypi.mycorp.example/simple\n\
                        --extra-index-url https://10.0.0.5/simple\n\
                        requests==2.31.0\n";
        let result = ecosystem.parse(content, &uri).await.unwrap();

        let deps = parsed_dependencies(&result);
        let (_, source) = deps.iter().find(|(name, _)| name == "requests").unwrap();
        let DependencySource::AlternateRegistry { index, .. } = source else {
            panic!("expected AlternateRegistry, got {source:?}");
        };
        // The registered chain must actually be reachable through the root registry this
        // ecosystem shares — proving `parse_manifest` really called `register_alternate`, not
        // just that `resolve_source_for` computed the right `DependencySource` in isolation.
        assert!(registry.alternate_client(index).is_some());
    }

    /// **Test B (N5, zero-hop)**: `workspace_registries = off`, a file declaring only
    /// `--extra-index-url` entries (no explicit primary) — every extra is blocked, the chain
    /// has zero hops, and every plain dependency in the file degrades to plain
    /// `DependencySource::Registry` (not per-dependency fail-closed, not a structurally-broken
    /// empty `AlternateRegistry`).
    #[tokio::test]
    async fn test_parse_manifest_all_extras_blocked_degrades_to_plain_registry() {
        let cache = Arc::new(deps_core::HttpCache::new());
        let policy = Arc::new(deps_core::net_policy::RegistryAccessPolicy::new(
            deps_core::net_policy::WorkspaceRegistryAccess::Off,
        ));
        let registry = Arc::new(PypiRegistry::new(Arc::clone(&cache)));
        let ecosystem = PypiEcosystem::with_policy(Arc::clone(&registry), policy);
        let uri = deps_core::test_util::test_uri("/project/requirements.txt");

        let content = "--extra-index-url https://extra.example/simple\nrequests==2.31.0\n";
        let result = ecosystem.parse(content, &uri).await.unwrap();

        let deps = parsed_dependencies(&result);
        assert_eq!(deps.len(), 1);
        assert_eq!(deps[0].1, DependencySource::Registry);

        // Nothing was registered — a zero-hop config has no chain to register at all.
        assert!(result.resolved_chains.is_empty());
    }

    #[test]
    fn test_is_in_dependencies_section_optional_dependencies_header() {
        let content = "\n[project.optional-dependencies]\nrequests\n";
        assert!(is_in_dependencies_section(content, 2));
    }

    /// Real PEP 621 files never write a literal `[project.dependencies]` header — the
    /// primary dependency list is a `dependencies = [...]` array under `[project]`.
    #[test]
    fn test_is_in_dependencies_section_project_array_no_literal_header() {
        let content = "[project]\nname = \"myapp\"\nversion = \"0.1.0\"\ndependencies = [\n    \"requests>=2.31.0\",\n    \"flas\n]\n";
        // Unterminated entry line ("flas), mid-array.
        assert!(is_in_dependencies_section(content, 5));
        // A completed entry line.
        assert!(is_in_dependencies_section(content, 4));
        // Unrelated `[project]` keys must not be treated as inside the array.
        assert!(!is_in_dependencies_section(content, 1));
        assert!(!is_in_dependencies_section(content, 2));
        // The `[project]` header line itself is not "inside" the array.
        assert!(!is_in_dependencies_section(content, 0));
    }

    #[test]
    fn test_is_in_dependencies_section_project_array_single_line() {
        let content = "[project]\ndependencies = [\"requests>=2.0.0\"]\n";
        assert!(is_in_dependencies_section(content, 1));
    }

    /// A `dependencies = [...]` array under a table other than `[project]` (e.g. an
    /// optional-dependencies group using the same key name) must not be picked up by
    /// the `[project]`-scoped array scan.
    #[test]
    fn test_is_in_dependencies_section_project_array_scoped_to_project_table() {
        let content = "[tool.other]\ndependencies = [\n    \"foo\n]\n";
        assert!(!is_in_dependencies_section(content, 2));
    }

    /// An unbalanced `[` inside a still-typed extras spec (`"uvicorn[stan`, common
    /// real syntax like `celery[redis]`) must not permanently desync the
    /// bracket-depth counter. A later, real table header is an unambiguous resync
    /// point (TOML forbids a header inside an array), so lines under it must not be
    /// misreported as still inside the dependencies array.
    #[test]
    fn test_is_in_dependencies_section_project_array_resyncs_after_unbalanced_extras_bracket() {
        let content = "[project]\ndependencies = [\n    \"uvicorn[stan\n]\n\n[tool.pytest.ini_options]\naddopts = \"-v\"\n";
        // Mid-typing the extras spec: still correctly inside the array.
        assert!(is_in_dependencies_section(content, 2));
        // A line under the unrelated later table must not be swept in by the
        // desynced counter.
        assert!(!is_in_dependencies_section(content, 6));
    }

    /// A `#` comment containing `[` inside the array (e.g. `# pinned per [PEP 621`)
    /// must not be counted as a real bracket — the comment is stripped before depth
    /// tracking, so the array still closes at its real `]`.
    #[test]
    fn test_is_in_dependencies_section_project_array_ignores_bracket_in_comment() {
        let content = "[project]\ndependencies = [\n    \"requests>=2.0.0\",  # pinned per [PEP 621\n    \"flas\n]\nrequires-python = \">=3.9\"\n";
        // Still inside the array on the unterminated entry.
        assert!(is_in_dependencies_section(content, 3));
        // The array has closed by the time an unrelated `[project]` key follows.
        assert!(!is_in_dependencies_section(content, 5));
    }

    /// A trailing comment on the `[project]` header itself (ordinary TOML) must not
    /// make the whole array-detection scan inert.
    #[test]
    fn test_is_in_dependencies_section_project_header_with_trailing_comment() {
        let content = "[project]  # main metadata\ndependencies = [\n    \"flas\n]\n";
        assert!(is_in_dependencies_section(content, 2));
    }

    /// A commented non-`[project]` header must correctly clear `in_project` (fixed for
    /// free by comment stripping) — a later table's own `dependencies = [...]` array
    /// must not be mistaken for PEP 621's.
    #[test]
    fn test_is_in_dependencies_section_project_state_cleared_by_commented_other_header() {
        let content = "[project]\nname = \"x\"\n\n[tool.hatch.envs.default] # test env\ndependencies = [\n    \"other\n]\n";
        assert!(!is_in_dependencies_section(content, 5));
    }

    #[test]
    fn test_extract_prefix_strips_leading_quote() {
        let line = "    \"flas";
        assert_eq!(extract_prefix(line, line.len() as u32), "flas");
    }

    /// No quote typed yet at all (zero real-quote count) must return the raw prefix
    /// unchanged, not empty — a still-reachable mid-edit state (e.g. a bare
    /// `requests` line under `[project.optional-dependencies]` before the user has
    /// typed the opening quote), and the pre-#734 no-op behavior on unquoted text.
    /// Regression guard: routing this case through
    /// `open_quoted_tail`'s `None` would wrongly collapse it to `""`, suppressing
    /// completion entirely.
    #[test]
    fn test_extract_prefix_no_quote_returns_unchanged() {
        let line = "    req";
        assert_eq!(extract_prefix(line, line.len() as u32), "req");
    }

    /// #734: the cursor sits right after an already-closed value (both quotes
    /// present) — reporting `"pytest"` here would fire a registry search and
    /// bare-insert the result right next to it, producing invalid TOML
    /// (`"pytest"pytest-cov`). Must fall back to an empty prefix instead.
    #[test]
    fn test_extract_prefix_closed_value_is_empty() {
        let line = "    \"pytest\"";
        assert_eq!(extract_prefix(line, line.len() as u32), "");
    }

    /// The escaped `\"` inside the value must not be counted as a real delimiter,
    /// otherwise this would misclassify a still-open value as closed.
    #[test]
    fn test_extract_prefix_skips_escaped_quote() {
        let line = "    \"py\\\"te";
        assert_eq!(extract_prefix(line, line.len() as u32), "py\\\"te");
    }

    #[test]
    fn test_is_in_dependencies_section_and_extract_prefix_optional_dependencies_group() {
        let content = "[project.optional-dependencies]\ndev = [\n    \"pytest\",\n    \"flas\n]\n";
        assert!(is_in_dependencies_section(content, 3));

        let line = content.lines().nth(3).unwrap();
        assert_eq!(extract_prefix(line, line.len() as u32), "flas");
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
    fn test_completion_insert_text_quotes_the_name() {
        let cache = Arc::new(deps_core::HttpCache::new());
        let ecosystem = PypiEcosystem::new(cache);
        let meta = MockMetadata {
            name: pkg("requests"),
            latest_version: "2.31.0".into(),
        };
        assert_eq!(
            ecosystem.completion_insert_text(&meta),
            Some("\"requests\"".to_string())
        );
    }

    /// A dotted PyPI name (`zope.interface`) has no TOML-key-injection meaning once
    /// the insert is a quoted array-element string, unlike Cargo's key=value shape.
    #[test]
    fn test_completion_insert_text_dotted_name_stays_quoted_string() {
        let cache = Arc::new(deps_core::HttpCache::new());
        let ecosystem = PypiEcosystem::new(cache);
        let meta = MockMetadata {
            name: pkg("zope.interface"),
            latest_version: "6.1".into(),
        };
        assert_eq!(
            ecosystem.completion_insert_text(&meta),
            Some("\"zope.interface\"".to_string())
        );
    }

    /// #737 critic S2: pins the trait default `fallback_bare_insert_text` (bare
    /// `metadata.name()`) as the correct behavior for PyPI's open-quote case — PyPI has
    /// no override, unlike Maven's `group:artifact` split, so this must not regress
    /// silently if a future change adds one. Mirrors npm/Composer's own
    /// `test_fallback_bare_insert_text_default_is_bare_name` (#729/#732).
    #[test]
    fn test_fallback_bare_insert_text_default_is_bare_name() {
        let cache = Arc::new(deps_core::HttpCache::new());
        let eco = PypiEcosystem::new(cache);
        let meta = MockMetadata {
            name: pkg("requests"),
            latest_version: "2.31.0".into(),
        };
        assert_eq!(
            eco.fallback_bare_insert_text(&meta),
            Some("requests".to_string())
        );
    }

    #[cfg(feature = "lsp-responses")]
    mod lsp_tests {
        use super::*;

        /// End-to-end regression for #212: a dotted package name declared as a
        /// Poetry table key must resolve against its `poetry.lock` entry. Unlike
        /// a PEP 621 fixture (which already worked before the fix, since
        /// `pep508_rs::PackageName` normalizes at construction), the Poetry
        /// table-key path takes the name verbatim from the TOML key — this is
        /// the actual bug #212 fixes.
        mod poetry_lockfile_regression_tests {
            use super::*;
            use crate::lockfile::PypiLockParser;
            use deps_core::PackageName;
            use deps_core::lockfile::LockFileProvider;

            /// A registry mock returning an empty (but `Ok`) version list —
            /// `generate_hover` requires a successful registry call before it
            /// reaches the `versions.resolved`-driven "Current" line, but the
            /// content of that call is irrelevant to this regression.
            struct EmptyOkRegistry;

            impl deps_core::Registry for EmptyOkRegistry {
                fn get_versions<'a>(
                    &'a self,
                    _name: &'a PackageName,
                ) -> deps_core::ecosystem::BoxFuture<
                    'a,
                    deps_core::error::Result<Vec<Box<dyn deps_core::Version>>>,
                > {
                    Box::pin(async move { Ok(Vec::new()) })
                }

                fn get_latest_matching<'a>(
                    &'a self,
                    _name: &'a PackageName,
                    _req: &'a deps_core::VersionReq,
                    _selection_context: &'a deps_core::SelectionContext,
                ) -> deps_core::ecosystem::BoxFuture<
                    'a,
                    deps_core::error::Result<Option<Box<dyn deps_core::Version>>>,
                > {
                    Box::pin(async move { Ok(None) })
                }

                fn search_raw<'a>(
                    &'a self,
                    _query: &'a str,
                    _limit: usize,
                ) -> deps_core::ecosystem::BoxFuture<
                    'a,
                    deps_core::error::Result<Vec<Box<dyn deps_core::Metadata>>>,
                > {
                    Box::pin(async move { Ok(Vec::new()) })
                }
            }

            #[tokio::test]
            async fn test_poetry_table_key_dotted_name_resolves_against_lockfile() {
                let toml = "[tool.poetry.dependencies]\n\"zope.interface\" = \"^5.0\"\n";
                let uri = deps_core::test_util::test_uri("/test/pyproject.toml");
                let parser = PypiParser::new();
                let parse_result = parser.parse_content(toml, &uri).unwrap();

                // The raw TOML key is taken verbatim — unnormalized — confirming
                // this fixture actually exercises the Poetry table-key path
                // rather than a PEP 508 string path (which already normalizes).
                assert_eq!(parse_result.dependencies[0].name, "zope.interface");
                let dep_position = parse_result.dependencies[0].name_range.start;

                // Real poetry.lock/uv.lock files store the canonical hyphenated
                // form on write, never the dotted source name — a dotted lockfile
                // fixture here would make the headline assertions pass even
                // before the #212 fix (only an intermediate `contains_key`
                // mechanics check would fail), so this must be hyphenated to
                // actually discriminate pre/post fix.
                let lockfile_content =
                    "[[package]]\nname = \"zope-interface\"\nversion = \"5.2.0\"\n";
                let temp_dir = tempfile::tempdir().unwrap();
                let lockfile_path = temp_dir.path().join("poetry.lock");
                std::fs::write(&lockfile_path, lockfile_content).unwrap();

                let lock_parser = PypiLockParser;
                let resolved_packages = lock_parser.parse_lockfile(&lockfile_path).await.unwrap();
                let (resolved_versions, _) = resolved_packages.split_normalized(&PypiFormatter);
                // Canonical PEP 503 normalization: both the lockfile key and the
                // formatter-normalized manifest name land on "zope-interface".
                assert!(
                    resolved_versions
                        .contains_key(&deps_core::NormalizedName::for_test("zope-interface"))
                );

                let cached_versions = deps_core::CachedVersionsMap::new();
                let versions = VersionData::new(&cached_versions, &resolved_versions);
                let formatter = PypiFormatter;

                let hover = deps_core::lsp_helpers::generate_hover(
                    &parse_result,
                    dep_position.into(),
                    versions,
                    &EmptyOkRegistry,
                    &formatter,
                    deps_core::FreshnessSettings::default(),
                    deps_core::PublishTime::now(),
                )
                .await
                .expect("hover should be produced for a dependency at its name position");

                let markdown = hover.markdown();
                assert!(
                    markdown.contains("**Current**") && markdown.contains("5.2.0"),
                    "hover should render the resolved lock file version: {markdown}"
                );

                let diagnostics = deps_core::lsp_helpers::generate_diagnostics_from_cache(
                    &parse_result,
                    versions,
                    &formatter,
                    parse_result.uri(),
                    deps_core::FreshnessSettings::default(),
                    deps_core::DiagnosticSeverities::default(),
                    deps_core::PublishTime::now(),
                );
                assert!(
                    diagnostics
                        .iter()
                        .all(|d| !d.message().contains("Unknown package")),
                    "no 'Unknown package' diagnostic should be emitted: {diagnostics:?}"
                );
            }
        }

        use deps_core::EcosystemConfig;

        use tower_lsp_server::ls_types::Position;

        deps_core::complete_versions_test_shim!(PypiEcosystem);

        // #758: the shared completion-prefix-length guard
        // (`deps_core::completion::complete_package_names_generic`), replacing
        // test_complete_package_names_minimum_prefix/test_complete_package_names_max_length.
        deps_core::completion_guard_conformance! {
            mod pypi_completion_guard_conformance;
            complete: |registry: &dyn deps_core::Registry, prefix: deps_core::search_gate::PublicQuery| -> std::pin::Pin<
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
        // own doc comment (PEP 508 plus Poetry's caret), so an edit to one without the other
        // fails loudly instead of silently degrading completion.
        deps_core::operator_chars_conformance! {
            mod pypi_operator_chars_conformance;
            ecosystem: "pypi";
            operator_chars: VERSION_OPERATOR_CHARS;
            required: &['>', '<', '=', '~', '!', '^'];
        }

        // #1136: a dependency whose only registry source is blocked by the default reachability
        // policy (SSRF-class host) must yield zero version completions and never reach PyPI.
        deps_core::completion_source_gate_conformance! {
            mod pypi_completion_source_gate_conformance;
            build: async {
                let mut server = mockito::Server::new_async().await;
                let mock = server
                    .mock("GET", mockito::Matcher::Any)
                    .expect(0)
                    .create_async()
                    .await;
                let cache = Arc::new(deps_core::HttpCache::new());
                let registry = Arc::new(PypiRegistry::with_public_base_for_test(
                    Arc::clone(&cache),
                    server.url(),
                ));
                let policy = Arc::new(deps_core::net_policy::RegistryAccessPolicy::default());
                let eco = PypiEcosystem::with_policy(registry, policy);
                (eco, mock, server)
            };
            manifest: "pyproject.toml" => "[[tool.poetry.source]]\nname = \"internal\"\nurl = \"https://169.254.169.254/simple\"\n\n[tool.poetry.dependencies]\nrequests = \"^2.28.0\"\n";
        }

        #[tokio::test]
        async fn test_generate_document_links_resolves_relative_target() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = PypiEcosystem::new(cache);
            let uri = deps_core::test_util::test_uri("/project/requirements.txt");

            let parse_result = ecosystem.parse("-r base.txt\n", &uri).await.unwrap();

            let links = ecosystem.document_links(ParsedView::new(&parse_result), &uri);
            assert_eq!(links.len(), 1);
            let target = links[0].target.as_ref().unwrap();
            assert!(target.path().as_str().ends_with("/project/base.txt"));
            assert_eq!(
                links[0].tooltip.as_deref(),
                target.to_file_path().unwrap().to_str()
            );
        }

        /// #1090: a non-`file:`-scheme (or remote-host `file:`) manifest URI must not resolve a
        /// document-link target against a real local directory — same guard gap class as
        /// #1084/#1089's lock file fix, applied here to `generate_document_links`' base
        /// directory resolution.
        #[tokio::test]
        async fn test_generate_document_links_rejects_malicious_uri() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = PypiEcosystem::new(cache);
            let file_uri = deps_core::test_util::test_uri("/project/requirements.txt");
            let path_part = file_uri.as_str().strip_prefix("file://").unwrap();

            // `"file://attacker.example"` used to be a second prefix here. It was removed (#1090
            // guard-gap follow-up): `deps_core::test_util::test_uri` builds a Windows-shaped
            // absolute path (`C:/...`) on Windows CI, and when the path is
            // Windows-drive-letter-shaped like that, a `file:` URI with a non-empty host cannot
            // be represented by a parsed `url::Url` at all — the WHATWG URL Standard's file-host
            // parsing rule (`SyntaxViolation::FileWithHostAndWindowsDrive`) strips the host
            // before `generate_document_links` (or any code holding only a `&Url`) can see it, so
            // that sub-case asserted an unreachable invariant and failed on `windows-latest` CI.
            // On Unix the path is never drive-letter-shaped, so the host survives parsing and the
            // per-layer host guard stays live and testable there — this comment only concerns the
            // Windows-shaped case, not a claim that the guard is dead on every platform. This
            // exact bypass is guarded and tested platform-independently at the point where
            // untrusted URIs are first parsed: `deps_lsp::lsp_types_interop::from_lsp_uri`, see
            // its test `test_from_lsp_uri_rejects_windows_drive_host_bypass`.
            let prefix = "https://attacker.example";
            let uri: Url = format!("{prefix}{path_part}").parse().unwrap();

            let parse_result = ecosystem.parse("-r base.txt\n", &uri).await.unwrap();

            let links = ecosystem.document_links(ParsedView::new(&parse_result), &uri);
            assert!(
                links.is_empty(),
                "a malicious-scheme/host URI ({prefix}) must not resolve document link targets \
             against a real directory"
            );
        }

        #[tokio::test]
        async fn test_generate_document_links_rejects_absolute_target() {
            // #937: an absolute `-r`/`-c` target silently discards `base_dir` on
            // `Path::join`, resolving to the absolute path verbatim instead of
            // anything under the manifest's own directory.
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = PypiEcosystem::new(cache);
            let uri = deps_core::test_util::test_uri("/project/requirements.txt");

            let parse_result = ecosystem.parse("-r /etc/shadow\n", &uri).await.unwrap();

            let links = ecosystem.document_links(ParsedView::new(&parse_result), &uri);
            assert!(links.is_empty());
        }

        #[tokio::test]
        async fn test_generate_document_links_rejects_windows_style_absolute_target() {
            // #937: a Windows drive-letter prefix must be rejected even when
            // `deps-lsp` itself runs on a POSIX host, where `Path::is_absolute()`
            // would not recognize it as absolute.
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = PypiEcosystem::new(cache);
            let uri = deps_core::test_util::test_uri("/project/requirements.txt");

            let parse_result = ecosystem
                .parse("-r C:\\Windows\\System32\\config\\SAM\n", &uri)
                .await
                .unwrap();

            let links = ecosystem.document_links(ParsedView::new(&parse_result), &uri);
            assert!(links.is_empty());
        }

        #[tokio::test]
        async fn test_generate_document_links_allows_parent_dir_without_workspace_root() {
            // `-r ../requirements-base.txt` is a standard, legitimate multi-directory pip
            // layout (#937) — it must not be rejected outright the way an absolute path is,
            // and with no workspace root known (pypi's `ParseResult::workspace_root` is
            // always `None` today) there is nothing to contain it against.
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = PypiEcosystem::new(cache);
            let uri = deps_core::test_util::test_uri("/project/sub/requirements.txt");

            let parse_result = ecosystem
                .parse("-r ../requirements-base.txt\n", &uri)
                .await
                .unwrap();

            let links = ecosystem.document_links(ParsedView::new(&parse_result), &uri);
            assert_eq!(links.len(), 1);
            let target = links[0].target.as_ref().unwrap();
            assert!(
                target
                    .path()
                    .as_str()
                    .ends_with("/project/requirements-base.txt")
            );
        }

        /// Builds a workspace-root `PathBuf` fixture that matches
        /// [`deps_core::test_util::test_uri`]'s own platform handling: on Windows,
        /// `test_uri` prepends `C:` to its POSIX-style input so `Uri::from_file_path`
        /// accepts it (a drive-less path isn't a valid Windows file URI), so a
        /// `workspace_root` fixture built from the same POSIX-style string must get the
        /// same prefix — otherwise it and the `base_dir` derived from a `test_uri`
        /// document (which *does* carry the drive) never share a common root, and the
        /// containment check spuriously rejects every target on Windows.
        fn test_workspace_root(unix_path: &str) -> std::path::PathBuf {
            #[cfg(windows)]
            {
                std::path::PathBuf::from(format!("C:{unix_path}"))
            }
            #[cfg(not(windows))]
            {
                std::path::PathBuf::from(unix_path)
            }
        }

        /// A single-document-link `ParseResult` with an explicit `workspace_root`, used to
        /// exercise the containment check directly (`parse_manifest` never produces a
        /// non-`None` `workspace_root` for pypi today — see the field's own doc).
        fn parse_result_with_document_link(
            uri: Url,
            workspace_root: Option<std::path::PathBuf>,
            target: &str,
        ) -> crate::parser::ParseResult {
            use deps_core::position::{Position as DomainPosition, Range as DomainRange};
            crate::parser::ParseResult {
                dynamic_watches: Vec::new(),
                unread_index_sources: Vec::new(),
                dependencies: Vec::new(),
                workspace_root,
                uri,
                document_links: vec![crate::parser::RequirementRef {
                    range: DomainRange::new(DomainPosition::new(0, 0), DomainPosition::new(0, 0)),
                    target: target.to_string(),
                }],
                resolved_chains: Vec::new(),
                blocked_registries: Vec::new(),
                rejected_registries: Vec::new(),
                dependency_truncation: None,
                invalid_declarations: Vec::new(),
            }
        }

        #[test]
        fn test_generate_document_links_rejects_escape_past_workspace_root() {
            // #937: once a workspace root is known, a relative target with enough `../`
            // segments to climb out of it entirely must be rejected — unlike a `..` that
            // stays within the root (covered above), this is a real containment escape.
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = PypiEcosystem::new(cache);
            let uri = deps_core::test_util::test_uri("/project/sub/deep/requirements.txt");

            let parse_result = parse_result_with_document_link(
                uri.clone(),
                Some(test_workspace_root("/project")),
                "../../../../etc/shadow",
            );

            let links = ecosystem.document_links(ParsedView::new(&parse_result), &uri);
            assert!(links.is_empty());
        }

        #[test]
        fn test_generate_document_links_accepts_path_that_climbs_to_root_then_reenters() {
            // #937 (impl-critic C2/second pass): discriminates the lexical folding's
            // pop-vs-push-back behavior on an unpoppable `..`, which the escape test above
            // does not — both variants reject every input there. Base `/project/sub`, root
            // `/project`, target `../../../project/x.txt`: after climbing past the root, the
            // current (pop/drop) implementation normalizes to the clean, contained
            // `/project/x.txt` (accepted, correctly — this genuinely resolves inside the
            // root). The prior (push-back) implementation would instead have left a stray
            // `..` component, normalizing to the non-canonical `/../project/x.txt`, which
            // fails `starts_with("/project")` and gets wrongly rejected.
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = PypiEcosystem::new(cache);
            let uri = deps_core::test_util::test_uri("/project/sub/requirements.txt");

            let parse_result = parse_result_with_document_link(
                uri.clone(),
                Some(test_workspace_root("/project")),
                "../../../project/x.txt",
            );

            let links = ecosystem.document_links(ParsedView::new(&parse_result), &uri);
            assert_eq!(links.len(), 1);
            let target = links[0].target.as_ref().unwrap();
            assert!(target.path().as_str().ends_with("/project/x.txt"));
        }

        #[test]
        fn test_generate_document_links_allows_parent_dir_with_workspace_root_set() {
            // #937 (impl-critic C4): a legitimate `../` include that stays inside the
            // workspace root must still be accepted once a root is known — the only other
            // legitimate-`../` test (`..._allows_parent_dir_without_workspace_root`) runs with
            // `workspace_root: None`, which skips the containment branch entirely.
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = PypiEcosystem::new(cache);
            let uri = deps_core::test_util::test_uri("/project/sub/requirements.txt");

            let parse_result = parse_result_with_document_link(
                uri.clone(),
                Some(test_workspace_root("/project")),
                "../shared/req.txt",
            );

            let links = ecosystem.document_links(ParsedView::new(&parse_result), &uri);
            assert_eq!(links.len(), 1);
            let target = links[0].target.as_ref().unwrap();
            assert!(target.path().as_str().ends_with("/project/shared/req.txt"));
        }

        #[tokio::test]
        async fn test_generate_document_links_rejects_bidi_override_target() {
            // #452 S2 (security): a bidi override in the target text could make the
            // rendered requirements.txt line read as an innocuous filename while the
            // link itself opens something else entirely — link-target spoofing.
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = PypiEcosystem::new(cache);
            let uri = deps_core::test_util::test_uri("/project/requirements.txt");

            let parse_result = ecosystem
                .parse("-r safe.txt\u{202E}txt.evil\n", &uri)
                .await
                .unwrap();

            let links = ecosystem.document_links(ParsedView::new(&parse_result), &uri);
            assert!(links.is_empty());
        }

        #[test]
        fn test_is_safe_document_link_target_rejects_invisible_unicode() {
            for bad in [
                "safe.txt\u{202E}txt.evil",
                "a\u{200B}b.txt",
                "a\u{2028}b.txt",
                "a\u{FEFF}b.txt",
                "a\nb.txt",
            ] {
                assert!(
                    !is_safe_document_link_target(bad),
                    "expected {bad:?} to be rejected"
                );
            }
        }

        #[test]
        fn test_is_safe_document_link_target_accepts_normal_paths() {
            for good in [
                "base.txt",
                "../shared/constraints.txt",
                "dev-requirements.txt",
            ] {
                assert!(is_safe_document_link_target(good));
            }
        }

        #[test]
        fn test_is_absolute_document_link_target_detects_every_absolute_form() {
            // #937 (impl-critic C1/C4): `C:evil.txt` and bare `C:` are Windows
            // *drive-relative* paths — no separator after the colon — that still discard
            // `base_dir` on `Path::join` exactly like a fully separator-rooted `C:\...` does.
            for bad in [
                "/etc/shadow",
                "\\Windows\\System32",
                "C:\\Windows\\System32\\config\\SAM",
                "c:/Windows/System32",
                "C:evil.txt",
                "C:",
                "\\\\server\\share\\secret.txt",
                "//server/share/secret.txt",
            ] {
                assert!(
                    is_absolute_document_link_target(bad),
                    "expected {bad:?} to be treated as absolute"
                );
            }
        }

        #[test]
        fn test_is_absolute_document_link_target_accepts_relative_paths() {
            for good in [
                "base.txt",
                "../shared/constraints.txt",
                "dev-requirements.txt",
            ] {
                assert!(!is_absolute_document_link_target(good));
            }
        }

        #[tokio::test]
        async fn test_package_name_completion_context_has_real_range() {
            // Regression test for #232: the textEdit range for a package-name completion
            // must be the real name token span, not the (0,0)-(0,0) placeholder.
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = PypiEcosystem::new(cache);
            let content = "[dependency-groups]\ndev = [\"pytest>=8.0\", \"mypy>=1.0\"]\n";
            let uri = deps_core::test_util::test_uri("/test/pyproject.toml");

            let parse_result = ecosystem.parse(content, &uri).await.unwrap();
            let position = Position::new(1, 11); // cursor after "pyt" in "pytest"

            let context =
                deps_core::completion::detect_completion_context(&parse_result, position, content);

            match context {
                deps_core::completion::CompletionContext::PackageName { prefix, range } => {
                    assert_eq!(prefix, "pyt");
                    assert_ne!(range, Range::default());
                    assert_eq!(range, Range::new(Position::new(1, 8), Position::new(1, 14)));
                }
                other => panic!("Expected PackageName context, got {other:?}"),
            }
        }

        /// #427 coverage gap: the actual bugfix — `generate_completions`'s
        /// `PackageName` arm reporting `is_incomplete: true` for the truncated
        /// package-name search index — was previously only verified via a hand-rolled
        /// mock `Ecosystem` in `deps-lsp`'s handler tests, never on the real
        /// `PypiEcosystem` dispatch. Same fixture/cursor as
        /// `test_package_name_completion_context_has_real_range`, but calling
        /// `generate_completions` directly (not `detect_completion_context`) so a
        /// reversed condition or wrong-arm bug in the real dispatch would be caught.
        #[tokio::test]
        async fn test_generate_completions_package_name_context_is_incomplete() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = PypiEcosystem::new(cache);
            let content = "[dependency-groups]\ndev = [\"pytest>=8.0\", \"mypy>=1.0\"]\n";
            let uri = deps_core::test_util::test_uri("/test/pyproject.toml");

            let parse_result = ecosystem.parse(content, &uri).await.unwrap();
            let position = Position::new(1, 11); // cursor after "pyt" in "pytest"

            let completions = ecosystem
                .completions(
                    ParsedView::new(&parse_result),
                    position,
                    content,
                    deps_core::FreshnessSettings::default(),
                    &deps_core::search_gate::SearchGate::unrestricted(),
                )
                .await;

            assert!(
                completions.is_incomplete,
                "PackageName context must report is_incomplete: true, even with zero \
             items on a cold-start index"
            );
        }

        async fn search_names(
            ecosystem: &PypiEcosystem,
            typed: &str,
            range: Range,
        ) -> Vec<CompletionItem> {
            let query = deps_core::test_util::public_query(typed).await;
            ecosystem.complete_package_names(&query, range).await
        }

        /// Builds a `PypiEcosystem` whose registry's search index is pointed at a
        /// mock server rather than the real `pypi.org/simple/`, so package-name
        /// completion (issue #419) can be exercised network-free.
        fn ecosystem_with_index_url(
            cache: Arc<deps_core::HttpCache>,
            index_url: String,
        ) -> PypiEcosystem {
            PypiEcosystem {
                registry: Arc::new(PypiRegistry::with_index_url(cache, index_url)),
                parser: PypiParser::new(),
                formatter: PypiFormatter,
                policy: Arc::new(deps_core::net_policy::RegistryAccessPolicy::default()),
                native_cooldown: Arc::new(AtomicToggle::new(NativeCooldownMode::default())),
                uv_config: UvConfigCache::default(),
                hatch_files: HatchFiles::default(),
                operator_routes: deps_core::operator_routing::OperatorRoutes::default(),
            }
        }

        /// Polls `probe` until it returns a non-empty result, returning the last (still
        /// empty) one after a deadline. Waits out the background index build, however loaded
        /// the machine is, and gives up before nextest kills the test.
        async fn poll_until_nonempty<F, Fut>(mut probe: F) -> Vec<CompletionItem>
        where
            F: FnMut() -> Fut,
            Fut: std::future::Future<Output = Vec<CompletionItem>>,
        {
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_mins(1);
            loop {
                let results = probe().await;
                if !results.is_empty() || tokio::time::Instant::now() >= deadline {
                    return results;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        }

        /// #419 regression: `test_complete_package_names_real_search` used to be
        /// `#[ignore]`d (real network access, so never ran in CI). Rewritten
        /// network-free against a mocked Simple API index: the first call is a cold
        /// start (empty, index not built yet) and a later call — once the background
        /// build finishes — finds `requests`.
        #[tokio::test]
        async fn test_complete_package_names_uses_index() {
            let mut server = mockito::Server::new_async().await;
            let mock = server
                .mock("GET", "/simple/")
                .with_status(200)
                .with_body(crate::search::sample_index_body(&["requests"]))
                .create_async()
                .await;

            let cache = Arc::new(deps_core::HttpCache::new());
            let index_url = format!("{}/simple/", server.url());
            let ecosystem = ecosystem_with_index_url(cache, index_url);

            let cold_start = search_names(&ecosystem, "reque", Range::default()).await;
            assert!(
                cold_start.is_empty(),
                "cold start must not block on the download"
            );

            let results =
                poll_until_nonempty(|| search_names(&ecosystem, "reque", Range::default())).await;
            mock.assert_async().await;
            assert!(!results.is_empty());
            assert!(results.iter().any(|r| r.label == "requests"));
        }

        /// #419 S2 regression: a query using a different separator than the index's
        /// normalized form (`zope.int`, PEP 503-normalized to `zope-int` server-side)
        /// must come back with `filter_text` set to the *raw typed* prefix, not the
        /// normalized `label`/`insert_text` — otherwise an LSP client's local
        /// re-filtering (`zope.int` is not a subsequence of `zope-interface`) would
        /// silently drop a result the server correctly matched.
        #[tokio::test]
        async fn test_complete_package_names_filter_text_matches_raw_typed_prefix() {
            let mut server = mockito::Server::new_async().await;
            let mock = server
                .mock("GET", "/simple/")
                .with_status(200)
                .with_body(crate::search::sample_index_body(&["zope-interface"]))
                .create_async()
                .await;

            let cache = Arc::new(deps_core::HttpCache::new());
            let index_url = format!("{}/simple/", server.url());
            let ecosystem = ecosystem_with_index_url(cache, index_url);

            let results =
                poll_until_nonempty(|| search_names(&ecosystem, "zope.int", Range::default()))
                    .await;

            mock.assert_async().await;
            let item = results
                .iter()
                .find(|r| r.label == "zope-interface")
                .expect("zope-interface should be found via separator-normalized search");
            assert_eq!(
                item.filter_text,
                Some("zope.int".to_string()),
                "filter_text must be the raw typed prefix, not the normalized label"
            );
        }

        /// #419 §4.6/Q2 regression: a *version* completion request (not a
        /// package-name one) inside a Python manifest must warm the search index —
        /// `PypiEcosystem::completions` calls `warm_search_index` before
        /// dispatching on completion context — and repeated requests must still
        /// produce exactly one index-build fetch (single-flight + build-once).
        #[tokio::test]
        async fn test_version_completion_triggers_exactly_one_index_build_attempt() {
            let mut server = mockito::Server::new_async().await;
            let mock = server
                .mock("GET", "/simple/")
                .with_status(200)
                .with_body(crate::search::sample_index_body(&["requests"]))
                .expect(1)
                .create_async()
                .await;

            let cache = Arc::new(deps_core::HttpCache::new());
            let index_url = format!("{}/simple/", server.url());
            let ecosystem = ecosystem_with_index_url(cache, index_url);

            let uri = deps_core::test_util::test_uri("/test/pyproject.toml");
            let content = "[project]\ndependencies = [\"requests>=2.0\"]\n";
            let parse_result = ecosystem.parse(content, &uri).await.unwrap();

            // Locate a cursor position that `detect_completion_context` actually
            // resolves to a Version context, rather than hand-computing a column
            // offset that would silently drift if the fixture line changes.
            let version_line = content.lines().nth(1).unwrap();
            let version_position = (0..=version_line.len() as u32)
                .map(|character| tower_lsp_server::ls_types::Position::new(1, character))
                .find(|&position| {
                    matches!(
                        deps_core::completion::detect_completion_context(
                            &parse_result,
                            position,
                            content,
                        ),
                        deps_core::completion::CompletionContext::Version { .. }
                    )
                })
                .expect("fixture line must contain a Version completion context");

            let mut last_completions = None;
            for _ in 0..3 {
                last_completions = Some(
                    ecosystem
                        .completions(
                            ParsedView::new(&parse_result),
                            version_position,
                            content,
                            deps_core::FreshnessSettings::default(),
                            &deps_core::search_gate::SearchGate::unrestricted(),
                        )
                        .await,
                );
            }
            assert!(
                !last_completions
                    .expect("loop ran at least once")
                    .is_incomplete,
                "a Version completion context is always exhaustive, unlike PackageName's \
             truncated index search"
            );

            // Give the (single-flight) background build a chance to finish.
            let ready =
                poll_until_nonempty(|| search_names(&ecosystem, "reque", Range::default())).await;
            assert!(
                ready.iter().any(|r| r.label == "requests"),
                "index should be ready and contain requests after warming"
            );
            mock.assert_async().await;
        }

        #[tokio::test]
        #[ignore = "requires network access"]
        async fn test_complete_versions_real() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = PypiEcosystem::new(cache);
            let parse_result = parse_result_with_dependency("requests", DependencySource::Registry);

            let results = ecosystem
                .complete_versions(
                    &parse_result,
                    DEP_POSITION,
                    "2.",
                    deps_core::FreshnessSettings::default(),
                )
                .await;
            assert!(!results.is_empty());
            assert!(results.iter().all(|r| r.label.starts_with("2.")));
        }

        #[tokio::test]
        #[ignore = "requires network access"]
        async fn test_complete_versions_with_operator() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = PypiEcosystem::new(cache);
            let parse_result = parse_result_with_dependency("requests", DependencySource::Registry);

            let results = ecosystem
                .complete_versions(
                    &parse_result,
                    DEP_POSITION,
                    ">=2.",
                    deps_core::FreshnessSettings::default(),
                )
                .await;
            assert!(!results.is_empty());
            assert!(results.iter().all(|r| r.label.starts_with("2.")));
        }

        /// Sentinel package name for a package that does not exist in the registry (#1038): every
        /// "unknown package" completion test below shares it, resolved against a mockito 404 via
        /// [`mock_unknown_package_ecosystem`] rather than the live `pypi.org`.
        const UNKNOWN_PACKAGE: &str = "this-package-does-not-exist-12345";

        /// Builds a [`PypiEcosystem`] wired to a mockito server that 404s `name` (#1038), plus the
        /// `Mock`/`ServerGuard` handles the caller must keep alive and assert on — shared by every
        /// "unknown package" completion test below to avoid repeating the same
        /// live-registry-avoiding wiring per test. A regression that makes zero requests (and so
        /// also produces an empty result) can no longer pass vacuously, since
        /// `mock.assert_async()` requires the request to actually have been made.
        async fn mock_unknown_package_ecosystem(
            name: &str,
        ) -> (mockito::ServerGuard, mockito::Mock, PypiEcosystem) {
            let mut server = mockito::Server::new_async().await;
            let mock = server
                .mock("GET", format!("/simple/{name}/").as_str())
                .with_status(404)
                .create_async()
                .await;
            let cache = Arc::new(deps_core::HttpCache::new());
            let registry = PypiRegistry::with_public_base_for_test(
                Arc::clone(&cache),
                format!("{}/simple", server.url()),
            );
            let ecosystem = PypiEcosystem::with_policy(
                Arc::new(registry),
                Arc::new(deps_core::net_policy::RegistryAccessPolicy::default()),
            );
            (server, mock, ecosystem)
        }

        /// A rewrite of `~2.34` cut to its precision reads like the declared literal, which
        /// the action list drops: the latest release must still be offered, and first.
        #[tokio::test]
        async fn test_code_actions_offer_latest_first_within_the_declared_precision() {
            let mut server = mockito::Server::new_async().await;
            let versions = ["2.33.1", "2.34.0.dev1", "2.34.2"];
            let files: Vec<String> = versions
                .iter()
                .map(|v| format!(r#"{{"filename":"requests-{v}.tar.gz","yanked":false}}"#))
                .collect();
            let body = format!(
                r#"{{"versions":{versions:?},"files":[{}]}}"#,
                files.join(",")
            );
            let mock = server
                .mock("GET", "/simple/requests/")
                .with_status(200)
                .with_body(body)
                .create_async()
                .await;

            let registry = PypiRegistry::with_public_base_for_test(
                Arc::new(deps_core::HttpCache::new()),
                format!("{}/simple", server.url()),
            );
            let ecosystem = PypiEcosystem::with_policy(
                Arc::new(registry),
                Arc::new(deps_core::net_policy::RegistryAccessPolicy::default()),
            );
            let content = "[tool.poetry.dependencies]\nrequests = \"~2.34\"\n";
            let uri = deps_core::test_util::test_uri("/test/pyproject.toml");
            let parse_result = ecosystem.parse(content, &uri).await.unwrap();
            let cached_versions = HashMap::new();
            let resolved_versions = HashMap::new();

            let actions = deps_core::ecosystem::code_actions(
                &ecosystem,
                ParsedView::new(&parse_result),
                parse_result.dependencies[0].name_range.start.into(),
                &uri,
                VersionData::new(&cached_versions, &resolved_versions),
                deps_core::FreshnessSettings::Disabled,
                content,
            )
            .await;

            mock.assert_async().await;
            let written: Vec<String> = actions
                .iter()
                .filter_map(|action| action.edit.as_ref()?.changes.as_ref())
                .flat_map(|changes| changes.values().flatten())
                .map(|edit| edit.new_text.clone())
                .collect();
            assert_eq!(
                written.first().map(String::as_str),
                Some("~2.34.2"),
                "{written:?}"
            );
        }

        #[tokio::test]
        async fn test_complete_versions_unknown_package() {
            let (_server, mock, ecosystem) = mock_unknown_package_ecosystem(UNKNOWN_PACKAGE).await;
            let parse_result =
                parse_result_with_dependency(UNKNOWN_PACKAGE, DependencySource::Registry);

            let results = ecosystem
                .complete_versions(
                    &parse_result,
                    DEP_POSITION,
                    "1.0",
                    deps_core::FreshnessSettings::default(),
                )
                .await;
            mock.assert_async().await;
            assert!(results.is_empty());
        }

        /// The single dependency `parse_result_with_dependency` constructs always has its
        /// `version_range` start here — every call site below passes this as `complete_versions`'
        /// `position` argument so the position-based lookup finds it.
        const DEP_POSITION: Position = Position {
            line: 0,
            character: 0,
        };

        /// A minimal single-dependency `ParseResult`, used to exercise `complete_versions`'
        /// per-source routing (issue #593) — the dependency's `version_range` starts at
        /// [`DEP_POSITION`].
        fn parse_result_with_dependency(
            name: &str,
            source: DependencySource,
        ) -> crate::parser::ParseResult {
            use deps_core::position::{Position as DomainPosition, Range};
            crate::parser::ParseResult {
                dynamic_watches: Vec::new(),
                unread_index_sources: Vec::new(),
                dependencies: vec![crate::types::PypiDependency {
                    name: pkg(name),
                    name_range: Range::new(DomainPosition::new(0, 0), DomainPosition::new(0, 0)),
                    version_req: None,
                    version_range: Some(Range::new(
                        DEP_POSITION.into(),
                        DomainPosition::new(0, 10),
                    )),
                    extras: Vec::new(),
                    extras_range: None,
                    markers: None,
                    markers_range: None,
                    section: crate::types::PypiDependencySection::Requirements,
                    source,
                    index_route: None,
                    index_declaration: crate::config::IndexDeclaration::Silent,
                    native_cooldown: None,
                    uv_index: None,
                    rewrite_restriction: None,
                    spacing: crate::types::SpecifierSpacing::default(),
                }],
                workspace_root: None,
                uri: deps_core::test_util::test_uri("/test/requirements.txt"),
                document_links: Vec::new(),
                resolved_chains: Vec::new(),
                blocked_registries: Vec::new(),
                rejected_registries: Vec::new(),
                dependency_truncation: None,
                invalid_declarations: Vec::new(),
            }
        }

        /// Spec 033 FR-009: an `AlternateRegistry` dependency renders hover and
        /// diagnostics with the same shape as a `Registry` one — same sections and the same
        /// outdated finding — differing only in the heading, whose `pypi.org` package link is suppressed.
        #[tokio::test]
        async fn test_alternate_registry_hover_and_diagnostics_match_registry_shape() {
            use deps_core::lsp_helpers::{PackageVersions, VersionData};
            use deps_core::test_util::{MockRegistry, MockVersion};

            let registry = MockRegistry::new()
                .with_versions(vec![MockVersion::new("2.0.0"), MockVersion::new("1.0.0")]);
            let mut cached = deps_core::CachedVersionsMap::new();
            cached.insert(
                deps_core::NormalizedName::for_test("mypkg"),
                PackageVersions::latest_only("2.0.0"),
            );
            let resolved = deps_core::lsp_helpers::ResolvedVersionsMap::new();
            let versions = VersionData::new(&cached, &resolved);

            let render = |source: DependencySource| {
                let mut parse_result = parse_result_with_dependency("mypkg", source);
                parse_result.dependencies[0].version_req =
                    Some(deps_core::VersionReq::new("==1.0.0"));
                let registry = &registry;
                async move {
                    let hover = deps_core::lsp_helpers::generate_hover(
                        &parse_result,
                        DEP_POSITION,
                        versions,
                        registry,
                        &PypiFormatter,
                        deps_core::FreshnessSettings::default(),
                        deps_core::PublishTime::now(),
                    )
                    .await
                    .expect("hover must render for a resolvable source")
                    .markdown()
                    .to_owned();
                    let diagnostics = deps_core::lsp_helpers::generate_diagnostics_from_cache(
                        &parse_result,
                        versions,
                        &PypiFormatter,
                        parse_result.uri(),
                        deps_core::FreshnessSettings::default(),
                        deps_core::DiagnosticSeverities::default(),
                        deps_core::PublishTime::now(),
                    )
                    .iter()
                    .map(|d| d.message().to_owned())
                    .collect::<Vec<_>>();
                    (hover, diagnostics)
                }
            };

            let (public_hover, public_diags) = render(DependencySource::Registry).await;
            let (alt_hover, alt_diags) = render(DependencySource::AlternateRegistry {
                index: "pypi-chain:rendering".to_string(),
                mirrors_public_registry: false,
            })
            .await;

            assert!(
                alt_hover.contains("2.0.0") && alt_hover.contains("1.0.0"),
                "{alt_hover}"
            );
            assert!(public_hover.contains("pypi.org"), "{public_hover}");
            assert!(!alt_hover.contains("pypi.org"), "{alt_hover}");
            let without_link = |hover: &str| {
                hover
                    .lines()
                    .filter(|line| !line.starts_with("# "))
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            assert_eq!(without_link(&public_hover), without_link(&alt_hover));
            assert!(!alt_diags.is_empty(), "outdated finding expected");
            assert_eq!(public_diags, alt_diags);
        }

        /// Validator finding #1 (security H1 + impl-critic C1): a version-completion request for
        /// an `AlternateRegistry`-sourced dependency must route through the resolved chain, never
        /// through the root `Public`-tier client — fetching from the root would send the
        /// dependency's name to `pypi.org` on every keystroke.
        #[tokio::test]
        async fn test_complete_versions_alternate_registry_routes_through_chain() {
            let mut alt_server = mockito::Server::new_async().await;
            let alt_mock = alt_server
                .mock("GET", "/simple/mypkg/")
                .with_status(200)
                .with_body(r#"{"versions": ["1.0.0", "2.0.0"], "files": []}"#)
                .create_async()
                .await;

            let cache = Arc::new(deps_core::HttpCache::new());
            cache.set_registry_policy(deps_core::net_policy::WorkspaceRegistryAccess::All);
            let root = Arc::new(PypiRegistry::new(Arc::clone(&cache)));
            let policy = Arc::new(deps_core::net_policy::RegistryAccessPolicy::new(
                deps_core::net_policy::WorkspaceRegistryAccess::All,
            ));
            let ecosystem = PypiEcosystem::with_policy(Arc::clone(&root), policy);

            let base = crate::config::PypiIndexUrl::new(
                &format!("{}/simple", alt_server.url()),
                &deps_core::net_policy::RegistryAccessPolicy::new(
                    deps_core::net_policy::WorkspaceRegistryAccess::All,
                ),
            )
            .unwrap();
            let chain = crate::config::ResolvedChain {
                key: "test-alt-chain".to_string(),
                key_shape: deps_core::registry::KeyShape::Opaque,
                hops: vec![base],
                implicit_public_fallback: false,
            };
            PypiRegistry::register_alternate(&root, &chain);

            let source = DependencySource::AlternateRegistry {
                index: chain.key.clone(),
                mirrors_public_registry: false,
            };
            let parse_result = parse_result_with_dependency("mypkg", source);

            let results = ecosystem
                .complete_versions(
                    &parse_result,
                    DEP_POSITION,
                    "",
                    deps_core::FreshnessSettings::default(),
                )
                .await;
            assert!(
                !results.is_empty(),
                "expected version completions fetched from the alternate index"
            );
            alt_mock.assert_async().await;
        }

        /// Validator finding #1: a `CustomRegistry`-sourced dependency (an invalid/blocked
        /// explicit index, US-005) must offer no version completions at all — never falling back
        /// to `pypi.org`, matching hover/diagnostics' existing fail-closed behavior for it
        /// (SC-004).
        #[tokio::test]
        async fn test_complete_versions_custom_registry_offers_nothing() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = PypiEcosystem::new(cache);

            let source = DependencySource::CustomRegistry {
                url: "not-a-valid-url".to_string(),
            };
            let parse_result = parse_result_with_dependency("mypkg", source);

            let results = ecosystem
                .complete_versions(
                    &parse_result,
                    DEP_POSITION,
                    "",
                    deps_core::FreshnessSettings::default(),
                )
                .await;
            assert!(results.is_empty());
        }

        /// Validator finding #1: an `AlternateRegistry` source whose chain was never registered
        /// (or whose registration is now stale) offers nothing rather than falling back to the
        /// root client.
        #[tokio::test]
        async fn test_complete_versions_unregistered_alternate_offers_nothing() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = PypiEcosystem::new(cache);

            let source = DependencySource::AlternateRegistry {
                index: "pypi-chain:never-registered".to_string(),
                mirrors_public_registry: false,
            };
            let parse_result = parse_result_with_dependency("mypkg", source);

            let results = ecosystem
                .complete_versions(
                    &parse_result,
                    DEP_POSITION,
                    "",
                    deps_core::FreshnessSettings::default(),
                )
                .await;
            assert!(results.is_empty());
        }

        /// Issue #593: two dependencies sharing one `PackageName` but resolving to different
        /// sources no longer collapse into the old name-based "offer nothing for either" result
        /// — cursor position now identifies exactly one dependency, so each occurrence routes
        /// independently through its own source.
        #[tokio::test]
        async fn test_complete_versions_same_name_different_sources_routes_by_position() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = PypiEcosystem::new(cache);

            use deps_core::position::{Position as DomainPosition, Range as DomainRange};

            let mut registry_dep =
                parse_result_with_dependency("shared-name", DependencySource::Registry)
                    .dependencies
                    .remove(0);
            registry_dep.name_range =
                DomainRange::new(DomainPosition::new(0, 0), DomainPosition::new(0, 0));
            registry_dep.version_range = Some(DomainRange::new(
                DomainPosition::new(0, 0),
                DomainPosition::new(0, 10),
            ));

            let mut alternate_dep = parse_result_with_dependency(
                "shared-name",
                DependencySource::AlternateRegistry {
                    index: "pypi-chain:never-registered".to_string(),
                    mirrors_public_registry: false,
                },
            )
            .dependencies
            .remove(0);
            alternate_dep.name_range =
                DomainRange::new(DomainPosition::new(1, 0), DomainPosition::new(1, 0));
            alternate_dep.version_range = Some(DomainRange::new(
                DomainPosition::new(1, 0),
                DomainPosition::new(1, 10),
            ));
            let alternate_position = alternate_dep.version_range.unwrap().start;

            let parse_result = crate::parser::ParseResult {
                dynamic_watches: Vec::new(),
                unread_index_sources: Vec::new(),
                dependencies: vec![registry_dep, alternate_dep],
                workspace_root: None,
                uri: deps_core::test_util::test_uri("/test/requirements.txt"),
                document_links: Vec::new(),
                resolved_chains: Vec::new(),
                blocked_registries: Vec::new(),
                rejected_registries: Vec::new(),
                dependency_truncation: None,
                invalid_declarations: Vec::new(),
            };

            // The alternate occurrence resolves deterministically without network: its chain was
            // never registered, so the fetch fails closed with `PackageNotFound` before any HTTP
            // call — proving its own source, not the co-occurring `Registry`-sourced entry, drove
            // the routing.
            let results = ecosystem
                .complete_versions(
                    &parse_result,
                    alternate_position.into(),
                    "1",
                    deps_core::FreshnessSettings::default(),
                )
                .await;
            assert!(
                results.is_empty(),
                "unregistered alternate chain must offer no completions"
            );
        }

        /// #1066: was `assert!(results.is_empty() || !results.is_empty())` — a tautology that
        /// could never fail identically whether cold-start behaved correctly, the network was
        /// down, `complete_package_names` were replaced with `vec![]` unconditionally, or the
        /// prefix-length gate rejected before the index was ever consulted. Mirrors
        /// `test_complete_package_names_uses_index`: a mocked index proves the cold start is
        /// genuinely empty (not just "empty for the wrong reason"), then `poll_until_nonempty` +
        /// `mock.assert_async()` + a concrete label prove the index actually works once built.
        #[tokio::test]
        async fn test_complete_package_names_special_characters() {
            // #1055: was a live, unmocked search index build that asserted the tautology
            // `results.is_empty() || !results.is_empty()`. Mocked via the same
            // `ecosystem_with_index_url`/`sample_index_body` seam `test_complete_package_names_uses_index`
            // (issue #419) already established.
            let mut server = mockito::Server::new_async().await;
            let mock = server
                .mock("GET", "/simple/")
                .with_status(200)
                .with_body(crate::search::sample_index_body(&["scikit-learn"]))
                .expect_at_least(1)
                .create_async()
                .await;

            let cache = Arc::new(deps_core::HttpCache::new());
            let index_url = format!("{}/simple/", server.url());
            let ecosystem = ecosystem_with_index_url(cache, index_url);

            let cold_start = search_names(&ecosystem, "scikit-le", Range::default()).await;
            assert!(
                cold_start.is_empty(),
                "cold start must not block on the index download"
            );

            let results =
                poll_until_nonempty(|| search_names(&ecosystem, "scikit-le", Range::default()))
                    .await;
            mock.assert_async().await;
            assert!(results.iter().any(|r| r.label == "scikit-learn"));
        }

        /// #1066: was `assert!(results.len() <= 20)` against a live registry — a tautology given
        /// the actual display cap (`MAX_COMPLETION_VERSIONS`, `deps-core`) is 5, not 20, so it
        /// passed vacuously (even for 0 results) and could never catch a cap regression. Mocks 8
        /// matching versions and asserts the count is exactly the real cap.
        #[tokio::test]
        async fn test_complete_versions_capped_at_max_completion_versions() {
            let mut server = mockito::Server::new_async().await;
            let versions = (0..8)
                .map(|i| format!(r#""2.{i}.0""#))
                .collect::<Vec<_>>()
                .join(", ");
            let mock = server
                .mock("GET", "/simple/requests/")
                .with_status(200)
                .with_body(format!(r#"{{"versions": [{versions}], "files": []}}"#))
                .create_async()
                .await;

            let cache = Arc::new(deps_core::HttpCache::new());
            let registry = PypiRegistry::with_public_base_for_test(
                Arc::clone(&cache),
                format!("{}/simple", server.url()),
            );
            let ecosystem = PypiEcosystem::with_policy(
                Arc::new(registry),
                Arc::new(deps_core::net_policy::RegistryAccessPolicy::default()),
            );

            let parse_result = parse_result_with_dependency("requests", DependencySource::Registry);
            let results = ecosystem
                .complete_versions(
                    &parse_result,
                    DEP_POSITION,
                    "2",
                    deps_core::FreshnessSettings::default(),
                )
                .await;
            mock.assert_async().await;
            assert_eq!(results.len(), 5);
        }

        /// End-to-end regression for #1137: a Poetry-style caret prefix (`^2.28`) must filter
        /// completions to matching versions, not fall through `VERSION_OPERATOR_CHARS`'s strip
        /// (which was previously missing `^`) into the unfiltered top-N fallback the issue
        /// reported. `operator_chars_conformance!` above only proves the array *contains* `^`; it
        /// does not exercise `complete_versions`/`complete_versions_generic_from` with a real
        /// prefix, which is what actually reproduces the reported symptom.
        #[tokio::test]
        async fn test_complete_versions_with_poetry_caret_operator_filters_matching_versions() {
            let mut server = mockito::Server::new_async().await;
            let mock = server
                    .mock("GET", "/simple/requests/")
                    .with_status(200)
                    .with_body(
                        r#"{"versions": ["1.0.0", "2.27.0", "2.28.0", "2.28.1", "2.29.0"], "files": []}"#,
                    )
                    .create_async()
                    .await;

            let cache = Arc::new(deps_core::HttpCache::new());
            let registry = PypiRegistry::with_public_base_for_test(
                Arc::clone(&cache),
                format!("{}/simple", server.url()),
            );
            let ecosystem = PypiEcosystem::with_policy(
                Arc::new(registry),
                Arc::new(deps_core::net_policy::RegistryAccessPolicy::default()),
            );

            let parse_result = parse_result_with_dependency("requests", DependencySource::Registry);
            let results = ecosystem
                .complete_versions(
                    &parse_result,
                    DEP_POSITION,
                    "^2.28",
                    deps_core::FreshnessSettings::default(),
                )
                .await;
            mock.assert_async().await;

            assert_eq!(
                results.len(),
                2,
                "expected only the two 2.28.x versions, got: {results:?}"
            );
            assert!(
                results.iter().all(|r| r.label.starts_with("2.28")),
                "a stripped `^` prefix must filter out 1.0.0/2.27.0/2.29.0, got: {results:?}"
            );
        }

        #[tokio::test]
        async fn test_generate_inlay_hints_empty_dependencies() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = PypiEcosystem::new(cache);
            let uri = deps_core::test_util::test_uri("/test/pyproject.toml");

            let content = r"[project]
dependencies = []
";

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
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = PypiEcosystem::new(cache);
            let uri = deps_core::test_util::test_uri("/test/pyproject.toml");

            let content = r#"[project]
name = "test"
"#;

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
                    &deps_core::search_gate::SearchGate::unrestricted(),
                )
                .await;

            assert!(completions.items.is_empty());
            assert!(!completions.is_incomplete);
        }

        #[tokio::test]
        async fn test_generate_completions_package_name_context_returns_matches() {
            // #1055: position (1, 20) lands inside the bare `requests` entry (no version
            // specifier), which `detect_completion_context` resolves as a `PackageName` context,
            // not a `Feature` one (pypi never overrides `complete_feature`) — so this previously
            // drove an unmocked, live search-index build while asserting the tautology
            // `completions.items.is_empty() || !completions.items.is_empty()`. Mocked via the same
            // seam as `test_complete_package_names_uses_index` (#419).
            let mut server = mockito::Server::new_async().await;
            let mock = server
                .mock("GET", "/simple/")
                .with_status(200)
                .with_body(crate::search::sample_index_body(&["requests"]))
                .expect_at_least(1)
                .create_async()
                .await;

            let cache = Arc::new(deps_core::HttpCache::new());
            let index_url = format!("{}/simple/", server.url());
            let ecosystem = ecosystem_with_index_url(cache, index_url);

            let content = r#"[project]
dependencies = ["requests"]
"#;
            let uri = deps_core::test_util::test_uri("/test/pyproject.toml");
            let parse_result = ecosystem.parse(content, &uri).await.unwrap();

            let position = Position {
                line: 1,
                character: 20,
            };

            let cold_start = ecosystem
                .completions(
                    ParsedView::new(&parse_result),
                    position,
                    content,
                    deps_core::FreshnessSettings::default(),
                    &deps_core::search_gate::SearchGate::unrestricted(),
                )
                .await;
            assert!(
                cold_start.items.is_empty(),
                "cold start must not block on the index download"
            );

            let completions = poll_until_nonempty(|| async {
                ecosystem
                    .completions(
                        ParsedView::new(&parse_result),
                        position,
                        content,
                        deps_core::FreshnessSettings::default(),
                        &deps_core::search_gate::SearchGate::unrestricted(),
                    )
                    .await
                    .items
            })
            .await;

            mock.assert_async().await;
            assert!(completions.iter().any(|r| r.label == "requests"));
        }

        /// #1195 M4 regression: a bare `>` comparator (`this-package-does-not-exist-12345>2.0`)
        /// has no `=` character anywhere on the line, so `deps-lsp`'s
        /// `fallback_completion`-gate's `prefix.contains('=')` guard offers no protection —
        /// before this PR, an empty `complete_versions` result at this position would fall
        /// through to a raw-text package-name search for the literal string
        /// `"this-package-does-not-exist-12345>2."`. Runs through the real parser and the real
        /// `generate_completions` dispatch (not a synthetic `ParseResult`), with a mocked 404 so
        /// the empty result is deterministic and `mock.assert_async()` proves the `Version`
        /// context was actually reached rather than resolving to `None`/`Unresolved`.
        #[tokio::test]
        async fn test_generate_completions_bare_comparator_version_empty_result_stamps_version_origin()
         {
            let (_server, mock, ecosystem) = mock_unknown_package_ecosystem(UNKNOWN_PACKAGE).await;

            let content = format!("{UNKNOWN_PACKAGE}>2.0\n");
            let uri = deps_core::test_util::test_uri("/test/requirements.txt");
            let parse_result = ecosystem.parse(&content, &uri).await.unwrap();
            assert_eq!(
                parse_result.dependencies().len(),
                1,
                "fixture must parse the bare `>` comparator as one dependency: {content}"
            );

            // Cursor between "2." and "0" — mid-typing, prefix "2.", no "=" on the line.
            let cursor = u32::try_from(content.find("2.0").unwrap() + 2).unwrap();
            let position = Position {
                line: 0,
                character: cursor,
            };

            let completions = ecosystem
                .completions(
                    ParsedView::new(&parse_result),
                    position,
                    &content,
                    deps_core::FreshnessSettings::default(),
                    &deps_core::search_gate::SearchGate::unrestricted(),
                )
                .await;

            mock.assert_async().await;
            assert!(completions.items.is_empty());
            assert_eq!(
                completions.origin,
                deps_core::completion::CompletionOrigin::Version,
                "a bare `>` comparator has no `=` on the line — CompletionOrigin::Version, not \
             the prefix.contains('=') guard, is what must stop deps-lsp's fallback here"
            );
        }

        #[tokio::test]
        async fn test_generate_hover_no_dependency_at_position() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = PypiEcosystem::new(cache);
            let uri = deps_core::test_util::test_uri("/test/pyproject.toml");

            let content = r#"[project]
name = "test"
"#;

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
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = PypiEcosystem::new(cache);
            let uri = deps_core::test_util::test_uri("/test/pyproject.toml");

            let content = r#"[project]
name = "test"
"#;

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

        /// #1038: was a live-registry round-trip asserting only `results.is_empty()` — vacuous
        /// under a dead network, since a regression that made zero requests would produce the
        /// same empty result. Now mocked, with `mock.assert_async()` requiring the request to
        /// actually have been made.
        #[tokio::test]
        async fn test_complete_versions_empty_prefix() {
            let (_server, mock, ecosystem) =
                mock_unknown_package_ecosystem("nonexistent-package").await;
            let parse_result =
                parse_result_with_dependency("nonexistent-package", DependencySource::Registry);

            let results = ecosystem
                .complete_versions(
                    &parse_result,
                    DEP_POSITION,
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
            let (_server, mock, ecosystem) =
                mock_unknown_package_ecosystem("nonexistent-pkg").await;
            let parse_result =
                parse_result_with_dependency("nonexistent-pkg", DependencySource::Registry);

            let results = ecosystem
                .complete_versions(
                    &parse_result,
                    DEP_POSITION,
                    "~=2.0",
                    deps_core::FreshnessSettings::default(),
                )
                .await;
            mock.assert_async().await;
            assert!(results.is_empty());
        }

        /// #1038: see [`test_complete_versions_empty_prefix`]'s doc for why this is now mocked.
        #[tokio::test]
        async fn test_complete_versions_with_not_equal_operator() {
            let (_server, mock, ecosystem) =
                mock_unknown_package_ecosystem("nonexistent-pkg").await;
            let parse_result =
                parse_result_with_dependency("nonexistent-pkg", DependencySource::Registry);

            let results = ecosystem
                .complete_versions(
                    &parse_result,
                    DEP_POSITION,
                    "!=2.0",
                    deps_core::FreshnessSettings::default(),
                )
                .await;
            mock.assert_async().await;
            assert!(results.is_empty());
        }

        /// Composition regression guard (#390 C5 bug class, mirrors the deleted
        /// `deps-lsp` end-to-end test
        /// `test_fallback_completion_pypi_project_array_query_has_no_leaked_quote`):
        /// proves `line_at` + `is_in_pypi_project_dependencies_array` + quote-stripping
        /// compose correctly through the real trait method on realistic multi-line
        /// `pyproject.toml` content — the primitives were each individually correct in
        /// isolation but their composition was the actual #390 bug.
        #[test]
        fn test_fallback_completion_prefix_multi_line_composition_project_array() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let eco = PypiEcosystem::new(cache);
            let content = "[project]\nname = \"myapp\"\nversion = \"0.1.0\"\ndependencies = [\n    \"requests>=2.31.0\",\n    \"flas";
            let line = content.lines().nth(5).unwrap();
            let position = Position::new(5, line.chars().count() as u32);
            assert_eq!(
                eco.fallback_completion_prefix(content, position.into()),
                Some("flas")
            );
        }

        /// Same composition, `[project.optional-dependencies]`'s real section-header
        /// shape rather than the headerless primary `dependencies = [...]` array.
        #[test]
        fn test_fallback_completion_prefix_multi_line_composition_optional_dependencies() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let eco = PypiEcosystem::new(cache);
            let content = "[project.optional-dependencies]\ndev = [\n    \"pytest\",\n    \"flas";
            let line = content.lines().nth(3).unwrap();
            let position = Position::new(3, line.chars().count() as u32);
            assert_eq!(
                eco.fallback_completion_prefix(content, position.into()),
                Some("flas")
            );
        }

        /// #737: zero quotes typed at all (`req` alone on its own line under
        /// `dependencies = [...]`) must not be reported as bare — otherwise the fallback
        /// path bare-inserts the unquoted name straight into the TOML array.
        #[test]
        fn test_fallback_completion_is_bare_false_with_no_quote_typed() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let eco = PypiEcosystem::new(cache);
            let content = "[project]\ndependencies = [\n    \"pytest\",\n    req\n]\n";
            let line = content.lines().nth(3).unwrap();
            let position = Position::new(3, line.chars().count() as u32);
            assert!(!eco.fallback_completion_is_bare(content, position.into()));
        }

        /// An already-open quote (`"req`, mid-typing) must still route to the bare insert
        /// — this is the pre-#737 behavior and must not regress.
        #[test]
        fn test_fallback_completion_is_bare_true_with_open_quote() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let eco = PypiEcosystem::new(cache);
            let content = "[project]\ndependencies = [\n    \"req";
            let line = content.lines().nth(2).unwrap();
            let position = Position::new(2, line.chars().count() as u32);
            assert!(eco.fallback_completion_is_bare(content, position.into()));
        }

        /// Same two states as the primary PEP 621 `dependencies = [...]` array, exercised
        /// against `[project.optional-dependencies]` instead — coverage gap flagged in
        /// #737 validation: only the primary array branch was previously tested.
        #[test]
        fn test_fallback_completion_is_bare_false_with_no_quote_typed_optional_dependencies() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let eco = PypiEcosystem::new(cache);
            let content = "[project.optional-dependencies]\ndev = [\n    \"pytest\",\n    req\n]\n";
            let line = content.lines().nth(3).unwrap();
            let position = Position::new(3, line.chars().count() as u32);
            assert!(!eco.fallback_completion_is_bare(content, position.into()));
        }

        #[test]
        fn test_fallback_completion_is_bare_true_with_open_quote_optional_dependencies() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let eco = PypiEcosystem::new(cache);
            let content = "[project.optional-dependencies]\ndev = [\n    \"req";
            let line = content.lines().nth(2).unwrap();
            let position = Position::new(2, line.chars().count() as u32);
            assert!(eco.fallback_completion_is_bare(content, position.into()));
        }

        /// #737 critic S1: a `\"` preceded by an odd backslash run is an *escaped* quote,
        /// not a real one — `count_real_quotes`/`open_quoted_tail` correctly report zero
        /// real quotes here, so this must still route through `completion_insert_text`
        /// (quoted insert), not the bare path. A naive `.contains('"')` check would
        /// wrongly report `true` since the literal `"` character is present in the text.
        #[test]
        fn test_fallback_completion_is_bare_false_with_only_escaped_quote() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let eco = PypiEcosystem::new(cache);
            let content = "[project]\ndependencies = [\n    \\\"req";
            let line = content.lines().nth(2).unwrap();
            let position = Position::new(2, line.chars().count() as u32);
            assert!(!eco.fallback_completion_is_bare(content, position.into()));
        }

        /// #737 validation gap: multiple entries on one line, cursor after a bare trailing
        /// candidate following an already-CLOSED quoted entry
        /// (`dependencies = ["pytest", req]`). A naive `.contains('"')` check on the raw
        /// line prefix would wrongly report `true` — the prior entry's quotes still appear
        /// in the prefix — routing to bare-insert and reproducing #737's exact corruption
        /// in a different manifest shape. `open_quoted_tail`'s escape-aware parity check
        /// correctly reports `false` (an even, non-zero quote count means no string is
        /// currently open).
        #[test]
        fn test_fallback_completion_is_bare_false_with_multiple_deps_same_line() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let eco = PypiEcosystem::new(cache);
            let content = "[project]\ndependencies = [\"pytest\", req]\n";
            let cursor = "dependencies = [\"pytest\", req";
            let position = Position::new(1, cursor.chars().count() as u32);
            assert!(!eco.fallback_completion_is_bare(content, position.into()));
        }

        /// Same shape, with an escaped quote inside the prior closed entry — must not
        /// misclassify the escape as a still-open string either.
        #[test]
        fn test_fallback_completion_is_bare_false_with_escaped_quote_in_prior_closed_entry_same_line()
         {
            let cache = Arc::new(deps_core::HttpCache::new());
            let eco = PypiEcosystem::new(cache);
            let content = "[project]\ndependencies = [\"a\\\"b\", req]\n";
            let cursor = "dependencies = [\"a\\\"b\", req";
            let position = Position::new(1, cursor.chars().count() as u32);
            assert!(!eco.fallback_completion_is_bare(content, position.into()));
        }
    }
}
