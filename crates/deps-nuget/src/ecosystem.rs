//! NuGet ecosystem implementation for deps-lsp.
//!
//! # Private/custom feeds (issue #523)
//!
//! `NuGetEcosystem::parse_manifest` resolves the manifest directory's in-repo `NuGet.Config`
//! ancestor chain (`crate::config::resolve_with_context`) after parsing, stamps each dependency's
//! [`deps_core::parser::DependencySource`] from it, and registers every implied routing chain
//! against the shared [`NuGetRegistry`] — see `crate::config`'s module doc for the full
//! `<packageSources>`/`<packageSourceMapping>` resolution model. Parsers in `parser.rs` stay
//! config-blind (always construct `DependencySource::Registry`); only this module threads
//! config resolution in, mirroring `deps-pypi`'s/`deps-cargo`'s split.
//!
//! # Unknown/unresolvable packages
//!
//! A 404 or otherwise-unknown package must degrade to **no diagnostic, no inlay hint, no
//! error marker** (S4) — this already falls out of `deps-lsp`'s generic error handling around
//! `Registry::get_latest_matching` (a fetch error or `Ok(None)` both simply omit the
//! package from `cached_versions`), so no special-casing is needed here.

#[cfg(feature = "lsp-responses")]
use deps_core::ecosystem::HoverDecorator;
use deps_core::lockfile::LockFileProvider;
#[cfg(feature = "lsp-responses")]
use deps_core::lsp_helpers::{
    AuxiliaryLookup, FetchContext, InteractiveFetch, InteractiveFetchRequest,
    await_interactive_fetch,
};
#[cfg(feature = "lsp-responses")]
use deps_core::parser::DependencySource;
#[cfg(feature = "lsp-responses")]
use deps_core::{Dependency, ParsedView};
use deps_core::{EcosystemBase, Registry, Result, TypedEcosystem};
use std::sync::Arc;
#[cfg(all(test, feature = "lsp-responses"))]
use tower_lsp_server::ls_types::Position;
use url::Url;

use crate::config::NuGetParseContext;
use crate::formatter::NuGetFormatter;
use crate::lockfile::NuGetLockParser;
use crate::parser::NuGetParseResult;
use crate::registry::NuGetRegistry;
#[cfg(feature = "lsp-responses")]
use crate::registry::NuGetRoute;
#[cfg(feature = "lsp-responses")]
use crate::types::NuGetDependency;
use crate::types::PackageManagement;

#[cfg(feature = "lsp-responses")]
mod lsp;
#[cfg(feature = "lsp-responses")]
use lsp::{VERSION_OPERATOR_CHARS, annotate_unlisted_versions};
#[cfg(test)]
#[cfg(feature = "lsp-responses")]
use std::collections::HashSet;

const CENTRAL_PROPS: &str = "Directory.Packages.props";

/// NuGet/.NET ecosystem implementation.
///
/// Provides LSP functionality for `.csproj`/`.fsproj`/`.vbproj`, `Directory.Packages.props`,
/// and `packages.config` files, backed by the NuGet V3 registry API.
pub struct NuGetEcosystem {
    registry: Arc<NuGetRegistry>,
    formatter: NuGetFormatter,
    lockfile_provider: Arc<NuGetLockParser>,
    context: NuGetParseContext,
    cpm_cache: deps_core::MtimeFileCache<Option<PackageManagement>>,
    imports: crate::imports::ImportCache,
    lock_cache: deps_core::MtimeFileCache<Vec<crate::lockfile::DirectPackage>>,
}

impl NuGetEcosystem {
    /// Creates a NuGet ecosystem instance with a default (unconfigured) parse context.
    pub fn new(cache: Arc<deps_core::HttpCache>) -> Self {
        Self::with_context(
            Arc::new(NuGetRegistry::new(cache)),
            NuGetParseContext::default(),
        )
    }

    /// Creates a new NuGet ecosystem sharing `context`'s reachability policy and
    /// `NuGet.Config` memoization cache, around an existing [`NuGetRegistry`] instance — the
    /// production constructor, used by `deps_engine::setup::register_ecosystems` so
    /// `initialize`/`workspace/didChangeConfiguration` can update the same
    /// `Arc<RegistryAccessPolicy>` this ecosystem's every parse reads (mirrors `deps-npm`'s/
    /// `deps-pypi`'s identical split — `Self::new`'s default, disconnected policy would never
    /// see a live update).
    #[must_use]
    pub fn with_context(registry: Arc<NuGetRegistry>, context: NuGetParseContext) -> Self {
        Self {
            registry,
            formatter: NuGetFormatter,
            lockfile_provider: Arc::new(NuGetLockParser),
            context,
            cpm_cache: deps_core::MtimeFileCache::new(
                deps_core::DEFAULT_MAX_CACHED_FILES,
                "nuget cpm",
            ),
            imports: crate::imports::ImportCache::new(),
            lock_cache: deps_core::MtimeFileCache::new(
                deps_core::DEFAULT_MAX_CACHED_FILES,
                "nuget direct lock entries",
            ),
        }
    }

    /// Test-only hook to inject a [`NuGetRegistry`] pointed at a mock service index
    /// (`NuGetRegistry::new`/`Self::new` always resolve the real `api.nuget.org`).
    #[cfg(test)]
    #[cfg(feature = "lsp-responses")]
    fn with_registry(registry: NuGetRegistry) -> Self {
        Self::with_context(Arc::new(registry), NuGetParseContext::default())
    }

    fn resolve_management(
        &self,
        kind: NuGetManifestKind,
        local_cpm: Option<PackageManagement>,
        project_dir: Option<&std::path::Path>,
    ) -> PackageManagement {
        match kind {
            NuGetManifestKind::PackagesConfig => PackageManagement::Direct,
            NuGetManifestKind::DirectoryPackagesProps => {
                local_cpm.unwrap_or(PackageManagement::Central)
            }
            NuGetManifestKind::ProjectFile => local_cpm
                .or_else(|| {
                    deps_core::fs_probe::config_ancestors(project_dir?).find_map(|ancestor| {
                        self.cpm_cache
                            .get_or_parse(
                                &ancestor.join("Directory.Packages.props"),
                                crate::parser::parse_manage_package_versions_centrally,
                            )
                            .map(|cached| cached.unwrap_or(PackageManagement::Direct))
                    })
                })
                .unwrap_or(PackageManagement::Direct),
        }
    }

    /// Adds the `Direct` entries of the project's lock file that nothing declares: packages
    /// inherited through an import that cannot be followed, or from a file that is not
    /// checked on its own (#2519).
    fn add_locked_packages(&self, result: &mut NuGetParseResult, uri: &Url) {
        let is_project = deps_core::lockfile::resolve_manifest_file_path(uri)
            .and_then(|path| path.extension()?.to_str().map(str::to_ascii_lowercase))
            .is_some_and(|extension| matches!(extension.as_str(), "csproj" | "fsproj" | "vbproj"));
        if !is_project {
            return;
        }
        let Some(lockfile) = self.lockfile_provider.locate_lockfile(uri) else {
            return;
        };
        let Some(entries) = self
            .lock_cache
            .get_or_parse(&lockfile, crate::lockfile::direct_packages)
        else {
            return;
        };
        crate::imports::add_undeclared(result, &entries);
    }

    /// Dispatches to the manifest-kind-specific parser based on the URI's basename.
    /// `.csproj`/`.fsproj`/`.vbproj` (routed to this ecosystem via `manifest_extensions`)
    /// all share the `PackageReference` MSBuild schema, so anything not matching one of the
    /// two fixed filenames falls through to the project-file parser.
    fn parse_by_filename(content: &str, uri: &Url) -> Result<NuGetParseResult> {
        match NuGetManifestKind::from_uri(uri) {
            NuGetManifestKind::DirectoryPackagesProps => {
                crate::parser::parse_directory_packages_props(content, uri)
            }
            NuGetManifestKind::PackagesConfig => crate::parser::parse_packages_config(content, uri),
            NuGetManifestKind::ProjectFile => crate::parser::parse_project_file(content, uri),
        }
    }
}

/// Which NuGet manifest shape a URI's basename identifies (issue #1436), so `parse_by_filename`
/// dispatches from a typed classification instead of a lowercased string match — mirrors
/// `deps_pypi::ecosystem::PypiManifestKind`'s `from_uri` pattern.
#[derive(Clone, Copy, PartialEq, Eq)]
enum NuGetManifestKind {
    /// `Directory.Packages.props` central package management file.
    DirectoryPackagesProps,
    /// Legacy `packages.config`.
    PackagesConfig,
    /// `.csproj`/`.fsproj`/`.vbproj`, or anything else not matching the two fixed filenames
    /// above — all share the `PackageReference` MSBuild schema.
    ProjectFile,
}

impl NuGetManifestKind {
    fn from_uri(uri: &Url) -> Self {
        let path = uri.path();
        let filename = path.rsplit('/').next().unwrap_or(path);

        match filename.to_lowercase().as_str() {
            "directory.packages.props" => Self::DirectoryPackagesProps,
            "packages.config" => Self::PackagesConfig,
            _ => Self::ProjectFile,
        }
    }
}

impl deps_core::ecosystem::private::Sealed for NuGetEcosystem {}

impl EcosystemBase for NuGetEcosystem {
    fn ecosystem_id(&self) -> deps_core::EcosystemId {
        deps_core::EcosystemId::NuGet
    }

    fn display_name(&self) -> &'static str {
        "NuGet (.NET)"
    }

    fn manifest_filenames(&self) -> &[&'static str] {
        &[
            "Directory.Packages.props",
            "Directory.Build.props",
            "Directory.Build.targets",
            "packages.config",
        ]
    }

    fn manifest_extensions(&self) -> &[&'static str] {
        &[".csproj", ".fsproj", ".vbproj"]
    }

    fn lockfile_filenames(&self) -> &[&'static str] {
        // `packages.*.lock.json` isn't a real filename `EcosystemRegistry::for_lockfile`
        // can exact-match — it exists here only so `all_lockfile_patterns()` registers a
        // glob watcher for per-project lock files with the LSP client (D3, #451).
        // `NuGetLockParser::locate_lockfile` is what actually finds them, independent of
        // this list, via its own directory scan.
        &["packages.lock.json", "packages.*.lock.json"]
    }

    fn watched_configs(&self) -> &[deps_core::WatchedConfig] {
        const WATCHED: &[deps_core::WatchedConfig] = &[
            deps_core::WatchedConfig::new(
                CENTRAL_PROPS,
                deps_core::WatchedConfigEffect::RewritesRequirements,
                deps_core::ConfigReach::Subtree,
            ),
            deps_core::WatchedConfig::any_with_extension(
                ".props",
                deps_core::WatchedConfigEffect::RewritesRequirements,
            ),
            deps_core::WatchedConfig::any_with_extension(
                ".targets",
                deps_core::WatchedConfigEffect::RewritesRequirements,
            ),
        ];
        WATCHED
    }

    fn watched_config_changed(&self, path: &std::path::Path) -> bool {
        path.ends_with(CENTRAL_PROPS) || self.imports.was_imported(path)
    }

    fn registry(&self) -> Arc<dyn Registry> {
        self.registry.clone() as Arc<dyn Registry>
    }

    fn lockfile_provider(&self) -> Option<Arc<dyn deps_core::lockfile::LockFileProvider>> {
        Some(self.lockfile_provider.clone() as Arc<dyn deps_core::lockfile::LockFileProvider>)
    }

    fn dependency_set_source(&self) -> deps_core::DependencySetSource {
        deps_core::DependencySetSource::ManifestAndLockfile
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
        _content: &str,
        _position: deps_core::position::Position,
    ) -> bool {
        // `extract_prefix` (`strip_open_xml_attribute_value`) only ever produces a
        // non-empty prefix when the cursor is already inside an open `Include="`/`id="`
        // attribute value — the caller's empty-prefix guard rejects every other case
        // before this method is reached, so whenever `fallback_completion_prefix`
        // returned a completable prefix at all, the surrounding `<PackageReference
        // .../>` markup is already open around the cursor. Inserting the full tag there
        // would nest a second copy of it inside the attribute value it was typed into
        // (#724/#728) — the default `fallback_bare_insert_text` (the bare package name)
        // is always the safe insert here.
        true
    }

    fn completion_insert_text(&self, metadata: &dyn deps_core::Metadata) -> Option<String> {
        let name = metadata.name();
        let latest = metadata.latest_version().as_str();
        Some(format!(
            "<PackageReference Include=\"{}\" Version=\"{latest}\" />",
            name.as_str()
        ))
    }
}

impl TypedEcosystem for NuGetEcosystem {
    type Parsed = NuGetParseResult;
    type Formatter = NuGetFormatter;

    fn own_formatter(&self) -> &NuGetFormatter {
        &self.formatter
    }

    fn parse<'a>(
        &'a self,
        content: &'a str,
        uri: &'a Url,
    ) -> deps_core::ecosystem::BoxFuture<'a, Result<NuGetParseResult>> {
        Box::pin(async move {
            let mut result = Self::parse_by_filename(content, uri)?;

            // Issue #523: a non-file URI (or one `Url::to_file_path` cannot resolve) has no
            // directory to walk `NuGet.Config` discovery from — falls back to the default
            // (empty) `NuGetConfig`, which resolves every dependency to
            // `DependencySource::Registry` (byte-identical to pre-feature behavior), rather
            // than failing the whole parse. Routed through `resolve_manifest_file_path`
            // (#1090) so a non-`file:` scheme or remote-host URI falls back the same way,
            // instead of silently walking a real ancestor directory derived from an
            // unguarded `to_file_path`.
            let manifest_path = deps_core::lockfile::resolve_manifest_file_path(uri);
            self.imports.follow(&mut result, manifest_path.as_deref());
            self.add_locked_packages(&mut result, uri);
            let project_dir =
                manifest_path.and_then(|path| path.parent().map(std::path::Path::to_path_buf));
            let management = self.resolve_management(
                NuGetManifestKind::from_uri(uri),
                result.manage_package_versions_centrally,
                project_dir.as_deref(),
            );
            let config = project_dir.map_or_default(|dir| {
                crate::config::resolve_with_context(
                    &dir,
                    &self.context.config_cache,
                    &self.context.policy,
                    self.context.user_profile_config.as_ref(),
                    &self.context.user_profile_sources,
                )
            });

            for dep in &mut result.dependencies {
                if dep.management != PackageManagement::Inherited {
                    dep.management = management;
                }
                (dep.source, dep.feed_route) = config.resolve_for(&dep.name);
                // #965: a plain chain can carry more than one independently blocked source, so
                // every classification `blocked_class_for` finds becomes its own diagnostic.
                for classification in config.blocked_class_for(&dep.name) {
                    result
                        .blocked_registries
                        .push(classification.into_occurrence(dep.name_range));
                }
                // #1442: mirrors the loop above for every rejection reason other than a
                // policy-blocked host — `blocked_class_for`/`rejected_reason_for` are disjoint
                // per source (see `NuGetConfig::rejected_reason_for`'s doc), so this never
                // double-reports a source the loop above already classified.
                for classification in config.rejected_reason_for(&dep.name) {
                    result
                        .rejected_registries
                        .push(classification.into_occurrence(dep.name_range));
                }
            }
            result.resolved_chains = config.resolved_chains();
            for chain in &result.resolved_chains {
                NuGetRegistry::register_alternate(&self.registry, chain, &self.context.policy);
            }

            Ok(result)
        })
    }

    /// An imported dependency is anchored on its `<Import>` element, which a package name must
    /// never replace.
    #[cfg(feature = "lsp-responses")]
    fn complete_package_name<'a>(
        &'a self,
        request: deps_core::completion::CompletionRequest<'a, NuGetParseResult>,
        query: deps_core::search_gate::PublicQuery,
        range: tower_lsp_server::ls_types::Range,
    ) -> deps_core::ecosystem::BoxFuture<'a, deps_core::completion::Completions> {
        let on_import = request.parsed.typed().dependencies.iter().any(|dep| {
            dep.management == PackageManagement::Inherited
                && tower_lsp_server::ls_types::Range::from(dep.name_range) == range
        });
        Box::pin(async move {
            if on_import {
                return deps_core::completion::Completions::default();
            }
            deps_core::completion::complete_package_names_generic(
                self.registry.as_ref(),
                &query,
                deps_core::completion::PACKAGE_NAME_COMPLETION_LIMIT,
                range,
            )
            .await
            .into()
        })
    }

    #[cfg(feature = "lsp-responses")]
    fn version_operator_chars(&self) -> &'static [char] {
        VERSION_OPERATOR_CHARS
    }

    /// Adds a hover-only unlisted marker (D1, #451): alongside the ordinary hover render, a
    /// separate
    /// [`NuGetRegistry::unlisted_versions`] fetch decorates each unlisted entry
    /// in the "Recent versions" list with `*(unlisted)*`, matching how other ecosystems in
    /// this codebase mark a `*(yanked)*` version — see that method's doc comment for why
    /// this enrichment is deliberately kept out of `Version::removal_status` (and so out of
    /// completion/inlay hints/diagnostics, which all share the cached version list hover
    /// itself renders via the *ordinary*, non-enriched path above).
    ///
    /// The two fetches run concurrently (`deps_core::ecosystem::hover` joins them), not
    /// sequentially (S4, #451 follow-up): serializing them would double hover's worst-case
    /// latency, and the
    /// unlisted fetch alone goes through the shared interactive gate as an
    /// [`AuxiliaryLookup::Decoration`] —
    /// without its 5 s bound, a pathological feed's registration-hive walk (up to
    /// `MAX_EXTERNAL_PAGE_FETCHES` sequential page fetches, each with its own HTTP-client
    /// timeout) could run unbounded, and without its failure memo every hover on a dead feed
    /// would re-pay the bound. A degraded lookup simply renders no decoration.
    ///
    /// **Issue #523 fix**: the unlisted fetch is only issued when `dep.source()` is plain
    /// `DependencySource::Registry` — `self.registry` here is always the `Public`-tier root,
    /// so calling `unlisted_versions` unconditionally would send a private-feed
    /// dependency's real package name to `api.nuget.org`, defeating the entire feature
    /// (`NuGetRegistry::unlisted_versions`'s own tier gate only fires when the
    /// *callee* instance is `WorkspaceDeclared`, which the root never is). A private-feed
    /// dependency simply renders without the `*(unlisted)*` decoration — registration-hive
    /// enrichment is already skipped entirely for alternate feeds in phase 1 (see that
    /// method's own tier gate), so this loses nothing a private-feed hover would have shown
    /// anyway.
    #[cfg(feature = "lsp-responses")]
    fn decorate_hover<'a>(
        &'a self,
        parsed: ParsedView<'a, NuGetParseResult>,
        hovered: &'a NuGetDependency,
        versions: deps_core::VersionData<'a>,
    ) -> deps_core::ecosystem::BoxFuture<'a, HoverDecorator<'a>> {
        Box::pin(async move {
            let dep = hovered;
            // C1 fix (issue #523), widened by #562/FR-012: an `AlternateRegistry` dependency
            // now routes the unlisted-versions fetch through its own registered alternate
            // client (registration-hive enrichment is no longer skipped for alternate feeds) —
            // never against `self.registry` (the `Public`-tier root), which would send a
            // private-feed dependency's real package name to `api.nuget.org`. An unregistered
            // (unresolvable) alternate index, or any other source kind, skips the fetch
            // entirely rather than risk that leak.
            let unlisted_client: Option<Arc<NuGetRegistry>> = match dep.source() {
                source @ (DependencySource::Registry
                | DependencySource::AlternateRegistry { .. }) => {
                    match self.registry.route(&source) {
                        NuGetRoute::Public => Some(Arc::clone(&self.registry)),
                        NuGetRoute::Chain(client) => Some(client),
                        NuGetRoute::Unregistered => None,
                    }
                }
                _ => None,
            };
            let unlisted = match unlisted_client {
                Some(client) => {
                    await_interactive_fetch(
                        // The root, not the chain head: only it resolves the alternate source's key.
                        self.registry.as_ref(),
                        client.unlisted_versions(dep.name().as_str()),
                        InteractiveFetchRequest::for_dependency(
                            versions,
                            &parsed.typed().uri,
                            dep,
                            self.own_formatter(),
                            FetchContext::Hover,
                        ),
                        AuxiliaryLookup::Decoration,
                    )
                    .await
                }
                None => {
                    let no_op: HoverDecorator<'a> = Box::new(|_| {});
                    return no_op;
                }
            };
            let decorator: HoverDecorator<'a> = match unlisted {
                InteractiveFetch::Live(unlisted) if !unlisted.is_empty() => {
                    Box::new(move |hover| {
                        hover.rewrite_markdown(|md| annotate_unlisted_versions(md, &unlisted));
                    })
                }
                InteractiveFetch::Live(_) | InteractiveFetch::Degraded(_) => Box::new(|_| {}),
            };
            decorator
        })
    }
}

/// Element/attribute names carrying a NuGet dependency name across its three manifest
/// schemas: `PackageReference`/`PackageVersion`'s `Include="..."` (csproj/fsproj/vbproj,
/// `Directory.Packages.props`) and `packages.config`'s `<package id="..."/>`.
const PACKAGE_ELEMENTS: &[&str] = &[
    "PackageReference",
    "PackageVersion",
    "GlobalPackageReference",
    "PackageDownload",
    "package",
];
const PACKAGE_NAME_ATTRS: &[&str] = &["Include", "id"];

/// Checks if `line_number` of `content` is inside one of NuGet's three manifest
/// schemas' dependency-element wrapper — `<ItemGroup>` (csproj/fsproj/vbproj,
/// `Directory.Packages.props`) or `<packages>` (`packages.config`) — for
/// `deps-lsp`'s raw-text fallback completion (parse-failure path).
fn is_in_dependencies_section(content: &str, line_number: usize) -> bool {
    deps_core::fallback_completion::is_in_xml_tag_section(content, line_number, "ItemGroup")
        || deps_core::fallback_completion::is_in_xml_tag_section(content, line_number, "packages")
}

/// Extracts the fallback-completion prefix on `line` up to `character`, pulling the
/// value out of an open `Include="..."`/`id="..."` attribute on one of
/// [`PACKAGE_ELEMENTS`] (`<PackageReference Include="Newt` -> `Newt`) — NuGet's
/// dependencies are attribute-valued, unlike Maven's tag-content shape.
fn extract_prefix(line: &str, character: u32) -> &str {
    deps_core::fallback_completion::strip_open_xml_attribute_value(
        deps_core::fallback_completion::raw_prefix(line, character),
        PACKAGE_ELEMENTS,
        PACKAGE_NAME_ATTRS,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use deps_core::NormalizedName;
    use deps_core::{ParseResult as _, ParsedView};

    // #758: exact-value `Ecosystem` conformance, replacing the hand-written
    // test_ecosystem_id/test_ecosystem_display_name/test_lockfile_filenames/test_as_any
    // family. `manifest_extensions()` (csproj/fsproj/vbproj) has no macro parameter, so it
    // stays covered by `test_manifest_extensions` below. Does not replace
    // `test_lockfile_provider_some`, which asserts `lockfile_provider()` specifically, not
    // anything `ecosystem_conformance!` covers.
    deps_core::ecosystem_conformance! {
        mod nuget_ecosystem_conformance;
        build: NuGetEcosystem::new(Arc::new(deps_core::HttpCache::new()));
        ty: NuGetEcosystem;
        id: "nuget";
        display_name: "NuGet (.NET)";
        manifest_filenames: &[
            "Directory.Packages.props",
            "Directory.Build.props",
            "Directory.Build.targets",
            "packages.config",
        ];
        lockfile_filenames: &["packages.lock.json", "packages.*.lock.json"];
        no_non_registry_fixture: "NuGet's non-Registry classification (AlternateRegistry/CustomRegistry via NuGet.Config) only fires once a real NuGet.Config file resolves from disk (issue #523) — the shared macro's fixture has no filesystem backing to supply one. Covered instead by test_private_feed_clear_resolves_zero_requests_to_public_registry below, which builds a real NuGet.Config end-to-end and asserts the same zero-public-request property.";
    }

    // #1354 security audit: `crate::parser` degrades an unresolved `$(Property)` MSBuild
    // reference to `version_requirement: None` before either `plan_vulnerability_fix` or
    // `format_version_replacing_for` is ever reached — this fixture pins that degradation
    // (defense-in-depth today, but must keep holding).
    deps_core::unresolved_requirement_conformance! {
        mod nuget_unresolved_requirement_conformance;
        build: NuGetEcosystem::new(Arc::new(deps_core::HttpCache::new()));
        reachable: false;
        fixture: "unresolved.csproj" =>
            "<Project><ItemGroup><PackageReference Include=\"AutoMapper\" Version=\"$(AutoMapperVersion)\" /><PackageReference Include=\"known-good-control\" Version=\"1.0.0\" /></ItemGroup></Project>";
    }

    #[test]
    fn test_manifest_extensions() {
        let cache = Arc::new(deps_core::HttpCache::new());
        let eco = NuGetEcosystem::new(cache);
        assert_eq!(
            eco.manifest_extensions(),
            &[".csproj", ".fsproj", ".vbproj"]
        );
    }

    #[test]
    fn test_lockfile_provider_some() {
        let cache = Arc::new(deps_core::HttpCache::new());
        let eco = NuGetEcosystem::new(cache);
        assert!(eco.lockfile_provider().is_some());
    }

    /// Spec 076 FR-026/SC-018 (T005): `fallback_edit_excludes_newer` against NuGet's REAL
    /// formatter and a real `EcosystemReparse`, pinning the exact probe values architect/critic
    /// review verified empirically (spec 076 tasks.md T003's "Test location" note). NuGet's
    /// bare requirement is a floor, not an auto-following range, so its outcome is
    /// unconditional (not FR-025's Cargo-style in/out-of-range split).
    async fn fallback_edit_outcome(
        req: &str,
        fallback: &str,
        available: &[&str],
    ) -> deps_core::lsp_helpers::FallbackEditVerdict {
        let cache = Arc::new(deps_core::HttpCache::new());
        let ecosystem: Arc<dyn deps_core::Ecosystem> = Arc::new(NuGetEcosystem::new(cache));
        let content = format!(
            r#"<Project><ItemGroup><PackageReference Include="pkg" Version="{req}" /></ItemGroup></Project>"#
        );
        let uri = deps_core::test_util::test_uri("/test/App.csproj");
        deps_core::test_util::fallback_edit_outcome(
            &ecosystem,
            &NuGetFormatter,
            &uri,
            &content,
            "pkg",
            fallback,
            available,
        )
        .await
    }

    #[tokio::test]
    async fn test_fallback_edit_excludes_newer_pins_c0_below_floor() {
        // Bare floor "2.0.0" already reads a below-floor 1.9.0 fallback as current.
        assert_eq!(
            fallback_edit_outcome("2.0.0", "1.9.0", &["1.9.0"]).await,
            deps_core::lsp_helpers::FallbackEditVerdict::Rejected(
                deps_core::lsp_helpers::FallbackEditRejection::OriginalAlreadyUpToDate
            )
        );
    }

    #[tokio::test]
    async fn test_fallback_edit_excludes_newer_pins_m2_located_floor_loosening_writable() {
        // Spec 076 M2: a floor resolves ONLY to its own lowest member, never forward — spec
        // 075's `matches`-based guard rejected this (the floor admits 1.2.0); this guard
        // writes it, since `bounded_requirement_already_resolves_to` correctly says a floor never
        // resolves past its own value. The floor's own value ("1.0.0") must be listed for the
        // fix-cycle floor-comparison scan to find it — realistic for production `available`
        // (every published version, unfiltered), since the floor is the user's own
        // already-published declared pin.
        assert_eq!(
            fallback_edit_outcome("1.0.0", "1.1.0", &["1.2.0", "1.1.0", "1.0.0"]).await,
            deps_core::lsp_helpers::FallbackEditVerdict::Writable
        );
    }

    /// Spec 076 SC-017/FR-024 (round-4 critic M3): the re-parse occurrence lookup is
    /// `(normalized name, version_range.start)`, NOT `name_range` — NuGet's attribute order
    /// (`Version` before `Include`) would silently fail closed under a `name_range`-based
    /// lookup, since the edit shifts everything after it on the line, including a
    /// `name_range` that comes AFTER the edited `Version` attribute.
    #[tokio::test]
    async fn test_fallback_edit_excludes_newer_pins_sc017_version_before_include_lookup() {
        let cache = Arc::new(deps_core::HttpCache::new());
        let ecosystem: Arc<dyn deps_core::Ecosystem> = Arc::new(NuGetEcosystem::new(cache));
        let content = r#"<Project><ItemGroup><PackageReference Version="1.0.0" Include="pkg" /></ItemGroup></Project>"#;
        let uri = deps_core::test_util::test_uri("/test/App.csproj");
        let verdict = deps_core::test_util::fallback_edit_outcome(
            &ecosystem,
            &NuGetFormatter,
            &uri,
            content,
            "pkg",
            "1.1.0",
            &["1.2.0", "1.1.0"],
        )
        .await;
        assert_eq!(
            verdict,
            deps_core::lsp_helpers::FallbackEditVerdict::Writable
        );
    }

    #[tokio::test]
    async fn test_parse_manifest_csproj() {
        let cache = Arc::new(deps_core::HttpCache::new());
        let eco = NuGetEcosystem::new(cache);
        let uri = deps_core::test_util::test_uri("/test/App.csproj");
        let content = r#"<Project><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="13.0.3" /></ItemGroup></Project>"#;

        let result = eco.parse(content, &uri).await.unwrap();
        assert_eq!(result.dependencies().len(), 1);
    }

    #[tokio::test]
    async fn test_parse_manifest_fsproj_routes_as_project_file() {
        let cache = Arc::new(deps_core::HttpCache::new());
        let eco = NuGetEcosystem::new(cache);
        let uri = deps_core::test_util::test_uri("/test/App.fsproj");
        let content = r#"<Project><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="13.0.3" /></ItemGroup></Project>"#;

        let result = eco.parse(content, &uri).await.unwrap();
        assert_eq!(result.dependencies().len(), 1);
    }

    #[tokio::test]
    async fn test_parse_manifest_directory_packages_props() {
        let cache = Arc::new(deps_core::HttpCache::new());
        let eco = NuGetEcosystem::new(cache);
        let uri = deps_core::test_util::test_uri("/test/Directory.Packages.props");
        let content = r#"<Project><ItemGroup><PackageVersion Include="Serilog" Version="3.1.1" /></ItemGroup></Project>"#;

        let result = eco.parse(content, &uri).await.unwrap();
        assert_eq!(result.dependencies().len(), 1);
    }

    #[tokio::test]
    async fn test_parse_manifest_packages_config() {
        let cache = Arc::new(deps_core::HttpCache::new());
        let eco = NuGetEcosystem::new(cache);
        let uri = deps_core::test_util::test_uri("/test/packages.config");
        let content = r#"<packages><package id="Newtonsoft.Json" version="13.0.3" targetFramework="net48" /></packages>"#;

        let result = eco.parse(content, &uri).await.unwrap();
        assert_eq!(result.dependencies().len(), 1);
    }

    #[tokio::test]
    async fn test_parse_manifest_invalid_xml_errors() {
        let cache = Arc::new(deps_core::HttpCache::new());
        let eco = NuGetEcosystem::new(cache);
        let uri = deps_core::test_util::test_uri("/test/App.csproj");
        let content = r#"<Project attr="unclosed></Project>"#;

        let result = eco.parse(content, &uri).await;
        assert!(result.is_err());
    }

    /// Diagnostics counterpart of the inlay-hint regressions above: `generate_diagnostics`
    /// (default impl, delegates to `lsp_helpers::generate_diagnostics_from_cache`) shares
    /// the same `EcosystemFormatter::is_bounded_requirement_up_to_date` call site, so it was
    /// affected by the same bug and must be verified separately (no inlay-hint test
    /// exercises this path).
    async fn diagnostic_messages(
        eco: &NuGetEcosystem,
        content: &str,
        uri: &Url,
        latest: &str,
    ) -> Vec<String> {
        use deps_core::PackageVersions;
        use deps_core::lsp_helpers::VersionData;

        let parse_result = eco.parse(content, uri).await.unwrap();
        let mut cached = std::collections::HashMap::new();
        let mut versions = PackageVersions::latest_only(latest);
        versions.available = [latest, "13.0.3", "12.0.1"]
            .into_iter()
            .map(deps_core::ConcreteVersion::new)
            .collect();
        cached.insert(NormalizedName::for_test("newtonsoft.json"), versions);
        let resolved = std::collections::HashMap::new();

        deps_core::ecosystem::diagnostics(
            eco,
            ParsedView::new(&parse_result),
            VersionData::new(&cached, &resolved),
            uri,
            deps_core::FreshnessSettings::default(),
            deps_core::DiagnosticSeverities::default(),
        )
        .await
        .into_iter()
        .map(|d| d.message().to_string())
        .collect()
    }

    #[tokio::test]
    async fn test_diagnostics_flag_outdated_csproj_package_reference() {
        let cache = Arc::new(deps_core::HttpCache::new());
        let eco = NuGetEcosystem::new(cache);
        let uri = deps_core::test_util::test_uri("/test/App.csproj");
        let content = r#"<Project><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="13.0.3" /></ItemGroup></Project>"#;

        let messages = diagnostic_messages(&eco, content, &uri, "13.0.4").await;
        assert_eq!(messages, vec!["Newer version available: 13.0.4"]);
    }

    /// #2525: an `Include` list is reported outdated although its shared version cannot be
    /// rewritten per package.
    #[tokio::test]
    async fn test_diagnostics_flag_outdated_include_list() {
        let eco = NuGetEcosystem::new(Arc::new(deps_core::HttpCache::new()));
        let uri = deps_core::test_util::test_uri("/test/App.csproj");
        let content = r#"<Project><ItemGroup><PackageReference Include="Newtonsoft.Json;Serilog" Version="13.0.3" /></ItemGroup></Project>"#;

        let messages = diagnostic_messages(&eco, content, &uri, "13.0.4").await;
        // Only the first name has cached versions here.
        assert_eq!(
            messages[0], "Newer version available: 13.0.4",
            "{messages:?}"
        );
    }

    /// #2519, #2521: a lock-only package of an unfollowable import is scanned, and an
    /// imported file is watched.
    #[tokio::test]
    async fn test_parse_adds_locked_packages_and_watches_imports() {
        let eco = NuGetEcosystem::new(Arc::new(deps_core::HttpCache::new()));
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("packages.lock.json"),
            r#"{"dependencies":{"net8.0":{"Newtonsoft.Json":{"type":"Direct","resolved":"12.0.1"}}}}"#,
        )
        .unwrap();
        let uri = Url::from_file_path(dir.path().join("App.csproj")).unwrap();
        let content = r#"<Project><Import Project="$(Dynamic)x.props" /><Import Project="common.props" Condition="false" /></Project>"#;

        let parsed = eco.parse(content, &uri).await.unwrap();

        assert_eq!(parsed.dependencies.len(), 1);
        assert_eq!(
            parsed.dependencies[0].version_requirement,
            Some("[12.0.1]".into())
        );
        let common = dir.path().join("common.props");
        assert!(eco.watched_config_changed(&common));
        assert!(!eco.watched_config_changed(&dir.path().join("other.props")));
        assert!(eco.watched_configs().iter().any(|c| c.matches(&common)));
    }

    /// #2546, #2539: a second lock-file version of a declared package adds no second outdated
    /// finding, and an open-ended interval is not told it excludes the newer version.
    #[tokio::test]
    async fn test_diagnostics_inherited_lock_entry_adds_no_outdated_finding() {
        let eco = NuGetEcosystem::new(Arc::new(deps_core::HttpCache::new()));
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("packages.lock.json"),
            r#"{"version":1,"dependencies":{
                "net6.0":{"Newtonsoft.Json":{"type":"Direct","requested":"[12.0.1, )","resolved":"12.0.1"}},
                "net8.0":{"Newtonsoft.Json":{"type":"Direct","requested":"[12.0.1, )","resolved":"13.0.3"}}}}"#,
        )
        .unwrap();
        let uri = Url::from_file_path(dir.path().join("app.csproj")).unwrap();
        let content = r#"<Project><PropertyGroup><TargetFrameworks>net6.0;net8.0</TargetFrameworks></PropertyGroup><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="[12.0.1,)" /></ItemGroup></Project>"#;

        let messages = diagnostic_messages(&eco, content, &uri, "13.0.4").await;
        assert_eq!(messages.len(), 1, "{messages:?}");
        assert!(!messages[0].contains("outside"), "{messages:?}");
    }

    /// #2546: a package only the lock file names is no sibling of a declaration, so it keeps
    /// its own newer-version finding.
    #[tokio::test]
    async fn test_diagnostics_lock_only_package_keeps_outdated_finding() {
        let eco = NuGetEcosystem::new(Arc::new(deps_core::HttpCache::new()));
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("packages.lock.json"),
            r#"{"version":1,"dependencies":{
                "net8.0":{"Newtonsoft.Json":{"type":"Direct","resolved":"12.0.1"}}}}"#,
        )
        .unwrap();
        let uri = Url::from_file_path(dir.path().join("app.csproj")).unwrap();

        let messages = diagnostic_messages(&eco, "<Project></Project>", &uri, "13.0.4").await;
        assert!(
            messages.iter().any(|m| m.starts_with("Newer version")),
            "{messages:?}"
        );
    }

    /// #2546: a lock-only package whose only `Direct` entry is older than a `Transitive`
    /// resolution has no other entry carrying the finding, so it keeps its own.
    #[tokio::test]
    async fn test_diagnostics_lock_only_direct_older_than_transitive_keeps_outdated_finding() {
        let eco = NuGetEcosystem::new(Arc::new(deps_core::HttpCache::new()));
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("packages.lock.json"),
            r#"{"version":1,"dependencies":{
                "net6.0":{"Newtonsoft.Json":{"type":"Direct","resolved":"12.0.1"}},
                "net8.0":{"Newtonsoft.Json":{"type":"Transitive","resolved":"13.0.3"}}}}"#,
        )
        .unwrap();
        let uri = Url::from_file_path(dir.path().join("app.csproj")).unwrap();

        let messages = diagnostic_messages(&eco, "<Project></Project>", &uri, "13.0.4").await;
        assert!(
            messages.iter().any(|m| m.starts_with("Newer version")),
            "{messages:?}"
        );
    }

    #[tokio::test]
    async fn test_diagnostics_silent_when_up_to_date() {
        let cache = Arc::new(deps_core::HttpCache::new());
        let eco = NuGetEcosystem::new(cache);
        let uri = deps_core::test_util::test_uri("/test/App.csproj");
        let content = r#"<Project><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="13.0.3" /></ItemGroup></Project>"#;

        assert!(
            diagnostic_messages(&eco, content, &uri, "13.0.3")
                .await
                .is_empty()
        );
    }

    /// #724: the default `fallback_bare_insert_text` (bare `metadata.name()`) is the
    /// text actually inserted through the fallback path — not `completion_insert_text`'s
    /// full tag, which would duplicate the markup already open around the cursor.
    #[test]
    fn test_fallback_bare_insert_text_is_bare_name() {
        let cache = Arc::new(deps_core::HttpCache::new());
        let eco = NuGetEcosystem::new(cache);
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
        let meta = MockMetadata {
            name: deps_core::PackageName::new("Newtonsoft.Json"),
            latest_version: "13.0.3".into(),
        };
        assert_eq!(
            eco.fallback_bare_insert_text(&meta),
            Some("Newtonsoft.Json".to_string())
        );
    }

    #[test]
    fn test_is_in_dependencies_section_csproj_item_group() {
        let content = "<Project>\n  <ItemGroup>\n    <PackageReference Include=\"Foo\" />\n  </ItemGroup>\n</Project>\n";
        assert!(is_in_dependencies_section(content, 2));
        assert!(!is_in_dependencies_section(content, 0));
    }

    #[test]
    fn test_is_in_dependencies_section_packages_config() {
        let content = "<packages>\n  <package id=\"Foo\" version=\"1.0.0\" />\n</packages>\n";
        assert!(is_in_dependencies_section(content, 1));
        // The closing `</packages>` line itself is outside the section.
        assert!(!is_in_dependencies_section(content, 2));
    }

    /// `Directory.Packages.props` reuses the same `<ItemGroup>` wrapper as
    /// `PackageReference`, just with `PackageVersion` elements inside it.
    #[test]
    fn test_is_in_dependencies_section_directory_packages_props() {
        let content = "<Project>\n  <ItemGroup>\n    <PackageVersion Include=\"Foo\" Version=\"1.0.0\" />\n  </ItemGroup>\n</Project>\n";
        assert!(is_in_dependencies_section(content, 2));
    }

    /// A `<PropertyGroup>` (e.g. `<TargetFramework>`) is a real, common csproj section
    /// that is not `<ItemGroup>`/`<packages>` — must not be mistaken for one.
    #[test]
    fn test_is_in_dependencies_section_outside_item_group() {
        let content = "<Project>\n  <PropertyGroup>\n    <TargetFramework>net8.0</TargetFramework>\n  </PropertyGroup>\n</Project>\n";
        assert!(!is_in_dependencies_section(content, 2));
    }

    /// Cursor right after "gua" in `<PackageReference Include="Newt`.
    #[test]
    fn test_extract_prefix_include_attribute() {
        let line = "    <PackageReference Include=\"Newt";
        assert_eq!(extract_prefix(line, line.chars().count() as u32), "Newt");
    }

    /// `packages.config`'s `<package id="..."/>` uses a different attribute name than
    /// `PackageReference`'s `Include=`, but must be recognized the same way.
    #[test]
    fn test_extract_prefix_id_attribute() {
        let line = "  <package id=\"Newt";
        assert_eq!(extract_prefix(line, line.chars().count() as u32), "Newt");
    }

    /// Spacing around `=` (`Include = "..."`, as MSBuild allows) must not defeat the
    /// attribute-name match.
    #[test]
    fn test_extract_prefix_spaced_equals() {
        let line = "<PackageReference Include = \"Newt";
        assert_eq!(extract_prefix(line, line.chars().count() as u32), "Newt");
    }

    #[test]
    fn test_extract_prefix_single_quote() {
        let line = "<PackageReference Include='Newt";
        assert_eq!(extract_prefix(line, line.chars().count() as u32), "Newt");
    }

    /// Cursor inside a *different* attribute's value (`Version="1.0`, after `Include`
    /// was already closed) must not be mistaken for the package-name attribute.
    #[test]
    fn test_extract_prefix_non_target_attribute_is_empty() {
        let line = "<PackageReference Include=\"Foo\" Version=\"1.0";
        assert_eq!(extract_prefix(line, line.chars().count() as u32), "");
    }

    /// `Include="..."` also appears on everyday MSBuild items that are not NuGet
    /// package references at all (`<Compile Include="..`, source-file globs, etc.) —
    /// the element name, not just the attribute name, must gate extraction.
    #[test]
    fn test_extract_prefix_non_package_element_include_is_unchanged() {
        let line = "<Compile Include=\"Mode";
        assert_eq!(extract_prefix(line, line.chars().count() as u32), "");
    }

    #[test]
    fn test_extract_prefix_using_element_include_is_unchanged() {
        let line = "<Using Include=\"Serilog";
        assert_eq!(extract_prefix(line, line.chars().count() as u32), "");
    }

    /// Typing the element name itself, before any attribute quote has opened, must
    /// not be treated as a search prefix.
    #[test]
    fn test_extract_prefix_element_name_only_is_empty() {
        let line = "<PackageReference ";
        assert_eq!(extract_prefix(line, line.chars().count() as u32), "");
    }

    #[test]
    fn test_extract_prefix_comment_text_is_empty() {
        let line = "<!-- TODO fix";
        assert_eq!(extract_prefix(line, line.chars().count() as u32), "");
    }

    #[test]
    fn test_extract_prefix_bare_word_is_empty() {
        let line = "  Model";
        assert_eq!(extract_prefix(line, line.chars().count() as u32), "");
    }

    /// A stray quote of the *other* type inside an unclosed value must not leak into
    /// the extracted text.
    #[test]
    fn test_extract_prefix_mismatched_quote_does_not_leak() {
        let line = "<PackageReference Include=\"Foo'";
        assert_eq!(extract_prefix(line, line.chars().count() as u32), "Foo");
    }

    #[test]
    fn test_completion_insert_text() {
        let cache = Arc::new(deps_core::HttpCache::new());
        let eco = NuGetEcosystem::new(cache);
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
        let meta = MockMetadata {
            name: deps_core::PackageName::new("Newtonsoft.Json"),
            latest_version: "13.0.3".into(),
        };
        assert_eq!(
            eco.completion_insert_text(&meta),
            Some("<PackageReference Include=\"Newtonsoft.Json\" Version=\"13.0.3\" />".to_string())
        );
    }

    #[cfg(feature = "lsp-responses")]
    mod lsp_tests {
        use super::*;
        use deps_core::NormalizedName;
        use std::assert_matches;
        use tower_lsp_server::ls_types::Range;

        use crate::types::NuGetDependency;

        deps_core::complete_versions_test_shim!(NuGetEcosystem);

        // #758: the shared completion-prefix-length guard, replacing
        // test_complete_package_names_min_prefix (which only checked the empty-prefix case).
        deps_core::completion_guard_conformance! {
            mod nuget_completion_guard_conformance;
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
        // own doc comment (`version::parse_range`'s range-delimiter set), so an edit to one
        // without the other fails loudly instead of silently degrading completion.
        deps_core::operator_chars_conformance! {
            mod nuget_operator_chars_conformance;
            ecosystem: "nuget";
            operator_chars: VERSION_OPERATOR_CHARS;
            required: &['[', '('];
        }

        #[tokio::test]
        async fn test_package_name_completion_context_has_real_range() {
            // Regression test for #232: the textEdit range for a package-name completion
            // must be the real name token span, not the (0,0)-(0,0) placeholder.
            let cache = Arc::new(deps_core::HttpCache::new());
            let eco = NuGetEcosystem::new(cache);
            let content = "<Project>\n  <ItemGroup>\n    <PackageReference Include=\"Foo\" Version=\"1.0.0\" />\n  </ItemGroup>\n</Project>";
            let uri = deps_core::test_util::test_uri("/test/App.csproj");

            let parse_result = eco.parse(content, &uri).await.unwrap();
            let position = Position::new(2, 33); // cursor after "Fo" in "Foo"

            let context =
                deps_core::completion::detect_completion_context(&parse_result, position, content);

            match context {
                deps_core::completion::CompletionContext::PackageName { prefix, range } => {
                    assert_eq!(prefix, "Fo");
                    assert_ne!(range, Range::default());
                    assert_eq!(
                        range,
                        Range::new(Position::new(2, 31), Position::new(2, 34))
                    );
                }
                other => panic!("Expected PackageName context, got {other:?}"),
            }
        }

        // --- complete_versions: position-based dependency lookup + can_resolve_source gate (issue #593) ---

        /// A dependency on `line`, with a `version_range` there so position-based lookup (issue
        /// #593) can find it — mirrors `deps_go::ecosystem::tests::dep_with_source`.
        fn dep_with_source(name: &str, source: DependencySource, line: u32) -> NuGetDependency {
            NuGetDependency {
                name: name.into(),
                name_range: deps_core::Range::new(
                    deps_core::Position::new(line, 0),
                    deps_core::Position::new(line, 0),
                ),
                version_requirement: Some("1.0.0".into()),
                version_range: Some(deps_core::Range::new(
                    deps_core::Position::new(line, 0),
                    deps_core::Position::new(line, 10),
                )),
                source,
                feed_route: None,
                rewrite_restriction: None,
                version_site: crate::types::VersionSite::Literal,
                management: PackageManagement::Direct,
                indirect_version: None,
            }
        }

        #[tokio::test]
        async fn test_complete_versions_position_based_lookup_finds_correct_dependency() {
            let mut server = mockito::Server::new_async().await;
            let base = server.url();
            let _index_mock = server
                .mock("GET", "/index.json")
                .with_status(200)
                .with_body(nuget_service_index_body(&base))
                .create_async()
                .await;
            let _flat_mock = server
                .mock("GET", "/flatcontainer/targetpkg/index.json")
                .with_status(200)
                .with_body(r#"{"versions": ["1.0.0", "1.2.0"]}"#)
                .create_async()
                .await;

            let registry = NuGetRegistry::with_service_index_url(
                Arc::new(deps_core::HttpCache::new()),
                format!("{base}/index.json"),
            );
            let eco = NuGetEcosystem::with_registry(registry);

            // "otherpkg" has no mock registered — if position-based lookup picked it instead of
            // the dependency actually under the cursor, this would fail closed to empty instead
            // of returning `targetpkg`'s versions.
            let other = dep_with_source("otherpkg", DependencySource::Registry, 0);
            let target = dep_with_source("targetpkg", DependencySource::Registry, 1);
            let target_position = target.version_range.unwrap().start;
            let parse_result = NuGetParseResult {
                dependencies: vec![other, target],
                uri: deps_core::test_util::test_uri("/test/App.csproj"),
                resolved_chains: Vec::new(),
                blocked_registries: Vec::new(),
                rejected_registries: Vec::new(),
                dependency_truncation: None,
                invalid_declarations: Vec::new(),
                manage_package_versions_centrally: None,
                root_range: deps_core::position::Range::default(),
                imports: Vec::new(),
            };

            let results = eco
                .complete_versions(
                    &parse_result,
                    target_position.into(),
                    "1",
                    deps_core::FreshnessSettings::default(),
                )
                .await;
            assert!(
                !results.is_empty(),
                "position-based lookup must resolve the dependency at the cursor position"
            );
        }

        /// #1223 M2: proves `NuGetEcosystem`'s `version_operator_chars()` override (`['[', '(']`)
        /// is actually wired into the shared `Ecosystem::complete_version` default, not just
        /// declared — a bracket-interval-shaped prefix (`"[1."`, as typed mid-`[1.0,2.0)`) must
        /// prefix-match real version data with the leading `[` stripped, not fall through to an
        /// unfiltered top-N list. `2.0.0`'s presence in the mocked feed alongside `1.0.0`/`1.2.0`
        /// is what makes the assertion below reflect filtering rather than an unfiltered list —
        /// mirrors `deps_composer::ecosystem::tests::
        /// test_generate_completions_strips_not_equal_operator_against_real_registry`'s same
        /// non-vacuous-filtering shape for Composer's `!=` operator.
        #[tokio::test]
        async fn test_complete_versions_strips_bracket_operator_against_real_registry() {
            let mut server = mockito::Server::new_async().await;
            let base = server.url();
            let _index_mock = server
                .mock("GET", "/index.json")
                .with_status(200)
                .with_body(nuget_service_index_body(&base))
                .create_async()
                .await;
            let _flat_mock = server
                .mock("GET", "/flatcontainer/targetpkg/index.json")
                .with_status(200)
                .with_body(r#"{"versions": ["1.0.0", "1.2.0", "2.0.0"]}"#)
                .create_async()
                .await;

            let registry = NuGetRegistry::with_service_index_url(
                Arc::new(deps_core::HttpCache::new()),
                format!("{base}/index.json"),
            );
            let eco = NuGetEcosystem::with_registry(registry);

            let dep = dep_with_source("targetpkg", DependencySource::Registry, 0);
            let position = dep.version_range.unwrap().start;
            let parse_result = NuGetParseResult {
                dependencies: vec![dep],
                uri: deps_core::test_util::test_uri("/test/App.csproj"),
                resolved_chains: Vec::new(),
                blocked_registries: Vec::new(),
                rejected_registries: Vec::new(),
                dependency_truncation: None,
                invalid_declarations: Vec::new(),
                manage_package_versions_centrally: None,
                root_range: deps_core::position::Range::default(),
                imports: Vec::new(),
            };

            let results = eco
                .complete_versions(
                    &parse_result,
                    position.into(),
                    "[1.",
                    deps_core::FreshnessSettings::default(),
                )
                .await;
            assert!(!results.is_empty());
            assert!(results.iter().all(|r| r.label.starts_with("1.")));
        }

        #[tokio::test]
        async fn test_complete_versions_no_dependency_at_position_offers_nothing() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let eco = NuGetEcosystem::new(cache);

            let dep = dep_with_source("somepkg", DependencySource::Registry, 0);
            let parse_result = NuGetParseResult {
                dependencies: vec![dep],
                uri: deps_core::test_util::test_uri("/test/App.csproj"),
                resolved_chains: Vec::new(),
                blocked_registries: Vec::new(),
                rejected_registries: Vec::new(),
                dependency_truncation: None,
                invalid_declarations: Vec::new(),
                manage_package_versions_centrally: None,
                root_range: deps_core::position::Range::default(),
                imports: Vec::new(),
            };

            let results = eco
                .complete_versions(
                    &parse_result,
                    Position::new(99, 0),
                    "1",
                    deps_core::FreshnessSettings::default(),
                )
                .await;
            assert!(results.is_empty());
        }

        /// `can_resolve_source`'s gate (matching hover/diagnostics/code-actions' identical check,
        /// #248 leak class) must keep an unresolvable `CustomRegistry` source from ever reaching
        /// api.nuget.org. The `.expect(0)` mock fails the test if that endpoint is hit at all.
        #[tokio::test]
        async fn test_complete_versions_gate_blocks_unresolvable_source() {
            let mut server = mockito::Server::new_async().await;
            let base = server.url();
            let _index_mock = server
                .mock("GET", "/index.json")
                .expect(0)
                .create_async()
                .await;

            let registry = NuGetRegistry::with_service_index_url(
                Arc::new(deps_core::HttpCache::new()),
                format!("{base}/index.json"),
            );
            let eco = NuGetEcosystem::with_registry(registry);

            let dep = dep_with_source(
                "privatepkg",
                DependencySource::CustomRegistry {
                    url: "https://feed.mycorp.example/v3/index.json".to_string(),
                },
                0,
            );
            let position = dep.version_range.unwrap().start;
            let parse_result = NuGetParseResult {
                dependencies: vec![dep],
                uri: deps_core::test_util::test_uri("/test/App.csproj"),
                resolved_chains: Vec::new(),
                blocked_registries: Vec::new(),
                rejected_registries: Vec::new(),
                dependency_truncation: None,
                invalid_declarations: Vec::new(),
                manage_package_versions_centrally: None,
                root_range: deps_core::position::Range::default(),
                imports: Vec::new(),
            };

            let results = eco
                .complete_versions(
                    &parse_result,
                    position.into(),
                    "1",
                    deps_core::FreshnessSettings::default(),
                )
                .await;
            assert!(
                results.is_empty(),
                "an unresolvable CustomRegistry source must offer no completions"
            );
            _index_mock.assert_async().await;
        }

        /// An `AlternateRegistry` source whose index has no registered client offers no
        /// completions rather than falling back to the public registry.
        #[tokio::test]
        async fn test_complete_versions_unregistered_alternate_offers_nothing() {
            let mut server = mockito::Server::new_async().await;
            let base = server.url();
            let _index_mock = server
                .mock("GET", "/index.json")
                .expect(0)
                .create_async()
                .await;

            let registry = NuGetRegistry::with_service_index_url(
                Arc::new(deps_core::HttpCache::new()),
                format!("{base}/index.json"),
            );
            let eco = NuGetEcosystem::with_registry(registry);

            let dep = dep_with_source(
                "internal.auth",
                DependencySource::AlternateRegistry {
                    index: "nuget-chain:never-registered".to_string(),
                    mirrors_public_registry: false,
                },
                0,
            );
            let position = dep.version_range.unwrap().start;
            let parse_result = NuGetParseResult {
                dependencies: vec![dep],
                uri: deps_core::test_util::test_uri("/test/App.csproj"),
                resolved_chains: Vec::new(),
                blocked_registries: Vec::new(),
                rejected_registries: Vec::new(),
                dependency_truncation: None,
                invalid_declarations: Vec::new(),
                manage_package_versions_centrally: None,
                root_range: deps_core::position::Range::default(),
                imports: Vec::new(),
            };

            let results = eco
                .complete_versions(
                    &parse_result,
                    position.into(),
                    "1.",
                    deps_core::FreshnessSettings::default(),
                )
                .await;
            assert!(
                results.is_empty(),
                "unregistered alternate index must offer no completions"
            );
            _index_mock.assert_async().await;
        }

        /// A registered `AlternateRegistry` chain routes `complete_versions` through its own
        /// client, never the public root registry.
        #[tokio::test]
        async fn test_complete_versions_routes_to_registered_alternate_client() {
            let mut alt_server = mockito::Server::new_async().await;
            let alt_base = alt_server.url();
            let _alt_index_mock = alt_server
                .mock("GET", "/index.json")
                .with_status(200)
                .with_body(nuget_service_index_body(&alt_base))
                .create_async()
                .await;
            let _alt_flat_mock = alt_server
                .mock("GET", "/flatcontainer/internal.auth/index.json")
                .with_status(200)
                .with_body(r#"{"versions": ["1.2.3", "1.3.0"]}"#)
                .create_async()
                .await;

            let mut public_server = mockito::Server::new_async().await;
            let public_base = public_server.url();
            let _public_index_mock = public_server
                .mock("GET", "/index.json")
                .expect(0)
                .create_async()
                .await;

            let policy = Arc::new(deps_core::net_policy::RegistryAccessPolicy::new(
                deps_core::net_policy::WorkspaceRegistryAccess::All,
            ));
            let root = Arc::new(NuGetRegistry::with_service_index_url(
                Arc::new(deps_core::HttpCache::new()),
                format!("{public_base}/index.json"),
            ));

            let feed_url = deps_core::net_policy::OperatorRegistries::default()
                .classify::<crate::config::NuGetFeedKind>(
                    &format!("{alt_base}/index.json"),
                    &format!("{alt_base}/index.json"),
                    &policy,
                )
                .unwrap();
            let chain = crate::config::NuGetSourceChain {
                key: "nuget-chain:test-alt".to_string(),
                hops: vec![crate::config::ResolvedHop {
                    url: feed_url,
                    slot: None,
                    auth: None,
                }],
                implicit_public_fallback: false,
            };
            NuGetRegistry::register_alternate(&root, &chain, &policy);

            let context = crate::config::NuGetParseContext {
                policy: Arc::clone(&policy),
                config_cache: Arc::new(crate::config::NuGetConfigCache::new()),
                user_profile_config: None,
                user_profile_sources: Arc::default(),
            };
            let eco = NuGetEcosystem::with_context(root, context);

            let dep = dep_with_source(
                "internal.auth",
                DependencySource::AlternateRegistry {
                    index: "nuget-chain:test-alt".to_string(),
                    mirrors_public_registry: false,
                },
                0,
            );
            let position = dep.version_range.unwrap().start;
            let parse_result = NuGetParseResult {
                dependencies: vec![dep],
                uri: deps_core::test_util::test_uri("/test/App.csproj"),
                resolved_chains: Vec::new(),
                blocked_registries: Vec::new(),
                rejected_registries: Vec::new(),
                dependency_truncation: None,
                invalid_declarations: Vec::new(),
                manage_package_versions_centrally: None,
                root_range: deps_core::position::Range::default(),
                imports: Vec::new(),
            };

            let results = eco
                .complete_versions(
                    &parse_result,
                    position.into(),
                    "1.",
                    deps_core::FreshnessSettings::default(),
                )
                .await;
            assert!(
                !results.is_empty(),
                "a registered alternate index must route completions through its own client"
            );
            _public_index_mock.assert_async().await;
        }

        /// Two dependencies sharing one `PackageName` but resolving to different sources must
        /// route independently by cursor position, not collapse into an ambiguous "offer nothing
        /// for either" result.
        #[tokio::test]
        async fn test_complete_versions_same_name_different_sources_routes_by_position() {
            let mut server = mockito::Server::new_async().await;
            let base = server.url();
            let _index_mock = server
                .mock("GET", "/index.json")
                .expect(0)
                .create_async()
                .await;

            let registry = NuGetRegistry::with_service_index_url(
                Arc::new(deps_core::HttpCache::new()),
                format!("{base}/index.json"),
            );
            let eco = NuGetEcosystem::with_registry(registry);

            let registry_dep = dep_with_source("shared.pkg", DependencySource::Registry, 0);
            let alternate_dep = dep_with_source(
                "shared.pkg",
                DependencySource::AlternateRegistry {
                    index: "nuget-chain:never-registered".to_string(),
                    mirrors_public_registry: false,
                },
                1,
            );
            let alternate_position = alternate_dep.version_range.unwrap().start;
            let parse_result = NuGetParseResult {
                dependencies: vec![registry_dep, alternate_dep],
                uri: deps_core::test_util::test_uri("/test/App.csproj"),
                resolved_chains: Vec::new(),
                blocked_registries: Vec::new(),
                rejected_registries: Vec::new(),
                dependency_truncation: None,
                invalid_declarations: Vec::new(),
                manage_package_versions_centrally: None,
                root_range: deps_core::position::Range::default(),
                imports: Vec::new(),
            };

            // The alternate occurrence resolves deterministically without network: its index was
            // never registered, so the fetch fails closed with `PackageNotFound` before any HTTP
            // call — proving its own source, not the co-occurring `Registry`-sourced entry, drove
            // the routing. The `.expect(0)` mock proves no fallback to the public registry either.
            let results = eco
                .complete_versions(
                    &parse_result,
                    alternate_position.into(),
                    "1",
                    deps_core::FreshnessSettings::default(),
                )
                .await;
            assert!(
                results.is_empty(),
                "unregistered alternate index must offer no completions, not fall back to the \
             co-occurring Registry-sourced entry"
            );
            _index_mock.assert_async().await;
        }

        /// End-to-end regression for issue #163: a `.csproj`/`Directory.Packages.props`
        /// bare-floor `Version` pinned behind the latest registry release must render `❌
        /// {latest}`, not `✅` — see `NuGetFormatter::is_bounded_requirement_up_to_date`.
        async fn inlay_hint_labels(
            eco: &NuGetEcosystem,
            content: &str,
            uri: &Url,
            latest: &str,
        ) -> Vec<String> {
            use deps_core::lsp_helpers::VersionData;
            use deps_core::{EcosystemConfig, LoadingState, PackageVersions};
            use tower_lsp_server::ls_types::InlayHintLabel;

            let parse_result = eco.parse(content, uri).await.unwrap();
            let mut cached = std::collections::HashMap::new();
            cached.insert(
                NormalizedName::for_test("newtonsoft.json"),
                PackageVersions::latest_only(latest),
            );
            let resolved = std::collections::HashMap::new();

            let hints = eco
                .inlay_hints(
                    ParsedView::new(&parse_result),
                    VersionData::new(&cached, &resolved),
                    deps_core::FreshnessSettings::Disabled,
                    LoadingState::Idle,
                    &EcosystemConfig::default(),
                )
                .await;

            hints
                .into_iter()
                .map(|h| match h.label {
                    InlayHintLabel::String(s) => s,
                    InlayHintLabel::LabelParts(_) => unreachable!("NuGet never emits label parts"),
                })
                .collect()
        }

        #[tokio::test]
        async fn test_inlay_hint_flags_outdated_csproj_package_reference() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let eco = NuGetEcosystem::new(cache);
            let uri = deps_core::test_util::test_uri("/test/App.csproj");
            let content = r#"<Project><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="13.0.3" /></ItemGroup></Project>"#;

            let labels = inlay_hint_labels(&eco, content, &uri, "13.0.4").await;
            assert_eq!(labels, vec!["❌ 13.0.4"]);
        }

        /// #2546: an inherited lock-file entry adds no outdated hint next to the declaration's.
        #[tokio::test]
        async fn test_inlay_hint_inherited_lock_entry_adds_no_outdated_hint() {
            let eco = NuGetEcosystem::new(Arc::new(deps_core::HttpCache::new()));
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(
                dir.path().join("packages.lock.json"),
                r#"{"version":1,"dependencies":{
                    "net6.0":{"Newtonsoft.Json":{"type":"Direct","requested":"[12.0.1, )","resolved":"12.0.1"}},
                    "net8.0":{"Newtonsoft.Json":{"type":"Direct","requested":"[12.0.1, )","resolved":"13.0.3"}}}}"#,
            )
            .unwrap();
            let uri = Url::from_file_path(dir.path().join("app.csproj")).unwrap();
            let content = r#"<Project><PropertyGroup><TargetFrameworks>net6.0;net8.0</TargetFrameworks></PropertyGroup><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="[12.0.1,)" /></ItemGroup></Project>"#;

            let labels = inlay_hint_labels(&eco, content, &uri, "13.0.4").await;
            assert_eq!(labels.len(), 1, "{labels:?}");
        }

        /// #2546: a package only the lock file names keeps its outdated hint.
        #[tokio::test]
        async fn test_inlay_hint_lock_only_package_keeps_outdated_hint() {
            let eco = NuGetEcosystem::new(Arc::new(deps_core::HttpCache::new()));
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(
                dir.path().join("packages.lock.json"),
                r#"{"version":1,"dependencies":{
                    "net8.0":{"Newtonsoft.Json":{"type":"Direct","resolved":"12.0.1"}}}}"#,
            )
            .unwrap();
            let uri = Url::from_file_path(dir.path().join("app.csproj")).unwrap();

            let labels = inlay_hint_labels(&eco, "<Project></Project>", &uri, "13.0.4").await;
            assert_eq!(labels, vec!["❌ 13.0.4"]);
        }

        #[tokio::test]
        async fn test_inlay_hint_marks_up_to_date_csproj_package_reference() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let eco = NuGetEcosystem::new(cache);
            let uri = deps_core::test_util::test_uri("/test/App.csproj");
            let content = r#"<Project><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="13.0.3" /></ItemGroup></Project>"#;

            let labels = inlay_hint_labels(&eco, content, &uri, "13.0.3").await;
            assert_eq!(labels, vec!["✅"]);
        }

        #[tokio::test]
        async fn test_inlay_hint_flags_outdated_directory_packages_props() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let eco = NuGetEcosystem::new(cache);
            let uri = deps_core::test_util::test_uri("/test/Directory.Packages.props");
            let content = r#"<Project><ItemGroup><PackageVersion Include="Newtonsoft.Json" Version="13.0.3" /></ItemGroup></Project>"#;

            let labels = inlay_hint_labels(&eco, content, &uri, "13.0.4").await;
            assert_eq!(labels, vec!["❌ 13.0.4"]);
        }

        #[tokio::test]
        async fn test_inlay_hint_packages_config_exact_pin_unaffected() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let eco = NuGetEcosystem::new(cache);
            let uri = deps_core::test_util::test_uri("/test/packages.config");
            let content = r#"<packages><package id="Newtonsoft.Json" version="13.0.3" targetFramework="net48" /></packages>"#;

            assert_eq!(
                inlay_hint_labels(&eco, content, &uri, "13.0.4").await,
                vec!["❌ 13.0.4"]
            );
            assert_eq!(
                inlay_hint_labels(&eco, content, &uri, "13.0.3").await,
                vec!["✅"]
            );
        }

        // --- annotate_unlisted_versions (D1, #451) ---

        #[test]
        fn test_annotate_unlisted_versions_tags_matching_bullet() {
            let markdown = "**Recent versions**:\n- `2.0.0` *(latest)*\n- `1.0.0`\n";
            let unlisted: HashSet<String> = HashSet::from(["1.0.0".to_string()]);
            let out = annotate_unlisted_versions(markdown, &unlisted);
            assert!(out.contains("- `1.0.0` *(unlisted)*\n"));
            assert!(out.contains("- `2.0.0` *(latest)*\n"));
        }

        #[test]
        fn test_annotate_unlisted_versions_preserves_existing_tags_and_age_suffix() {
            let markdown = "- `1.2.1` *(yanked)* — 5 months ago\n";
            let unlisted: HashSet<String> = HashSet::from(["1.2.1".to_string()]);
            let out = annotate_unlisted_versions(markdown, &unlisted);
            assert_eq!(out, "- `1.2.1` *(unlisted)* *(yanked)* — 5 months ago\n");
        }

        #[test]
        fn test_annotate_unlisted_versions_untagged_line_when_no_match() {
            let markdown = "- `1.0.0`\n";
            let unlisted: HashSet<String> = HashSet::from(["2.0.0".to_string()]);
            assert_eq!(annotate_unlisted_versions(markdown, &unlisted), markdown);
        }

        #[test]
        fn test_annotate_unlisted_versions_leaves_non_bullet_lines_untouched() {
            let markdown = "**Latest**: `1.0.0`\n\n---\n⌨️ **Press `Cmd+.` to update version**";
            let unlisted: HashSet<String> = HashSet::from(["1.0.0".to_string()]);
            assert_eq!(annotate_unlisted_versions(markdown, &unlisted), markdown);
        }

        #[test]
        fn test_annotate_unlisted_versions_no_trailing_newline_preserved() {
            let markdown = "- `1.0.0`";
            let unlisted: HashSet<String> = HashSet::from(["1.0.0".to_string()]);
            assert_eq!(
                annotate_unlisted_versions(markdown, &unlisted),
                "- `1.0.0` *(unlisted)*"
            );
        }

        // --- generate_hover: hover-only unlisted enrichment (D1, #451) ---

        fn nuget_service_index_body(base: &str) -> String {
            format!(
                r#"{{"version": "3.0.0", "resources": [
                {{"@id": "{base}/flatcontainer", "@type": "PackageBaseAddress/3.0.0"}},
                {{"@id": "{base}/query", "@type": "SearchQueryService/3.5.0"}},
                {{"@id": "{base}/registrations", "@type": "RegistrationsBaseUrl/3.6.0"}}
            ]}}"#
            )
        }

        #[tokio::test]
        async fn test_generate_hover_marks_unlisted_recent_version() {
            let mut server = mockito::Server::new_async().await;
            let base = server.url();

            let _service_index_mock = server
                .mock("GET", "/index.json")
                .with_status(200)
                .with_body(nuget_service_index_body(&base))
                .create_async()
                .await;
            let _flat_mock = server
                .mock("GET", "/flatcontainer/newtonsoft.json/index.json")
                .with_status(200)
                .with_body(r#"{"versions": ["12.0.1", "13.0.3"]}"#)
                .create_async()
                .await;
            let _reg_mock = server
                .mock("GET", "/registrations/newtonsoft.json/index.json")
                .with_status(200)
                .with_body(
                    r#"{"count": 1, "items": [{"@id": "x", "count": 2, "items": [
                    {"catalogEntry": {"version": "12.0.1", "listed": true}},
                    {"catalogEntry": {"version": "13.0.3", "listed": false}}
                ]}]}"#,
                )
                .create_async()
                .await;

            let registry = NuGetRegistry::with_service_index_url(
                Arc::new(deps_core::HttpCache::new()),
                format!("{base}/index.json"),
            );
            let eco = NuGetEcosystem::with_registry(registry);

            let uri = deps_core::test_util::test_uri("/test/App.csproj");
            let content = r#"<Project><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="13.0.3" /></ItemGroup></Project>"#;
            let parse_result = eco.parse(content, &uri).await.unwrap();

            let cached = std::collections::HashMap::new();
            let resolved = std::collections::HashMap::new();
            // Freshness disabled: proves the unlisted marker doesn't depend on the freshness
            // toggle at all (unlike `published_at`, which is gated by it) — see
            // `unlisted_versions`'s doc comment.
            let freshness = deps_core::FreshnessSettings::Disabled;

            let hover = deps_core::ecosystem::hover(
                &eco,
                ParsedView::new(&parse_result),
                Position::new(0, 49), // inside "Newtonsoft.Json"
                deps_core::VersionData::new(&cached, &resolved),
                freshness,
            )
            .await
            .expect("hover for a resolvable in-range dependency must not be None");

            let content = hover.markdown();
            assert!(
                content.contains("- `13.0.3` *(unlisted)*"),
                "unlisted version must be tagged, got: {}",
                content
            );
            assert!(
                !content.contains("`12.0.1` *(unlisted)*"),
                "listed version must not be tagged, got: {}",
                content
            );
        }

        #[tokio::test]
        async fn test_generate_hover_degrades_gracefully_when_registration_fetch_fails() {
            let mut server = mockito::Server::new_async().await;
            let base = server.url();

            let _service_index_mock = server
                .mock("GET", "/index.json")
                .with_status(200)
                .with_body(nuget_service_index_body(&base))
                .create_async()
                .await;
            let _flat_mock = server
                .mock("GET", "/flatcontainer/newtonsoft.json/index.json")
                .with_status(200)
                .with_body(r#"{"versions": ["13.0.3"]}"#)
                .create_async()
                .await;
            let _reg_mock = server
                .mock("GET", "/registrations/newtonsoft.json/index.json")
                .with_status(500)
                .create_async()
                .await;

            let registry = NuGetRegistry::with_service_index_url(
                Arc::new(deps_core::HttpCache::new()),
                format!("{base}/index.json"),
            );
            let eco = NuGetEcosystem::with_registry(registry);

            let uri = deps_core::test_util::test_uri("/test/App.csproj");
            let content = r#"<Project><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="13.0.3" /></ItemGroup></Project>"#;
            let parse_result = eco.parse(content, &uri).await.unwrap();

            let cached = std::collections::HashMap::new();
            let resolved = std::collections::HashMap::new();

            let hover = deps_core::ecosystem::hover(
                &eco,
                ParsedView::new(&parse_result),
                Position::new(0, 49),
                deps_core::VersionData::new(&cached, &resolved),
                deps_core::FreshnessSettings::Disabled,
            )
            .await
            .expect("a registration-hive failure must still degrade to the base hover");

            let content = hover.markdown();
            assert!(content.contains("`13.0.3`"));
            assert!(!content.contains("*(unlisted)*"));
        }

        fn gated_versions<'a>(
            cached: &'a deps_core::CachedVersionsMap,
            resolved: &'a deps_core::ResolvedVersionsMap,
            gate: &'a deps_core::lsp_helpers::InteractiveFetchGate,
        ) -> deps_core::VersionData<'a> {
            deps_core::VersionData::new(cached, resolved)
                .with_ecosystem(deps_core::EcosystemId::NuGet)
                .with_interactive_fetch_gate(gate)
        }

        fn interactive_gate() -> deps_core::lsp_helpers::InteractiveFetchGate {
            deps_core::lsp_helpers::InteractiveFetchGate::new(
                std::num::NonZeroUsize::new(4).unwrap(),
            )
        }

        /// A dead feed fails the base list and the unlisted decoration once; both failures are
        /// remembered by the shared gate, so the next hover makes no request at all.
        #[tokio::test]
        async fn test_generate_hover_after_a_dead_feed_makes_no_request() {
            let mut server = mockito::Server::new_async().await;
            let base = server.url();
            let dead = server
                .mock("GET", "/index.json")
                .with_status(500)
                .expect_at_least(1)
                .create_async()
                .await;

            let registry = NuGetRegistry::with_service_index_url(
                Arc::new(deps_core::HttpCache::new()),
                format!("{base}/index.json"),
            );
            let eco = NuGetEcosystem::with_registry(registry);
            let uri = deps_core::test_util::test_uri("/test/App.csproj");
            let content = r#"<Project><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="13.0.3" /></ItemGroup></Project>"#;
            let parse_result = eco.parse(content, &uri).await.unwrap();
            let (cached, resolved) = (
                std::collections::HashMap::new(),
                std::collections::HashMap::new(),
            );
            let gate = interactive_gate();
            let hover = || async {
                deps_core::ecosystem::hover(
                    &eco,
                    ParsedView::new(&parse_result),
                    Position::new(0, 49),
                    gated_versions(&cached, &resolved, &gate),
                    deps_core::FreshnessSettings::Disabled,
                )
                .await
            };

            let first = hover().await;
            dead.assert_async().await;
            dead.remove_async().await;
            let untouched = server
                .mock("GET", "/index.json")
                .with_status(200)
                .with_body(nuget_service_index_body(&base))
                .expect(0)
                .create_async()
                .await;
            let second = hover().await;

            assert!(first.is_some() && second.is_some());
            assert_eq!(gate.len(), 2, "the version list and the decoration");
            untouched.assert_async().await;
        }

        /// A NuGet hover takes two dispatch permits (the base list and the decoration), so on a
        /// healthy feed three concurrent hovers get the first fully decorated, the second its
        /// list without the decoration, and the third only the basic card (spec 082, M3).
        #[tokio::test]
        async fn test_three_concurrent_hovers_share_the_dispatch_permits() {
            let mut server = mockito::Server::new_async().await;
            let base = server.url();
            let _index = server
                .mock("GET", "/index.json")
                .with_status(200)
                .with_body(nuget_service_index_body(&base))
                .create_async()
                .await;
            for id in ["pkg.a", "pkg.b", "pkg.c"] {
                server
                    .mock("GET", format!("/flatcontainer/{id}/index.json").as_str())
                    .with_status(200)
                    .with_body(r#"{"versions": ["12.0.1", "13.0.3"]}"#)
                    .create_async()
                    .await;
                server
                    .mock("GET", format!("/registrations/{id}/index.json").as_str())
                    .with_status(200)
                    .with_body(
                        r#"{"count": 1, "items": [{"@id": "x", "count": 2, "items": [
                        {"catalogEntry": {"version": "12.0.1", "listed": true}},
                        {"catalogEntry": {"version": "13.0.3", "listed": false}}
                    ]}]}"#,
                    )
                    .create_async()
                    .await;
            }

            let registry = NuGetRegistry::with_service_index_url(
                Arc::new(deps_core::HttpCache::new()),
                format!("{base}/index.json"),
            );
            let eco = NuGetEcosystem::with_registry(registry);
            let uri = deps_core::test_util::test_uri("/test/App.csproj");
            let content = r#"<Project><ItemGroup><PackageReference Include="Pkg.A" Version="1.0.0" /><PackageReference Include="Pkg.B" Version="1.0.0" /><PackageReference Include="Pkg.C" Version="1.0.0" /></ItemGroup></Project>"#;
            let parse_result = eco.parse(content, &uri).await.unwrap();
            let (cached, resolved) = (
                std::collections::HashMap::new(),
                std::collections::HashMap::new(),
            );
            let gate = interactive_gate();
            let hover = |name: &str| {
                let column = u32::try_from(content.find(name).unwrap()).unwrap();
                let (eco, parse_result, gate) = (&eco, &parse_result, &gate);
                let (cached, resolved) = (&cached, &resolved);
                async move {
                    deps_core::ecosystem::hover(
                        eco,
                        ParsedView::new(parse_result),
                        Position::new(0, column),
                        gated_versions(cached, resolved, gate),
                        deps_core::FreshnessSettings::Disabled,
                    )
                    .await
                    .expect("a hover for a resolvable dependency")
                }
            };

            let (a, b, c) = tokio::join!(hover("Pkg.A"), hover("Pkg.B"), hover("Pkg.C"));

            let (a, b, c) = (a.markdown(), b.markdown(), c.markdown());
            assert!(a.contains("- `13.0.3` *(unlisted)*"), "{a}");
            assert!(
                b.contains("- `13.0.3`") && !b.contains("*(unlisted)*"),
                "{b}"
            );
            assert!(!c.contains("- `13.0.3`"), "{c}");
        }

        /// #451 S4 regression: the unlisted-versions decoration is issued while the base version
        /// list is still in flight. A loopback feed holds the base list's response until the
        /// registration request has arrived, so a sequential hover (`HoverDecoration::AfterHover`)
        /// would time the wait out and report that the two never overlapped.
        #[tokio::test]
        async fn test_unlisted_decoration_overlaps_the_base_hover_fetch() {
            use std::io::{Read, Write};
            use std::sync::{Condvar, Mutex};
            use std::time::Duration;

            const HOLD: Duration = Duration::from_secs(3);

            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let base = format!("http://{}", listener.local_addr().unwrap());
            let registration_seen = Arc::new((Mutex::new(false), Condvar::new()));
            let overlapped = Arc::new(Mutex::new(None::<bool>));
            let index = nuget_service_index_body(&base);
            std::thread::spawn({
                let (registration_seen, overlapped) =
                    (registration_seen.clone(), overlapped.clone());
                move || {
                    for stream in listener.incoming().flatten() {
                        let (registration_seen, overlapped) =
                            (registration_seen.clone(), overlapped.clone());
                        let index = index.clone();
                        std::thread::spawn(move || {
                            let mut stream = stream;
                            let mut buf = [0u8; 2048];
                            let n = stream.read(&mut buf).unwrap_or(0);
                            let request = String::from_utf8_lossy(&buf[..n]);
                            let path = request.split_whitespace().nth(1).unwrap_or_default();
                            let body = if path.contains("/registrations/") {
                                *registration_seen.0.lock().unwrap() = true;
                                registration_seen.1.notify_all();
                                r#"{"count": 1, "items": [{"@id": "x", "count": 2, "items": [
                                {"catalogEntry": {"version": "12.0.1", "listed": true}},
                                {"catalogEntry": {"version": "13.0.3", "listed": false}}
                            ]}]}"#
                                    .to_string()
                            } else if path.contains("/flatcontainer/") {
                                let (seen, arrived) = &*registration_seen;
                                let (guard, _) = arrived
                                    .wait_timeout_while(seen.lock().unwrap(), HOLD, |seen| !*seen)
                                    .unwrap();
                                *overlapped.lock().unwrap() = Some(*guard);
                                r#"{"versions": ["12.0.1", "13.0.3"]}"#.to_string()
                            } else {
                                index
                            };
                            let _ = write!(
                                stream,
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                        });
                    }
                }
            });

            let registry = NuGetRegistry::with_service_index_url(
                Arc::new(deps_core::HttpCache::new()),
                format!("{base}/index.json"),
            );
            let eco = NuGetEcosystem::with_registry(registry);
            let uri = deps_core::test_util::test_uri("/test/App.csproj");
            let content = r#"<Project><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="13.0.3" /></ItemGroup></Project>"#;
            let parse_result = eco.parse(content, &uri).await.unwrap();
            let (cached, resolved) = (
                std::collections::HashMap::new(),
                std::collections::HashMap::new(),
            );
            let gate = interactive_gate();

            let hover = deps_core::ecosystem::hover(
                &eco,
                ParsedView::new(&parse_result),
                Position::new(0, 49),
                gated_versions(&cached, &resolved, &gate),
                deps_core::FreshnessSettings::Disabled,
            )
            .await
            .expect("hover for a resolvable dependency");

            assert_eq!(
                *overlapped.lock().unwrap(),
                Some(true),
                "the registration request must arrive while the base list is still held"
            );
            assert!(
                hover.markdown().contains("*(unlisted)*"),
                "{}",
                hover.markdown()
            );
        }

        /// S4 regression (#451 follow-up): with no dependency at `position`, the base render
        /// resolves to `None` — the unlisted-versions fetch must be skipped entirely rather than
        /// issued (and awaited) for a hover response that will end up empty anyway. The `.expect(0)`
        /// mocks fail the test if either endpoint is hit.
        #[tokio::test]
        async fn test_generate_hover_skips_unlisted_fetch_when_no_dependency_at_position() {
            let mut server = mockito::Server::new_async().await;
            let base = server.url();

            let _service_index_mock = server
                .mock("GET", "/index.json")
                .with_status(200)
                .with_body(nuget_service_index_body(&base))
                .expect(0)
                .create_async()
                .await;

            let registry = NuGetRegistry::with_service_index_url(
                Arc::new(deps_core::HttpCache::new()),
                format!("{base}/index.json"),
            );
            let eco = NuGetEcosystem::with_registry(registry);

            let uri = deps_core::test_util::test_uri("/test/App.csproj");
            let content = r#"<Project><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="13.0.3" /></ItemGroup></Project>"#;
            let parse_result = eco.parse(content, &uri).await.unwrap();

            let cached = std::collections::HashMap::new();
            let resolved = std::collections::HashMap::new();

            let hover = deps_core::ecosystem::hover(
                &eco,
                ParsedView::new(&parse_result),
                Position::new(0, 0), // outside any dependency's name/version range
                deps_core::VersionData::new(&cached, &resolved),
                deps_core::FreshnessSettings::Disabled,
            )
            .await;

            assert!(hover.is_none());
            // `.expect(0)` above already asserts this, but check() surfaces a clear message.
            _service_index_mock.assert_async().await;
        }

        // --- private feed end-to-end (issue #523) ---

        /// C1 end-to-end: a root `NuGet.Config` `<clear/>` + CorpFeed must resolve a private
        /// package's versions from CorpFeed alone — the root registry's own service index (the
        /// production api.nuget.org stand-in here) must receive **zero** requests, proving the
        /// resurrection bug (#248 class) is closed at the real `parse_manifest`/`Registry`
        /// call path, not just at `NuGetConfig`'s own unit-test level.
        #[tokio::test]
        async fn test_private_feed_clear_resolves_zero_requests_to_public_registry() {
            let mut server = mockito::Server::new_async().await;
            let base = server.url();

            let _public_index_mock = server
                .mock("GET", "/public/index.json")
                .with_status(200)
                .expect(0)
                .create_async()
                .await;
            let _corp_index_mock = server
                .mock("GET", "/corp/index.json")
                .with_status(200)
                .with_body(nuget_service_index_body(&format!("{base}/corp")))
                .create_async()
                .await;
            let _corp_flat_mock = server
                .mock("GET", "/corp/flatcontainer/mycompany.internal/index.json")
                .with_status(200)
                .with_body(r#"{"versions": ["1.2.3"]}"#)
                .create_async()
                .await;

            let dir = tempfile::tempdir().unwrap();
            std::fs::write(
                dir.path().join("NuGet.Config"),
                format!(
                    r#"<configuration><packageSources>
                    <clear />
                    <add key="CorpFeed" value="{base}/corp/index.json" />
                </packageSources></configuration>"#
                ),
            )
            .unwrap();
            let manifest_path = dir.path().join("App.csproj");
            let content = r#"<Project><ItemGroup><PackageReference Include="MyCompany.Internal" Version="1.0.0" /></ItemGroup></Project>"#;
            std::fs::write(&manifest_path, content).unwrap();
            let uri = Url::from_file_path(&manifest_path).unwrap();

            let registry = NuGetRegistry::with_service_index_url(
                Arc::new(deps_core::HttpCache::new()),
                format!("{base}/public/index.json"),
            );
            let policy = Arc::new(deps_core::net_policy::RegistryAccessPolicy::new(
                deps_core::net_policy::WorkspaceRegistryAccess::All,
            ));
            let context = crate::config::NuGetParseContext {
                policy: Arc::clone(&policy),
                config_cache: Arc::new(crate::config::NuGetConfigCache::new()),
                user_profile_config: None,
                user_profile_sources: Arc::default(),
            };
            let eco = NuGetEcosystem::with_context(Arc::new(registry), context);

            let parse_result = eco.parse(content, &uri).await.unwrap();
            let dep = parse_result
                .dependencies()
                .into_iter()
                .find(|d| d.name().as_str() == "MyCompany.Internal")
                .expect("dependency must be present");
            let source = dep.source();
            assert_matches!(
                source,
                DependencySource::AlternateRegistry { .. },
                "expected AlternateRegistry, got {source:?}"
            );
            let name = dep.name().clone();

            let versions = eco
                .registry
                .as_ref()
                .fetch_versions(deps_core::VersionQuery {
                    name: &name,
                    source: &source,
                    freshness: deps_core::FreshnessSettings::default(),
                    demand: deps_core::PublishTimeDemand::NotRequired,
                    deadline: None,
                })
                .await
                .unwrap();
            assert_eq!(versions.len(), 1);

            _public_index_mock.assert_async().await;
            _corp_index_mock.assert_async().await;
            _corp_flat_mock.assert_async().await;
        }

        /// #925 (mirrors `deps-cargo`'s
        /// `test_parse_registry_index_literal_blocked_by_policy_populates_blocked_registries`): a
        /// `NuGet.Config` source blocked by the current `registries.workspace_registries` policy
        /// must populate `ParseResult::blocked_registries` at the real `parse_manifest` call path,
        /// not just leave the dependency unresolved with no trace.
        #[tokio::test]
        async fn test_parse_manifest_blocked_source_populates_blocked_registries() {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(
                dir.path().join("NuGet.Config"),
                r#"<configuration><packageSources>
                <clear />
                <add key="Blocked" value="https://169.254.169.254/v3/index.json" />
            </packageSources></configuration>"#,
            )
            .unwrap();
            let manifest_path = dir.path().join("App.csproj");
            let content = r#"<Project><ItemGroup><PackageReference Include="MyCompany.Internal" Version="1.0.0" /></ItemGroup></Project>"#;
            std::fs::write(&manifest_path, content).unwrap();
            let uri = Url::from_file_path(&manifest_path).unwrap();

            let policy = Arc::new(deps_core::net_policy::RegistryAccessPolicy::new(
                deps_core::net_policy::WorkspaceRegistryAccess::PublicOnly,
            ));
            let context = crate::config::NuGetParseContext {
                policy: Arc::clone(&policy),
                config_cache: Arc::new(crate::config::NuGetConfigCache::new()),
                user_profile_config: None,
                user_profile_sources: Arc::default(),
            };
            let eco = NuGetEcosystem::with_context(
                Arc::new(NuGetRegistry::new(Arc::new(deps_core::HttpCache::new()))),
                context,
            );

            let parse_result = eco.parse(content, &uri).await.unwrap();
            let dep = parse_result
                .dependencies()
                .into_iter()
                .find(|d| d.name().as_str() == "MyCompany.Internal")
                .expect("dependency must be present");
            assert_eq!(
                dep.source(),
                DependencySource::CustomRegistry {
                    url: "https://169.254.169.254/v3/index.json".to_string(),
                },
                "a blocked source must stay unresolved, not silently become Registry"
            );

            let blocked = parse_result.blocked_registries();
            assert_eq!(blocked.len(), 1);
            let occurrence = &blocked[0];
            assert_eq!(occurrence.range, dep.name_range());
            assert_eq!(
                occurrence.block.class(),
                deps_core::net_policy::HostClass::CloudMetadata
            );
            assert_eq!(
                occurrence.raw_value,
                "https://169.254.169.254/v3/index.json"
            );
            assert_eq!(occurrence.declaration_key, "source:Blocked");
        }

        /// #1442 (mirrors [`test_parse_manifest_blocked_source_populates_blocked_registries`] for
        /// every rejection reason other than a policy-blocked host): a `NuGet.Config` source
        /// rejected for carrying embedded userinfo must populate `ParseResult::rejected_registries`
        /// at the real `parse_manifest` call path — previously such a source vanished with only a
        /// `tracing::warn!`, indistinguishable in the editor from a dependency simply not yet
        /// checked.
        #[tokio::test]
        async fn test_parse_manifest_rejected_source_populates_rejected_registries() {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(
                dir.path().join("NuGet.Config"),
                r#"<configuration><packageSources>
                <add key="Insecure" value="http://corp.example/v3/index.json" />
            </packageSources></configuration>"#,
            )
            .unwrap();
            let manifest_path = dir.path().join("App.csproj");
            let content = r#"<Project><ItemGroup><PackageReference Include="MyCompany.Internal" Version="1.0.0" /></ItemGroup></Project>"#;
            std::fs::write(&manifest_path, content).unwrap();
            let uri = Url::from_file_path(&manifest_path).unwrap();

            let policy = Arc::new(deps_core::net_policy::RegistryAccessPolicy::new(
                deps_core::net_policy::WorkspaceRegistryAccess::All,
            ));
            let context = crate::config::NuGetParseContext {
                policy: Arc::clone(&policy),
                config_cache: Arc::new(crate::config::NuGetConfigCache::new()),
                user_profile_config: None,
                user_profile_sources: Arc::default(),
            };
            let eco = NuGetEcosystem::with_context(
                Arc::new(NuGetRegistry::new(Arc::new(deps_core::HttpCache::new()))),
                context,
            );

            let parse_result = eco.parse(content, &uri).await.unwrap();
            let dep = parse_result
                .dependencies()
                .into_iter()
                .find(|d| d.name().as_str() == "MyCompany.Internal")
                .expect("dependency must be present");

            let rejected = parse_result.rejected_registries();
            assert_eq!(rejected.len(), 1);
            let occurrence = &rejected[0];
            assert_eq!(occurrence.range, dep.name_range());
            assert_eq!(
                occurrence.reason,
                deps_core::net_policy::RegistryRejectionReason::NotHttps
            );
            assert_eq!(occurrence.raw_value, "http://corp.example/v3/index.json");
            assert_eq!(occurrence.declaration_key, "source:Insecure");
            assert!(
                parse_result.blocked_registries().is_empty(),
                "a non-blocked-host rejection must never also report via blocked_registries"
            );
        }

        /// #1090: a non-`file:`-scheme (or remote-host `file:`) manifest URI must not resolve to
        /// a real ancestor directory for `NuGet.Config` discovery — same guard gap class as
        /// #1084/#1089's lock file fix, applied here to `parse_manifest`'s config lookup. Builds
        /// a real `NuGet.Config` that would have blocked the dependency's source if discovery
        /// ran, then proves a malicious-scheme/host URI pointing at the same real path falls back
        /// to the default (empty) config instead of walking the real directory.
        #[tokio::test]
        async fn test_parse_manifest_skips_nuget_config_discovery_for_malicious_uri() {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(
                dir.path().join("NuGet.Config"),
                r#"<configuration><packageSources>
                <clear />
                <add key="Blocked" value="https://169.254.169.254/v3/index.json" />
            </packageSources></configuration>"#,
            )
            .unwrap();
            let manifest_path = dir.path().join("App.csproj");
            let content = r#"<Project><ItemGroup><PackageReference Include="MyCompany.Internal" Version="1.0.0" /></ItemGroup></Project>"#;
            std::fs::write(&manifest_path, content).unwrap();

            let file_uri = url::Url::from_file_path(&manifest_path).unwrap();
            let path_part = file_uri.as_str().strip_prefix("file://").unwrap();

            let policy = Arc::new(deps_core::net_policy::RegistryAccessPolicy::new(
                deps_core::net_policy::WorkspaceRegistryAccess::PublicOnly,
            ));

            // `("file://", true)` is a positive control: a plain, unmodified `file:` URI for the
            // same real path *must* find the real `NuGet.Config` and populate `blocked_registries`
            // — pinning in-tree that the fixture itself is live, not just externally verified.
            //
            // `("file://attacker.example", false)` used to be a third case here. It was removed
            // (#1090 guard-gap follow-up): when this test's real temp-dir path is
            // Windows-drive-letter-shaped (`C:\...`, as `tempfile::tempdir()` produces on a real
            // Windows machine), a `file:` URI with a non-empty host and that path cannot be
            // represented by a parsed `url::Url` at all — the WHATWG URL Standard's file-host
            // parsing rule (`SyntaxViolation::FileWithHostAndWindowsDrive`) strips the host
            // before `parse_manifest`'s config discovery (or any code holding only a `&Url`) can
            // see it, so that case asserted an unreachable invariant and failed on
            // `windows-latest` CI. On Unix the path is never drive-letter-shaped, so the host
            // survives parsing and the per-layer host guard stays live and testable there — this
            // comment only concerns the Windows-shaped case, not a claim that the guard is dead
            // on every platform. This exact bypass is guarded and tested platform-independently
            // at the point where untrusted URIs are first parsed:
            // `deps_lsp::lsp_types_interop::from_lsp_uri`, see
            // its test `test_from_lsp_uri_rejects_windows_drive_host_bypass`.
            for (prefix, expect_blocked) in [("file://", true), ("https://attacker.example", false)]
            {
                let uri: url::Url = format!("{prefix}{path_part}").parse().unwrap();
                let context = crate::config::NuGetParseContext {
                    policy: Arc::clone(&policy),
                    config_cache: Arc::new(crate::config::NuGetConfigCache::new()),
                    user_profile_config: None,
                    user_profile_sources: Arc::default(),
                };
                let eco = NuGetEcosystem::with_context(
                    Arc::new(NuGetRegistry::new(Arc::new(deps_core::HttpCache::new()))),
                    context,
                );

                let parse_result = eco.parse(content, &uri).await.unwrap();
                let dep = parse_result
                    .dependencies()
                    .into_iter()
                    .find(|d| d.name().as_str() == "MyCompany.Internal")
                    .expect("dependency must be present");
                if expect_blocked {
                    assert_eq!(
                        dep.source(),
                        DependencySource::CustomRegistry {
                            url: "https://169.254.169.254/v3/index.json".to_string(),
                        },
                        "test premise: a real file: URI must resolve the real NuGet.Config"
                    );
                    assert_eq!(parse_result.blocked_registries().len(), 1);
                } else {
                    assert_eq!(
                        dep.source(),
                        DependencySource::Registry,
                        "a malicious-scheme/host URI ({prefix}) must never resolve NuGet.Config \
                     discovery against a real ancestor directory"
                    );
                    assert!(parse_result.blocked_registries().is_empty());
                }
            }
        }

        /// C1 regression (impl-critic): `generate_hover`'s unlisted-versions decoration must
        /// never fire against the public root registry for a dependency that resolved to a
        /// private feed — before the fix, `unlisted_versions` was called unconditionally
        /// on `self.registry` (always `Public`-tier), sending the private package's real name to
        /// the mocked-as-public-registry endpoint regardless of which feed it actually resolved
        /// to. The `.expect(0)` mock fails the test if that endpoint is ever hit.
        #[tokio::test]
        async fn test_generate_hover_skips_unlisted_fetch_for_private_feed_dependency() {
            let mut server = mockito::Server::new_async().await;
            let base = server.url();

            let _public_index_mock = server
                .mock("GET", "/public/index.json")
                .with_status(200)
                .expect(0)
                .create_async()
                .await;
            let _corp_index_mock = server
                .mock("GET", "/corp/index.json")
                .with_status(200)
                .with_body(nuget_service_index_body(&format!("{base}/corp")))
                .create_async()
                .await;
            let _corp_flat_mock = server
                .mock("GET", "/corp/flatcontainer/mycompany.internal/index.json")
                .with_status(200)
                .with_body(r#"{"versions": ["1.2.3"]}"#)
                .create_async()
                .await;

            let dir = tempfile::tempdir().unwrap();
            std::fs::write(
                dir.path().join("NuGet.Config"),
                format!(
                    r#"<configuration><packageSources>
                    <clear />
                    <add key="CorpFeed" value="{base}/corp/index.json" />
                </packageSources></configuration>"#
                ),
            )
            .unwrap();
            let manifest_path = dir.path().join("App.csproj");
            let content = r#"<Project><ItemGroup><PackageReference Include="MyCompany.Internal" Version="1.0.0" /></ItemGroup></Project>"#;
            std::fs::write(&manifest_path, content).unwrap();
            let uri = Url::from_file_path(&manifest_path).unwrap();

            let registry = NuGetRegistry::with_service_index_url(
                Arc::new(deps_core::HttpCache::new()),
                format!("{base}/public/index.json"),
            );
            let policy = Arc::new(deps_core::net_policy::RegistryAccessPolicy::new(
                deps_core::net_policy::WorkspaceRegistryAccess::All,
            ));
            let context = crate::config::NuGetParseContext {
                policy: Arc::clone(&policy),
                config_cache: Arc::new(crate::config::NuGetConfigCache::new()),
                user_profile_config: None,
                user_profile_sources: Arc::default(),
            };
            let eco = NuGetEcosystem::with_context(Arc::new(registry), context);

            let parse_result = eco.parse(content, &uri).await.unwrap();
            // Position inside "MyCompany.Internal" in the Include attribute.
            let position = Position::new(0, 49);

            let cached = std::collections::HashMap::new();
            let resolved = std::collections::HashMap::new();
            let hover = deps_core::ecosystem::hover(
                &eco,
                ParsedView::new(&parse_result),
                position,
                deps_core::VersionData::new(&cached, &resolved),
                deps_core::FreshnessSettings::Disabled,
            )
            .await;

            assert!(
                hover.is_some(),
                "expected a hover render for a resolvable in-range dependency"
            );
            _public_index_mock.assert_async().await;
        }

        /// SC-004/US-004 (issue #562, FR-012): a package resolved via a workspace-declared
        /// (`AlternateRegistry`) feed now gets the same hover-only `*(unlisted)*` marker a
        /// public-registry dependency gets — registration-hive enrichment is no longer skipped for
        /// alternate feeds.
        #[tokio::test]
        async fn test_generate_hover_marks_unlisted_for_alternate_registry_dependency() {
            let mut server = mockito::Server::new_async().await;
            let base = server.url();

            let _corp_index_mock = server
                .mock("GET", "/corp/index.json")
                .with_status(200)
                .with_body(nuget_service_index_body(&format!("{base}/corp")))
                .create_async()
                .await;
            let _corp_flat_mock = server
                .mock("GET", "/corp/flatcontainer/mycompany.internal/index.json")
                .with_status(200)
                .with_body(r#"{"versions": ["1.2.3"]}"#)
                .create_async()
                .await;
            let _corp_reg_mock = server
                .mock("GET", "/corp/registrations/mycompany.internal/index.json")
                .with_status(200)
                // The concurrent version fetch and unlisted decoration share one walk.
                .expect(1)
                .with_body(
                    r#"{"count": 1, "items": [{"@id": "x", "count": 1, "items": [
                    {"catalogEntry": {"version": "1.2.3", "listed": false}}
                ]}]}"#,
                )
                .create_async()
                .await;

            let dir = tempfile::tempdir().unwrap();
            std::fs::write(
                dir.path().join("NuGet.Config"),
                format!(
                    r#"<configuration><packageSources>
                    <clear />
                    <add key="CorpFeed" value="{base}/corp/index.json" />
                </packageSources></configuration>"#
                ),
            )
            .unwrap();
            let manifest_path = dir.path().join("App.csproj");
            let content = r#"<Project><ItemGroup><PackageReference Include="MyCompany.Internal" Version="1.2.3" /></ItemGroup></Project>"#;
            std::fs::write(&manifest_path, content).unwrap();
            let uri = Url::from_file_path(&manifest_path).unwrap();

            let registry = NuGetRegistry::with_service_index_url(
                Arc::new(deps_core::HttpCache::new()),
                format!("{base}/public/index.json"),
            );
            let policy = Arc::new(deps_core::net_policy::RegistryAccessPolicy::new(
                deps_core::net_policy::WorkspaceRegistryAccess::All,
            ));
            let context = crate::config::NuGetParseContext {
                policy: Arc::clone(&policy),
                config_cache: Arc::new(crate::config::NuGetConfigCache::new()),
                user_profile_config: None,
                user_profile_sources: Arc::default(),
            };
            let eco = NuGetEcosystem::with_context(Arc::new(registry), context);

            let parse_result = eco.parse(content, &uri).await.unwrap();
            let position = Position::new(0, 49); // inside "MyCompany.Internal"

            let cached = std::collections::HashMap::new();
            let resolved = std::collections::HashMap::new();
            let hover = deps_core::ecosystem::hover(
                &eco,
                ParsedView::new(&parse_result),
                position,
                deps_core::VersionData::new(&cached, &resolved),
                deps_core::FreshnessSettings::Disabled,
            )
            .await
            .expect("hover for a resolvable alternate-feed dependency must not be None");

            let content = hover.markdown();
            assert!(
                content.contains("- `1.2.3` *(unlisted)*"),
                "expected the alternate-feed dependency's unlisted marker, got: {}",
                content
            );
            _corp_index_mock.assert_async().await;
            _corp_flat_mock.assert_async().await;
            _corp_reg_mock.assert_async().await;
        }

        /// Composition regression guard (#390/#282/#699 bug class, mirrors the deleted
        /// `deps-lsp` end-to-end test `test_fallback_completion_nuget_query_matches_attribute_value`):
        /// proves `line_at` + `is_in_xml_tag_section` + `strip_open_xml_attribute_value`
        /// compose correctly through the real trait method on realistic multi-line
        /// `.csproj` content.
        #[test]
        fn test_fallback_completion_prefix_multi_line_composition_include_attribute() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let eco = NuGetEcosystem::new(cache);
            let content = "<Project>\n  <ItemGroup>\n    <PackageReference Include=\"Newt";
            let line = content.lines().nth(2).unwrap();
            let position = Position::new(2, line.chars().count() as u32);
            assert_eq!(
                eco.fallback_completion_prefix(content, position.into()),
                Some("Newt")
            );
        }

        /// Same composition, `packages.config`'s `id="..."` attribute instead of
        /// `PackageReference`'s `Include="..."`.
        #[test]
        fn test_fallback_completion_prefix_multi_line_composition_id_attribute() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let eco = NuGetEcosystem::new(cache);
            let content = "<packages>\n  <package id=\"Newt";
            let line = content.lines().nth(1).unwrap();
            let position = Position::new(1, line.chars().count() as u32);
            assert_eq!(
                eco.fallback_completion_prefix(content, position.into()),
                Some("Newt")
            );
        }

        /// Typing inside a non-target attribute's value (`Version="1.0`, after `Include`
        /// already closed) must not compose into a search prefix — an *empty* one, not
        /// `None`. This is the load-bearing case for `fallback_completion_is_bare`'s
        /// hardcoded `true`: since `fallback_completion`'s caller rejects an empty prefix
        /// before ever calling `fallback_completion_is_bare`, the only way this method is
        /// reached at all is with a non-empty prefix, which `strip_open_xml_attribute_value`
        /// only ever produces from inside an open target attribute value (#724/#728).
        #[test]
        fn test_fallback_completion_prefix_multi_line_composition_non_target_attribute() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let eco = NuGetEcosystem::new(cache);
            let content = "<ItemGroup>\n  <PackageReference Include=\"Foo\" Version=\"1.0";
            let line = content.lines().nth(1).unwrap();
            let position = Position::new(1, line.chars().count() as u32);
            assert_eq!(
                eco.fallback_completion_prefix(content, position.into()),
                Some("")
            );
        }

        /// A `<PropertyGroup>` is outside `<ItemGroup>`/`<packages>` entirely — the
        /// section gate itself must reject it, composed through the real trait method.
        #[test]
        fn test_fallback_completion_prefix_multi_line_composition_outside_section() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let eco = NuGetEcosystem::new(cache);
            let content = "<Project>\n  <PropertyGroup>\n    <TargetFramework>net8.0";
            let line = content.lines().nth(2).unwrap();
            let position = Position::new(2, line.chars().count() as u32);
            assert_eq!(
                eco.fallback_completion_prefix(content, position.into()),
                None
            );
        }

        /// #724/#728: whenever the raw-text fallback path reaches a completable prefix at
        /// all, the cursor is already inside an open `Include="`/`id="` attribute value —
        /// `fallback_completion_is_bare` must always report that so the caller inserts the
        /// bare package name instead of a full `<PackageReference .../>` tag that would
        /// nest inside the attribute value it was typed into.
        #[test]
        fn test_fallback_completion_is_bare_always_true() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let eco = NuGetEcosystem::new(cache);
            let content = "<Project>\n  <ItemGroup>\n    <PackageReference Include=\"Newt";
            let line = content.lines().nth(2).unwrap();
            let position = Position::new(2, line.chars().count() as u32);
            assert!(eco.fallback_completion_is_bare(content, position.into()));
        }

        // --- #793 characterization: `generate_completions` dispatch, pinned before the
        // wildcard-match refactor moves the match into `deps-core`.

        #[tokio::test]
        async fn test_generate_completions_package_name_context_below_length_guard_is_empty() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let eco = NuGetEcosystem::new(cache);
            // "F" is below `is_valid_completion_prefix_len`'s 2-char minimum — deterministic
            // without touching api.nuget.org.
            let content = "F";
            let dep = NuGetDependency {
                name: "F".into(),
                name_range: deps_core::Range::new(
                    deps_core::Position::new(0, 0),
                    deps_core::Position::new(0, 1),
                ),
                version_requirement: None,
                version_range: None,
                source: DependencySource::Registry,
                feed_route: None,
                rewrite_restriction: None,
                version_site: crate::types::VersionSite::Literal,
                management: PackageManagement::Direct,
                indirect_version: None,
            };
            let parse_result = NuGetParseResult {
                dependencies: vec![dep],
                uri: deps_core::test_util::test_uri("/test/App.csproj"),
                resolved_chains: Vec::new(),
                blocked_registries: Vec::new(),
                rejected_registries: Vec::new(),
                dependency_truncation: None,
                invalid_declarations: Vec::new(),
                manage_package_versions_centrally: None,
                root_range: deps_core::position::Range::default(),
                imports: Vec::new(),
            };
            let position = Position::new(0, 1);
            let freshness = deps_core::FreshnessSettings::default();

            let context =
                deps_core::completion::detect_completion_context(&parse_result, position, content);
            let deps_core::completion::CompletionContext::PackageName { prefix, range } = context
            else {
                panic!("expected PackageName context, got {context:?}");
            };
            let direct = deps_core::completion::complete_package_names_generic(
                eco.registry.as_ref(),
                &deps_core::test_util::public_query(&prefix).await,
                deps_core::completion::PACKAGE_NAME_COMPLETION_LIMIT,
                range,
            )
            .await;
            let via_dispatch = eco
                .completions(
                    ParsedView::new(&parse_result),
                    position,
                    content,
                    freshness,
                    &deps_core::search_gate::SearchGate::unrestricted(),
                )
                .await;
            assert_eq!(via_dispatch.items, direct);
            assert!(direct.is_empty());
        }

        /// Mirrors `test_complete_versions_gate_blocks_unresolvable_source`: an unresolvable
        /// `CustomRegistry` source must never reach api.nuget.org — the `.expect(0)` mock fails
        /// the test if that endpoint is hit at all.
        #[tokio::test]
        async fn test_generate_completions_version_context_gate_blocks_unresolvable_source() {
            let mut server = mockito::Server::new_async().await;
            let base = server.url();
            let _index_mock = server
                .mock("GET", "/index.json")
                .expect(0)
                .create_async()
                .await;

            let registry = NuGetRegistry::with_service_index_url(
                Arc::new(deps_core::HttpCache::new()),
                format!("{base}/index.json"),
            );
            let eco = NuGetEcosystem::with_registry(registry);

            let dep = dep_with_source(
                "privatepkg",
                DependencySource::CustomRegistry {
                    url: "https://feed.mycorp.example/v3/index.json".to_string(),
                },
                0,
            );
            let parse_result = NuGetParseResult {
                dependencies: vec![dep],
                uri: deps_core::test_util::test_uri("/test/App.csproj"),
                resolved_chains: Vec::new(),
                blocked_registries: Vec::new(),
                rejected_registries: Vec::new(),
                dependency_truncation: None,
                invalid_declarations: Vec::new(),
                manage_package_versions_centrally: None,
                root_range: deps_core::position::Range::default(),
                imports: Vec::new(),
            };
            // #919: `detect_completion_context`'s literal-span guard requires `version_range`'s
            // slice of `content` to actually match `dep_with_source`'s declared
            // `version_requirement` ("1.0.0") — padded to its fixed 10-char-wide range,
            // whitespace-insensitively equal.
            let content = "1.0.0     ";
            // Character 1, not 0: `dep_with_source`'s `name_range` is the zero-width
            // `(line,0)-(line,0)`, which `detect_completion_context` would otherwise match
            // exactly at character 0 before ever reaching `version_range`.
            let position = Position::new(0, 1);
            let freshness = deps_core::FreshnessSettings::default();

            let context =
                deps_core::completion::detect_completion_context(&parse_result, position, content);
            let deps_core::completion::CompletionContext::Version { prefix, .. } = context else {
                panic!("expected Version context, got {context:?}");
            };
            let direct = eco
                .complete_versions(&parse_result, position, &prefix, freshness)
                .await;
            let via_dispatch = eco
                .completions(
                    ParsedView::new(&parse_result),
                    position,
                    content,
                    freshness,
                    &deps_core::search_gate::SearchGate::unrestricted(),
                )
                .await;
            assert_eq!(via_dispatch.items, direct);
            assert!(direct.is_empty());
            _index_mock.assert_async().await;
        }
    }
}
