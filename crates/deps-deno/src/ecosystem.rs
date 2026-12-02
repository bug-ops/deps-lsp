//! Deno ecosystem implementation for deps-lsp (D1).
//!
//! Provides LSP functionality for `deno.json`/`deno.jsonc` files: dependency parsing with
//! position tracking, `jsr:`/`npm:` version lookups via [`crate::registry::DenoRegistry`],
//! inlay hints, hover, code actions, and diagnostics — all via `deps-core`'s generic
//! handlers, with no Deno-specific handler code (FR-010).

#[cfg(feature = "lsp-responses")]
use deps_core::completion::Completions;
use deps_core::{
    ConfigReach, EcosystemBase, Registry, Result, TypedEcosystem, WatchedConfig,
    WatchedConfigEffect,
};
use std::sync::Arc;
#[cfg(feature = "lsp-responses")]
use tower_lsp_server::ls_types::{CompletionItem, Range};

use crate::formatter::DenoFormatter;
use crate::parser::DenoParseResult;
use crate::registry::DenoRegistry;

use deps_npm::NpmRegistry;

/// Leading version-constraint operators stripped from a completion prefix before matching
/// it against registry versions: `node-semver`'s caret, tilde, comparison, and wildcard
/// operators — both JSR and npm specifiers resolve through this grammar (#1137).
///
/// Not extracted into a submodule (unlike this crate's peers with a multi-item completion
/// surface): a single gated const isn't worth a `mod` declaration of its own, since that
/// declaration would itself need a gate — net more gates, not fewer.
#[cfg(feature = "lsp-responses")]
const VERSION_OPERATOR_CHARS: &[char] = &['^', '~', '=', '<', '>', '*'];

/// Deno ecosystem implementation.
///
/// Provides LSP functionality for `deno.json`/`deno.jsonc` files, including:
/// - Dependency parsing with position tracking (`imports` map only, D8)
/// - Version information from the JSR and npm registries, dispatched by
///   [`DenoRegistry`] (D3)
/// - Inlay hints, hover, code actions, and diagnostics via the shared `deps-core`
///   handlers
///
/// In-use versions come from `deno.lock` (schema versions 3-5) via [`crate::lockfile::DenoLockParser`].
pub struct DenoEcosystem {
    registry: Arc<DenoRegistry>,
    formatter: DenoFormatter,
    /// The `.npmrc` reachability policy and memoization cache (#1212) every `parse_manifest`
    /// call threads through to [`crate::parser::parse_deno_json_with_context`]. Defaulted by
    /// [`Self::new`]/[`Self::with_npm`]; set explicitly by [`Self::with_context`] so
    /// `deps_engine::setup::register_ecosystems` can share the same handles it hands
    /// `NpmEcosystem` (mirrors `deps_npm::ecosystem::NpmEcosystem`'s identical `context`
    /// field).
    context: crate::parser::DenoParseContext,
}

impl DenoEcosystem {
    /// Creates a new Deno ecosystem with the given HTTP cache, using a fresh, default
    /// [`crate::parser::DenoParseContext`] — an all-`PublicOnly`-policy, empty-cache context
    /// private to this ecosystem instance. Production use goes through [`Self::with_context`]
    /// instead.
    ///
    /// The same cache backs both halves of the registry facade (M1), deduping plain
    /// cached GETs between `package.json` and `deno.json` for the same npm package. This
    /// does not extend to npm's separate freshness-path packument fetch, which bypasses
    /// `HttpCache` and is memoized per `NpmRegistry` instance — see
    /// [`DenoRegistry::new`](crate::registry::DenoRegistry::new)'s docs for the full
    /// caveat (N4). Use [`Self::with_npm`] to avoid it.
    pub fn new(cache: Arc<deps_core::HttpCache>) -> Self {
        Self {
            registry: Arc::new(DenoRegistry::new(cache)),
            formatter: DenoFormatter,
            context: crate::parser::DenoParseContext::default(),
        }
    }

    /// Creates a new Deno ecosystem sharing an existing [`NpmRegistry`] instance for its
    /// `npm:`-scheme half, instead of building a private one (N4/#312), using a fresh,
    /// default [`crate::parser::DenoParseContext`].
    ///
    /// Used by tests and by `deps-lsp`'s registration when only the `deno` feature (not
    /// `npm`) is enabled; production registration with both features goes through
    /// [`Self::with_context`] instead. See [`DenoRegistry::with_npm`](crate::registry::DenoRegistry::with_npm)
    /// for what sharing the registry itself dedupes.
    #[must_use]
    pub fn with_npm(cache: Arc<deps_core::HttpCache>, npm: NpmRegistry) -> Self {
        Self {
            registry: Arc::new(DenoRegistry::with_npm(cache, npm)),
            formatter: DenoFormatter,
            context: crate::parser::DenoParseContext::default(),
        }
    }

    /// Creates a new Deno ecosystem sharing an existing [`NpmRegistry`] instance and `ctx`'s
    /// `.npmrc` reachability policy and memoization cache (#1212) — the production
    /// constructor, used by `deps_engine::setup::register_ecosystems` so a `.npmrc` file
    /// ancestor-walked once for this workspace is cached and reused across every reparse,
    /// and shared with `NpmEcosystem`'s own identical handles rather than re-read from disk
    /// independently per ecosystem.
    #[must_use]
    pub fn with_context(
        cache: Arc<deps_core::HttpCache>,
        npm: NpmRegistry,
        ctx: crate::parser::DenoParseContext,
    ) -> Self {
        Self {
            registry: Arc::new(DenoRegistry::with_npm(cache, npm)),
            formatter: DenoFormatter,
            context: ctx,
        }
    }

    /// Creates a new Deno ecosystem with `ctx`'s `.npmrc` reachability policy and memoization
    /// cache, building its own private [`NpmRegistry`] from `cache` instead of taking one
    /// (impl-critic #1 follow-up to #1212's S5 fix).
    ///
    /// For a caller that needs to thread a live context through but cannot construct an
    /// [`NpmRegistry`] value itself — `deps_engine::setup::register_ecosystems`'s
    /// deno-without-npm build configuration (`#[cfg(all(feature = "deno", not(feature =
    /// "npm")))]`), whose own `deps-npm` dependency is optional and gated behind its *own*
    /// `npm` feature (off in that configuration), so `deps_npm::NpmRegistry` is not nameable
    /// from that crate at all in that build. `deps-deno` itself always depends on `deps-npm`
    /// unconditionally, so this constructor can build the registry internally where the type
    /// is always nameable (mirrors [`Self::new`]'s identical "build our own" pattern).
    #[must_use]
    pub fn with_context_standalone(
        cache: Arc<deps_core::HttpCache>,
        ctx: crate::parser::DenoParseContext,
    ) -> Self {
        Self {
            registry: Arc::new(DenoRegistry::new(cache)),
            formatter: DenoFormatter,
            context: ctx,
        }
    }

    /// Test-only: wraps an already-constructed [`DenoRegistry`] (e.g. one built via
    /// [`DenoRegistry::with_bases_for_test`](crate::registry::DenoRegistry::with_bases_for_test)
    /// pointed at a mock server) instead of building a live-registry one (#1038).
    #[cfg(test)]
    #[cfg(feature = "lsp-responses")]
    #[must_use]
    pub(crate) fn with_registry_for_test(registry: DenoRegistry) -> Self {
        Self {
            registry: Arc::new(registry),
            formatter: DenoFormatter,
            context: crate::parser::DenoParseContext::default(),
        }
    }

    /// Completes package names by searching whichever registry the typed scheme prefix
    /// (`jsr:`/`npm:`) selects.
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

impl deps_core::ecosystem::private::Sealed for DenoEcosystem {}

const WATCHED_CONFIGS: [WatchedConfig; 1] = [WatchedConfig::new(
    ".npmrc",
    WatchedConfigEffect::ChangesRouting,
    ConfigReach::Subtree,
)];

impl EcosystemBase for DenoEcosystem {
    fn ecosystem_id(&self) -> deps_core::EcosystemId {
        deps_core::EcosystemId::Deno
    }

    fn display_name(&self) -> &'static str {
        "Deno (JSR/npm)"
    }

    fn manifest_filenames(&self) -> &[&'static str] {
        &["deno.json", "deno.jsonc"]
    }

    /// `.npmrc` drives `AlternateRegistry` vs `CustomRegistry` classification for
    /// `npm:`-scope imports (#1202/#1212/#1227), mirroring `NpmEcosystem`.
    fn watched_configs(&self) -> &[WatchedConfig] {
        &WATCHED_CONFIGS
    }

    fn lockfile_filenames(&self) -> &[&'static str] {
        crate::lockfile::LOCKFILE_NAMES
    }

    fn lockfile_provider(&self) -> Option<Arc<dyn deps_core::lockfile::LockFileProvider>> {
        Some(Arc::new(crate::lockfile::DenoLockParser))
    }

    fn registry(&self) -> Arc<dyn Registry> {
        self.registry.clone() as Arc<dyn Registry>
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
        // No quote strip, unlike npm/Composer: the completable text here is the JSON
        // *value* (the specifier), never the alias key, so this can't coincide with a
        // bare `jsr:`/`npm:` prefix — `DenoRegistry::search` no-ops on it harmlessly,
        // and the real work happens via `detect_completion_context` instead.
        Some(extract_prefix(line, position.character))
    }

    fn completion_insert_text(&self, metadata: &dyn deps_core::Metadata) -> Option<String> {
        let name = metadata.name();
        let latest = metadata.latest_version().as_str();
        // D11: the alias key is conventionally the bare name (scheme stripped); the
        // value is the full scheme-qualified specifier.
        let bare = name
            .as_str()
            .split_once(':')
            .map_or(name.as_str(), |(_, rest)| rest);
        // N5: an empty `latest` (a JSR search hit with no `latestVersion`) must not
        // insert a dangling `@^` with nothing after it.
        if latest.is_empty() {
            Some(format!("\"{bare}\": \"{}\"", name.as_str()))
        } else {
            Some(format!("\"{bare}\": \"{}@^{latest}\"", name.as_str()))
        }
    }

    /// Fetches `name`'s (already scheme-qualified, e.g. `"jsr:@std/fs"`) license at
    /// `version` (issue #660/#688) from the JSR per-version API. See
    /// [`crate::registry::DenoRegistry::get_license`].
    fn fetch_license<'a>(
        &'a self,
        name: &'a deps_core::PackageName,
        version: &'a deps_core::ConcreteVersion,
    ) -> deps_core::ecosystem::BoxFuture<'a, Vec<String>> {
        Box::pin(self.registry.get_license(name, version.as_str()))
    }

    /// JSR's package-metadata endpoint returns an author-declared SPDX identifier, but
    /// via a dedicated fetch separate from the hot-path registry response — see
    /// [`deps_core::LicenseSource::FetchedDeclaredSpdx`].
    fn license_source(&self) -> deps_core::LicenseSource {
        deps_core::LicenseSource::FetchedDeclaredSpdx
    }
}

impl TypedEcosystem for DenoEcosystem {
    type Parsed = DenoParseResult;
    type Formatter = DenoFormatter;

    fn own_formatter(&self) -> &DenoFormatter {
        &self.formatter
    }

    fn parse<'a>(
        &'a self,
        content: &'a str,
        uri: &'a url::Url,
    ) -> deps_core::ecosystem::BoxFuture<'a, Result<DenoParseResult>> {
        Box::pin(async move {
            let result = crate::parser::parse_deno_json_with_context(content, uri, &self.context)?;
            // Registers `.npmrc`-resolved alternate indices (#1227), mirroring `NpmEcosystem`.
            for index in result.resolved_registries.clone() {
                self.registry.register_alternate_npm(index);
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
}

/// Checks if `line_number` of `content` is inside deno.json's `imports` mapping, for
/// `deps-lsp`'s raw-text fallback completion (parse-failure path).
fn is_in_dependencies_section(content: &str, line_number: usize) -> bool {
    deps_core::fallback_completion::is_in_json_dependencies(content, line_number, &["imports"])
}

/// Extracts the fallback-completion prefix on `line` up to `character` — no quote
/// strip (see [`DenoEcosystem::fallback_completion_prefix`]'s doc for why).
fn extract_prefix(line: &str, character: u32) -> &str {
    deps_core::fallback_completion::raw_prefix(line, character)
}

#[cfg(test)]
mod tests {
    use super::*;
    use deps_core::{ParsedView, VersionData};
    use std::assert_matches;
    use std::collections::HashMap;

    fn pkg(s: &str) -> deps_core::NormalizedName {
        deps_core::NormalizedName::for_test(s)
    }

    #[test]
    fn test_npmrc_is_watched_with_subtree_reach() {
        let ecosystem = DenoEcosystem::new(Arc::new(deps_core::HttpCache::new()));
        let [config] = ecosystem.watched_configs() else {
            panic!("deno watches exactly .npmrc");
        };
        assert_eq!(config.path_suffix(), ".npmrc");
        assert_eq!(config.reach(), ConfigReach::Subtree);
    }

    /// Spec 076 FR-026/SC-018 (T005): `fallback_edit_excludes_newer` against Deno's REAL
    /// formatter and a real `EcosystemReparse`. Like npm, Deno's `compile_bounded_requirement` shares
    /// `deps_npm::NodeSemverGrammar`, whose default bare-version rendering is exact
    /// (not auto-following), so FR-025's rule is unconditional — one assertion suffices.
    #[tokio::test]
    async fn test_fallback_edit_excludes_newer_pins_writable_bare_exact_rendering() {
        let ecosystem: Arc<dyn deps_core::Ecosystem> =
            Arc::new(DenoEcosystem::new(Arc::new(deps_core::HttpCache::new())));
        let uri = deps_core::test_util::test_uri("/test/deno.json");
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
            let content = format!(r#"{{"imports": {{"@std/fs": "jsr:@std/fs@{requirement}"}}}}"#);
            let verdict = deps_core::test_util::fallback_edit_outcome(
                &ecosystem,
                &DenoFormatter,
                &uri,
                &content,
                "jsr:@std/fs",
                "2.0.0",
                &["2.1.0", "2.0.0", "1.0.0"],
            )
            .await;
            assert_eq!(verdict, expected, "{requirement}");
        }
    }

    // #758: exact-value `Ecosystem` conformance, replacing test_ecosystem_id/
    // test_ecosystem_display_name/test_ecosystem_manifest_filenames/test_as_any.
    deps_core::ecosystem_conformance! {
        mod deno_ecosystem_conformance;
        build: DenoEcosystem::new(Arc::new(deps_core::HttpCache::new()));
        ty: DenoEcosystem;
        id: "deno";
        display_name: "Deno (JSR/npm)";
        manifest_filenames: &["deno.json", "deno.jsonc"];
        lockfile_filenames: &["deno.lock"];
        no_non_registry_fixture: "Deno's non-Registry classification (parser::classify_npm_imports) only fires once a real .npmrc file resolves from disk for an npm: import's scope — the shared macro's fixture has no filesystem backing to supply one. Covered instead by parser::tests::test_npm_scoped_import_resolves_via_npmrc, which builds a real tempfile::tempdir() with a .npmrc and asserts the same gate properties end-to-end.";
    }

    // #1377/#1379/#1391: `deno.json`/`deno.jsonc`'s JSR/npm import-specifier grammar has no
    // placeholder/interpolation syntax of its own, but a manifest pre-processed by external
    // templating (`envsubst`, CI templating, Yeoman-style generators) commonly leaves a
    // `$VAR`/`${VAR}`/`{{ }}`/`@VAR@`/`%VAR%`/`<%= %>`-shaped literal in the version slot —
    // `parse_specifier` isolates just that text (after the `jsr:`/`npm:` scheme and package
    // name) as `version_req`, and neither it nor `classify_npm_imports` special-cases the
    // shape, so it stays a normal registry-sourced `Some(version_requirement)` and reaches
    // `deps_core::edit::plan_vulnerability_fix` directly — depends on
    // `RequirementResolution::bounded_requirement_is_placeholder`'s shared default (`DenoFormatter`
    // has no override). Supersedes the pre-#1377 `no_placeholder_syntax:` marker here, which
    // predated the discovery that an embedded `@version` slot can itself carry one of these
    // shapes (#1354's own "no placeholder grammar" claim covered only the specifier as a
    // whole, not this slot).
    deps_core::unresolved_requirement_conformance! {
        mod deno_unresolved_requirement_conformance;
        build: DenoEcosystem::new(Arc::new(deps_core::HttpCache::new()));
        reachable: true;
        fixture: "deno.json" =>
            r#"{"imports": {
                "std": "jsr:@std/path@${STD_VERSION}",
                "chalk": "npm:chalk@$CHALK_VERSION",
                "mustache": "jsr:@std/fmt@{{ STD_VERSION }}",
                "autoconf": "npm:lodash@@PACKAGE_VERSION@",
                "batch": "npm:left-pad@%LEFT_PAD_VERSION%",
                "erb": "npm:react@<%= REACT_VERSION %>",
                "makefile": "npm:lodash@$(LODASH_VERSION)",
                "msbuild": "npm:chalk@$(CHALK-VERSION)"
            }}"#;
    }

    #[tokio::test]
    async fn test_parse_manifest_valid_json() {
        let cache = Arc::new(deps_core::HttpCache::new());
        let ecosystem = DenoEcosystem::new(cache);
        let uri = deps_core::test_util::test_uri("/test/deno.json");

        let content = r#"{"imports": {"@std/fs": "jsr:@std/fs@^1.0"}}"#;

        let result = ecosystem.parse(content, &uri).await;
        assert!(result.is_ok());
        assert!(!result.unwrap().dependencies.is_empty());
    }

    /// S2 (task #11): proves `DenoEcosystem::parse`'s own registration loop
    /// (`ecosystem.rs:205-210`) — not a manually-called `register_alternate_npm` — is what
    /// wires an `.npmrc`-resolved alternate registry into the shared router. No test called
    /// `register_alternate_npm` from `parse_manifest` before this: deleting that loop left
    /// the whole suite green, since every other alternate-registry test registered the index
    /// by hand. Here the index is registered purely as a side effect of `parse_manifest`.
    #[tokio::test]
    async fn test_parse_manifest_registers_resolved_alternate_registries_1227() {
        use deps_core::net_policy::{RegistryAccessPolicy, WorkspaceRegistryAccess};

        let _guard = deps_core::fs_probe::snapshot_guard_async().await;
        let root = tempfile::tempdir().unwrap();

        let mut alt_server = mockito::Server::new_async().await;
        let alt_mock = alt_server
            .mock("GET", "/@acme-corp/secretpkg")
            .with_status(200)
            .with_body(r#"{"versions": {"1.0.0": {}}}"#)
            .create_async()
            .await;
        std::fs::write(
            root.path().join(".npmrc"),
            format!("@acme-corp:registry={}\n", alt_server.url()),
        )
        .unwrap();

        let mut public_server = mockito::Server::new_async().await;
        let public_mock = public_server
            .mock("GET", mockito::Matcher::Any)
            .expect(0)
            .create_async()
            .await;

        let manifest_path = root.path().join("deno.json");
        let uri = url::Url::from_file_path(&manifest_path).unwrap();
        let content = r#"{"imports": {"secret": "npm:@acme-corp/secretpkg@^1.0.0"}}"#;

        let cache = Arc::new(deps_core::HttpCache::new());
        cache.set_registry_policy(WorkspaceRegistryAccess::All);
        let npm = NpmRegistry::with_public_base_for_test(Arc::clone(&cache), public_server.url());
        let ctx = crate::parser::DenoParseContext::new(
            Arc::new(RegistryAccessPolicy::new(WorkspaceRegistryAccess::All)),
            Arc::new(deps_npm::config::NpmConfigCache::new()),
        );
        let ecosystem = DenoEcosystem::with_context(Arc::clone(&cache), npm, ctx);

        // No manual `register_alternate_npm` call — the registration under test must come
        // solely from `parse_manifest`'s own loop.
        let parse_result = ecosystem.parse(content, &uri).await.unwrap();
        let dep = parse_result
            .dependencies
            .first()
            .expect("one npm: dependency");
        let source = dep.source.clone();
        assert_matches!(
            source,
            deps_core::parser::DependencySource::AlternateRegistry { .. },
            "expected AlternateRegistry classification, got {source:?}"
        );

        let versions = Registry::fetch_versions(
            ecosystem.registry.as_ref(),
            deps_core::VersionQuery {
                name: &dep.name,
                source: &source,
                freshness: deps_core::FreshnessSettings::default(),
                demand: deps_core::PublishTimeDemand::NotRequired,
                deadline: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(versions.len(), 1);

        alt_mock.assert_async().await;
        public_mock.assert_async().await;
    }

    #[tokio::test]
    async fn test_parse_manifest_invalid_json() {
        let cache = Arc::new(deps_core::HttpCache::new());
        let ecosystem = DenoEcosystem::new(cache);
        let uri = deps_core::test_util::test_uri("/test/deno.json");

        let result = ecosystem.parse("{ not valid !!", &uri).await;
        assert!(result.is_err());
    }

    /// #1478: behavioral proof through the real `Ecosystem::generate_diagnostics` entry
    /// point (not just a unit check of the compiled matcher's
    /// `RequirementMatcher::strict_prerelease_exclusion`) — an unsatisfiable requirement
    /// whose only satisfying candidate is a pre-release must render the pre-release hint for
    /// both `npm:` and `jsr:` specifiers in `deno.json`, exactly as `package.json`'s
    /// equivalent `npm` diagnostic already does.
    #[tokio::test]
    async fn test_generate_diagnostics_unsatisfiable_includes_prerelease_hint_for_npm_and_jsr() {
        let cache = Arc::new(deps_core::HttpCache::new());
        let ecosystem = DenoEcosystem::new(cache);
        let uri = deps_core::test_util::test_uri("/test/deno.json");

        let content = r#"{"imports": {
            "ts": "npm:typescript@^2.0.0",
            "fmt": "jsr:@std/fmt@^3.0.0"
        }}"#;
        let parse_result = ecosystem.parse(content, &uri).await.unwrap();

        let mut cached_versions = HashMap::new();
        cached_versions.insert(
            pkg("npm:typescript"),
            deps_core::lsp_helpers::PackageVersions::new(
                deps_core::ConcreteVersion::new("1.9.0"),
                Arc::from(vec![
                    deps_core::ConcreteVersion::new("2.0.0-rc.1"),
                    deps_core::ConcreteVersion::new("1.9.0"),
                ]),
            ),
        );
        cached_versions.insert(
            pkg("jsr:@std/fmt"),
            deps_core::lsp_helpers::PackageVersions::new(
                deps_core::ConcreteVersion::new("1.9.0"),
                Arc::from(vec![
                    deps_core::ConcreteVersion::new("3.0.0-rc.1"),
                    deps_core::ConcreteVersion::new("1.9.0"),
                ]),
            ),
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

        let npm_message = diagnostics
            .iter()
            .find(|d| d.message().contains("2.0.0-rc.1"))
            .map(|d| d.message())
            .expect("npm: unsatisfiable diagnostic with matching pre-release must fire");
        assert!(
            npm_message.contains("pre-release"),
            "npm: message must mention the matching pre-release, got: {npm_message}"
        );

        let jsr_message = diagnostics
            .iter()
            .find(|d| d.message().contains("3.0.0-rc.1"))
            .map(|d| d.message())
            .expect("jsr: unsatisfiable diagnostic with matching pre-release must fire");
        assert!(
            jsr_message.contains("pre-release"),
            "jsr: message must mention the matching pre-release, got: {jsr_message}"
        );
    }

    #[test]
    fn test_is_in_dependencies_section_imports() {
        let content = "{\n  \"name\": \"test\",\n  \"imports\": {\n    \"@std/fs\": \"jsr:@std/fs@^1.0\"\n  }\n}";
        assert!(is_in_dependencies_section(content, 3));
        assert!(!is_in_dependencies_section(content, 1));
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
    fn test_completion_insert_text_strips_scheme_for_alias_key() {
        let cache = Arc::new(deps_core::HttpCache::new());
        let ecosystem = DenoEcosystem::new(cache);
        let meta = MockMetadata {
            name: deps_core::PackageName::new("jsr:@std/fs"),
            latest_version: "1.0.24".into(),
        };
        assert_eq!(
            ecosystem.completion_insert_text(&meta),
            Some("\"@std/fs\": \"jsr:@std/fs@^1.0.24\"".to_string())
        );
    }

    #[test]
    fn test_completion_insert_text_npm_scheme() {
        let cache = Arc::new(deps_core::HttpCache::new());
        let ecosystem = DenoEcosystem::new(cache);
        let meta = MockMetadata {
            name: deps_core::PackageName::new("npm:react"),
            latest_version: "18.3.1".into(),
        };
        assert_eq!(
            ecosystem.completion_insert_text(&meta),
            Some("\"react\": \"npm:react@^18.3.1\"".to_string())
        );
    }

    /// N5: a JSR search hit lacking `latestVersion` must not insert a dangling `@^`.
    #[test]
    fn test_completion_insert_text_empty_latest_omits_version_clause() {
        let cache = Arc::new(deps_core::HttpCache::new());
        let ecosystem = DenoEcosystem::new(cache);
        let meta = MockMetadata {
            name: deps_core::PackageName::new("jsr:@std/fs"),
            latest_version: "".into(),
        };
        assert_eq!(
            ecosystem.completion_insert_text(&meta),
            Some("\"@std/fs\": \"jsr:@std/fs\"".to_string())
        );
    }

    #[cfg(feature = "lsp-responses")]
    mod lsp_tests {
        use super::*;

        use tower_lsp_server::ls_types::Position;

        // #758: the shared completion-prefix-length guard, replacing
        // test_complete_package_names_minimum_prefix (which only checked a 1-character prefix).
        deps_core::completion_guard_conformance! {
            mod deno_completion_guard_conformance;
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
            mod deno_operator_chars_conformance;
            ecosystem: "deno";
            operator_chars: VERSION_OPERATOR_CHARS;
            required: &['^', '~', '=', '<', '>', '*'];
        }

        #[tokio::test]
        async fn test_generate_completions_no_context() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = DenoEcosystem::new(cache);
            let uri = deps_core::test_util::test_uri("/test/deno.json");

            let content = r#"{"name": "test"}"#;
            let parse_result = ecosystem.parse(content, &uri).await.unwrap();
            let position = Position::new(0, 0);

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

        /// #1038: uses a mockito 404 instead of the live `jsr.io`, so a regression that makes
        /// zero requests (and so also produces an empty result) can no longer pass vacuously —
        /// `mock.assert_async()` requires the request to actually have been made.
        #[tokio::test]
        async fn test_complete_versions_unknown_package() {
            let mut server = mockito::Server::new_async().await;
            let mock = server
                .mock("GET", "/@this-scope/does-not-exist-12345/meta.json")
                .with_status(404)
                .create_async()
                .await;
            // A `jsr:`-scheme package must never fall through to the `npm:` half (#1038 M3):
            // a separate mock server with `.expect(0)` pins that, rather than the previous
            // unexplained `http://127.0.0.1:1` sentinel, which would have silently turned a
            // jsr->npm-fallback regression into a connect-refused error instead of a test failure.
            let mut npm_server = mockito::Server::new_async().await;
            let npm_mock = npm_server
                .mock("GET", mockito::Matcher::Any)
                .expect(0)
                .create_async()
                .await;
            let cache = Arc::new(deps_core::HttpCache::new());
            let npm = NpmRegistry::with_public_base_for_test(Arc::clone(&cache), npm_server.url());
            let registry = DenoRegistry::with_bases_for_test(
                Arc::clone(&cache),
                npm,
                server.url(),
                server.url(),
            );
            let ecosystem = DenoEcosystem::with_registry_for_test(registry);

            // Exercises `DenoRegistry`'s own jsr/npm scheme routing directly through the public
            // `complete_versions_generic_from` entry point, rather than through
            // `DenoEcosystem::complete_versions` (position-based since #1136, needing a real
            // manifest fixture this test has no other reason to build).
            let results = deps_core::completion::complete_versions_generic_from(
                ecosystem.ecosystem_id(),
                ecosystem.registry.as_ref(),
                &DenoFormatter,
                &deps_core::PackageName::new("jsr:@this-scope/does-not-exist-12345"),
                &deps_core::parser::DependencySource::Registry,
                "1.0",
                VERSION_OPERATOR_CHARS,
                deps_core::FreshnessSettings::default(),
                &deps_core::SelectionContext::none(),
            )
            .await;
            mock.assert_async().await;
            npm_mock.assert_async().await;
            assert!(results.is_empty());
        }

        /// Composition regression guard (#390/#282 bug class): proves `line_at` +
        /// `is_in_json_dependencies` compose correctly through the real trait method on
        /// realistic multi-line content — no quote strip, unlike npm/Composer (see
        /// `DenoEcosystem::fallback_completion_prefix`'s doc for why).
        #[test]
        fn test_fallback_completion_prefix_multi_line_composition() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = DenoEcosystem::new(cache);
            let content =
                "{\n  \"name\": \"test\",\n  \"imports\": {\n    \"@std/fs\": \"jsr:@std/f";
            let line = content.lines().nth(3).unwrap();
            let position = Position::new(3, line.chars().count() as u32);
            assert_eq!(
                ecosystem.fallback_completion_prefix(content, position.into()),
                Some("\"@std/fs\": \"jsr:@std/f")
            );
        }
    }
}
