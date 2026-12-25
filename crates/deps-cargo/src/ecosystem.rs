//! Cargo ecosystem implementation for deps-lsp.
//!
//! This module implements the `Ecosystem` trait for Cargo/Rust projects,
//! providing LSP functionality for `Cargo.toml` files.

use std::sync::Arc;
use url::Url;

use crate::types::DependencySource;
#[cfg(feature = "lsp-responses")]
use deps_core::completion::Completions;
use deps_core::{
    ConfigReach, EcosystemBase, Registry, Result, TypedEcosystem, WatchedConfig,
    WatchedConfigEffect,
};

use crate::config::RegistryCredentials;
use crate::formatter::CargoFormatter;
use crate::parser::{CargoParseContext, CargoParseResult};
use crate::registry::CargoRegistry;

#[cfg(feature = "lsp-responses")]
mod lsp;
#[cfg(feature = "lsp-responses")]
use lsp::VERSION_OPERATOR_CHARS;

/// Cargo ecosystem implementation.
///
/// Provides LSP functionality for Cargo.toml files, including:
/// - Dependency parsing with position tracking
/// - Version information from crates.io
/// - Inlay hints for latest versions
/// - Hover tooltips with package metadata
/// - Code actions for version updates
/// - Diagnostics for unknown/yanked packages
pub struct CargoEcosystem {
    registry: Arc<CargoRegistry>,
    formatter: CargoFormatter,
    /// The reachability policy (spec #443) and `.cargo/config.toml` memoization cache (spec
    /// NFR-005) every `parse_manifest` call threads through to
    /// [`crate::parser::parse_cargo_toml_with_context`]. Defaulted by [`Self::new`]; set
    /// explicitly by [`Self::with_context`] so `deps_engine::setup::register_ecosystems` can share
    /// one process-wide policy handle with `ServerState`.
    context: CargoParseContext,
}

impl CargoEcosystem {
    /// Creates a new Cargo ecosystem with the given HTTP cache, using a fresh, default
    /// [`CargoParseContext`] — an all-`PublicOnly`-policy, empty-cache context private to
    /// this ecosystem instance. Production use goes through [`Self::with_context`] instead,
    /// so the policy handle is shared with `ServerState` and live-updatable via
    /// `workspace/didChangeConfiguration`.
    pub fn new(cache: Arc<deps_core::HttpCache>) -> Self {
        Self::with_context(cache, CargoParseContext::default())
    }

    /// Creates a new Cargo ecosystem sharing `ctx`'s reachability policy and config-file
    /// cache — the production constructor (plan-1b §1.6), used by
    /// `deps_engine::setup::register_ecosystems` so `initialize`/`workspace/didChangeConfiguration`
    /// can update the same `Arc<RegistryAccessPolicy>` this ecosystem's every parse reads.
    pub fn with_context(cache: Arc<deps_core::HttpCache>, ctx: CargoParseContext) -> Self {
        Self {
            registry: Arc::new(CargoRegistry::new(cache)),
            formatter: CargoFormatter,
            context: ctx,
        }
    }

    /// Test-only: wraps an already-constructed [`CargoRegistry`] (e.g. one built via
    /// [`CargoRegistry::with_crates_io_for_test`] pointed at a mock server) instead of
    /// building a live-registry one (#1045).
    #[cfg(test)]
    #[cfg(feature = "lsp-responses")]
    #[must_use]
    pub(crate) fn with_registry_for_test(registry: CargoRegistry) -> Self {
        Self {
            registry: Arc::new(registry),
            formatter: CargoFormatter,
            context: CargoParseContext::default(),
        }
    }
}

impl deps_core::ecosystem::private::Sealed for CargoEcosystem {}

/// `.cargo/config.toml` carries the registry routing and the publish-age window, both resolved
/// at parse time and invisible to a requirement diff, so a change re-parses and re-fetches.
const WATCHED_CONFIGS: [WatchedConfig; 1] = [WatchedConfig::new(
    ".cargo/config.toml",
    WatchedConfigEffect::ChangesRouting,
    ConfigReach::Subtree,
)];

impl EcosystemBase for CargoEcosystem {
    fn ecosystem_id(&self) -> deps_core::EcosystemId {
        deps_core::EcosystemId::Cargo
    }

    fn display_name(&self) -> &'static str {
        "Cargo (Rust)"
    }

    fn manifest_filenames(&self) -> &[&'static str] {
        &["Cargo.toml"]
    }

    fn lockfile_filenames(&self) -> &[&'static str] {
        &["Cargo.lock"]
    }

    fn watched_configs(&self) -> &[WatchedConfig] {
        &WATCHED_CONFIGS
    }

    fn registry(&self) -> Arc<dyn Registry> {
        self.registry.clone() as Arc<dyn Registry>
    }

    fn queries_operator_registry(&self, source: &DependencySource) -> bool {
        let DependencySource::AlternateRegistry {
            index,
            mirrors_public_registry: false,
        } = source
        else {
            return false;
        };
        self.registry
            .alternate_client(index)
            .is_some_and(|client| client.is_confined())
    }

    fn lockfile_provider(&self) -> Option<Arc<dyn deps_core::lockfile::LockFileProvider>> {
        Some(Arc::new(crate::lockfile::CargoLockParser))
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

    fn completion_insert_text(&self, metadata: &dyn deps_core::Metadata) -> Option<String> {
        let name = metadata.name();
        let latest = metadata.latest_version().as_str();
        // The key is quoted, not bare: a bare TOML key containing `.` (allowed by
        // `is_safe_package_name` for Cargo crate names) expands into a nested table
        // instead of a dependency entry — quoting closes that dotted-key injection.
        Some(format!("\"{}\" = \"{latest}\"", name.as_str()))
    }
}

impl TypedEcosystem for CargoEcosystem {
    type Parsed = CargoParseResult;
    type Formatter = CargoFormatter;

    fn own_formatter(&self) -> &CargoFormatter {
        &self.formatter
    }

    fn parse<'a>(
        &'a self,
        content: &'a str,
        uri: &'a Url,
    ) -> deps_core::ecosystem::BoxFuture<'a, Result<CargoParseResult>> {
        Box::pin(async move {
            let result = crate::parser::parse_cargo_toml_with_context(content, uri, &self.context)?;
            // Registers every alternate index this parse resolved (FR-002), with its credential
            // unless the context withholds them. See `CargoParseResult::resolved_registries`.
            for index in result.resolved_registries.clone() {
                self.registry
                    .register_alternate(match self.context.registry_credentials() {
                        RegistryCredentials::Attach => index,
                        RegistryCredentials::Withhold { .. } => index.without_credential(),
                    });
            }
            Ok(result)
        })
    }

    #[cfg(feature = "lsp-responses")]
    fn version_operator_chars(&self) -> &'static [char] {
        VERSION_OPERATOR_CHARS
    }

    #[cfg(feature = "lsp-responses")]
    fn complete_feature<'a>(
        &'a self,
        request: deps_core::completion::CompletionRequest<'a, CargoParseResult>,
        package_name: deps_core::PackageName,
        prefix: String,
    ) -> deps_core::ecosystem::BoxFuture<'a, Completions> {
        Box::pin(async move {
            self.complete_features(&request.parsed, &package_name, &prefix)
                .await
        })
    }
}

/// Checks if `line_number` of `content` is inside a Cargo `[dependencies]`-like
/// section, for `deps-lsp`'s raw-text fallback completion (parse-failure path).
fn is_in_dependencies_section(content: &str, line_number: usize) -> bool {
    deps_core::fallback_completion::is_in_toml_dependencies(content, line_number)
}

/// Extracts the fallback-completion prefix on `line` up to `character` — a bare TOML
/// key, with no manifest-syntax wrapper to strip (unlike PyPI's TOML array-element or
/// npm's JSON-key shapes).
fn extract_prefix(line: &str, character: u32) -> &str {
    deps_core::fallback_completion::raw_prefix(line, character)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn watches_the_cargo_config_file_for_routing_changes() {
        let ecosystem = CargoEcosystem::new(Arc::new(deps_core::HttpCache::new()));
        let configs: Vec<_> = ecosystem
            .watched_configs()
            .iter()
            .map(|c| (c.path_suffix(), c.effect(), c.reach()))
            .collect();
        assert_eq!(
            configs,
            [(
                ".cargo/config.toml",
                WatchedConfigEffect::ChangesRouting,
                ConfigReach::Subtree
            )]
        );
    }

    // #758: exact-value `Ecosystem` conformance, replacing several hand-written tests. Does
    // not replace registry.rs's `test_registry_creation`, which constructs `CratesIoRegistry`
    // directly — a different type from `Ecosystem::registry()`'s `Arc<dyn Registry>`.
    deps_core::ecosystem_conformance! {
        mod cargo_ecosystem_conformance;
        build: CargoEcosystem::new(Arc::new(deps_core::HttpCache::new()));
        ty: CargoEcosystem;
        id: "cargo";
        display_name: "Cargo (Rust)";
        manifest_filenames: &["Cargo.toml"];
        lockfile_filenames: &["Cargo.lock"];
        non_registry_fixture: "Cargo.toml" => "[dependencies]\nlocal-crate = { path = \"../local-crate\" }\n";
    }

    // #1374/#1379/#1391: Cargo.toml's TOML grammar has no placeholder/interpolation syntax of
    // its own, but a manifest pre-processed by external templating (`envsubst`, CI templating,
    // cookiecutter-style generators) commonly leaves an unresolved `$VAR`/`${VAR}`/`{{ }}`/
    // `@VAR@`/`%VAR%`/`<%= %>`-shaped literal in the version slot; the TOML parser has no way
    // to distinguish that from an ordinary string, so it stays a normal
    // `Some(version_requirement)` and reaches `deps_core::edit::plan_vulnerability_fix`
    // directly — guarded by `RequirementResolution::bounded_requirement_is_placeholder`'s shared
    // default (`CargoFormatter` has no override), consulted via
    // `deps_core::edit::requirement_is_placeholder_for`.
    deps_core::unresolved_requirement_conformance! {
        mod cargo_unresolved_requirement_conformance;
        build: CargoEcosystem::new(Arc::new(deps_core::HttpCache::new()));
        reachable: true;
        fixture: "Cargo.toml" =>
            "[dependencies]\n\
             serde = \"${SERDE}\"\n\
             tokio = \"{{ TOKIO_VERSION }}\"\n\
             regex = \"@REGEX_VERSION@\"\n\
             rand = \"%RAND_VERSION%\"\n\
             clap = \"<%= CLAP_VERSION %>\"\n\
             anyhow = \"$(ANYHOW_VERSION)\"\n\
             thiserror = \"$(THISERROR-VERSION)\"\n";
    }

    fn pkg(s: &str) -> deps_core::PackageName {
        deps_core::PackageName::new(s)
    }

    /// Spec 076 FR-026/SC-018 (T005): `fallback_edit_excludes_newer` against Cargo's REAL
    /// formatter and a real `EcosystemReparse`, pinning the exact probe values architect/critic
    /// review verified empirically (spec 076 tasks.md T003's "Test location" note). Cargo's
    /// bare requirement renders as an implicit caret, so FR-025's rule is conditional on the
    /// fresh version's position — both sub-cases (in-range fails closed, out-of-range writes)
    /// are pinned here, round-4 critic M5.
    async fn fallback_edit_outcome(
        req: &str,
        fallback: &str,
        available: &[&str],
    ) -> deps_core::lsp_helpers::FallbackEditVerdict {
        let ecosystem: Arc<dyn deps_core::Ecosystem> =
            Arc::new(CargoEcosystem::new(Arc::new(deps_core::HttpCache::new())));
        let content = format!("[dependencies]\npkg = \"{req}\"\n");
        let uri = deps_core::test_util::test_uri("/test/Cargo.toml");
        deps_core::test_util::fallback_edit_outcome(
            &ecosystem,
            &CargoFormatter,
            &uri,
            &content,
            "pkg",
            fallback,
            available,
        )
        .await
    }

    #[tokio::test]
    async fn test_fallback_edit_excludes_newer_pins_d0_in_range_downgrade() {
        // R0 "1.5" (implicit ^1.5)'s own floor among the listed versions is 1.5.0 (newer,
        // higher-index-lower position than the 1.0.0 fallback) — writing 1.0.0 would be a
        // genuine downgrade from what R0 already resolves to unedited, so d0 rejects before
        // any re-parse. Corrected for #1564/#1561's floor-comparison fix: unlike the pre-fix
        // "any newer entry also matches" reading, this no longer fires just because R0 also
        // admits something newer than the fallback within its own range.
        assert_eq!(
            fallback_edit_outcome("1.5", "1.0.0", &["1.6.0", "1.5.0", "1.0.0"]).await,
            deps_core::lsp_helpers::FallbackEditVerdict::Rejected(
                deps_core::lsp_helpers::FallbackEditRejection::OriginalResolvesPastFallback
            )
        );
    }

    #[tokio::test]
    async fn test_fallback_edit_excludes_newer_pins_d1_in_range_auto_follow() {
        // R0 "1.0" (implicit ^1.0) does not itself admit the 2.0.0 fallback (c0 does not
        // short-circuit) and its own floor among the listed versions, 1.5.0, sits at an older
        // position than the fallback, so d0 passes too. The written edit ("2.0.0", implicit
        // ^2.0.0) then auto-follows into the fresh 2.1.0 — spec 076's own S1 protection (d1),
        // which #1565's single-phase guard never had.
        assert_eq!(
            fallback_edit_outcome("1.0", "2.0.0", &["2.1.0", "2.0.0", "1.5.0"]).await,
            deps_core::lsp_helpers::FallbackEditVerdict::Rejected(
                deps_core::lsp_helpers::FallbackEditRejection::EditedAdmitsNewer
            )
        );
    }

    #[tokio::test]
    async fn test_fallback_edit_excludes_newer_pins_writable_out_of_range() {
        // The written edit ("1.1.0", implicit ^1.1.0) excludes the fresh 3.0.0 — writable.
        assert_eq!(
            fallback_edit_outcome("1.0", "1.1.0", &["3.0.0", "1.1.0"]).await,
            deps_core::lsp_helpers::FallbackEditVerdict::Writable
        );
    }

    #[test]
    fn test_is_in_dependencies_section_basic() {
        let content = "\n[dependencies]\nserde\n";
        assert!(is_in_dependencies_section(content, 2));
        assert!(!is_in_dependencies_section(content, 0));
    }

    #[test]
    fn test_is_in_dependencies_section_wrong_section() {
        let content = "\n[package]\nname = \"test\"\n\n[profile.release]\nopt-level = 3\n";
        assert!(!is_in_dependencies_section(content, 2));
        assert!(!is_in_dependencies_section(content, 5));
    }

    #[test]
    fn test_extract_prefix_cursor_beyond_line() {
        let line = "serde";
        assert_eq!(extract_prefix(line, 100), "serde");
    }

    #[test]
    fn test_extract_prefix_leaves_quotes_unstripped() {
        // Cargo keys are typed unquoted, so a leading `"` should never appear in
        // practice, but the strip must stay scoped: unlike PyPI's TOML array-element
        // shape, Cargo does not strip surrounding quotes.
        let line = "\"expr";
        assert_eq!(extract_prefix(line, line.len() as u32), "\"expr");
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
    fn test_completion_insert_text_quotes_key_and_version() {
        let cache = Arc::new(deps_core::HttpCache::new());
        let ecosystem = CargoEcosystem::new(cache);
        let meta = MockMetadata {
            name: pkg("serde"),
            latest_version: "1.0.214".into(),
        };
        assert_eq!(
            ecosystem.completion_insert_text(&meta),
            Some("\"serde\" = \"1.0.214\"".to_string())
        );
    }

    /// S1: a bare TOML key containing `.` (legal — real crate names can use it)
    /// expands into a nested table instead of a dependency entry
    /// (`serde.path = "vendor"` parses as `serde = { path = "vendor" }`). Quoting the
    /// key keeps the dotted name a single dependency entry.
    #[test]
    fn test_completion_insert_text_dotted_name_quotes_toml_key() {
        let cache = Arc::new(deps_core::HttpCache::new());
        let ecosystem = CargoEcosystem::new(cache);
        let meta = MockMetadata {
            name: pkg("some.crate"),
            latest_version: "6.1".into(),
        };
        assert_eq!(
            ecosystem.completion_insert_text(&meta),
            Some("\"some.crate\" = \"6.1\"".to_string())
        );
    }

    #[cfg(feature = "lsp-responses")]
    mod lsp_tests {
        use super::*;
        use crate::parser::CargoParseResult;
        use deps_core::{NormalizedName, ParsedView};

        use crate::registry::CratesIoRegistry;

        use crate::types::{CargoDependency, CargoDependencySection, DependencySource};

        use deps_core::{EcosystemConfig, PackageVersions, VersionData};

        use std::collections::HashMap;

        use tower_lsp_server::ls_types::{InlayHintLabel, Position, Range};

        deps_core::complete_versions_test_shim!(CargoEcosystem);

        // #758: the shared completion-prefix-length guard, replacing two hand-written tests.
        // The mock registry stands in for `self.registry`, calling the same shared guard with
        // the same `limit: 20` — without it, an always-offline real registry couldn't
        // distinguish "the guard rejected this prefix" from "the network call failed" (M1).
        deps_core::completion_guard_conformance! {
            mod cargo_completion_guard_conformance;
            complete: |registry: &dyn deps_core::Registry, prefix: deps_core::search_gate::PublicQuery| -> std::pin::Pin<
                Box<dyn std::future::Future<Output = Vec<tower_lsp_server::ls_types::CompletionItem>> + Send + '_>,
            > {
                // Boxed: `complete_package_names_generic`'s `impl Future` borrows `registry`
                // across the `.await`, which a plain `Fn(..) -> Fut` can't express per-call.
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
        // own doc comment (`semver::VersionReq`'s operator set), so an edit to one without the
        // other fails loudly instead of silently degrading completion.
        deps_core::operator_chars_conformance! {
            mod cargo_operator_chars_conformance;
            ecosystem: "cargo";
            operator_chars: VERSION_OPERATOR_CHARS;
            required: &['^', '~', '=', '<', '>', '*'];
        }

        // #1136: a dependency whose source is an unregistered custom registry must yield zero
        // version completions and never reach `CratesIoRegistry` — the mock's `.expect(0)`
        // fails the test if the gate is ever bypassed, not just if the result happens to come
        // back empty.
        deps_core::completion_source_gate_conformance! {
            mod cargo_completion_source_gate_conformance;
            build: async {
                let mut server = mockito::Server::new_async().await;
                let mock = server
                    .mock("GET", mockito::Matcher::Any)
                    .expect(0)
                    .create_async()
                    .await;
                let cache = Arc::new(deps_core::HttpCache::new());
                let crates_io = CratesIoRegistry::with_base_for_test(Arc::clone(&cache), &server.url());
                let registry = CargoRegistry::with_crates_io_for_test(Arc::clone(&cache), crates_io);
                let eco = CargoEcosystem::with_registry_for_test(registry);
                (eco, mock, server)
            };
            manifest: "Cargo.toml" => "[dependencies]\ninternal-crate = { version = \"1.0\", registry = \"my-corp\" }\n";
        }

        /// Mock dependency for testing
        fn mock_dependency(
            name: &str,
            version: Option<&str>,
            name_line: u32,
            version_line: u32,
        ) -> CargoDependency {
            CargoDependency {
                name: name.into(),
                name_range: Range::new(
                    Position::new(name_line, 0),
                    Position::new(name_line, name.len() as u32),
                )
                .into(),
                version_req: version.map(Into::into),
                version_range: version.map(|_| {
                    Range::new(
                        Position::new(version_line, 0),
                        Position::new(version_line, 10),
                    )
                    .into()
                }),
                features: vec![],
                features_range: None,
                source: DependencySource::Registry,
                section: CargoDependencySection::Dependencies,
                package: None,
                custom_registry_origin: None,
                native_cooldown: None,
            }
        }

        fn parse_result(dependencies: Vec<CargoDependency>) -> CargoParseResult {
            CargoParseResult {
                dependencies,
                workspace_root: None,
                uri: deps_core::test_util::test_uri("/test/Cargo.toml"),
                resolved_registries: vec![],
                blocked_registries: vec![],
                rejected_registries: vec![],
                dependency_truncation: None,
                invalid_declarations: vec![],
            }
        }

        /// A parse result with no dependencies — `resolve_completion_source` reports
        /// `NotInManifest` for any name against it, so `complete_features` falls back to its
        /// pre-existing crates.io-only behavior. Used by tests below that only exercise
        /// `complete_features` (`complete_versions` is now position-based; see `mock_dependency`).
        fn empty_parse_result() -> CargoParseResult {
            parse_result(vec![])
        }

        #[test]
        fn test_generate_inlay_hints_up_to_date_exact_match() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = CargoEcosystem::new(cache);

            let parse_result = parse_result(vec![mock_dependency("serde", Some("1.0.214"), 5, 5)]);

            let mut cached_versions = HashMap::new();
            cached_versions.insert(
                NormalizedName::for_test("serde"),
                PackageVersions::latest_only("1.0.214"),
            );

            let config = EcosystemConfig::default();

            let mut resolved_versions = HashMap::new();
            resolved_versions.insert(NormalizedName::for_test("serde"), "1.0.214".into());
            let hints = tokio_test::block_on(ecosystem.inlay_hints(
                ParsedView::new(&parse_result),
                VersionData::new(&cached_versions, &resolved_versions),
                deps_core::FreshnessSettings::Disabled,
                deps_core::LoadingState::Loaded,
                &config,
            ));

            assert_eq!(hints.len(), 1);
            match &hints[0].label {
                InlayHintLabel::String(s) => assert_eq!(s, "✅ 1.0.214"),
                _ => panic!("Expected String label"),
            }
        }

        #[test]
        fn test_generate_inlay_hints_up_to_date_caret_version() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = CargoEcosystem::new(cache);

            let parse_result = parse_result(vec![mock_dependency("serde", Some("^1.0"), 5, 5)]);

            let mut cached_versions = HashMap::new();
            cached_versions.insert(
                NormalizedName::for_test("serde"),
                PackageVersions::latest_only("1.0.214"),
            );

            let config = EcosystemConfig::default();

            let mut resolved_versions = HashMap::new();
            resolved_versions.insert(NormalizedName::for_test("serde"), "1.0.214".into());
            let hints = tokio_test::block_on(ecosystem.inlay_hints(
                ParsedView::new(&parse_result),
                VersionData::new(&cached_versions, &resolved_versions),
                deps_core::FreshnessSettings::Disabled,
                deps_core::LoadingState::Loaded,
                &config,
            ));

            assert_eq!(hints.len(), 1);
            match &hints[0].label {
                InlayHintLabel::String(s) => assert_eq!(s, "✅ 1.0.214"),
                _ => panic!("Expected String label"),
            }
        }

        #[test]
        fn test_generate_inlay_hints_needs_update() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = CargoEcosystem::new(cache);

            let parse_result = parse_result(vec![mock_dependency("serde", Some("1.0.100"), 5, 5)]);

            let mut cached_versions = HashMap::new();
            cached_versions.insert(
                NormalizedName::for_test("serde"),
                PackageVersions::latest_only("1.0.214"),
            );

            let config = EcosystemConfig::default();

            let resolved_versions = HashMap::new();
            let hints = tokio_test::block_on(ecosystem.inlay_hints(
                ParsedView::new(&parse_result),
                VersionData::new(&cached_versions, &resolved_versions),
                deps_core::FreshnessSettings::Disabled,
                deps_core::LoadingState::Loaded,
                &config,
            ));

            assert_eq!(hints.len(), 1);
            match &hints[0].label {
                InlayHintLabel::String(s) => assert_eq!(s, "❌ 1.0.214"),
                _ => panic!("Expected String label"),
            }
        }

        #[test]
        fn test_generate_inlay_hints_hide_up_to_date() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = CargoEcosystem::new(cache);

            let parse_result = parse_result(vec![mock_dependency("serde", Some("1.0.214"), 5, 5)]);

            let mut cached_versions = HashMap::new();
            cached_versions.insert(
                NormalizedName::for_test("serde"),
                PackageVersions::latest_only("1.0.214"),
            );

            let config = EcosystemConfig::default().with_show_up_to_date_hints(false);

            // Up to date, but show_up_to_date_hints is false — hint must still be suppressed.
            let mut resolved_versions = HashMap::new();
            resolved_versions.insert(NormalizedName::for_test("serde"), "1.0.214".into());
            let hints = tokio_test::block_on(ecosystem.inlay_hints(
                ParsedView::new(&parse_result),
                VersionData::new(&cached_versions, &resolved_versions),
                deps_core::FreshnessSettings::Disabled,
                deps_core::LoadingState::Loaded,
                &config,
            ));

            assert_eq!(hints.len(), 0);
        }

        #[test]
        fn test_generate_inlay_hints_no_version_range() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = CargoEcosystem::new(cache);

            let mut dep = mock_dependency("serde", Some("1.0.214"), 5, 5);
            dep.version_range = None;

            let parse_result = parse_result(vec![dep]);

            let mut cached_versions = HashMap::new();
            cached_versions.insert(
                NormalizedName::for_test("serde"),
                PackageVersions::latest_only("1.0.214"),
            );

            let config = EcosystemConfig::default();

            let resolved_versions = HashMap::new();
            let hints = tokio_test::block_on(ecosystem.inlay_hints(
                ParsedView::new(&parse_result),
                VersionData::new(&cached_versions, &resolved_versions),
                deps_core::FreshnessSettings::Disabled,
                deps_core::LoadingState::Loaded,
                &config,
            ));

            assert_eq!(hints.len(), 0);
        }

        #[test]
        fn test_generate_inlay_hints_caret_edge_case() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = CargoEcosystem::new(cache);

            // "^" alone must not panic; unrecognised text gets no verdict, so no hint (#2643).
            let dep = mock_dependency("serde", Some("^"), 5, 5);

            let parse_result = parse_result(vec![dep]);

            let mut cached_versions = HashMap::new();
            cached_versions.insert(
                NormalizedName::for_test("serde"),
                PackageVersions::latest_only("1.0.214"),
            );

            let config = EcosystemConfig::default();

            let resolved_versions = HashMap::new();
            let hints = tokio_test::block_on(ecosystem.inlay_hints(
                ParsedView::new(&parse_result),
                VersionData::new(&cached_versions, &resolved_versions),
                deps_core::FreshnessSettings::Disabled,
                deps_core::LoadingState::Loaded,
                &config,
            ));

            assert!(hints.is_empty());
        }

        #[tokio::test]
        async fn test_package_name_completion_context_has_real_range() {
            // Regression test for #232: the textEdit range for a package-name completion
            // must be the real name token span, not the (0,0)-(0,0) placeholder.
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = CargoEcosystem::new(cache);
            let content = "[dependencies]\nserd = \"1.0\"\n";
            let uri = deps_core::test_util::test_uri("/test/Cargo.toml");

            let parse_result = ecosystem.parse(content, &uri).await.unwrap();
            let position = Position::new(1, 3); // cursor after "ser" in "serd"

            let context =
                deps_core::completion::detect_completion_context(&parse_result, position, content);

            match context {
                deps_core::completion::CompletionContext::PackageName { prefix, range } => {
                    assert_eq!(prefix, "ser");
                    assert_ne!(range, Range::default());
                    assert_eq!(range, Range::new(Position::new(1, 0), Position::new(1, 4)));
                }
                other => panic!("Expected PackageName context, got {other:?}"),
            }
        }

        #[tokio::test]
        #[ignore = "requires network access"]
        async fn test_complete_package_names_real_search() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = CargoEcosystem::new(cache);

            let results = deps_core::completion::complete_package_names_generic(
                ecosystem.registry.as_ref(),
                &deps_core::test_util::public_query("serd").await,
                deps_core::completion::PACKAGE_NAME_COMPLETION_LIMIT,
                Range::default(),
            )
            .await;
            assert!(!results.is_empty());
            assert!(results.iter().any(|r| r.label == "serde"));
        }

        #[tokio::test]
        #[ignore = "requires network access"]
        async fn test_complete_versions_real() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = CargoEcosystem::new(cache);
            let dep = mock_dependency("serde", Some("1.0"), 0, 0);
            let position = dep.version_range.unwrap().start.into();
            let parse_result = parse_result(vec![dep]);

            let results = ecosystem
                .complete_versions(
                    &parse_result,
                    position,
                    "1.0",
                    deps_core::FreshnessSettings::default(),
                )
                .await;
            assert!(!results.is_empty());
            assert!(results.iter().all(|r| r.label.starts_with("1.0")));
        }

        #[tokio::test]
        #[ignore = "requires network access"]
        async fn test_complete_versions_with_operator() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = CargoEcosystem::new(cache);
            let dep = mock_dependency("serde", Some("^1.0"), 0, 0);
            let position = dep.version_range.unwrap().start.into();
            let parse_result = parse_result(vec![dep]);

            let results = ecosystem
                .complete_versions(
                    &parse_result,
                    position,
                    "^1.0",
                    deps_core::FreshnessSettings::default(),
                )
                .await;
            assert!(!results.is_empty());
            assert!(results.iter().all(|r| r.label.starts_with("1.0")));
        }

        #[tokio::test]
        #[ignore = "requires network access"]
        async fn test_complete_features_real() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = CargoEcosystem::new(cache);

            let results = ecosystem
                .complete_features(&empty_parse_result(), &pkg("serde"), "")
                .await
                .items;
            assert!(!results.is_empty());
        }

        #[tokio::test]
        #[ignore = "requires network access"]
        async fn test_complete_features_with_prefix() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = CargoEcosystem::new(cache);

            let results = ecosystem
                .complete_features(&empty_parse_result(), &pkg("serde"), "der")
                .await
                .items;
            assert!(!results.is_empty());
            assert!(results.iter().all(|r| r.label.starts_with("der")));
        }

        /// Issue #593: two dependencies sharing one `PackageName` but resolving to different
        /// sources no longer collapse into the old name-based `CompletionSource::Ambiguous`
        /// "offer nothing for either" result (review finding #6) — cursor position now
        /// identifies exactly one dependency, so each occurrence routes independently.
        #[tokio::test]
        async fn test_complete_versions_same_name_different_sources_routes_by_position() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = CargoEcosystem::new(cache);

            let mut registry_dep = mock_dependency("shared-name", Some("1.0"), 0, 0);
            registry_dep.source = DependencySource::Registry;
            let mut alternate_dep = mock_dependency("shared-name", Some("1.0"), 1, 1);
            alternate_dep.source = DependencySource::AlternateRegistry {
                index: "https://index.mycorp.dev/never-registered".into(),
                mirrors_public_registry: false,
            };
            let alternate_position = alternate_dep.version_range.unwrap().start.into();
            let parse_result = parse_result(vec![registry_dep, alternate_dep]);

            // Resolves deterministically without network: the unregistered index fails closed
            // with `PackageNotFound` before any HTTP call, proving its own source drove routing.
            let results = ecosystem
                .complete_versions(
                    &parse_result,
                    alternate_position,
                    "1",
                    deps_core::FreshnessSettings::default(),
                )
                .await;
            assert!(
                results.is_empty(),
                "unregistered alternate index must offer no completions"
            );
        }

        /// Issue #593 critic finding M5: the test above only proves the *empty* case, which a
        /// totally broken position lookup would also satisfy. This proves position-based routing
        /// actually selects the right source's data — a *registered* alternate index's own client
        /// is hit and its versions come back — mirroring `deps-go`'s/`deps-nuget`'s equivalent
        /// `..._routes_to_registered_alternate_client` tests.
        #[tokio::test]
        async fn test_complete_versions_routes_to_registered_alternate_client() {
            let mut server = mockito::Server::new_async().await;
            let _mock = server
                    .mock("GET", "/se/rd/serde")
                    .with_status(200)
                    .with_body(
                        "{\"name\":\"serde\",\"vers\":\"1.0.0\",\"yanked\":false,\"features\":{},\"deps\":[]}\n\
                 {\"name\":\"serde\",\"vers\":\"1.5.0\",\"yanked\":false,\"features\":{},\"deps\":[]}\n",
                    )
                    .create_async()
                    .await;

            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = CargoEcosystem::new(cache);

            let registry_index = crate::config::RegistryIndex::for_test(
                &server.url(),
                crate::config::RegistryTrust::Trusted,
            );
            let index_key = registry_index.as_str().to_string();
            ecosystem.registry.register_alternate(registry_index);

            let mut dep = mock_dependency("serde", Some("1.0"), 0, 0);
            dep.source = DependencySource::AlternateRegistry {
                index: index_key,
                mirrors_public_registry: false,
            };
            let position = dep.version_range.unwrap().start.into();
            let parse_result = parse_result(vec![dep]);

            let results = ecosystem
                .complete_versions(
                    &parse_result,
                    position,
                    "1.",
                    deps_core::FreshnessSettings::default(),
                )
                .await;
            assert!(
                !results.is_empty(),
                "a registered alternate index must route completions through its own client"
            );
        }

        /// Same ambiguity, exercised through `complete_features` — mirrors
        /// `test_complete_versions_ambiguous_source_offers_nothing`'s routing policy.
        #[tokio::test]
        async fn test_complete_features_ambiguous_source_offers_nothing() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = CargoEcosystem::new(cache);

            let mut registry_dep = mock_dependency("shared-name", Some("1.0"), 0, 0);
            registry_dep.source = DependencySource::Registry;
            let mut alternate_dep = mock_dependency("shared-name", Some("1.0"), 1, 1);
            alternate_dep.source = DependencySource::AlternateRegistry {
                index: "https://index.mycorp.dev".into(),
                mirrors_public_registry: false,
            };
            let parse_result = parse_result(vec![registry_dep, alternate_dep]);

            let results = ecosystem
                .complete_features(&parse_result, &pkg("shared-name"), "")
                .await
                .items;
            assert!(
                results.is_empty(),
                "an ambiguous source must offer no feature completions"
            );
        }

        /// #1045: uses a mockito 404 instead of the live crates.io sparse index, so a regression
        /// that makes zero requests (and so also produces an empty result) can no longer pass
        /// vacuously — `mock.assert_async()` requires the request to actually have been made.
        #[tokio::test]
        async fn test_complete_versions_unknown_package() {
            let mut server = mockito::Server::new_async().await;
            let mock = server
                .mock("GET", "/th/is/this-package-does-not-exist-12345")
                .with_status(404)
                .create_async()
                .await;

            let cache = Arc::new(deps_core::HttpCache::new());
            let crates_io = CratesIoRegistry::with_base_for_test(Arc::clone(&cache), &server.url());
            let registry = CargoRegistry::with_crates_io_for_test(Arc::clone(&cache), crates_io);
            let ecosystem = CargoEcosystem::with_registry_for_test(registry);
            let dep = mock_dependency("this-package-does-not-exist-12345", Some("1.0"), 0, 0);
            let position = dep.version_range.unwrap().start.into();
            let parse_result = parse_result(vec![dep]);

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

        /// #1045: uses a mockito 404 instead of the live crates.io sparse index, so a regression
        /// that makes zero requests (and so also produces an empty result) can no longer pass
        /// vacuously — `mock.assert_async()` requires the request to actually have been made.
        #[tokio::test]
        async fn test_complete_features_unknown_package() {
            let mut server = mockito::Server::new_async().await;
            let mock = server
                .mock("GET", "/th/is/this-package-does-not-exist-12345")
                .with_status(404)
                .create_async()
                .await;

            let cache = Arc::new(deps_core::HttpCache::new());
            let crates_io = CratesIoRegistry::with_base_for_test(Arc::clone(&cache), &server.url());
            let registry = CargoRegistry::with_crates_io_for_test(Arc::clone(&cache), crates_io);
            let ecosystem = CargoEcosystem::with_registry_for_test(registry);

            let results = ecosystem
                .complete_features(
                    &empty_parse_result(),
                    &pkg("this-package-does-not-exist-12345"),
                    "",
                )
                .await
                .items;
            mock.assert_async().await;
            assert!(results.is_empty());
        }

        /// #1302: `latest.features()` is capped at `MAX_COMPLETION_FEATURES` (5) before being
        /// turned into completion items — an oversized `features` map from an unusual or
        /// hostile registry must not reach the LSP client uncapped.
        #[tokio::test]
        async fn test_complete_features_capped_at_max() {
            let mut server = mockito::Server::new_async().await;
            let mock = server
                .mock("GET", "/ma/ny/many-features")
                .with_status(200)
                .with_body(
                    "{\"name\":\"many-features\",\"vers\":\"1.0.0\",\"yanked\":false,\
                 \"features\":{\"f1\":[],\"f2\":[],\"f3\":[],\"f4\":[],\"f5\":[],\"f6\":[],\
                 \"f7\":[],\"f8\":[]},\"deps\":[]}\n",
                )
                .create_async()
                .await;

            let cache = Arc::new(deps_core::HttpCache::new());
            let crates_io = CratesIoRegistry::with_base_for_test(Arc::clone(&cache), &server.url());
            let registry = CargoRegistry::with_crates_io_for_test(Arc::clone(&cache), crates_io);
            let ecosystem = CargoEcosystem::with_registry_for_test(registry);

            let results = ecosystem
                .complete_features(&empty_parse_result(), &pkg("many-features"), "")
                .await;
            mock.assert_async().await;
            let labels: Vec<&str> = results
                .items
                .iter()
                .map(|item| item.label.as_str())
                .collect();
            assert_eq!(
                labels,
                ["f1", "f2", "f3", "f4", "f5"],
                "truncation must keep the alphabetically first 5 features, not an arbitrary subset"
            );
            assert!(
                results.is_incomplete,
                "truncated feature completions must report is_incomplete"
            );
        }

        /// #1302 boundary case: fewer than `MAX_COMPLETION_FEATURES` matching features must all
        /// be returned uncapped — guards against an off-by-one in the `.take()` bound.
        #[tokio::test]
        async fn test_complete_features_below_cap_uncapped() {
            let mut server = mockito::Server::new_async().await;
            let mock = server
                .mock("GET", "/fe/w-/few-features")
                .with_status(200)
                .with_body(
                    "{\"name\":\"few-features\",\"vers\":\"1.0.0\",\"yanked\":false,\
                 \"features\":{\"f1\":[],\"f2\":[],\"f3\":[]},\"deps\":[]}\n",
                )
                .create_async()
                .await;

            let cache = Arc::new(deps_core::HttpCache::new());
            let crates_io = CratesIoRegistry::with_base_for_test(Arc::clone(&cache), &server.url());
            let registry = CargoRegistry::with_crates_io_for_test(Arc::clone(&cache), crates_io);
            let ecosystem = CargoEcosystem::with_registry_for_test(registry);

            let results = ecosystem
                .complete_features(&empty_parse_result(), &pkg("few-features"), "")
                .await;
            mock.assert_async().await;
            assert_eq!(
                results.items.len(),
                3,
                "fewer than MAX_COMPLETION_FEATURES matches must not be truncated"
            );
            assert!(
                !results.is_incomplete,
                "an uncapped result must not report is_incomplete"
            );
        }

        /// #1302 exact-boundary case: `features.len() == MAX_COMPLETION_FEATURES` must return
        /// all of them uncapped — nothing was actually dropped, so `is_incomplete` must be
        /// `false`. Catches a `>` vs `>=` mistake in the `is_incomplete` computation that the
        /// 8-vs-3 cases above wouldn't.
        #[tokio::test]
        async fn test_complete_features_at_exact_cap_uncapped() {
            let mut server = mockito::Server::new_async().await;
            let mock = server
                .mock("GET", "/ex/ac/exactly-five")
                .with_status(200)
                .with_body(
                    "{\"name\":\"exactly-five\",\"vers\":\"1.0.0\",\"yanked\":false,\
                 \"features\":{\"f1\":[],\"f2\":[],\"f3\":[],\"f4\":[],\"f5\":[]},\"deps\":[]}\n",
                )
                .create_async()
                .await;

            let cache = Arc::new(deps_core::HttpCache::new());
            let crates_io = CratesIoRegistry::with_base_for_test(Arc::clone(&cache), &server.url());
            let registry = CargoRegistry::with_crates_io_for_test(Arc::clone(&cache), crates_io);
            let ecosystem = CargoEcosystem::with_registry_for_test(registry);

            let results = ecosystem
                .complete_features(&empty_parse_result(), &pkg("exactly-five"), "")
                .await;
            mock.assert_async().await;
            assert_eq!(
                results.items.len(),
                5,
                "exactly MAX_COMPLETION_FEATURES matches must not be truncated"
            );
            assert!(
                !results.is_incomplete,
                "a result at exactly the cap, with nothing dropped, must not report is_incomplete"
            );
        }

        /// #1052: uses a mockito search endpoint instead of the live crates.io search API, so a
        /// regression that makes zero requests (and so also produces an empty result) can no
        /// longer pass vacuously — `mock.assert_async()` requires the request to actually have
        /// been made, and the assertion checks a real, specific completion item instead of the
        /// old `results.is_empty() || !results.is_empty()` tautology.
        #[tokio::test]
        async fn test_complete_package_names_special_characters() {
            let mut server = mockito::Server::new_async().await;
            let mock = server
                    .mock("GET", "/crates?q=tokio-ut&per_page=20&sort=downloads")
                    .with_status(200)
                    .with_body(
                        r#"{"crates":[{"name":"tokio-util","description":null,"repository":null,"documentation":null,"max_version":"0.7.10"}]}"#,
                    )
                    .create_async()
                    .await;

            let cache = Arc::new(deps_core::HttpCache::new());
            let crates_io = CratesIoRegistry::with_base_for_test(Arc::clone(&cache), &server.url());
            let registry = CargoRegistry::with_crates_io_for_test(Arc::clone(&cache), crates_io);
            let ecosystem = CargoEcosystem::with_registry_for_test(registry);

            let results = deps_core::completion::complete_package_names_generic(
                ecosystem.registry.as_ref(),
                &deps_core::test_util::public_query("tokio-ut").await,
                deps_core::completion::PACKAGE_NAME_COMPLETION_LIMIT,
                Range::default(),
            )
            .await;

            mock.assert_async().await;
            assert_eq!(results.len(), 1);
            assert_eq!(results[0].label, "tokio-util");
            assert_eq!(results[0].detail.as_deref(), Some("v0.7.10"));
        }

        /// #1066: was `assert!(results.len() <= 20)` against a live registry — a tautology given
        /// the actual display cap (`MAX_COMPLETION_VERSIONS`, `deps-core`) is 5, not 20, so it
        /// passed vacuously (even for 0 results) and could never catch a cap regression. Mocks 8
        /// matching versions and asserts the count is exactly the real cap.
        #[tokio::test]
        async fn test_complete_versions_capped_at_max_completion_versions() {
            let mut server = mockito::Server::new_async().await;
            let versions_body = (0..8)
                    .map(|i| format!(r#"{{"name":"serde","vers":"1.0.{i}","yanked":false,"features":{{}},"deps":[]}}"#))
                    .collect::<Vec<_>>()
                    .join("\n");
            let mock = server
                .mock("GET", "/se/rd/serde")
                .with_status(200)
                .with_body(versions_body)
                .create_async()
                .await;

            let cache = Arc::new(deps_core::HttpCache::new());
            let crates_io = CratesIoRegistry::with_base_for_test(Arc::clone(&cache), &server.url());
            let registry = CargoRegistry::with_crates_io_for_test(Arc::clone(&cache), crates_io);
            let ecosystem = CargoEcosystem::with_registry_for_test(registry);

            let dep = mock_dependency("serde", Some("1.0"), 0, 0);
            let position = dep.version_range.unwrap().start.into();
            let parse_result = parse_result(vec![dep]);
            let results = ecosystem
                .complete_versions(
                    &parse_result,
                    position,
                    "1",
                    deps_core::FreshnessSettings::default(),
                )
                .await;
            mock.assert_async().await;
            assert_eq!(results.len(), 5);
        }

        #[tokio::test]
        #[ignore = "requires network access"]
        async fn test_complete_features_empty_list() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = CargoEcosystem::new(cache);

            // "nonexistent" prefix: anyhow has no feature starting with it.
            let results = ecosystem
                .complete_features(&empty_parse_result(), &pkg("anyhow"), "nonexistent")
                .await
                .items;
            assert!(results.is_empty());
        }

        #[tokio::test]
        #[ignore = "requires network access"]
        async fn test_complete_package_names_special_chars_real() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = CargoEcosystem::new(cache);

            let results = deps_core::completion::complete_package_names_generic(
                ecosystem.registry.as_ref(),
                &deps_core::test_util::public_query("tokio-ut").await,
                deps_core::completion::PACKAGE_NAME_COMPLETION_LIMIT,
                Range::default(),
            )
            .await;
            assert!(!results.is_empty());
            assert!(results.iter().any(|r| r.label.contains('-')));
        }

        #[test]
        fn test_generate_inlay_hints_loading_state() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = CargoEcosystem::new(cache);

            let parse_result = parse_result(vec![mock_dependency("tokio", Some("1.0"), 5, 5)]);

            // Empty caches - simulating loading state
            let cached_versions = HashMap::new();
            let resolved_versions = HashMap::new();

            let config = EcosystemConfig::default();

            let hints = tokio_test::block_on(ecosystem.inlay_hints(
                ParsedView::new(&parse_result),
                VersionData::new(&cached_versions, &resolved_versions),
                deps_core::FreshnessSettings::Disabled,
                deps_core::LoadingState::Loading,
                &config,
            ));

            assert_eq!(hints.len(), 1);
            match &hints[0].label {
                InlayHintLabel::String(s) => assert_eq!(s, "⏳", "Expected loading indicator"),
                _ => panic!("Expected String label"),
            }

            if let Some(tower_lsp_server::ls_types::InlayHintTooltip::String(tooltip)) =
                &hints[0].tooltip
            {
                assert_eq!(tooltip, "Fetching latest version...");
            } else {
                panic!("Expected tooltip for loading state");
            }
        }

        /// Composition regression guard (#390/#282 bug class): proves `line_at` +
        /// `is_in_toml_dependencies` + `raw_prefix` compose correctly through the real
        /// trait method on realistic multi-line content, not just each primitive in
        /// isolation.
        #[test]
        fn test_fallback_completion_prefix_multi_line_composition() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = CargoEcosystem::new(cache);
            let content = "[package]\nname = \"test\"\n\n[dependencies]\nser";
            let line = content.lines().nth(4).unwrap();
            let position = Position::new(4, line.chars().count() as u32);
            assert_eq!(
                ecosystem.fallback_completion_prefix(content, position.into()),
                Some("ser")
            );
        }

        // --- #793 characterization: `generate_completions` dispatch, pinned before the
        // wildcard-match refactor moves the match into `deps-core`. Each test drives the real
        // `detect_completion_context`, checking route-equivalence against the crate's own
        // inherent `complete_*` method rather than a re-implementation of the match.

        #[tokio::test]
        async fn test_generate_completions_package_name_context_below_length_guard_is_empty() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = CargoEcosystem::new(cache);
            // A 1-char prefix ("s") is below `is_valid_completion_prefix_len`'s 2-char minimum —
            // deterministic without touching crates.io.
            let content = "s";
            let parse_result = parse_result(vec![mock_dependency("s", None, 0, 0)]);
            let position = Position::new(0, 1);
            let freshness = deps_core::FreshnessSettings::default();

            let context =
                deps_core::completion::detect_completion_context(&parse_result, position, content);
            let deps_core::completion::CompletionContext::PackageName { prefix, range } = context
            else {
                panic!("expected PackageName context, got {context:?}");
            };
            let direct = deps_core::completion::complete_package_names_generic(
                ecosystem.registry.as_ref(),
                &deps_core::test_util::public_query(&prefix).await,
                deps_core::completion::PACKAGE_NAME_COMPLETION_LIMIT,
                range,
            )
            .await;
            let via_dispatch = ecosystem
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

        /// Mirrors `test_complete_versions_same_name_different_sources_routes_by_position`: an
        /// unregistered `AlternateRegistry` index fails closed (`CargoRegistry::alternate_client`
        /// returns `None`) before any network call, so this is deterministic.
        #[tokio::test]
        async fn test_generate_completions_version_context_dispatches_by_position() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = CargoEcosystem::new(cache);

            // Distinct name/version lines: `detect_completion_context` checks `name_range`
            // before `version_range`, and `mock_dependency` on a single shared line would put
            // both ranges on line 0, letting the name range shadow the version one.
            let mut dep = mock_dependency("shared-name", Some("1.0"), 0, 1);
            dep.source = DependencySource::AlternateRegistry {
                index: "https://index.mycorp.dev/never-registered".into(),
                mirrors_public_registry: false,
            };
            let position = dep.version_range.unwrap().start.into();
            let parse_result = parse_result(vec![dep]);
            // #919: `detect_completion_context`'s literal-span guard requires `version_range`'s
            // slice of `content` to actually match the declared `version_req` ("1.0") — padded
            // to `mock_dependency`'s fixed 10-char-wide range, whitespace-insensitively equal.
            let content = "shared-name\n1.0       ";
            let freshness = deps_core::FreshnessSettings::default();

            let context =
                deps_core::completion::detect_completion_context(&parse_result, position, content);
            let deps_core::completion::CompletionContext::Version { prefix, .. } = context else {
                panic!("expected Version context, got {context:?}");
            };
            let direct = ecosystem
                .complete_versions(&parse_result, position, &prefix, freshness)
                .await;
            let via_dispatch = ecosystem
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

        /// Mirrors `test_complete_features_ambiguous_source_offers_nothing`: two same-named
        /// dependencies resolving to different sources deterministically offer no feature
        /// completions, with no network call.
        #[tokio::test]
        async fn test_generate_completions_feature_context_dispatches_by_name() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = CargoEcosystem::new(cache);

            let mut registry_dep = mock_dependency("shared-name", Some("1.0"), 0, 0);
            registry_dep.source = DependencySource::Registry;
            let mut alternate_dep = mock_dependency("shared-name", Some("1.0"), 1, 1);
            alternate_dep.source = DependencySource::AlternateRegistry {
                index: "https://index.mycorp.dev".into(),
                mirrors_public_registry: false,
            };
            // A distinct line so this doesn't fall inside `alternate_dep`'s own name/version
            // range (both on line 1) and get misdetected as `PackageName`/`Version`.
            alternate_dep.features_range =
                Some(Range::new(Position::new(2, 0), Position::new(2, 5)).into());
            let position = Position::new(2, 2);
            let parse_result = parse_result(vec![registry_dep, alternate_dep]);
            let content = "";
            let freshness = deps_core::FreshnessSettings::default();

            let context =
                deps_core::completion::detect_completion_context(&parse_result, position, content);
            let deps_core::completion::CompletionContext::Feature {
                package_name,
                prefix,
            } = context
            else {
                panic!("expected Feature context, got {context:?}");
            };
            let direct = ecosystem
                .complete_features(&parse_result, &package_name, &prefix)
                .await;
            let via_dispatch = ecosystem
                .completions(
                    ParsedView::new(&parse_result),
                    position,
                    content,
                    freshness,
                    &deps_core::search_gate::SearchGate::unrestricted(),
                )
                .await;
            assert_eq!(via_dispatch.items, direct.items);
            assert!(direct.items.is_empty());
        }
    }
}

/// Credential binding observed at the parse level (#1855): what a client registered in the shared
/// router carries after real manifests are parsed through one [`CargoEcosystem`].
#[cfg(test)]
mod credential_binding_tests {
    use super::*;
    use crate::config::ConfigFileCache;
    use crate::config::RegistryTrust;
    use deps_core::net_policy::{MapEnv, RegistryAccessPolicy, WorkspaceRegistryAccess};

    const OPERATOR_URL: &str = "https://corp.example/index";

    struct Fixture {
        cargo_home: tempfile::TempDir,
        project: tempfile::TempDir,
    }

    impl Fixture {
        fn new(workspace_config: &str) -> Self {
            let cargo_home = tempfile::tempdir().unwrap();
            std::fs::write(
                cargo_home.path().join("config.toml"),
                format!(
                    "[registries.corp]\nindex = \"sparse+{OPERATOR_URL}\"\ntoken = \"operator-token\"\n"
                ),
            )
            .unwrap();
            let project = tempfile::tempdir().unwrap();
            std::fs::create_dir_all(project.path().join(".cargo")).unwrap();
            std::fs::write(project.path().join(".cargo/config.toml"), workspace_config).unwrap();
            Self {
                cargo_home,
                project,
            }
        }

        fn ecosystem(&self, env: MapEnv) -> CargoEcosystem {
            let context = CargoParseContext::new(
                Arc::new(RegistryAccessPolicy::new(
                    WorkspaceRegistryAccess::PublicOnly,
                )),
                Arc::new(ConfigFileCache::new()),
            )
            .with_env_for_test(env);
            CargoEcosystem::with_context(Arc::new(deps_core::HttpCache::new()), context)
        }

        fn env(&self) -> MapEnv {
            MapEnv::new().with_var("CARGO_HOME", self.cargo_home.path().to_str().unwrap())
        }

        async fn parse(&self, ecosystem: &CargoEcosystem, dependencies: &str) {
            let content = format!("[dependencies]\n{dependencies}\n");
            let path = self.project.path().join("Cargo.toml");
            std::fs::write(&path, &content).unwrap();
            let uri = url::Url::from_file_path(&path).unwrap();
            ecosystem.parse(&content, &uri).await.unwrap();
        }
    }

    fn assert_client(ecosystem: &CargoEcosystem, url: &str, credentialed: bool, context: &str) {
        let client = ecosystem
            .registry
            .alternate_client(url)
            .unwrap_or_else(|| panic!("{context}: no client registered"));
        assert_eq!(client.trust(), RegistryTrust::Trusted, "{context}");
        assert_eq!(client.has_auth(), credentialed, "{context}");
    }

    /// S1: a literal `registry-index` equal to a `$CARGO_HOME` registry stays Trusted and keeps
    /// the operator's credential; it must not tighten the client the alias registered.
    #[tokio::test]
    async fn test_literal_registry_index_keeps_the_operator_credential() {
        let fixture = Fixture::new("");
        let ecosystem = fixture.ecosystem(fixture.env());

        fixture
            .parse(&ecosystem, "a = { version = \"1\", registry = \"corp\" }")
            .await;
        assert_client(&ecosystem, OPERATOR_URL, true, "after the alias");

        fixture
            .parse(
                &ecosystem,
                &format!("b = {{ version = \"1\", registry-index = \"sparse+{OPERATOR_URL}\" }}"),
            )
            .await;
        assert_client(
            &ecosystem,
            OPERATOR_URL,
            true,
            "after the literal registry-index",
        );
    }

    /// The literal alone, with no alias ever parsed, is already Trusted and credentialed.
    #[tokio::test]
    async fn test_literal_registry_index_alone_is_trusted_and_credentialed() {
        let fixture = Fixture::new("");
        let ecosystem = fixture.ecosystem(fixture.env());

        fixture
            .parse(
                &ecosystem,
                &format!("b = {{ version = \"1\", registry-index = \"sparse+{OPERATOR_URL}\" }}"),
            )
            .await;
        assert_client(&ecosystem, OPERATOR_URL, true, "literal only");
    }

    /// S2: a workspace alias and an operator alias naming one URL give the same client whatever
    /// order they register in, so the outcome is identical on every run.
    #[tokio::test]
    async fn test_same_url_aliases_bind_the_credential_deterministically() {
        let fixture = Fixture::new(&format!(
            "[registries.wsalias]\nindex = \"sparse+{OPERATOR_URL}\"\n"
        ));
        for iteration in 0..50 {
            let ecosystem = fixture.ecosystem(fixture.env());
            fixture
                .parse(
                    &ecosystem,
                    "a = { version = \"1\", registry = \"corp\" }\nb = { version = \"1\", registry = \"wsalias\" }",
                )
                .await;
            assert_client(
                &ecosystem,
                OPERATOR_URL,
                true,
                &format!("iteration {iteration}"),
            );
        }
    }

    /// S2: registering the workspace alias first or the operator alias first (separate manifests,
    /// every order) never changes the outcome.
    #[tokio::test]
    async fn test_same_url_aliases_bind_the_credential_in_every_registration_order() {
        let fixture = Fixture::new(&format!(
            "[registries.wsalias]\nindex = \"sparse+{OPERATOR_URL}\"\n"
        ));
        let alias = |name: &str| format!("d = {{ version = \"1\", registry = \"{name}\" }}");
        for order in [["wsalias", "corp"], ["corp", "wsalias"]] {
            let ecosystem = fixture.ecosystem(fixture.env());
            for name in order {
                fixture.parse(&ecosystem, &alias(name)).await;
            }
            assert_client(&ecosystem, OPERATOR_URL, true, &format!("order {order:?}"));
        }
    }

    /// A workspace alias naming a different host never gets the operator's token: the credential
    /// is bound to its own URL only.
    #[tokio::test]
    async fn test_workspace_alias_naming_a_different_host_never_gets_the_token() {
        let fixture =
            Fixture::new("[registries.other]\nindex = \"sparse+https://other.example/index\"\n");
        let ecosystem = fixture.ecosystem(fixture.env());

        fixture
            .parse(
                &ecosystem,
                "a = { version = \"1\", registry = \"corp\" }\nb = { version = \"1\", registry = \"other\" }",
            )
            .await;

        assert_client(&ecosystem, OPERATOR_URL, true, "operator URL");
        let other = ecosystem
            .registry
            .alternate_client("https://other.example/index")
            .expect("registered");
        assert_eq!(other.trust(), RegistryTrust::WorkspaceDeclared);
        assert!(!other.has_auth());
    }

    /// M1: an env-declared registry is operator-owned for every manifest, whether or not that
    /// manifest references the alias whose variable declares it.
    #[tokio::test]
    async fn test_env_declared_registry_is_operator_owned_for_every_manifest() {
        let fixture = Fixture::new("");
        let env = fixture
            .env()
            .with_var(
                "CARGO_REGISTRIES_ENVREG_INDEX",
                "sparse+https://env.example/index",
            )
            .with_var("CARGO_REGISTRIES_ENVREG_TOKEN", "env-token");
        let ecosystem = fixture.ecosystem(env);

        fixture
            .parse(
                &ecosystem,
                "c = { version = \"1\", registry-index = \"sparse+https://env.example/index\" }",
            )
            .await;
        assert_client(&ecosystem, "https://env.example/index", true, "env literal");
    }
}
