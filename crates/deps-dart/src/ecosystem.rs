//! Dart ecosystem implementation for deps-lsp.

use deps_core::{EcosystemBase, Registry, Result, TypedEcosystem};
use std::sync::Arc;
use url::Url;

use crate::formatter::DartFormatter;
use crate::parser::DartParseResult;
use crate::registry::PubDevRegistry;

/// Leading version-constraint operators stripped from a completion prefix before matching
/// it against registry versions: `version::match_single_constraint`'s caret and comparison
/// set. No `~` — Dart/pub has no tilde constraint syntax. `=` is a deliberate harmless
/// superset entry, not backed by that function: `match_single_constraint` (`version.rs:134-164`)
/// has no explicit `=`-prefix arm, since an exact-match constraint is written as a bare
/// version with no leading operator; keeping `=` in this array is a no-op for real Dart
/// input, never a wrongly-stripped prefix (#1137).
///
/// Not extracted into a submodule (unlike this crate's peers with a multi-item completion
/// surface): a single gated const isn't worth a `mod` declaration of its own, since that
/// declaration would itself need a gate — net more gates, not fewer.
#[cfg(feature = "lsp-responses")]
const VERSION_OPERATOR_CHARS: &[char] = &['^', '>', '<', '='];

/// [`deps_core::Ecosystem`] implementation for Dart/Pub (`pubspec.yaml`).
pub struct DartEcosystem {
    registry: Arc<PubDevRegistry>,
    formatter: DartFormatter,
    operator_routes: deps_core::operator_routing::OperatorRoutes,
}

impl DartEcosystem {
    /// Creates a Dart ecosystem instance backed by the given shared HTTP cache.
    pub fn new(cache: Arc<deps_core::HttpCache>) -> Self {
        Self {
            registry: Arc::new(PubDevRegistry::new(cache)),
            formatter: DartFormatter,
            operator_routes: deps_core::operator_routing::OperatorRoutes::default(),
        }
    }

    /// Keeps packages the operator's settings reroute away from the public registry: parsed
    /// registry dependencies move to the pub repository that replaces pub.dev, or become
    /// unresolved, when `routes` says so (#2614, #2640).
    #[must_use]
    pub fn with_operator_routing(
        mut self,
        routes: deps_core::operator_routing::OperatorRoutes,
    ) -> Self {
        self.operator_routes = routes;
        self
    }

    /// Test-only: wraps an already-constructed [`PubDevRegistry`] (e.g. one built via
    /// [`PubDevRegistry::with_base`](crate::registry::PubDevRegistry::with_base) pointed at a
    /// mock server) instead of building a live-registry one (#1038).
    #[cfg(test)]
    #[cfg(feature = "lsp-responses")]
    #[must_use]
    pub(crate) fn with_registry_for_test(registry: PubDevRegistry) -> Self {
        Self {
            registry: Arc::new(registry),
            formatter: DartFormatter,
            operator_routes: deps_core::operator_routing::OperatorRoutes::default(),
        }
    }
}

impl deps_core::ecosystem::private::Sealed for DartEcosystem {}

impl EcosystemBase for DartEcosystem {
    fn ecosystem_id(&self) -> deps_core::EcosystemId {
        deps_core::EcosystemId::Dart
    }

    fn display_name(&self) -> &'static str {
        "Dart (Pub)"
    }

    fn manifest_filenames(&self) -> &[&'static str] {
        &["pubspec.yaml"]
    }

    fn lockfile_filenames(&self) -> &[&'static str] {
        &["pubspec.lock"]
    }

    fn registry(&self) -> Arc<dyn Registry> {
        self.registry.clone() as Arc<dyn Registry>
    }

    fn operator_lookup(
        &self,
        name: &deps_core::PackageName,
        project: Option<&std::path::Path>,
    ) -> Option<deps_core::RegistryLookup> {
        let source = self.operator_routes.index_source(
            deps_core::EcosystemId::Dart,
            project,
            |index, reporter| self.registry.register_operator_index(index, reporter),
        )?;
        Some(deps_core::RegistryLookup::new(name.clone(), source))
    }

    fn lockfile_provider(&self) -> Option<Arc<dyn deps_core::lockfile::LockFileProvider>> {
        Some(Arc::new(crate::lockfile::PubspecLockParser))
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
        // The key is quoted: an unquoted YAML plain scalar can't start with `@`
        // (allowed by `is_safe_package_name` for npm/Deno-shaped names), which would
        // otherwise emit invalid YAML instead of a dependency entry.
        Some(format!("\"{}\": ^{latest}", name.as_str()))
    }

    /// Fetches `name`'s best-effort detected license (issue #660/#688) — `version` is
    /// unused, since pub.dev's `/score` endpoint is per-*package*, not per-version. See
    /// [`crate::registry::PubDevRegistry::get_license`] for the source and its
    /// "detected, not declared" caveat.
    fn fetch_license<'a>(
        &'a self,
        name: &'a deps_core::PackageName,
        _version: &'a deps_core::ConcreteVersion,
    ) -> deps_core::ecosystem::BoxFuture<'a, Vec<String>> {
        Box::pin(self.registry.get_license(name.as_str()))
    }

    /// pub.dev's `/score` endpoint is pana's own license-detection heuristic, not an
    /// author-declared registry field — see [`deps_core::LicenseSource::DetectedSpdx`].
    fn license_source(&self) -> deps_core::LicenseSource {
        deps_core::LicenseSource::DetectedSpdx
    }
}

impl TypedEcosystem for DartEcosystem {
    type Parsed = DartParseResult;
    type Formatter = DartFormatter;

    fn own_formatter(&self) -> &DartFormatter {
        &self.formatter
    }

    fn parse<'a>(
        &'a self,
        content: &'a str,
        uri: &'a Url,
    ) -> deps_core::ecosystem::BoxFuture<'a, Result<DartParseResult>> {
        Box::pin(async move {
            let mut result = crate::parser::parse_pubspec_yaml(content, uri)?;
            self.operator_routes.apply_with_index(
                deps_core::EcosystemId::Dart,
                uri,
                result.dependencies.iter_mut().map(|dep| &mut dep.source),
                |index, reporter| self.registry.register_operator_index(index, reporter),
            );
            Ok(result)
        })
    }

    #[cfg(feature = "lsp-responses")]
    fn version_operator_chars(&self) -> &'static [char] {
        VERSION_OPERATOR_CHARS
    }
}

/// pubspec.yaml's top-level (unindented) dependency-like keys.
const SECTION_KEYS: &[&str] = &[
    "dependencies:",
    "dev_dependencies:",
    "dependency_overrides:",
];

/// Checks if `line_number` of `content` is inside a pubspec.yaml dependency section.
///
/// Dart's `dependencies`, `dev_dependencies`, and `dependency_overrides` keys are
/// top-level (unindented) YAML mappings; their entries stay part of the section until
/// the next unindented key starts a new one. For `deps-lsp`'s raw-text fallback
/// completion (parse-failure path).
fn is_in_dependencies_section(content: &str, line_number: usize) -> bool {
    let mut in_dependencies = false;

    for (i, line) in content.lines().enumerate() {
        if i > line_number {
            break;
        }

        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        // Top-level (unindented) key: starts a new section, or leaves the current one.
        if trimmed.len() == line.len() {
            in_dependencies = SECTION_KEYS.iter().any(|key| trimmed.starts_with(key));
        }
    }

    in_dependencies
}

/// Extracts the fallback-completion prefix on `line` up to `character` — a bare YAML
/// key, with no manifest-syntax wrapper to strip.
fn extract_prefix(line: &str, character: u32) -> &str {
    deps_core::fallback_completion::raw_prefix(line, character)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "lsp-responses")]
    use deps_core::NormalizedName;
    #[cfg(test)]

    /// #1687 e2e: a `pubspec.lock`-resolved `0.8.13+1` against pub.dev latest `0.8.13+23`
    /// must render as outdated, not up to date.
    #[cfg(feature = "lsp-responses")]
    #[tokio::test]
    async fn test_inlay_hint_lock_resolved_older_build_revision_is_outdated() {
        use deps_core::lsp_helpers::VersionData;
        use deps_core::{EcosystemConfig, PackageVersions, ParsedView};
        use std::collections::HashMap;
        use tower_lsp_server::ls_types::InlayHintLabel;

        let ecosystem = DartEcosystem::new(Arc::new(deps_core::HttpCache::new()));
        let content = "name: app\ndependencies:\n  image_picker_android: ^0.8.0\n";
        let uri = deps_core::test_util::test_uri("/test/pubspec.yaml");
        let parse_result = ecosystem.parse(content, &uri).await.unwrap();

        let mut cached = HashMap::new();
        cached.insert(
            NormalizedName::for_test("image_picker_android"),
            PackageVersions::latest_only("0.8.13+23"),
        );
        let mut resolved = HashMap::new();
        resolved.insert(
            NormalizedName::for_test("image_picker_android"),
            "0.8.13+1".into(),
        );

        let hints = ecosystem
            .inlay_hints(
                ParsedView::new(&parse_result),
                VersionData::new(&cached, &resolved),
                deps_core::FreshnessSettings::Disabled,
                deps_core::LoadingState::Loaded,
                &EcosystemConfig::default(),
            )
            .await;

        assert_eq!(hints.len(), 1);
        match &hints[0].label {
            InlayHintLabel::String(text) => {
                assert!(!text.starts_with('✅'), "expected outdated, got: {text}");
                assert!(text.contains("0.8.13+23"), "got: {text}");
            }
            other => panic!("expected string label, got {other:?}"),
        }
    }

    /// Spec 076 FR-026/SC-018 (T005): `fallback_edit_excludes_newer` against Dart's REAL
    /// formatter and a real `EcosystemReparse`. `format_version_for_text_edit` writes an
    /// explicit `^{version}` — an auto-following range like Cargo's caret — so FR-025's rule
    /// is conditional on the fresh version's position, both sub-cases pinned (round-4 critic
    /// M5).
    async fn fallback_edit_outcome(
        fallback: &str,
        available: &[&str],
    ) -> deps_core::lsp_helpers::FallbackEditVerdict {
        let ecosystem: Arc<dyn deps_core::Ecosystem> =
            Arc::new(DartEcosystem::new(Arc::new(deps_core::HttpCache::new())));
        let content = "name: app\ndependencies:\n  pkg: ^0.9.0\n".to_string();
        let uri = deps_core::test_util::test_uri("/test/pubspec.yaml");
        deps_core::test_util::fallback_edit_outcome(
            &ecosystem,
            &DartFormatter,
            &uri,
            &content,
            "pkg",
            fallback,
            available,
        )
        .await
    }

    #[tokio::test]
    async fn test_fallback_edit_excludes_newer_pins_d1_in_range_caret_admission() {
        // The written edit ("^1.1.0") auto-follows into the fresh in-range 1.5.0.
        assert_eq!(
            fallback_edit_outcome("1.1.0", &["1.5.0", "1.1.0", "0.9.0"]).await,
            deps_core::lsp_helpers::FallbackEditVerdict::Rejected(
                deps_core::lsp_helpers::FallbackEditRejection::EditedAdmitsNewer
            )
        );
    }

    #[tokio::test]
    async fn test_fallback_edit_excludes_newer_pins_writable_out_of_range() {
        // The written edit ("^1.1.0") excludes the fresh out-of-range (major-bump) 3.0.0.
        assert_eq!(
            fallback_edit_outcome("1.1.0", &["3.0.0", "1.1.0", "0.9.0"]).await,
            deps_core::lsp_helpers::FallbackEditVerdict::Writable
        );
    }

    // #758: exact-value `Ecosystem` conformance, replacing the hand-written
    // test_ecosystem_id/test_ecosystem_display_name/test_ecosystem_manifest_filenames/
    // test_ecosystem_lockfile_filenames/test_as_any family.
    deps_core::ecosystem_conformance! {
        mod dart_ecosystem_conformance;
        build: DartEcosystem::new(Arc::new(deps_core::HttpCache::new()));
        ty: DartEcosystem;
        id: "dart";
        display_name: "Dart (Pub)";
        manifest_filenames: &["pubspec.yaml"];
        lockfile_filenames: &["pubspec.lock"];
        non_registry_fixture: "pubspec.yaml" => "name: my_app\ndependencies:\n  local_pkg:\n    path: ../local_pkg\n";
    }

    // #1374/#1379/#1391: `pubspec.yaml`'s own version-constraint grammar has no placeholder/
    // interpolation syntax, but a manifest pre-processed by external templating (`envsubst`,
    // CI templating) commonly leaves an unresolved `$VAR`/`${VAR}`/`{{ }}`/`@VAR@`/`%VAR%`/
    // `<%= %>`-shaped literal in the version slot; the YAML parser has no way to distinguish
    // that from an ordinary string, so it stays a normal `Some(version_requirement)` and
    // reaches `deps_core::edit::plan_vulnerability_fix` directly — depends on
    // `RequirementResolution::bounded_requirement_is_placeholder`'s shared default (`DartFormatter`
    // has no override). `{{ }}`/`@VAR@`/`%VAR%` are quoted here (unlike the bare `$`/`<%`
    // forms) because YAML plain scalars may not start with `{`, `@`, or `%` — a grammar-level
    // quoting requirement, unrelated to the placeholder detector itself.
    deps_core::unresolved_requirement_conformance! {
        mod dart_unresolved_requirement_conformance;
        build: DartEcosystem::new(Arc::new(deps_core::HttpCache::new()));
        reachable: true;
        fixture: "pubspec.yaml" => "name: my_app
dependencies:
  http: ${HTTP_VERSION}
  path: \"{{ PATH_VERSION }}\"
  yaml: \"@YAML_VERSION@\"
  args: \"%ARGS_VERSION%\"
  intl: <%= INTL_VERSION %>
  meta: $(META_VERSION)
  collection: $(COLLECTION-VERSION)
";
    }

    #[tokio::test]
    async fn test_lockfile_provider() {
        let cache = Arc::new(deps_core::HttpCache::new());
        let eco = DartEcosystem::new(cache);
        assert!(eco.lockfile_provider().is_some());
    }

    #[tokio::test]
    async fn test_parse_manifest() {
        let cache = Arc::new(deps_core::HttpCache::new());
        let eco = DartEcosystem::new(cache);

        let yaml = "name: app\ndependencies:\n  http: ^1.0.0\n";
        #[cfg(windows)]
        let path = "C:/test/pubspec.yaml";
        #[cfg(not(windows))]
        let path = "/test/pubspec.yaml";
        let uri = Url::from_file_path(path).unwrap();

        let result = eco.parse(yaml, &uri).await.unwrap();
        assert_eq!(result.dependencies.len(), 1);
    }

    #[test]
    fn test_is_in_dependencies_section_basic() {
        let content =
            "name: myapp\ndependencies:\n  http: ^1.0.0\nenvironment:\n  sdk: '>=3.0.0'\n";
        assert!(is_in_dependencies_section(content, 2));
        assert!(!is_in_dependencies_section(content, 4));
    }

    /// A column-0 `#` comment inside a section must not read as a new top-level key
    /// and reset `in_dependencies` to false.
    #[test]
    fn test_is_in_dependencies_section_column_zero_comment() {
        let content = "name: myapp\ndependencies:\n# a comment\n  http: ^1.0.0\n";
        assert!(is_in_dependencies_section(content, 2));
        assert!(is_in_dependencies_section(content, 3));
    }

    #[test]
    fn test_completion_insert_text() {
        let cache = Arc::new(deps_core::HttpCache::new());
        let eco = DartEcosystem::new(cache);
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
            name: deps_core::PackageName::new("path"),
            latest_version: "1.9.0".into(),
        };
        assert_eq!(
            eco.completion_insert_text(&meta),
            Some("\"path\": ^1.9.0".to_string())
        );
    }

    #[cfg(feature = "lsp-responses")]
    mod lsp_tests {
        use super::*;
        use deps_core::completion::Completions;
        use tower_lsp_server::ls_types::Range;

        use deps_core::ParsedView;
        use tower_lsp_server::ls_types::Position;

        deps_core::complete_versions_test_shim!(DartEcosystem);

        // #758: the shared completion-prefix-length guard
        // (`deps_core::completion::complete_package_names_generic`), replacing
        // test_complete_package_names_min_prefix/test_complete_package_names_max_length.
        deps_core::completion_guard_conformance! {
            mod dart_completion_guard_conformance;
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
        // own doc comment (`version::match_single_constraint`'s operator set), so an edit to
        // one without the other fails loudly instead of silently degrading completion.
        deps_core::operator_chars_conformance! {
            mod dart_operator_chars_conformance;
            ecosystem: "dart";
            operator_chars: VERSION_OPERATOR_CHARS;
            required: &['^', '>', '<', '='];
        }

        // #1136: a `hosted:` package pointing at a custom (unresolved) registry must yield zero
        // version completions and never reach pub.dev.
        deps_core::completion_source_gate_conformance! {
            mod dart_completion_source_gate_conformance;
            build: async {
                let mut server = mockito::Server::new_async().await;
                let mock = server
                    .mock("GET", mockito::Matcher::Any)
                    .expect(0)
                    .create_async()
                    .await;
                let cache = Arc::new(deps_core::HttpCache::new());
                let registry = PubDevRegistry::with_base(Arc::clone(&cache), server.url());
                let eco = DartEcosystem::with_registry_for_test(registry);
                (eco, mock, server)
            };
            manifest: "pubspec.yaml" => "name: my_app\ndependencies:\n  custom_pkg:\n    hosted: https://custom-registry.example.com\n    version: ^1.0.0\n";
        }

        #[tokio::test]
        async fn test_package_name_completion_context_has_real_range() {
            // Regression test for #232: the textEdit range for a package-name completion
            // must be the real name token span, not the (0,0)-(0,0) placeholder.
            let cache = Arc::new(deps_core::HttpCache::new());
            let eco = DartEcosystem::new(cache);
            let content = "name: my_app\ndependencies:\n  http: ^1.0.0\n";
            let uri = deps_core::test_util::test_uri("/test/pubspec.yaml");

            let parse_result = eco.parse(content, &uri).await.unwrap();
            let position = Position::new(2, 4); // cursor after "ht" in "http"

            let context =
                deps_core::completion::detect_completion_context(&parse_result, position, content);

            match context {
                deps_core::completion::CompletionContext::PackageName { prefix, range } => {
                    assert_eq!(prefix, "ht");
                    assert_ne!(range, Range::default());
                    assert_eq!(range, Range::new(Position::new(2, 2), Position::new(2, 6)));
                }
                other => panic!("Expected PackageName context, got {other:?}"),
            }
        }

        /// Composition regression guard (#390/#282 bug class): proves `line_at` +
        /// `is_in_dependencies_section`'s top-level-key scan compose correctly through
        /// the real trait method on realistic multi-line `pubspec.yaml` content.
        #[test]
        fn test_fallback_completion_prefix_multi_line_composition() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let eco = DartEcosystem::new(cache);
            let content = "name: myapp\ndependencies:\n  pa";
            let line = content.lines().nth(2).unwrap();
            let position = Position::new(2, line.chars().count() as u32);
            assert_eq!(
                eco.fallback_completion_prefix(content, position.into()),
                Some("pa")
            );
        }

        // --- #793 characterization: `generate_completions` dispatch, pinned before the
        // wildcard-match refactor.

        #[tokio::test]
        async fn test_generate_completions_package_name_context_below_length_guard_is_empty() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let eco = DartEcosystem::new(cache);
            let content = "name: my_app\ndependencies:\n  h: ^1.0.0\n";
            let uri = deps_core::test_util::test_uri("/test/pubspec.yaml");
            let parse_result = eco.parse(content, &uri).await.unwrap();
            let position = Position::new(2, 3); // cursor right after "h"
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

        #[tokio::test]
        async fn test_generate_completions_none_context_returns_empty() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let eco = DartEcosystem::new(cache);
            let content = "name: my_app\n";
            let uri = deps_core::test_util::test_uri("/test/pubspec.yaml");
            let parse_result = eco.parse(content, &uri).await.unwrap();
            let result = eco
                .completions(
                    ParsedView::new(&parse_result),
                    Position::new(0, 0),
                    content,
                    deps_core::FreshnessSettings::default(),
                    &deps_core::search_gate::SearchGate::unrestricted(),
                )
                .await;
            assert_eq!(result, Completions::default());
        }

        /// CI-enforced (not `#[ignore]`d) counterpart to the happy-path test below: exercises the
        /// same dispatch path (`package_name`/`prefix` threaded from the resolved `Version`
        /// context to `complete_versions`) the ignored test below leaves uncovered in an ordinary
        /// CI run, but against a mocked 404 rather than the live `pub.dev` (#1038) — a regression
        /// that makes zero requests (and so also produces an empty result) can no longer pass
        /// vacuously, since `mock.assert_async()` requires the request to actually have been made.
        ///
        /// `.expect(2)`, not `.expect_at_least(1)`: this test calls both `complete_versions`
        /// directly and `generate_completions` (which must dispatch to the same
        /// `complete_versions`), and `HttpCache` never caches a non-2xx response (a 404 becomes
        /// `DepsError::HttpStatus`, never stored) — so exactly 2 requests reach the mock on the
        /// unregressed path. A regression that dropped the `generate_completions` dispatch would
        /// leave the mock at 1 hit, which `.expect_at_least(1)` alone would not catch.
        #[tokio::test]
        async fn test_generate_completions_version_context_unknown_package_is_empty() {
            let mut server = mockito::Server::new_async().await;
            let mock = server
                .mock("GET", "/packages/this_package_does_not_exist_12345")
                .with_status(404)
                .expect(2)
                .create_async()
                .await;
            let cache = Arc::new(deps_core::HttpCache::new());
            let registry = PubDevRegistry::with_base(Arc::clone(&cache), server.url());
            let eco = DartEcosystem::with_registry_for_test(registry);
            let content =
                "name: my_app\ndependencies:\n  this_package_does_not_exist_12345: ^1.0.0\n";
            let uri = deps_core::test_util::test_uri("/test/pubspec.yaml");
            let parse_result = eco.parse(content, &uri).await.unwrap();
            let position: Position = parse_result.dependencies[0]
                .version_range
                .unwrap()
                .start
                .into();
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
            mock.assert_async().await;
            assert_eq!(via_dispatch.items, direct);
            assert!(direct.is_empty());
        }

        /// #793 S1: pins that a `Version` context threads `package_name`/`prefix` through to
        /// `complete_versions` — requires live network for a real, non-empty result (pub.dev has
        /// no offline test seam here), mirroring this codebase's existing convention for
        /// completion tests that need a genuine registry round-trip.
        #[tokio::test]
        #[ignore = "requires network access"]
        async fn test_generate_completions_version_context_dispatches_to_registry() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let eco = DartEcosystem::new(cache);
            let content = "name: my_app\ndependencies:\n  http: ^1.0.0\n";
            let uri = deps_core::test_util::test_uri("/test/pubspec.yaml");
            let parse_result = eco.parse(content, &uri).await.unwrap();
            let position: Position = parse_result.dependencies[0]
                .version_range
                .unwrap()
                .start
                .into();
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
            assert!(!direct.is_empty());
        }
    }
}
