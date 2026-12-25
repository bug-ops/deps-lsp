//! Bundler ecosystem implementation for deps-lsp.

use deps_core::{EcosystemBase, Registry, Result, TypedEcosystem};
use std::sync::Arc;
use url::Url;

use crate::formatter::BundlerFormatter;
use crate::parser::BundlerParseResult;
use crate::registry::RubyGemsRegistry;

/// Leading version-constraint operators stripped from a completion prefix before matching
/// it against registry versions: Ruby/Bundler's pessimistic `~>`, comparisons `>=`/`<=`/`>`/
/// `<`/`=`, and `!=`. No `^` — Ruby gem constraints have no caret syntax (#1137).
///
/// Not extracted into a submodule (unlike this crate's peers with a multi-item completion
/// surface): a single gated const isn't worth a `mod` declaration of its own, since that
/// declaration would itself need a gate — net more gates, not fewer.
#[cfg(feature = "lsp-responses")]
const VERSION_OPERATOR_CHARS: &[char] = &['~', '>', '<', '=', '!'];

/// Bundler ecosystem implementation.
///
/// Provides LSP functionality for Gemfile files, including:
/// - Dependency parsing with position tracking
/// - Version information from rubygems.org
/// - Inlay hints for latest versions
/// - Hover tooltips with gem metadata
/// - Code actions for version updates
/// - Diagnostics for unknown/yanked gems
pub struct BundlerEcosystem {
    registry: Arc<RubyGemsRegistry>,
    formatter: BundlerFormatter,
    operator_routes: deps_core::operator_routing::OperatorRoutes,
}

impl BundlerEcosystem {
    /// Creates a new Bundler ecosystem with the given HTTP cache.
    pub fn new(cache: Arc<deps_core::HttpCache>) -> Self {
        Self {
            registry: Arc::new(RubyGemsRegistry::new(cache)),
            formatter: BundlerFormatter,
            operator_routes: deps_core::operator_routing::OperatorRoutes::default(),
        }
    }

    /// Keeps packages the operator's settings reroute away from the public registry: parsed
    /// registry dependencies move to the mirror of rubygems.org, or become unresolved, when
    /// `routes` says so (#2614, #2640).
    #[must_use]
    pub fn with_operator_routing(
        mut self,
        routes: deps_core::operator_routing::OperatorRoutes,
    ) -> Self {
        self.operator_routes = routes;
        self
    }

    /// Test-only: wraps an already-constructed [`RubyGemsRegistry`] (e.g. one built via
    /// [`RubyGemsRegistry::with_base_for_test`](crate::registry::RubyGemsRegistry::with_base_for_test)
    /// pointed at a mock server) instead of building a live-registry one (#1038).
    #[cfg(test)]
    #[cfg(feature = "lsp-responses")]
    #[must_use]
    pub(crate) fn with_registry_for_test(registry: RubyGemsRegistry) -> Self {
        Self {
            registry: Arc::new(registry),
            formatter: BundlerFormatter,
            operator_routes: deps_core::operator_routing::OperatorRoutes::default(),
        }
    }
}

impl deps_core::ecosystem::private::Sealed for BundlerEcosystem {}

impl EcosystemBase for BundlerEcosystem {
    fn ecosystem_id(&self) -> deps_core::EcosystemId {
        deps_core::EcosystemId::Bundler
    }

    fn display_name(&self) -> &'static str {
        "Bundler (Ruby)"
    }

    fn manifest_filenames(&self) -> &[&'static str] {
        &["Gemfile"]
    }

    fn lockfile_filenames(&self) -> &[&'static str] {
        &["Gemfile.lock"]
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
            deps_core::EcosystemId::Bundler,
            project,
            |index, reporter| self.registry.register_operator_index(index, reporter),
        )?;
        Some(deps_core::RegistryLookup::new(name.clone(), source))
    }

    fn lockfile_provider(&self) -> Option<Arc<dyn deps_core::lockfile::LockFileProvider>> {
        Some(Arc::new(crate::lockfile::GemfileLockParser))
    }

    fn completion_insert_text(&self, metadata: &dyn deps_core::Metadata) -> Option<String> {
        let name = metadata.name();
        let latest = metadata.latest_version().as_str();
        Some(format!("gem \"{}\", \"~> {latest}\"", name.as_str()))
    }
}

impl TypedEcosystem for BundlerEcosystem {
    type Parsed = BundlerParseResult;
    type Formatter = BundlerFormatter;

    fn own_formatter(&self) -> &BundlerFormatter {
        &self.formatter
    }

    fn parse<'a>(
        &'a self,
        content: &'a str,
        uri: &'a Url,
    ) -> deps_core::ecosystem::BoxFuture<'a, Result<BundlerParseResult>> {
        Box::pin(async move {
            let mut result = crate::parser::parse_gemfile(content, uri)?;
            self.operator_routes.apply_with_index(
                deps_core::EcosystemId::Bundler,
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Spec 076 FR-026/SC-018 (T005): `fallback_edit_excludes_newer` against Bundler's REAL
    /// formatter and a real `EcosystemReparse`. `format_version_for_text_edit` writes a bare
    /// exact version (no operator), which RubyGems treats as an exact pin, not an
    /// auto-following range — FR-025's rule is unconditional, one assertion suffices.
    #[tokio::test]
    async fn test_fallback_edit_excludes_newer_pins_writable_bare_exact_rendering() {
        let ecosystem: Arc<dyn deps_core::Ecosystem> =
            Arc::new(BundlerEcosystem::new(Arc::new(deps_core::HttpCache::new())));
        let content = "gem \"pkg\", \"1.0.0\"\n".to_string();
        let uri = deps_core::test_util::test_uri("/test/Gemfile");
        let verdict = deps_core::test_util::fallback_edit_outcome(
            &ecosystem,
            &BundlerFormatter,
            &uri,
            &content,
            "pkg",
            "1.1.0",
            &["1.2.0", "1.1.0", "1.0.0"],
        )
        .await;
        assert_eq!(
            verdict,
            deps_core::lsp_helpers::FallbackEditVerdict::Writable
        );
    }

    /// Issue #1571: R0 `>= 1.0, != 1.5.0, < 2.0` (a Bundler multi-constraint literal) explicitly
    /// excludes 1.5.0 via `!=`, but 1.5.0 sits inside the requirement's nominal `[1.0,2.0)` span
    /// and 1.6.0 still matches and is strictly newer — a bare floor-position comparison alone
    /// cannot see this hole. The naive fallback candidate must not be approved as `fallback` =
    /// 1.5.0.
    #[tokio::test]
    async fn test_fallback_edit_excludes_newer_rejects_not_equal_excluded_fallback() {
        let ecosystem: Arc<dyn deps_core::Ecosystem> =
            Arc::new(BundlerEcosystem::new(Arc::new(deps_core::HttpCache::new())));
        let content = "gem \"pkg\", \">= 1.0\", \"!= 1.5.0\", \"< 2.0\"\n".to_string();
        let uri = deps_core::test_util::test_uri("/test/Gemfile");
        let verdict = deps_core::test_util::fallback_edit_outcome(
            &ecosystem,
            &BundlerFormatter,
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

    /// Impl-critic fix-cycle S1: NO listed `available` entry strictly newer than the excluded
    /// `fallback` matches R0 here (2.0.0 fails the `< 2.0` ceiling too), so a purely structural
    /// "does something newer also match" scan is vacuous — this only rejects because
    /// `RubygemsGrammar::explicitly_excludes` asks the `!=` constraint directly.
    #[tokio::test]
    async fn test_fallback_edit_excludes_newer_rejects_not_equal_excluded_fallback_vacuous_case() {
        let ecosystem: Arc<dyn deps_core::Ecosystem> =
            Arc::new(BundlerEcosystem::new(Arc::new(deps_core::HttpCache::new())));
        let content = "gem \"pkg\", \">= 1.0\", \"!= 1.5.0\", \"< 2.0\"\n".to_string();
        let uri = deps_core::test_util::test_uri("/test/Gemfile");
        let verdict = deps_core::test_util::fallback_edit_outcome(
            &ecosystem,
            &BundlerFormatter,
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

    // #758: exact-value `Ecosystem` conformance, replacing the hand-written
    // test_ecosystem_id/test_ecosystem_display_name/test_ecosystem_manifest_filenames/
    // test_ecosystem_lockfile_filenames/test_as_any family.
    deps_core::ecosystem_conformance! {
        mod bundler_ecosystem_conformance;
        build: BundlerEcosystem::new(Arc::new(deps_core::HttpCache::new()));
        ty: BundlerEcosystem;
        id: "bundler";
        display_name: "Bundler (Ruby)";
        manifest_filenames: &["Gemfile"];
        lockfile_filenames: &["Gemfile.lock"];
        non_registry_fixture: "Gemfile" => "source 'https://rubygems.org'\ngem 'local_gem', path: '../local_gem'\n";
    }

    // #1354/#1391 security audit: Bundler's parser does not degrade an unexpanded Ruby
    // interpolation (`#{...}`) to `version_requirement: None` — it reaches
    // `deps_core::edit::plan_vulnerability_fix` directly, so `BundlerFormatter`'s
    // `requirement_is_placeholder` (see `formatter::requirement_contains_unresolved_interpolation`)
    // must actually hold.
    deps_core::unresolved_requirement_conformance! {
        mod bundler_unresolved_requirement_conformance;
        build: BundlerEcosystem::new(Arc::new(deps_core::HttpCache::new()));
        reachable: true;
        fixture: "Gemfile" =>
            "gem 'rails', \"~> #{RAILS_VERSION}\"\ngem 'sidekiq', \"~> #@sidekiq_version\"\ngem 'puma', \"~> #$PUMA_VERSION\"\n";
    }

    #[tokio::test]
    async fn test_lockfile_provider() {
        let cache = Arc::new(deps_core::HttpCache::new());
        let ecosystem = BundlerEcosystem::new(cache);
        assert!(ecosystem.lockfile_provider().is_some());
    }

    #[tokio::test]
    async fn test_parse_manifest() {
        let cache = Arc::new(deps_core::HttpCache::new());
        let ecosystem = BundlerEcosystem::new(cache);

        let gemfile = r"source 'https://rubygems.org'
gem 'rails', '~> 7.0'";

        #[cfg(windows)]
        let path = "C:/test/Gemfile";
        #[cfg(not(windows))]
        let path = "/test/Gemfile";
        let uri = Url::from_file_path(path).unwrap();

        let result = ecosystem.parse(gemfile, &uri).await.unwrap();
        assert_eq!(result.dependencies.len(), 1);
    }

    /// A Gemfile has no delimited dependencies section — `gem "name"` calls are valid
    /// anywhere — so there is no raw-text boundary to detect: no override.
    #[test]
    fn test_fallback_completion_prefix_default_none() {
        let cache = Arc::new(deps_core::HttpCache::new());
        let ecosystem = BundlerEcosystem::new(cache);
        assert!(
            ecosystem
                .fallback_completion_prefix(
                    "anything at all\n",
                    deps_core::position::Position::new(0, 0)
                )
                .is_none()
        );
    }

    #[test]
    fn test_completion_insert_text() {
        let cache = Arc::new(deps_core::HttpCache::new());
        let ecosystem = BundlerEcosystem::new(cache);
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
            name: deps_core::PackageName::new("rails"),
            latest_version: "7.1.3".into(),
        };
        assert_eq!(
            ecosystem.completion_insert_text(&meta),
            Some("gem \"rails\", \"~> 7.1.3\"".to_string())
        );
    }

    #[cfg(feature = "lsp-responses")]
    mod lsp_tests {
        use super::*;
        use deps_core::completion::Completions;
        use deps_core::{Dependency, ParsedView};
        use std::assert_matches;
        use tower_lsp_server::ls_types::Range;

        use tower_lsp_server::ls_types::Position;

        deps_core::complete_versions_test_shim!(BundlerEcosystem);

        // #758: the shared completion-prefix-length guard
        // (`deps_core::completion::complete_package_names_generic`), replacing
        // test_complete_package_names_minimum_prefix/test_complete_package_names_max_length.
        deps_core::completion_guard_conformance! {
            mod bundler_completion_guard_conformance;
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
        // own doc comment (Bundler's `~>`/comparison/`!=` grammar), so an edit to one without
        // the other fails loudly instead of silently degrading completion.
        deps_core::operator_chars_conformance! {
            mod bundler_operator_chars_conformance;
            ecosystem: "bundler";
            operator_chars: VERSION_OPERATOR_CHARS;
            required: &['~', '>', '<', '=', '!'];
        }

        // #1136: a gem pinned to a per-gem inline `source:` must yield zero version completions
        // and never reach the public RubyGems registry.
        deps_core::completion_source_gate_conformance! {
            mod bundler_completion_source_gate_conformance;
            build: async {
                let mut server = mockito::Server::new_async().await;
                let mock = server
                    .mock("GET", mockito::Matcher::Any)
                    .expect(0)
                    .create_async()
                    .await;
                let cache = Arc::new(deps_core::HttpCache::new());
                let registry = RubyGemsRegistry::with_base_for_test(Arc::clone(&cache), server.url());
                let eco = BundlerEcosystem::with_registry_for_test(registry);
                (eco, mock, server)
            };
            manifest: "Gemfile" => "gem \"internal-gem\", \"1.0.0\", source: \"https://gems.corp\"\n";
        }

        #[tokio::test]
        async fn test_package_name_completion_context_has_real_range() {
            // Regression test for #232: the textEdit range for a package-name completion
            // must be the real name token span, not the (0,0)-(0,0) placeholder.
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = BundlerEcosystem::new(cache);
            let content = "source 'https://rubygems.org'\ngem 'rails', '~> 7.0'";
            let uri = deps_core::test_util::test_uri("/test/Gemfile");

            let parse_result = ecosystem.parse(content, &uri).await.unwrap();
            let position = Position::new(1, 7); // cursor after "ra" in "rails"

            let context =
                deps_core::completion::detect_completion_context(&parse_result, position, content);

            match context {
                deps_core::completion::CompletionContext::PackageName { prefix, range } => {
                    assert_eq!(prefix, "ra");
                    assert_ne!(range, Range::default());
                    assert_eq!(range, Range::new(Position::new(1, 5), Position::new(1, 10)));
                }
                other => panic!("Expected PackageName context, got {other:?}"),
            }
        }

        // --- #793 characterization: `generate_completions` dispatch, pinned before the
        // wildcard-match refactor.

        #[tokio::test]
        async fn test_generate_completions_package_name_context_below_length_guard_is_empty() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = BundlerEcosystem::new(cache);
            let content = "gem 'r'";
            let uri = deps_core::test_util::test_uri("/test/Gemfile");
            let parse_result = ecosystem.parse(content, &uri).await.unwrap();
            let position: Position = parse_result.dependencies[0].name_range.end.into();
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

        #[tokio::test]
        async fn test_generate_completions_none_context_returns_empty() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = BundlerEcosystem::new(cache);
            let content = "source \"https://rubygems.org\"\n";
            let uri = deps_core::test_util::test_uri("/test/Gemfile");
            let parse_result = ecosystem.parse(content, &uri).await.unwrap();
            let result = ecosystem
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
        /// CI run, but against a mocked 404 rather than the live `rubygems.org` (#1038) — a
        /// regression that makes zero requests (and so also produces an empty result) can no
        /// longer pass vacuously, since `mock.assert_async()` requires the request to actually
        /// have been made.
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
                .mock("GET", "/versions/this-gem-does-not-exist-12345.json")
                .with_status(404)
                .expect(2)
                .create_async()
                .await;
            let cache = Arc::new(deps_core::HttpCache::new());
            let registry = RubyGemsRegistry::with_base_for_test(Arc::clone(&cache), server.url());
            let ecosystem = BundlerEcosystem::with_registry_for_test(registry);
            let content = "gem \"this-gem-does-not-exist-12345\", \"~> 1.0\"";
            let uri = deps_core::test_util::test_uri("/test/Gemfile");
            let parse_result = ecosystem.parse(content, &uri).await.unwrap();
            let position: Position = parse_result.dependencies[0]
                .version_range()
                .unwrap()
                .start
                .into();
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
            mock.assert_async().await;
            assert_eq!(via_dispatch.items, direct);
            assert!(direct.is_empty());
        }

        /// #793 S1: pins that a `Version` context threads `package_name`/`prefix` through to
        /// `complete_versions` — requires live network for a real, non-empty result (RubyGems
        /// has no offline test seam here), mirroring this codebase's existing convention for
        /// completion tests that need a genuine registry round-trip (e.g.
        /// `deps_cargo::ecosystem::tests::test_complete_versions_real`).
        #[tokio::test]
        #[ignore = "requires network access"]
        async fn test_generate_completions_version_context_dispatches_to_registry() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = BundlerEcosystem::new(cache);
            let content = "gem \"rails\", \"~> 7.0\"";
            let uri = deps_core::test_util::test_uri("/test/Gemfile");
            let parse_result = ecosystem.parse(content, &uri).await.unwrap();
            let position: Position = parse_result.dependencies[0]
                .version_range()
                .unwrap()
                .start
                .into();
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
            assert!(!direct.is_empty());
        }

        // --- #1366 impl-critic S1/S2: `generate_code_actions` end-to-end, not just the planner ---

        /// S1 regression: before `BundlerDependency::version_literal` was overridden, the shared
        /// literal-span guard (`deps_core::lsp_helpers::literal_span_matches`) compared the
        /// document slice at `version_range` (the raw `>= 5.0', '< 6.0` text, quotes and comma
        /// included) against `version_req` (the `", "`-joined comparator `">= 5.0, < 6.0"`, no
        /// quotes at all) and always disagreed — so `generate_code_actions` silently returned no
        /// actions at all for *every* multi-constraint gem, even though the formatter-level unit
        /// tests (calling `plan_vulnerability_fix` directly) never exercised that guard and so
        /// never caught it.
        #[tokio::test]
        async fn test_generate_code_actions_multi_constraint_offers_update_actions() {
            let mut server = mockito::Server::new_async().await;
            let mock = server
                    .mock("GET", "/versions/rails.json")
                    .with_status(200)
                    .with_body(
                        r#"[{"number": "7.1.0", "prerelease": false, "yanked": false, "platform": "ruby"}]"#,
                    )
                    .create_async()
                    .await;
            let cache = Arc::new(deps_core::HttpCache::new());
            let registry = RubyGemsRegistry::with_base_for_test(Arc::clone(&cache), server.url());
            let ecosystem = BundlerEcosystem::with_registry_for_test(registry);
            let content = "gem \"rails\", \">= 5.0\", \"< 6.0\"";
            let uri = deps_core::test_util::test_uri("/test/Gemfile");
            let parse_result = ecosystem.parse(content, &uri).await.unwrap();
            let dep = &parse_result.dependencies[0];
            assert_eq!(
                dep.version_requirement().map(deps_core::VersionReq::as_str),
                Some(">= 5.0, < 6.0"),
            );
            let position: Position = dep.version_range().unwrap().start.into();

            let cached_versions = std::collections::HashMap::new();
            let resolved_versions = std::collections::HashMap::new();
            let versions = deps_core::VersionData::new(&cached_versions, &resolved_versions);

            let actions = deps_core::ecosystem::code_actions(
                &ecosystem,
                ParsedView::new(&parse_result),
                position,
                &uri,
                versions,
                deps_core::FreshnessSettings::Disabled,
                content,
            )
            .await;

            mock.assert_async().await;
            assert!(
                !actions.is_empty(),
                "S1 regression: a multi-constraint dependency must still offer \"update to X\" \
             code actions once version_literal makes the literal-span guard pass"
            );
        }

        /// S2 regression: `deps-cli`'s `plan_verified_fix` has no separate guard against the live
        /// document text (unlike the LSP's `literal_span_matches`), so `format_version_replacing_for`
        /// must itself refuse a mixed-quote-style collapse — verified here through the *LSP*
        /// path too, not just `plan_verified_fix`, since both must agree no action ever proposes
        /// splicing `6.1.0` into `'>= 5.0', "< 6.0"` (which would leave the mismatched-quote
        /// `'6.1.0"` behind).
        #[tokio::test]
        async fn test_generate_code_actions_multi_constraint_mixed_quotes_offers_no_actions() {
            let mut server = mockito::Server::new_async().await;
            let mock = server
                    .mock("GET", "/versions/rails.json")
                    .with_status(200)
                    .with_body(
                        r#"[{"number": "7.1.0", "prerelease": false, "yanked": false, "platform": "ruby"}]"#,
                    )
                    .create_async()
                    .await;
            let cache = Arc::new(deps_core::HttpCache::new());
            let registry = RubyGemsRegistry::with_base_for_test(Arc::clone(&cache), server.url());
            let ecosystem = BundlerEcosystem::with_registry_for_test(registry);
            let content = "gem \"rails\", '>= 5.0', \"< 6.0\"";
            let uri = deps_core::test_util::test_uri("/test/Gemfile");
            let parse_result = ecosystem.parse(content, &uri).await.unwrap();
            let dep = &parse_result.dependencies[0];
            assert_eq!(
                dep.version_requirement().map(deps_core::VersionReq::as_str),
                Some(">= 5.0, < 6.0"),
            );
            let position: Position = dep.version_range().unwrap().start.into();

            let cached_versions = std::collections::HashMap::new();
            let resolved_versions = std::collections::HashMap::new();
            let versions = deps_core::VersionData::new(&cached_versions, &resolved_versions);

            let actions = deps_core::ecosystem::code_actions(
                &ecosystem,
                ParsedView::new(&parse_result),
                position,
                &uri,
                versions,
                deps_core::FreshnessSettings::Disabled,
                content,
            )
            .await;

            mock.assert_async().await;
            assert!(
                actions.is_empty(),
                "S2 regression: a mixed-quote-style multi-constraint dependency must never offer \
             a rewrite that would splice mismatched quote characters into the Gemfile, got \
             {actions:?}"
            );
        }

        /// #1366 impl-critic S1's completion side: before `version_literal` was overridden, the
        /// shared `dependency_version_range_is_literal` gate (which
        /// `deps_core::completion::detect_completion_context` consults to decide whether a cursor
        /// inside `version_range` is a `Version` completion context at all) compared the raw
        /// multi-literal slice against the joined comparator string and always disagreed, so a
        /// cursor anywhere inside a multi-constraint gem's version text got `CompletionContext::None`
        /// — completion silently withheld for every multi-constraint dependency. A deliberate
        /// choice (documented in the handoff), not the only option: `version_literal` makes this
        /// pass again rather than adding ecosystem-local logic to keep completion withheld, since
        /// `deps-bundler` uses `Ecosystem::complete_version`'s shared default (no per-dependency
        /// replace range of its own to get wrong either way — see `complete_versions_at_position`).
        #[tokio::test]
        async fn test_generate_completions_multi_constraint_offers_items() {
            let mut server = mockito::Server::new_async().await;
            let mock = server
                    .mock("GET", "/versions/rails.json")
                    .with_status(200)
                    .with_body(
                        r#"[{"number": "7.1.0", "prerelease": false, "yanked": false, "platform": "ruby"}]"#,
                    )
                    .create_async()
                    .await;
            let cache = Arc::new(deps_core::HttpCache::new());
            let registry = RubyGemsRegistry::with_base_for_test(Arc::clone(&cache), server.url());
            let ecosystem = BundlerEcosystem::with_registry_for_test(registry);
            let content = "gem \"rails\", \">= 5.0\", \"< 6.0\"";
            let uri = deps_core::test_util::test_uri("/test/Gemfile");
            let parse_result = ecosystem.parse(content, &uri).await.unwrap();
            let dep = &parse_result.dependencies[0];
            // Cursor at the very start of the multi-literal span (empty prefix — no candidate
            // filtered out), the same span
            // `test_parse_multi_constraint_version_range_collapses_to_single_pin` (parser.rs)
            // proves covers the raw `>= 5.0', '< 6.0` text.
            let position: Position = dep.version_range().unwrap().start.into();

            let context =
                deps_core::completion::detect_completion_context(&parse_result, position, content);
            assert_matches!(
                context,
                deps_core::completion::CompletionContext::Version { .. },
                "S1 regression: a cursor inside a multi-constraint dependency's version text must \
             still resolve to a Version completion context, got {context:?}"
            );

            let freshness = deps_core::FreshnessSettings::default();
            let completions = ecosystem
                .completions(
                    ParsedView::new(&parse_result),
                    position,
                    content,
                    freshness,
                    &deps_core::search_gate::SearchGate::unrestricted(),
                )
                .await;

            mock.assert_async().await;
            assert!(
                !completions.items.is_empty(),
                "a multi-constraint dependency must still offer version completions"
            );
        }
    }
}
