//! Go modules ecosystem implementation for deps-lsp.
//!
//! This module implements the `Ecosystem` trait for Go projects,
//! providing LSP functionality for `go.mod` files.

#[cfg(feature = "lsp-responses")]
use deps_core::completion::Completions;
use deps_core::lsp_helpers::{NormalizeName, ProbeEffect, ProbeReport, ProbeTargets, run_bounded};
use deps_core::parser::DependencySource;
use deps_core::{
    ConcreteVersion, ConfigReach, EcosystemBase, PackageName, ParsedView, RefreshEvents,
    RefreshSender, Registry, RegistryLookup, Result, TypedEcosystem, TypedParseResult,
    WatchedConfig, WatchedConfigEffect,
};
use std::collections::HashSet;
#[cfg(feature = "lsp-responses")]
use std::future::Future;
use std::sync::Arc;
#[cfg(feature = "lsp-responses")]
use tower_lsp_server::ls_types::CompletionItem;
use url::Url;

use crate::config::GoParseContext;
use crate::formatter::GoFormatter;
use crate::module_path::ModulePathEvidence;
use crate::registry::GoRegistry;
use crate::types::GoDirective;

/// Go modules ecosystem implementation.
///
/// Provides LSP functionality for go.mod files, including:
/// - Dependency parsing with position tracking
/// - Version information from proxy.golang.org
/// - Inlay hints for latest versions
/// - Hover tooltips with package metadata
/// - Code actions for version updates
/// - Diagnostics for unknown packages
pub struct GoEcosystem {
    registry: Arc<GoRegistry>,
    formatter: GoFormatter,
    /// The reachability policy and `$GOENV` memoization cache (spec 034) every
    /// `parse_manifest` call threads through to [`crate::parser::parse_go_mod_with_context`].
    /// Defaulted by [`Self::new`]; set explicitly by [`Self::with_context`] so
    /// `deps_engine::setup::register_ecosystems` can share one process-wide policy handle with
    /// `ServerState` (mirrors `deps_npm::ecosystem::NpmEcosystem`'s identical `context`
    /// field).
    context: GoParseContext,
    /// What the target probes read from published `go.mod` files, shared with every parsed
    /// dependency.
    module_paths: ModulePathEvidence,
    /// Announces a module found to declare another path, so open documents are republished.
    refreshes: RefreshSender,
}

impl GoEcosystem {
    /// Creates a new Go ecosystem with the given HTTP cache, using a fresh, default
    /// [`GoParseContext`] — an all-`PublicOnly`-policy, empty-cache context private to this
    /// ecosystem instance. Production use goes through [`Self::with_context`] instead.
    pub fn new(cache: Arc<deps_core::HttpCache>) -> Self {
        Self::with_context(Arc::new(GoRegistry::new(cache)), GoParseContext::default())
    }

    /// Creates a new Go ecosystem sharing `ctx`'s reachability policy and `$GOENV`
    /// memoization cache, around an existing [`GoRegistry`] instance — the production
    /// constructor, used by `deps_engine::setup::register_ecosystems` so `initialize`/
    /// `workspace/didChangeConfiguration` can update the same `Arc<RegistryAccessPolicy>`
    /// every parse reads.
    #[must_use]
    pub fn with_context(registry: Arc<GoRegistry>, ctx: GoParseContext) -> Self {
        Self {
            registry,
            formatter: GoFormatter,
            context: ctx,
            module_paths: ModulePathEvidence::default(),
            refreshes: RefreshSender::new(),
        }
    }

    /// Completes feature flags for a specific package.
    ///
    /// Go modules don't have a feature flag system like Cargo.
    /// Returns empty results.
    #[cfg(feature = "lsp-responses")]
    fn complete_features(
        &self,
        _package_name: &PackageName,
        _prefix: &str,
    ) -> impl Future<Output = Vec<CompletionItem>> {
        std::future::ready(vec![])
    }
}

/// Which of the versions without a known module path a probe asks about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ask {
    /// All of them.
    Unanswered,
    /// Only those not asked about lately.
    NotRecentlyAsked,
}

impl GoEcosystem {
    /// Reads the `go.mod` of each target of a `require` and records the path it declares. Each
    /// answer is stored as it arrives, so a dropped probe keeps what it already learned.
    async fn probe_module_paths(
        &self,
        parsed: ParsedView<'_, crate::parser::GoParseResult>,
        targets: &ProbeTargets,
        ask: Ask,
    ) -> ProbeReport {
        let mut questions = HashSet::new();
        for dep in parsed.own_dependencies() {
            if dep.directive != GoDirective::Require {
                continue;
            }
            let package = self.formatter.normalize_package_name(&dep.module_path);
            questions.extend(
                targets
                    .for_dependency(&package, &dep.module_path_range)
                    .filter(|version| !self.module_paths.is_known(&dep.module_path, version))
                    .filter(|version| {
                        ask == Ask::Unanswered
                            || !self.module_paths.asked_recently(&dep.module_path, version)
                    })
                    .map(|version| (&dep.module_path, &dep.source, version)),
            );
        }
        run_bounded(
            questions
                .into_iter()
                .map(|(module, source, version)| self.probe_module_path(module, source, version))
                .collect(),
        )
        .await
        .into_iter()
        .fold(ProbeReport::default(), ProbeReport::merge)
    }

    async fn probe_module_path(
        &self,
        module: &PackageName,
        source: &DependencySource,
        version: &ConcreteVersion,
    ) -> ProbeReport {
        self.module_paths.mark_asked(module, version);
        let mut report = ProbeReport {
            issued: 1,
            ..ProbeReport::default()
        };
        match self
            .registry
            .declared_module_path(module.as_str(), source, version.as_str())
            .await
        {
            Ok(Some(declared)) => {
                self.module_paths
                    .record(module.clone(), version.clone(), declared);
                if self.module_paths.other_path(module, version).is_some() {
                    self.refreshes
                        .send_probe_evidence(self.formatter.normalize_package_name(module));
                    report.effect = ProbeEffect::Republish;
                }
            }
            Ok(None) => {}
            Err(error) => {
                tracing::debug!(%error, "module path probe inconclusive");
                report.inconclusive = 1;
            }
        }
        report
    }
}

const WATCHED_CONFIGS: [WatchedConfig; 1] = [WatchedConfig::new(
    crate::gowork::GO_WORK,
    WatchedConfigEffect::ChangesRouting,
    ConfigReach::Subtree,
)];

impl deps_core::ecosystem::private::Sealed for GoEcosystem {}

impl EcosystemBase for GoEcosystem {
    fn ecosystem_id(&self) -> deps_core::EcosystemId {
        deps_core::EcosystemId::Go
    }

    fn display_name(&self) -> &'static str {
        "Go Modules"
    }

    fn manifest_filenames(&self) -> &[&'static str] {
        &["go.mod"]
    }

    fn lockfile_filenames(&self) -> &[&'static str] {
        &["go.sum"]
    }

    fn watched_configs(&self) -> &[WatchedConfig] {
        &WATCHED_CONFIGS
    }

    fn registry(&self) -> Arc<dyn Registry> {
        self.registry.clone() as Arc<dyn Registry>
    }

    /// Emits [`deps_core::RefreshEvent::ProbeEvidence`] for a module whose probed version
    /// declares another path (#2618).
    fn refresh_events(&self) -> Option<RefreshEvents> {
        Some(self.refreshes.subscribe())
    }

    /// Routes a name-only lookup by the Go environment, so a `GOPRIVATE` module is never named
    /// to a public host (#2599).
    fn registry_lookup(&self, name: &PackageName) -> Option<RegistryLookup> {
        let config = crate::config::resolve_with_context(&self.context);
        let path = name.as_str();
        if config.allows_public_lookup(path) {
            return Some(RegistryLookup::new(
                name.clone(),
                DependencySource::Registry,
            ));
        }
        for chain in config.resolved_chains() {
            GoRegistry::register_alternate(&self.registry, &chain);
        }
        // The public route is not allowed here; fail closed.
        let private = || DependencySource::CustomRegistry {
            url: "private Go module".to_string(),
        };
        let source = match config.resolve_source_for(path) {
            DependencySource::Registry => private(),
            _ if config.chain_names_private_module_publicly(path) => private(),
            routed => routed,
        };
        Some(RegistryLookup::new(name.clone(), source))
    }

    fn lockfile_provider(&self) -> Option<Arc<dyn deps_core::lockfile::LockFileProvider>> {
        Some(Arc::new(crate::lockfile::GoSumParser))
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
        Some(format!("{} {latest}", name.as_str()))
    }
}

impl TypedEcosystem for GoEcosystem {
    type Parsed = crate::parser::GoParseResult;
    type Formatter = GoFormatter;

    fn own_formatter(&self) -> &GoFormatter {
        &self.formatter
    }

    fn parse<'a>(
        &'a self,
        content: &'a str,
        uri: &'a Url,
    ) -> deps_core::ecosystem::BoxFuture<'a, Result<crate::parser::GoParseResult>> {
        Box::pin(async move {
            let mut result = crate::parser::parse_go_mod_with_context(content, uri, &self.context);
            for dep in &mut result.dependencies {
                dep.module_paths = Some(self.module_paths.clone());
            }
            // Registers every `GOPROXY`/`GOPRIVATE`-bypass chain this parse resolved from the
            // process environment and `$GOENV` (spec 034) into the shared router — the only
            // point where a per-document resolution and the long-lived `GoRegistry` this
            // ecosystem shares across every document ever meet. See
            // `GoParseResult::resolved_chains`.
            for chain in &result.resolved_chains {
                GoRegistry::register_alternate(&self.registry, chain);
            }
            Ok(result)
        })
    }

    /// Reads the `go.mod` of each version an update is about to write for a `require`, so a
    /// version declaring another module path is never written (#2595).
    fn target_probes<'a>(
        &'a self,
        parsed: ParsedView<'a, crate::parser::GoParseResult>,
        targets: &'a ProbeTargets,
    ) -> deps_core::ecosystem::BoxFuture<'a, ProbeReport> {
        Box::pin(self.probe_module_paths(parsed, targets, Ask::Unanswered))
    }

    /// The same question for the versions a code action offers, asked at most once per version
    /// in a short while (#2630).
    fn offered_target_probes<'a>(
        &'a self,
        parsed: ParsedView<'a, crate::parser::GoParseResult>,
        targets: &'a ProbeTargets,
    ) -> deps_core::ecosystem::BoxFuture<'a, ProbeReport> {
        Box::pin(self.probe_module_paths(parsed, targets, Ask::NotRecentlyAsked))
    }

    #[cfg(feature = "lsp-responses")]
    fn complete_feature<'a>(
        &'a self,
        _request: deps_core::completion::CompletionRequest<'a, Self::Parsed>,
        package_name: deps_core::PackageName,
        prefix: String,
    ) -> deps_core::ecosystem::BoxFuture<'a, Completions> {
        Box::pin(async move { self.complete_features(&package_name, &prefix).await.into() })
    }
}

/// Checks if `line_number` of `content` is inside a go.mod `require` directive.
///
/// Handles both the single-line form (`require module version`) and the
/// parenthesized block form (`require (` ... `)`), for `deps-lsp`'s raw-text fallback
/// completion (parse-failure path).
fn is_in_dependencies_section(content: &str, line_number: usize) -> bool {
    let mut in_require_block = false;

    for (i, line) in content.lines().enumerate() {
        if i > line_number {
            break;
        }

        let trimmed = line.trim();
        let is_block_start = trimmed
            .strip_prefix("require")
            .is_some_and(|rest| rest.trim_start().starts_with('('));

        if is_block_start {
            in_require_block = true;
        } else if in_require_block && trimmed.starts_with(')') {
            in_require_block = false;
        }

        if i == line_number {
            return in_require_block || is_block_start || trimmed.starts_with("require ");
        }
    }

    false
}

/// Extracts the fallback-completion prefix on `line` up to `character` — a bare
/// module path, with no manifest-syntax wrapper to strip.
fn extract_prefix(line: &str, character: u32) -> &str {
    deps_core::fallback_completion::raw_prefix(line, character)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{GoDependency, GoDirective};
    use deps_core::position::{Position as DomainPosition, Range as DomainRange};
    use deps_core::{Dependency, ParseResult, ParsedView, VersionData};
    use std::collections::HashMap;

    fn pkg(s: &str) -> deps_core::PackageName {
        deps_core::PackageName::new(s)
    }

    #[test]
    fn a_private_module_is_never_routed_through_the_public_proxy() {
        let lookup = |vars: &[(&str, &str)]| {
            let env = vars.iter().fold(
                deps_core::net_policy::MapEnv::new(),
                |env, (name, value)| env.with_var(name, value),
            );
            let context = GoParseContext {
                process_env: Arc::new(crate::config::GoProcessEnv::from_env(&env)),
                ..GoParseContext::default()
            };
            let registry = Arc::new(GoRegistry::new(Arc::new(deps_core::HttpCache::new())));
            let ecosystem = GoEcosystem::with_context(registry, context);
            let name = PackageName::new("github.com/acme/internal");
            ecosystem.registry_lookup(&name).unwrap().source().clone()
        };
        let public = "https://proxy.golang.org";
        let pattern = "github.com/acme/*";

        for vars in [
            &[("GOPROXY", public), ("GONOSUMDB", pattern)][..],
            &[
                ("GOPROXY", "https://proxy.golang.org./"),
                ("GONOSUMDB", pattern),
            ],
            &[
                ("GOPROXY", "https://Proxy.Golang.org/cached-only"),
                ("GONOSUMDB", pattern),
            ],
            &[
                ("GOPROXY", public),
                ("GOPRIVATE", pattern),
                ("GONOPROXY", "none"),
            ],
            &[
                (
                    "GOPROXY",
                    "https://proxy.corp.example,https://proxy.golang.org",
                ),
                ("GONOSUMDB", pattern),
            ],
        ] {
            let source = lookup(vars);
            std::assert_matches!(source, DependencySource::CustomRegistry { .. }, "{vars:?}");
        }
        let own = lookup(&[
            ("GOPROXY", "https://proxy.corp.example"),
            ("GONOSUMDB", pattern),
        ]);
        std::assert_matches!(own, DependencySource::AlternateRegistry { .. });
    }

    /// Spec 076 FR-022/SC-020 (T005): `fallback_edit_excludes_newer` against Go's REAL
    /// formatter and a real `EcosystemReparse` — Go's `require` directive is always an exact
    /// version, so `GoGrammar` alone (no `manifest_requirement_is_resolved_version` bypass,
    /// removed by FR-022) is sufficient: this inverts spec 075's Go-bypass-specific test, and
    /// pins the unconditional `Writable` outcome the bypass used to short-circuit to.
    #[tokio::test]
    async fn test_fallback_edit_excludes_newer_pins_writable_exact_matcher_no_bypass() {
        let ecosystem = GoEcosystem::new(Arc::new(deps_core::HttpCache::new()));
        let content =
            "module example.com/myapp\n\nrequire github.com/gin-gonic/gin v1.0.0\n".to_string();
        let uri = deps_core::test_util::test_uri("/test/go.mod");
        let ecosystem: Arc<dyn deps_core::Ecosystem> = Arc::new(ecosystem);
        let verdict = deps_core::test_util::fallback_edit_outcome(
            &ecosystem,
            &GoFormatter,
            &uri,
            &content,
            "github.com/gin-gonic/gin",
            "v1.1.0",
            &["v1.2.0", "v1.1.0", "v1.0.0"],
        )
        .await;
        assert_eq!(
            verdict,
            deps_core::lsp_helpers::FallbackEditVerdict::Writable
        );
    }

    /// Mock dependency for testing
    fn mock_dependency(name: &str, version: Option<&str>, line: u32) -> GoDependency {
        GoDependency {
            module_path: name.into(),
            module_path_range: DomainRange::new(
                DomainPosition::new(line, 0),
                DomainPosition::new(line, name.len() as u32),
            ),
            version: version.map(Into::into),
            version_range: version.map(|_| {
                DomainRange::new(DomainPosition::new(line, 0), DomainPosition::new(line, 10))
            }),
            directive: GoDirective::Require,
            indirect: false,
            source: deps_core::parser::DependencySource::Registry,
            module_paths: None,
        }
    }

    fn mock_parse_result(
        dependencies: Vec<GoDependency>,
        uri: Url,
    ) -> crate::parser::GoParseResult {
        crate::parser::GoParseResult {
            dependencies,
            module_path: None,
            go_version: None,
            uri,
            resolved_chains: Vec::new(),
            blocked_registries: Vec::new(),
            rejected_registries: Vec::new(),
            dependency_truncation: None,
            invalid_declarations: Vec::new(),
        }
    }

    // #758: exact-value `Ecosystem` conformance, replacing the hand-written
    // test_ecosystem_id/test_ecosystem_display_name/test_ecosystem_manifest_filenames/
    // test_ecosystem_lockfile_filenames/test_as_any family. test_registry_returns_trait_object
    // stays hand-written below: it also asserts the concrete `GoRegistry` downcast, stronger
    // than the macro's plain smoke check.
    deps_core::ecosystem_conformance! {
        mod go_ecosystem_conformance;
        build: GoEcosystem::new(Arc::new(deps_core::HttpCache::new()));
        ty: GoEcosystem;
        id: "go";
        display_name: "Go Modules";
        manifest_filenames: &["go.mod"];
        lockfile_filenames: &["go.sum"];
        non_registry_fixture: "go.mod" => "module example.com/myapp\n\nrequire github.com/acme/secretmod v1.0.0\n\nreplace github.com/acme/secretmod => ./local/secretmod\n";
    }

    // #1377/#1379/#1391: `go.mod`'s `require` directive grammar has no placeholder/
    // interpolation syntax of its own — a version field is always a single, space-free
    // token — but a manifest pre-processed by external templating (`envsubst`, a Go
    // `text/template` pass, CI templating) commonly leaves one of these shapes there anyway;
    // `parse_require_line`'s #1379 widening (see that function's doc) keeps the full
    // placeholder text as `version` instead of truncating it to the first whitespace-delimited
    // fragment, so it stays a normal registry-sourced `Some(version_requirement)` and reaches
    // `deps_core::edit::plan_vulnerability_fix` directly — depends on
    // `RequirementResolution::bounded_requirement_is_placeholder`'s shared default (`GoFormatter` has
    // no override). Supersedes the pre-#1377 `no_placeholder_syntax:` marker here, which
    // predated the discovery that external templating can still leave one of these shapes in
    // a `require` line's version field even though `go.mod`'s own grammar has no such syntax.
    deps_core::unresolved_requirement_conformance! {
        mod go_unresolved_requirement_conformance;
        build: GoEcosystem::new(Arc::new(deps_core::HttpCache::new()));
        reachable: true;
        fixture: "go.mod" =>
            "module example.com/myapp\n\n\
             require golang.org/x/text ${TEXT_VERSION}\n\
             require golang.org/x/net {{ .NetVersion }}\n\
             require golang.org/x/mod @MOD_VERSION@\n\
             require golang.org/x/sync %SYNC_VERSION%\n\
             require golang.org/x/tools <%= TOOLS_VERSION %>\n\
             require example.com/fake-makefile-dep $(FAKE_MAKEFILE_VERSION)\n\
             require example.com/fake-msbuild-dep $(FAKE-MSBUILD-VERSION)\n";
    }

    #[tokio::test]
    async fn test_generate_diagnostics_basic() {
        let cache = Arc::new(deps_core::HttpCache::new());
        let ecosystem = GoEcosystem::new(cache);

        let uri = deps_core::test_util::test_uri("/test/go.mod");
        let parse_result = mock_parse_result(
            vec![mock_dependency(
                "github.com/gin-gonic/gin",
                Some("v1.9.1"),
                5,
            )],
            uri,
        );

        let cached_versions = HashMap::new();
        let resolved_versions = HashMap::new();

        let diagnostics = deps_core::ecosystem::diagnostics(
            &ecosystem,
            ParsedView::new(&parse_result),
            VersionData::new(&cached_versions, &resolved_versions),
            parse_result.uri(),
            deps_core::FreshnessSettings::default(),
            deps_core::DiagnosticSeverities::default(),
        )
        .await;

        let [diagnostic] = diagnostics.as_slice() else {
            panic!("expected one diagnostic: {diagnostics:?}");
        };
        assert_eq!(
            diagnostic.message(),
            "Unknown package 'github.com/gin-gonic/gin'"
        );
    }

    #[tokio::test]
    async fn test_parse_manifest_valid() {
        let cache = Arc::new(deps_core::HttpCache::new());
        let ecosystem = GoEcosystem::new(cache);

        let content = r"module example.com/myapp

go 1.21

require github.com/gin-gonic/gin v1.9.1
";

        let uri = deps_core::test_util::test_uri("/test/go.mod");

        let result = ecosystem.parse(content, &uri).await;
        assert!(result.is_ok());

        let parse_result = result.unwrap();
        assert_eq!(parse_result.dependencies().len(), 1);
        assert_eq!(
            parse_result.dependencies()[0].name(),
            "github.com/gin-gonic/gin"
        );
    }

    #[tokio::test]
    async fn test_parse_manifest_empty() {
        let cache = Arc::new(deps_core::HttpCache::new());
        let ecosystem = GoEcosystem::new(cache);

        let content = "";
        let uri = deps_core::test_util::test_uri("/test/go.mod");

        let result = ecosystem.parse(content, &uri).await;
        assert!(result.is_ok());

        let parse_result = result.unwrap();
        assert_eq!(parse_result.dependencies().len(), 0);
    }

    #[test]
    fn test_registry_returns_trait_object() {
        let cache = Arc::new(deps_core::HttpCache::new());
        let ecosystem = GoEcosystem::new(cache);

        let registry = ecosystem.registry();
        assert!(registry.as_any().is::<GoRegistry>());
    }

    #[test]
    fn test_lockfile_provider_exists() {
        let cache = Arc::new(deps_core::HttpCache::new());
        let ecosystem = GoEcosystem::new(cache);

        assert!(ecosystem.lockfile_provider().is_some());
    }

    #[test]
    fn test_mock_dependency_indirect() {
        let mut dep = mock_dependency("github.com/example/pkg", Some("v1.0.0"), 10);
        dep.indirect = true;

        assert!(dep.indirect);
        assert_eq!(dep.name(), "github.com/example/pkg");
    }

    #[test]
    fn test_is_in_dependencies_section_single_line() {
        let content = "module example.com/myapp\n\nrequire github.com/gin-gonic/gin v1.9.1\n";
        assert!(is_in_dependencies_section(content, 2));
        assert!(!is_in_dependencies_section(content, 0));
    }

    #[test]
    fn test_is_in_dependencies_section_block() {
        let content =
            "module example.com/myapp\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.9.1\n)\n";
        assert!(is_in_dependencies_section(content, 2));
        assert!(is_in_dependencies_section(content, 3));
        assert!(!is_in_dependencies_section(content, 4));
    }

    #[test]
    fn test_completion_insert_text() {
        let cache = Arc::new(deps_core::HttpCache::new());
        let ecosystem = GoEcosystem::new(cache);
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
            name: pkg("github.com/stretchr/testify"),
            latest_version: "v1.9.0".into(),
        };
        assert_eq!(
            ecosystem.completion_insert_text(&meta),
            Some("github.com/stretchr/testify v1.9.0".to_string())
        );
    }

    #[cfg(feature = "lsp-responses")]
    mod lsp_tests {
        use super::*;
        use deps_core::NormalizedName;

        use deps_core::parser::DependencySource;

        use deps_core::{EcosystemConfig, PackageVersions};

        deps_core::complete_versions_test_shim!(GoEcosystem);

        use tower_lsp_server::ls_types::{InlayHintLabel, Position};

        /// A dependency on `line`, with a `version_range` there so position-based lookup
        /// (issue #593) can find it — mirrors `mock_dependency`, but with an explicit `source`.
        fn dep_with_source(name: &str, source: DependencySource, line: u32) -> GoDependency {
            GoDependency {
                module_path: pkg(name),
                module_path_range: DomainRange::new(
                    DomainPosition::new(line, 0),
                    DomainPosition::new(line, 0),
                ),
                version: None,
                version_range: Some(DomainRange::new(
                    DomainPosition::new(line, 0),
                    DomainPosition::new(line, 10),
                )),
                directive: GoDirective::Require,
                indirect: false,
                source,
                module_paths: None,
            }
        }

        // #794: no `completion_guard_conformance!` for this crate — `complete_package_names`
        // above unconditionally returns `vec![]` (Go has no centralized module-search API, so
        // users type the full module path), never calling `registry.search` or
        // `is_valid_completion_prefix_len` at all. The macro's fixture asserts a valid-length
        // prefix against an always-has-a-result registry comes back non-empty, which cannot
        // hold for a completion path that is unconditionally empty by design — mirrors
        // `deps_github_actions`/`deps_gitlab_ci`'s identical N/A for the same reason (no
        // package-name search endpoint).

        // #1137: regression guard, not independent parser verification (see
        // `operator_chars_conformance!`'s doc) — `required` mirrors `Ecosystem::
        // version_operator_chars`'s trait-default doc comment (`go.mod` has no operator
        // syntax, so this crate never overrides it), so an edit to one without the other
        // fails loudly instead of silently degrading completion. Calls through the real
        // `version_operator_chars()` method (not a bare `&[]` literal) so a future override
        // in this crate is caught by this test instead of silently diverging from it.
        deps_core::operator_chars_conformance! {
            mod go_operator_chars_conformance;
            ecosystem: "go";
            operator_chars: GoEcosystem::new(Arc::new(deps_core::HttpCache::new())).version_operator_chars();
            required: &[];
        }

        #[test]
        fn test_generate_inlay_hints_up_to_date() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = GoEcosystem::new(cache);

            let uri = deps_core::test_util::test_uri("/test/go.mod");
            let parse_result = mock_parse_result(
                vec![mock_dependency(
                    "github.com/gin-gonic/gin",
                    Some("v1.9.1"),
                    5,
                )],
                uri,
            );

            let mut cached_versions = HashMap::new();
            cached_versions.insert(
                NormalizedName::for_test("github.com/gin-gonic/gin"),
                PackageVersions::latest_only("v1.9.1"),
            );

            let config = EcosystemConfig::default();

            let mut resolved_versions = HashMap::new();
            resolved_versions.insert(
                NormalizedName::for_test("github.com/gin-gonic/gin"),
                "v1.9.1".into(),
            );
            let hints = tokio_test::block_on(ecosystem.inlay_hints(
                ParsedView::new(&parse_result),
                VersionData::new(&cached_versions, &resolved_versions),
                deps_core::FreshnessSettings::Disabled,
                deps_core::LoadingState::Loaded,
                &config,
            ));

            assert_eq!(hints.len(), 1);
            match &hints[0].label {
                InlayHintLabel::String(s) => assert_eq!(s, "✅ v1.9.1"),
                _ => panic!("Expected String label"),
            }
        }

        #[test]
        fn test_generate_inlay_hints_needs_update() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = GoEcosystem::new(cache);

            let uri = deps_core::test_util::test_uri("/test/go.mod");
            let parse_result = mock_parse_result(
                vec![mock_dependency(
                    "github.com/gin-gonic/gin",
                    Some("v1.9.0"),
                    5,
                )],
                uri,
            );

            let mut cached_versions = HashMap::new();
            cached_versions.insert(
                NormalizedName::for_test("github.com/gin-gonic/gin"),
                PackageVersions::latest_only("v1.9.1"),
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
                InlayHintLabel::String(s) => assert_eq!(s, "❌ v1.9.1"),
                _ => panic!("Expected String label"),
            }
        }

        #[test]
        fn test_generate_inlay_hints_hide_up_to_date() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = GoEcosystem::new(cache);

            let uri = deps_core::test_util::test_uri("/test/go.mod");
            let parse_result = mock_parse_result(
                vec![mock_dependency(
                    "github.com/gin-gonic/gin",
                    Some("v1.9.1"),
                    5,
                )],
                uri,
            );

            let mut cached_versions = HashMap::new();
            cached_versions.insert(
                NormalizedName::for_test("github.com/gin-gonic/gin"),
                PackageVersions::latest_only("v1.9.1"),
            );

            let config = EcosystemConfig::default().with_show_up_to_date_hints(false);

            let mut resolved_versions = HashMap::new();
            resolved_versions.insert(
                NormalizedName::for_test("github.com/gin-gonic/gin"),
                "v1.9.1".into(),
            );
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
            let ecosystem = GoEcosystem::new(cache);

            let mut dep = mock_dependency("github.com/gin-gonic/gin", Some("v1.9.1"), 5);
            dep.version_range = None;

            let uri = deps_core::test_util::test_uri("/test/go.mod");
            let parse_result = mock_parse_result(vec![dep], uri);

            let mut cached_versions = HashMap::new();
            cached_versions.insert(
                NormalizedName::for_test("github.com/gin-gonic/gin"),
                PackageVersions::latest_only("v1.9.1"),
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

        #[tokio::test]
        async fn test_complete_package_names_empty() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = GoEcosystem::new(cache);

            let results = deps_core::completion::complete_package_names_generic(
                ecosystem.registry.as_ref(),
                &deps_core::test_util::public_query("github").await,
                deps_core::completion::PACKAGE_NAME_COMPLETION_LIMIT,
                tower_lsp_server::ls_types::Range::default(),
            )
            .await;
            assert!(results.is_empty());
        }

        #[tokio::test]
        #[ignore = "requires network access"]
        async fn test_complete_versions_real() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = GoEcosystem::new(cache);
            let dep = mock_dependency("github.com/gin-gonic/gin", Some("v1.9"), 0);
            let position = dep.version_range.unwrap().start.into();
            let parse_result =
                mock_parse_result(vec![dep], deps_core::test_util::test_uri("/test/go.mod"));

            let results = ecosystem
                .complete_versions(
                    &parse_result,
                    position,
                    "v1.9",
                    deps_core::FreshnessSettings::default(),
                )
                .await;
            assert!(!results.is_empty());
            assert!(results.iter().all(|r| r.label.starts_with("v1.9")));
        }

        /// #1034: backed by a mockito server (rather than a live `proxy.golang.org` request) so
        /// the `is_empty()` assertion is driven by a deliberately-failing mocked 404 response,
        /// not by whatever the live network happens to do — an offline run was previously
        /// vacuously green here, masking a real regression in error handling. Only `/@v/list` is
        /// mocked: `complete_versions` routes through `Registry::get_versions_with` → the
        /// inherent `get_versions`, which never requests `/@latest` (that endpoint belongs to
        /// `get_latest_matching`, a different call path).
        ///
        /// `assert_async` (impl-critic S1) proves the mock was actually hit, not just that some
        /// error occurred — `completions` has no `Result` to match a specific error variant on
        /// (it always degrades a fetch error to an empty `Vec`), so this is the strongest signal
        /// available that the empty result came from the intended mocked 404 rather than an
        /// unrelated failure (e.g. mockito's own `501` for an unmatched request, which would
        /// satisfy a bare `is_empty()` just as well).
        #[tokio::test]
        async fn test_complete_versions_unknown_package() {
            let mut server = mockito::Server::new_async().await;
            let list_mock = server
                .mock("GET", "/github.com/nonexistent/package12345/@v/list")
                .with_status(404)
                .create_async()
                .await;

            let cache = Arc::new(deps_core::HttpCache::new());
            let registry = Arc::new(GoRegistry::with_public_base_for_test(
                Arc::clone(&cache),
                server.url(),
            ));
            let ecosystem = GoEcosystem::with_context(registry, GoParseContext::default());

            let dep = mock_dependency("github.com/nonexistent/package12345", Some("v1.0"), 0);
            let position = dep.version_range.unwrap().start.into();
            let parse_result =
                mock_parse_result(vec![dep], deps_core::test_util::test_uri("/test/go.mod"));

            let results = ecosystem
                .complete_versions(
                    &parse_result,
                    position,
                    "v1.0",
                    deps_core::FreshnessSettings::default(),
                )
                .await;

            list_mock.assert_async().await;
            assert!(results.is_empty());
        }

        #[tokio::test]
        async fn test_complete_features_always_empty() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = GoEcosystem::new(cache);

            let results = ecosystem
                .complete_features(&pkg("github.com/gin-gonic/gin"), "")
                .await;
            assert!(results.is_empty());
        }

        /// #1066: was `assert!(results.len() <= 20)` against a live registry — a tautology given
        /// the actual display cap (`MAX_COMPLETION_VERSIONS`, `deps-core`) is 5, not 20, so it
        /// passed vacuously (even for 0 results) and could never catch a cap regression. Mocks 8
        /// matching versions and asserts the count is exactly the real cap.
        #[tokio::test]
        async fn test_complete_versions_capped_at_max_completion_versions() {
            let mut server = mockito::Server::new_async().await;
            let versions_body = (0..8)
                .map(|i| format!("v1.0.{i}"))
                .collect::<Vec<_>>()
                .join("\n");
            let mock = server
                .mock("GET", "/github.com/gin-gonic/gin/@v/list")
                .with_status(200)
                .with_body(versions_body)
                .create_async()
                .await;

            let cache = Arc::new(deps_core::HttpCache::new());
            let registry = Arc::new(GoRegistry::with_public_base_for_test(
                Arc::clone(&cache),
                server.url(),
            ));
            let ecosystem = GoEcosystem::with_context(registry, GoParseContext::default());

            // Test that we respect the display cap, not just some loose upper bound.
            let dep = mock_dependency("github.com/gin-gonic/gin", Some("v1.0"), 0);
            let position = dep.version_range.unwrap().start.into();
            let parse_result =
                mock_parse_result(vec![dep], deps_core::test_util::test_uri("/test/go.mod"));
            let results = ecosystem
                .complete_versions(
                    &parse_result,
                    position,
                    "v",
                    deps_core::FreshnessSettings::default(),
                )
                .await;
            mock.assert_async().await;
            assert_eq!(results.len(), 5);
        }

        /// #1034: backed by a mockito server (rather than a live `proxy.golang.org` request) so
        /// this is deterministic and fast — the sibling `test_generate_diagnostics_basic`
        /// documents why the live-network shape is otherwise `#[ignore]`d.
        #[tokio::test]
        async fn test_generate_hover_on_module_path() {
            let mut server = mockito::Server::new_async().await;
            server
                .mock("GET", "/github.com/gin-gonic/gin/@v/list")
                .with_status(200)
                .with_body("v1.9.0\nv1.9.1\nv1.10.0\n")
                .create_async()
                .await;

            let cache = Arc::new(deps_core::HttpCache::new());
            let registry = Arc::new(GoRegistry::with_public_base_for_test(
                Arc::clone(&cache),
                server.url(),
            ));
            let ecosystem = GoEcosystem::with_context(registry, GoParseContext::default());

            let uri = deps_core::test_util::test_uri("/test/go.mod");
            let parse_result = mock_parse_result(
                vec![mock_dependency(
                    "github.com/gin-gonic/gin",
                    Some("v1.9.1"),
                    5,
                )],
                uri,
            );

            let position = Position::new(5, 5);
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

            // Returns hover with package URL and the mock-derived latest version (impl-critic
            // M1: without this, the assertions never depended on the mocked response at all).
            assert!(hover.is_some());
            let hover_content = hover.unwrap();
            let markdown = hover_content.markdown();
            assert!(markdown.contains("pkg.go.dev"));
            assert!(
                markdown.contains("**Latest**: `v1.10.0`"),
                "expected the mocked /@v/list's highest version to render as Latest: {markdown}"
            );
        }

        /// Regression for #1423 (live-verified Go symptom, tester/impl-critic follow-up): the
        /// **real** `GoFormatter`, driven end-to-end through the public `Ecosystem::generate_hover`
        /// entry point (not a synthetic non-identity formatter substituted in `deps-core`'s own
        /// unit test), must render an OSV advisory's `fixed_versions` entry — OSV's wire spelling,
        /// never carrying Go's mandatory `v` prefix — as `v0.55.0`, not the raw wire `0.55.0`.
        #[tokio::test]
        async fn test_generate_hover_renders_fixed_version_in_go_native_namespace() {
            use deps_core::osv::{
                Advisory, Capped, DependencyVulnerabilities, OsvVersion, ScanOutcome, VulnSeverity,
                VulnerabilityMap,
            };

            let mut server = mockito::Server::new_async().await;
            server
                .mock("GET", "/golang.org/x/net/@v/list")
                .with_status(200)
                .with_body("v0.17.0\n")
                .create_async()
                .await;

            let cache = Arc::new(deps_core::HttpCache::new());
            let registry = Arc::new(GoRegistry::with_public_base_for_test(
                Arc::clone(&cache),
                server.url(),
            ));
            let ecosystem = GoEcosystem::with_context(registry, GoParseContext::default());

            let uri = deps_core::test_util::test_uri("/test/go.mod");
            let parse_result = mock_parse_result(
                vec![mock_dependency("golang.org/x/net", Some("v0.17.0"), 5)],
                uri,
            );

            let mut vulnerabilities = VulnerabilityMap::new();
            vulnerabilities.insert(
                deps_core::test_util::vuln_key("golang.org/x/net"),
                ScanOutcome::Vulnerable(DependencyVulnerabilities::new(Capped::new(
                    vec![Arc::new(
                        Advisory::new(
                            "GO-2024-0001".to_string(),
                            "2024-01-01T00:00:00Z".to_string(),
                            VulnSeverity::High,
                        )
                        .expect("valid osv id")
                        // OSV's wire spelling for Go never carries the `v` prefix `go.mod` requires.
                        .with_fixed_versions(vec![OsvVersion::new("0.55.0")]),
                    )],
                    1,
                ))),
            );

            let position = Position::new(5, 5);
            let cached_versions = HashMap::new();
            let resolved_versions = HashMap::new();
            let versions = VersionData::new(&cached_versions, &resolved_versions)
                .with_vulnerabilities(&vulnerabilities);

            let hover = deps_core::ecosystem::hover(
                &ecosystem,
                ParsedView::new(&parse_result),
                position,
                versions,
                deps_core::FreshnessSettings::default(),
            )
            .await;

            assert!(hover.is_some());
            let hover_content = hover.unwrap();
            let markdown = hover_content.markdown();
            assert!(
                markdown.contains("v0.55.0"),
                "Fixed in: must render the native-namespace version (v0.55.0), not the raw OSV \
             wire spelling (0.55.0); got: {markdown}"
            );
            assert!(
                !markdown.contains("Fixed in: `0.55.0`"),
                "must not render the unconverted OSV wire spelling; got: {markdown}"
            );
        }

        #[tokio::test]
        async fn test_generate_hover_outside_dependency() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = GoEcosystem::new(cache);

            let uri = deps_core::test_util::test_uri("/test/go.mod");
            let parse_result = mock_parse_result(
                vec![mock_dependency(
                    "github.com/gin-gonic/gin",
                    Some("v1.9.1"),
                    5,
                )],
                uri,
            );

            let position = Position::new(0, 0);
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

        /// #1014: backed by a mockito server (rather than a live `proxy.golang.org` request)
        /// so this exercises the same `generate_code_actions` / REFACTOR-action-building code
        /// path deterministically, without network flakiness (the sibling
        /// `test_generate_diagnostics_basic` documents why that live-network shape is
        /// otherwise `#[ignore]`d). `DependencySource::Registry` (the default from
        /// `mock_dependency`) routes through `GoRegistry`'s `Public` tier, so
        /// `with_public_base_for_test` — not the `WorkspaceDeclared`-tier `with_base` the
        /// alternate-registry tests above use — is the matching mock entry point.
        #[tokio::test]
        async fn test_generate_code_actions_on_module() {
            let mut server = mockito::Server::new_async().await;
            server
                .mock("GET", "/github.com/gin-gonic/gin/@v/list")
                .with_status(200)
                .with_body("v1.9.0\nv1.9.1\nv1.10.0\n")
                .create_async()
                .await;

            let cache = Arc::new(deps_core::HttpCache::new());
            let registry = Arc::new(GoRegistry::with_public_base_for_test(
                Arc::clone(&cache),
                server.url(),
            ));
            let ecosystem = GoEcosystem::with_context(registry, GoParseContext::default());

            let uri = deps_core::test_util::test_uri("/test/go.mod");
            let parse_result = mock_parse_result(
                vec![mock_dependency(
                    "github.com/gin-gonic/gin",
                    Some("v1.9.0"),
                    5,
                )],
                uri.clone(),
            );

            let position = Position::new(5, 5);
            let cached_versions = HashMap::new();
            let resolved_versions = HashMap::new();

            // `version_range` on line 5 spans columns 0..10; content must slice to
            // exactly the declared requirement text there for the `literal_span_matches`
            // guard in `generate_code_actions` to accept the edit.
            let content = "\n\n\n\n\nv1.9.0    \n";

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

            let ls_uri: tower_lsp_server::ls_types::Uri = uri.as_str().parse().unwrap();

            // Actions are registry-derived "update to version" REFACTOR edits, one per
            // candidate version; exactly one is marked preferred (the highest matching).
            assert!(
                actions.iter().any(|action| {
                    action
                        .edit
                        .as_ref()
                        .and_then(|edit| edit.changes.as_ref())
                        .and_then(|changes| changes.get(&ls_uri))
                        .is_some_and(|edits| edits.iter().any(|e| e.new_text.contains("v1.10.0")))
                }),
                "expected an action whose edit updates the dependency to v1.10.0, got: {actions:?}"
            );
            assert_eq!(
                actions
                    .iter()
                    .filter(|action| action.is_preferred == Some(true))
                    .count(),
                1,
                "expected exactly one preferred action, got: {actions:?}"
            );
        }

        #[tokio::test]
        async fn test_generate_completions_package_name() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = GoEcosystem::new(cache);

            let content = r"module example.com/myapp

go 1.21

require github.com/
";

            let uri = deps_core::test_util::test_uri("/test/go.mod");
            let parse_result = mock_parse_result(vec![], uri);

            let position = Position::new(4, 19);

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
        }

        #[tokio::test]
        async fn test_generate_completions_outside_context() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = GoEcosystem::new(cache);

            let content = r"module example.com/myapp

go 1.21
";

            let uri = deps_core::test_util::test_uri("/test/go.mod");
            let parse_result = mock_parse_result(vec![], uri);

            let position = Position::new(0, 0);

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
        }

        /// #1195 M4 regression: `VERSION_OPERATOR_CHARS` is empty for Go — `go.mod` requires a
        /// bare exact semver with no comparator syntax at all, so nothing about the version
        /// prefix's *shape* ever protected a `Version` position from `deps-lsp`'s raw-text
        /// fallback before this PR; only `CompletionOrigin::Version` does now. Runs through the
        /// real parser and the real `generate_completions` dispatch (not a synthetic
        /// `ParseResult`), with a mocked 404 so the empty result is deterministic;
        /// `list_mock.assert_async()` proves the `Version` context was actually reached rather
        /// than resolving to `None`/`Unresolved`.
        #[tokio::test]
        async fn test_generate_completions_version_context_empty_result_stamps_version_origin() {
            let mut server = mockito::Server::new_async().await;
            let list_mock = server
                .mock("GET", "/github.com/nonexistent/package12345/@v/list")
                .with_status(404)
                .create_async()
                .await;

            let cache = Arc::new(deps_core::HttpCache::new());
            let registry = Arc::new(GoRegistry::with_public_base_for_test(
                Arc::clone(&cache),
                server.url(),
            ));
            let ecosystem = GoEcosystem::with_context(registry, GoParseContext::default());

            let content = "module example.com/myapp\n\ngo 1.21\n\nrequire github.com/nonexistent/package12345 v1.2.3\n";
            let uri = deps_core::test_util::test_uri("/test/go.mod");
            let parse_result = ecosystem.parse(content, &uri).await.unwrap();
            assert_eq!(
                parse_result.dependencies().len(),
                1,
                "fixture must parse to exactly one dependency: {content}"
            );

            let version_range = parse_result.dependencies()[0].version_range().unwrap();
            let position: Position = version_range.start.into();

            let completions = ecosystem
                .completions(
                    ParsedView::new(&parse_result),
                    position,
                    content,
                    deps_core::FreshnessSettings::default(),
                    &deps_core::search_gate::SearchGate::unrestricted(),
                )
                .await;

            list_mock.assert_async().await;
            assert!(completions.items.is_empty());
            assert_eq!(
                completions.origin,
                deps_core::completion::CompletionOrigin::Version,
                "go.mod has no comparator syntax at all — CompletionOrigin::Version is the only \
             thing that can stop deps-lsp's fallback from leaking the raw module-path+version \
             text into a package-name search here"
            );
        }

        // --- issue #593: completion routes by cursor position, not by resolved DependencySource name ---

        /// Two dependencies sharing one `PackageName` but resolving to different sources no
        /// longer collapse into the old name-based "offer nothing for either" result (spec 034
        /// F1's `CompletionSource::Ambiguous`) — cursor position now identifies exactly one
        /// dependency, so each occurrence routes independently through its own source.
        #[tokio::test]
        async fn test_complete_versions_same_name_different_sources_routes_by_position() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = GoEcosystem::new(cache);
            let registry_dep =
                dep_with_source("git.mycorp.example/pkg", DependencySource::Registry, 0);
            let alternate_dep = dep_with_source(
                "git.mycorp.example/pkg",
                DependencySource::AlternateRegistry {
                    index: "go-private:never-registered".to_string(),
                    mirrors_public_registry: false,
                },
                1,
            );
            let alternate_position = alternate_dep.version_range.unwrap().start.into();
            let parse_result = mock_parse_result(
                vec![registry_dep, alternate_dep],
                deps_core::test_util::test_uri("/test/go.mod"),
            );

            // The alternate occurrence resolves deterministically without network: its index was
            // never registered, so the fetch fails closed with `PackageNotFound` before any HTTP
            // call — proving its own source, not the co-occurring `Registry`-sourced entry, drove
            // the routing.
            let results = ecosystem
                .complete_versions(
                    &parse_result,
                    alternate_position,
                    "v1.",
                    deps_core::FreshnessSettings::default(),
                )
                .await;
            assert!(
                results.is_empty(),
                "unregistered alternate index must offer no completions"
            );
        }

        /// An `AlternateRegistry` source whose index has no registered client offers no
        /// completions — never a fall back to `proxy.golang.org` (the core of F1).
        #[tokio::test]
        async fn test_complete_versions_unregistered_alternate_offers_nothing() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = GoEcosystem::new(cache);
            let dep = dep_with_source(
                "git.mycorp.example/internal/auth",
                DependencySource::AlternateRegistry {
                    index: "never-registered".to_string(),
                    mirrors_public_registry: false,
                },
                0,
            );
            let position = dep.version_range.unwrap().start.into();
            let parse_result =
                mock_parse_result(vec![dep], deps_core::test_util::test_uri("/test/go.mod"));
            let results = ecosystem
                .complete_versions(
                    &parse_result,
                    position,
                    "v1.",
                    deps_core::FreshnessSettings::default(),
                )
                .await;
            assert!(results.is_empty());
        }

        /// F1 end-to-end: a registered alternate client's version completion routes there,
        /// proving completion actually consults the resolved `$GOENV` chain instead of always
        /// querying the public root.
        #[tokio::test]
        async fn test_complete_versions_routes_to_registered_alternate_client() {
            use crate::config::{GoProxyChain, GoProxyHop};
            use deps_core::net_policy::{RegistryAccessPolicy, WorkspaceRegistryAccess};

            let mut alt_server = mockito::Server::new_async().await;
            alt_server
                .mock("GET", "/git.mycorp.example/internal/auth/@v/list")
                .with_status(200)
                .with_body("v1.0.0\nv1.5.0\n")
                .create_async()
                .await;

            let cache = Arc::new(deps_core::HttpCache::new());
            cache.set_registry_policy(WorkspaceRegistryAccess::All);
            let registry = Arc::new(GoRegistry::new(Arc::clone(&cache)));
            let ecosystem =
                GoEcosystem::with_context(Arc::clone(&registry), GoParseContext::default());

            let policy = RegistryAccessPolicy::new(WorkspaceRegistryAccess::All);
            let chain = GoProxyChain {
                key: "go-proxy:test".to_string(),
                hops: vec![GoProxyHop::Url(
                    deps_core::net_policy::OperatorRegistries::default()
                        .classify::<crate::config::GoProxyKind>(
                            &alt_server.url(),
                            &alt_server.url(),
                            &policy,
                        )
                        .unwrap(),
                )],
                ..Default::default()
            };
            GoRegistry::register_alternate(&registry, &chain);

            let dep = dep_with_source(
                "git.mycorp.example/internal/auth",
                DependencySource::AlternateRegistry {
                    index: "go-proxy:test".to_string(),
                    mirrors_public_registry: false,
                },
                0,
            );
            let position = dep.version_range.unwrap().start.into();
            let parse_result =
                mock_parse_result(vec![dep], deps_core::test_util::test_uri("/test/go.mod"));
            let results = ecosystem
                .complete_versions(
                    &parse_result,
                    position,
                    "v1.",
                    deps_core::FreshnessSettings::default(),
                )
                .await;
            assert!(!results.is_empty());
        }

        /// Composition regression guard (#390/#282 bug class): proves `line_at` +
        /// `is_in_dependencies_section`'s `require (...)` block scan compose correctly
        /// through the real trait method on realistic multi-line `go.mod` content.
        #[test]
        fn test_fallback_completion_prefix_multi_line_composition() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let ecosystem = GoEcosystem::new(cache);
            let content = "module example.com/myapp\n\nrequire (\n\tgithub.com/gin-gonic/g";
            let line = content.lines().nth(3).unwrap();
            let position = Position::new(3, line.chars().count() as u32);
            assert_eq!(
                ecosystem.fallback_completion_prefix(content, position.into()),
                Some("github.com/gin-gonic/g")
            );
        }
    }
}

#[cfg(test)]
mod declared_path_tests {
    use super::*;
    use crate::parser::GoParseResult;
    use deps_core::lsp_helpers::ProbeTarget;
    use deps_core::{ConcreteVersion, RefreshEvent};

    const OLD: &str = "github.com/acme/old";
    const SAME: &str = "github.com/acme/same";

    fn ecosystem(proxy: &str) -> GoEcosystem {
        let env = deps_core::net_policy::MapEnv::new().with_var("GOENV", "off");
        let context = GoParseContext {
            process_env: Arc::new(crate::config::GoProcessEnv::from_env(&env)),
            ..GoParseContext::default()
        };
        let registry = GoRegistry::with_public_base_for_test(
            Arc::new(deps_core::HttpCache::new()),
            proxy.to_string(),
        );
        GoEcosystem::with_context(Arc::new(registry), context)
    }

    async fn parse(ecosystem: &GoEcosystem, content: &str) -> GoParseResult {
        let uri = deps_core::test_util::test_uri("/test/go.mod");
        TypedEcosystem::parse(ecosystem, content, &uri)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn a_probe_announces_only_a_version_declaring_another_path() {
        let mut proxy = mockito::Server::new_async().await;
        for (module, declared) in [(OLD, "github.com/acme/new"), (SAME, SAME)] {
            proxy
                .mock("GET", format!("/{module}/@v/v1.1.0.mod").as_str())
                .with_body(format!("module {declared}\n"))
                .expect(1)
                .create_async()
                .await;
        }
        let ecosystem = ecosystem(&proxy.url());
        let content =
            format!("module example.com/m\n\nrequire (\n\t{OLD} v1.0.0\n\t{SAME} v1.0.0\n)\n");
        let parsed = parse(&ecosystem, &content).await;
        let mut targets = ProbeTargets::default();
        for dep in &parsed.dependencies {
            targets.insert(ProbeTarget {
                package: GoFormatter.normalize_package_name(&dep.module_path),
                name_range: dep.module_path_range,
                version: ConcreteVersion::new("v1.1.0"),
            });
        }
        let mut events = ecosystem.refresh_events().unwrap();

        let report = ecosystem
            .target_probes(ParsedView::new(&parsed), &targets)
            .await;
        assert_eq!(report.issued, 2);
        assert_eq!(
            events.try_recv().unwrap(),
            RefreshEvent::ProbeEvidence(GoFormatter.normalize_package_name(&PackageName::new(OLD)))
        );
        assert!(events.try_recv().is_err());

        let again = ecosystem
            .target_probes(ParsedView::new(&parsed), &targets)
            .await;
        assert_eq!(again.issued, 0);
        assert!(events.try_recv().is_err());
    }

    /// #2630: a code action asks about a version once in a short while, an update always.
    #[tokio::test]
    async fn an_offered_version_is_not_asked_again_while_fresh() {
        let mut proxy = mockito::Server::new_async().await;
        let go_mod = proxy
            .mock("GET", format!("/{OLD}/@v/v1.1.0.mod").as_str())
            .with_status(500)
            .expect(2)
            .create_async()
            .await;
        let ecosystem = ecosystem(&proxy.url());
        let content = format!("module example.com/m\n\nrequire {OLD} v1.0.0\n");
        let parsed = parse(&ecosystem, &content).await;
        let mut targets = ProbeTargets::default();
        targets.insert(ProbeTarget {
            package: GoFormatter.normalize_package_name(&PackageName::new(OLD)),
            name_range: parsed.dependencies[0].module_path_range,
            version: ConcreteVersion::new("v1.1.0"),
        });
        let offered = async || {
            ecosystem
                .offered_target_probes(ParsedView::new(&parsed), &targets)
                .await
        };

        let first = offered().await;
        assert_eq!((first.issued, first.inconclusive), (1, 1));
        assert_eq!(offered().await.issued, 0);
        let update = ecosystem
            .target_probes(ParsedView::new(&parsed), &targets)
            .await;
        assert_eq!(update.issued, 1);
        go_mod.assert_async().await;
    }

    /// #2630: only a code action asks about the older versions it offers, never a hover.
    #[cfg(feature = "lsp-responses")]
    #[tokio::test]
    async fn a_hover_probes_no_offered_version() {
        use deps_core::VersionData;
        use std::collections::HashMap;

        let mut proxy = mockito::Server::new_async().await;
        proxy
            .mock("GET", format!("/{OLD}/@v/list").as_str())
            .with_body("v1.0.0\nv1.1.0\n")
            .create_async()
            .await;
        let go_mods = proxy
            .mock("GET", mockito::Matcher::Regex(r"\.mod$".into()))
            .expect(0)
            .create_async()
            .await;
        let ecosystem = ecosystem(&proxy.url());
        let content = format!("module example.com/m\n\nrequire {OLD} v1.0.0\n");
        let parsed = parse(&ecosystem, &content).await;
        let position = parsed.dependencies[0].version_range.unwrap().start.into();
        let (cached, resolved) = (HashMap::new(), HashMap::new());

        let hover = deps_core::ecosystem::hover(
            &ecosystem,
            ParsedView::new(&parsed),
            position,
            VersionData::new(&cached, &resolved),
            deps_core::FreshnessSettings::Disabled,
        )
        .await;

        let hover = format!("{hover:?}");
        assert!(hover.contains("Cmd+."), "control: actions offered: {hover}");
        go_mods.assert_async().await;
    }

    #[cfg(feature = "lsp-responses")]
    #[tokio::test]
    async fn a_version_declaring_another_path_is_named_and_never_offered() {
        use deps_core::VersionData;
        use deps_core::lsp_helpers::{DiagnosticSeverities, PackageVersions};
        use std::collections::HashMap;

        let mut proxy = mockito::Server::new_async().await;
        proxy
            .mock("GET", format!("/{OLD}/@v/list").as_str())
            .with_body("v1.0.0\nv1.1.0\n")
            .expect_at_least(1)
            .create_async()
            .await;
        let ecosystem = ecosystem(&proxy.url());
        let content = format!("module example.com/m\n\nrequire {OLD} v1.0.0\n");
        let parsed = parse(&ecosystem, &content).await;
        let uri = deps_core::test_util::test_uri("/test/go.mod");
        let position = parsed.dependencies[0].version_range.unwrap().start.into();
        let cached = HashMap::from([(
            GoFormatter.normalize_package_name(&PackageName::new(OLD)),
            PackageVersions::latest_only("v1.1.0"),
        )]);
        let resolved = HashMap::new();
        let versions = VersionData::new(&cached, &resolved);
        let surfaces = async || {
            let actions = deps_core::ecosystem::code_actions(
                &ecosystem,
                ParsedView::new(&parsed),
                position,
                &uri,
                versions,
                deps_core::FreshnessSettings::Disabled,
                &content,
            )
            .await;
            let diagnostics = deps_core::ecosystem::diagnostics(
                &ecosystem,
                ParsedView::new(&parsed),
                versions,
                &uri,
                deps_core::FreshnessSettings::Disabled,
                DiagnosticSeverities::default(),
            )
            .await;
            let messages: String = diagnostics
                .iter()
                .map(|diagnostic| diagnostic.message().to_string())
                .collect();
            (format!("{actions:?}"), messages)
        };

        let (actions, messages) = surfaces().await;
        assert!(actions.contains("v1.1.0"), "{actions}");
        assert!(!messages.contains("declares module path"), "{messages}");

        ecosystem.module_paths.record(
            PackageName::new(OLD),
            ConcreteVersion::new("v1.1.0"),
            PackageName::new("github.com/acme/new\u{202E}"),
        );
        let (actions, messages) = surfaces().await;
        assert!(!actions.contains("v1.1.0"), "{actions}");
        assert!(
            messages.contains("; it declares module path github.com/acme/new"),
            "{messages}"
        );
        assert!(!messages.contains('\u{202E}'), "{messages}");
    }
}
