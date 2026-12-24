//! Swift ecosystem implementation for deps-lsp.

#[cfg(any(test, feature = "lsp-responses"))]
use deps_core::ParseResult as ParseResultTrait;
#[cfg(feature = "lsp-responses")]
use deps_core::completion::Completions;
use deps_core::diagnostic::{Diagnostic, DiagnosticKind, Severity};
use deps_core::{
    ConfigReach, EcosystemBase, PackageName, ParsedView, Registry, RegistryLookup, Result,
    TypedEcosystem, WatchedConfig, WatchedConfigEffect, is_safe_registry_url,
    lsp_helpers::{
        DiagnosticSeverities, ProbeEffect, ProbePhase, ProbeReport, warn_rejected_value,
    },
};
use futures::StreamExt;
use std::sync::Arc;
use std::time::Instant;
#[cfg(feature = "lsp-responses")]
use tower_lsp_server::ls_types::{CompletionItem, Range as LspRange};
#[cfg(test)]
#[cfg(feature = "lsp-responses")]
use tower_lsp_server::ls_types::{CompletionTextEdit, TextEdit};
use url::Url;

use crate::config::{SwiftParseContext, TrustedLookupRegistry};
use crate::formatter::SwiftFormatter;
use crate::lockfile::SwiftLockParser;
use crate::parser::SwiftParseResult;
use crate::registry::{NameConfirmation, SwiftRegistry};
use crate::scm::{
    IdentityLookup, MemoKey, ScmLookupUrl, ScmSwizzleMode, SwiftForm, SwiftOrigin,
    SwiftRequirementForm, decide_from_memo, identity_pins, parsed_form,
};
use crate::scm_memo::{Freshness, ScmIdentityMemo, wait_budget};
use crate::types::SwiftDependency;
#[cfg(test)]
#[cfg(feature = "lsp-responses")]
use crate::types::SwiftPackage;
use deps_core::parser::DependencySource;
use deps_core::registry::CapResult;

#[cfg(feature = "lsp-responses")]
mod lsp;
#[cfg(feature = "lsp-responses")]
use lsp::{build_url_completion, strip_github_prefix};

/// Whether `source` is written as a URL literal that a package URL completion may replace.
///
/// `id:` (`CustomRegistry`) and `path:` literals are not URLs; replacing them would corrupt them.
#[cfg(feature = "lsp-responses")]
fn is_url_source(source: &deps_core::parser::DependencySource) -> bool {
    matches!(
        source,
        deps_core::parser::DependencySource::Registry
            | deps_core::parser::DependencySource::Git { .. }
    )
}

/// Whether `position` lies in the name literal of a dependency whose source is a URL.
#[cfg(feature = "lsp-responses")]
fn name_completion_targets_url(
    parse_result: &dyn ParseResultTrait,
    position: tower_lsp_server::ls_types::Position,
) -> bool {
    parse_result
        .dependencies()
        .into_iter()
        .find(|d| deps_core::position_in_range(position.into(), d.name_range()))
        .is_some_and(|d| is_url_source(&d.source()))
}

/// The dependencies a registry could swap for an identity: a version requirement on an `http(s)`
/// repository URL, each with its lookup URL.
fn eligible_dependencies(parsed: &SwiftParseResult) -> Vec<(&SwiftDependency, ScmLookupUrl)> {
    parsed
        .dependencies
        .iter()
        .filter(|dependency| dependency.requirement_form == SwiftRequirementForm::Version)
        .filter_map(|dependency| {
            Some((
                dependency,
                ScmLookupUrl::parse(dependency.url.as_ref()?.expose_secret())?,
            ))
        })
        .collect()
}

/// [`SwiftLockParser`] that also names source-control pins by the registry identity a swapped
/// dependency carries (spec 088 FR-018), computed at every load from the identity memo.
struct IdentityAwareLockParser {
    parser: SwiftLockParser,
    context: SwiftParseContext,
    memo: Arc<ScmIdentityMemo>,
}

impl deps_core::lockfile::LockFileProvider for IdentityAwareLockParser {
    fn locate_lockfile(&self, manifest_uri: &Url) -> Option<std::path::PathBuf> {
        self.parser.locate_lockfile(manifest_uri)
    }

    fn parse_lockfile<'a>(
        &'a self,
        lockfile_path: &'a std::path::Path,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<deps_core::lockfile::ResolvedPackages>>
                + Send
                + 'a,
        >,
    > {
        self.parser.parse_lockfile(lockfile_path)
    }

    fn derived_packages(
        &self,
        parsed: &deps_core::lockfile::ResolvedPackages,
    ) -> Vec<deps_core::lockfile::ResolvedPackage> {
        match self.context.scm_mode() {
            ScmSwizzleMode::Replace => {}
            ScmSwizzleMode::Disabled => return Vec::new(),
        }
        let config = self.context.resolve_user_tier();
        config.trusted_lookup().map_or_else(Vec::new, |lookup| {
            identity_pins(parsed, &self.memo, &lookup.default_registry().url)
        })
    }
}

/// Swift/SPM ecosystem implementation.
///
/// Provides LSP functionality for Package.swift files, including:
/// - Dependency parsing with position tracking
/// - Version information from GitHub tags
/// - Inlay hints for latest versions
/// - Hover tooltips with package metadata
/// - Code actions for version updates
/// - Diagnostics for unknown packages
pub struct SwiftEcosystem {
    registry: Arc<SwiftRegistry>,
    formatter: SwiftFormatter,
    lockfile_provider: Arc<IdentityAwareLockParser>,
    context: SwiftParseContext,
}

impl SwiftEcosystem {
    /// Creates a new Swift ecosystem with the given HTTP cache and a hermetic
    /// [`SwiftParseContext`] (no user-level `registries.json`, no credential).
    ///
    /// Production registration goes through [`Self::with_context`].
    pub fn new(cache: Arc<deps_core::HttpCache>) -> Self {
        Self::with_context(
            Arc::new(SwiftRegistry::new(cache)),
            SwiftParseContext::default(),
        )
    }

    /// Creates a Swift ecosystem around `registry`, resolving `id:` dependencies through `ctx`.
    ///
    /// `deps_engine::setup::register_ecosystems` shares one workspace-registry policy handle
    /// with the server through `ctx`, so a live `registries.workspace_registries` change reaches
    /// the next parse.
    #[must_use]
    pub fn with_context(registry: Arc<SwiftRegistry>, ctx: SwiftParseContext) -> Self {
        let memo = Arc::clone(registry.identity_memo());
        let context = ctx.with_identity_memo(Arc::clone(&memo));
        let formatter = SwiftFormatter::new(Arc::clone(registry.repositories()));
        Self {
            registry,
            formatter,
            lockfile_provider: Arc::new(IdentityAwareLockParser {
                parser: SwiftLockParser,
                context: context.clone(),
                memo,
            }),
            context,
        }
    }

    /// Warms the identity memo for the document's eligible `url:` dependencies and reports
    /// whether any of them must now be parsed differently (spec 088 FR-016).
    ///
    /// Misses are awaited, `fetch_concurrency` at a time and each bounded by `fetch_timeout`
    /// (the user's live settings, see [`crate::ScmToRegistryHandle::set_fetch_limits`]), so a
    /// run that waits for every lookup (the CLI) and one that does not (a later LSP re-parse)
    /// end on the same forms. Stale entries refresh in the background and are never awaited.
    /// Does nothing unless `Replace` is on and the document has an eligible dependency.
    async fn warm_identities(&self, parsed: &SwiftParseResult) -> ProbeReport {
        let mode = self.context.scm_mode();
        match mode {
            ScmSwizzleMode::Replace => {}
            ScmSwizzleMode::Disabled => return ProbeReport::default(),
        }
        let candidates = eligible_dependencies(parsed);
        if candidates.is_empty() {
            return ProbeReport::default();
        }

        let config = self.context.resolve_user_tier();
        let lookup = config.trusted_lookup();
        let mut report = ProbeReport::default();
        match &lookup {
            Some(lookup) => {
                report = self.request_identities(lookup, &candidates).await;
            }
            None => self.context.scm_handle().warn_missing_default_once(),
        }

        let now = Instant::now();
        let reparse = candidates.iter().any(|(dependency, scm)| {
            self.effective_form(mode, lookup.as_ref(), dependency, scm, now)
                != parsed_form(dependency)
        });
        if reparse {
            report.effect = ProbeEffect::Reparse;
        }
        report
    }

    /// Confirms the canonical casing of each swizzled GitHub dependency's source repository,
    /// which no version fetch visits, so OSV can be queried for it. One lookup per repository.
    pub(crate) async fn confirm_swizzled_repositories(
        &self,
        parsed: &SwiftParseResult,
    ) -> ProbeReport {
        let mut repositories: Vec<String> = parsed
            .dependencies
            .iter()
            .filter_map(|dependency| self.formatter.unconfirmed_swizzled_repository(dependency))
            .collect();
        repositories.sort_unstable();
        repositories.dedup();
        let concurrency = self.context.scm_handle().fetch_concurrency().get();
        let outcomes: Vec<NameConfirmation> = futures::stream::iter(repositories)
            .map(|repository: String| async move {
                self.registry.confirm_canonical_name(&repository).await
            })
            .buffer_unordered(concurrency)
            .collect()
            .await;
        let count = |wanted| {
            outcomes
                .iter()
                .filter(|outcome| **outcome == wanted)
                .count()
        };
        let asked = count(NameConfirmation::Asked);
        let failed = count(NameConfirmation::Failed);
        ProbeReport {
            issued: asked + failed,
            skipped_over_budget: count(NameConfirmation::OverBudget),
            inconclusive: failed,
            effect: if asked > 0 {
                ProbeEffect::Republish
            } else {
                ProbeEffect::Unchanged
            },
            ..ProbeReport::default()
        }
    }

    /// The form [`decide_from_memo`] gives `dependency`, except that an identity whose registry
    /// the process cannot register (the client cap is reached) stays on source control, as the
    /// parser leaves it.
    fn effective_form(
        &self,
        mode: ScmSwizzleMode,
        lookup: Option<&TrustedLookupRegistry<'_>>,
        dependency: &SwiftDependency,
        scm: &ScmLookupUrl,
        now: Instant,
    ) -> SwiftForm {
        let form = decide_from_memo(
            mode,
            lookup,
            dependency.requirement_form,
            Some(scm),
            Some(self.registry.identity_memo()),
            now,
        );
        let SwiftForm::RegistryIdentity { identity, .. } = &form else {
            return form;
        };
        let refused = lookup
            .and_then(|lookup| lookup.route(&identity.as_identity().scope_key()))
            .is_some_and(|routed| {
                self.registry.register_alternate(routed.clone()) == CapResult::RefusedAtCapacity
            });
        if refused { SwiftForm::Scm } else { form }
    }

    /// Sends the lookups `candidates` need to the trusted default registry: awaits the misses
    /// and starts a background refresh for the stale entries.
    async fn request_identities(
        &self,
        lookup: &TrustedLookupRegistry<'_>,
        candidates: &[(&SwiftDependency, ScmLookupUrl)],
    ) -> ProbeReport {
        let limits = self.context.scm_handle();
        let (timeout, concurrency) = (
            limits.fetch_timeout().as_duration(),
            limits.fetch_concurrency().get(),
        );
        let default = lookup.default_registry();
        if self.registry.register_alternate(default.clone()) == CapResult::RefusedAtCapacity {
            tracing::debug!("identity lookups skipped: the registry client cap is reached");
        }
        let memo = self.registry.identity_memo();
        let now = Instant::now();

        let mut stale: Vec<(MemoKey, ScmLookupUrl)> = Vec::new();
        let mut missing: Vec<(MemoKey, ScmLookupUrl)> = Vec::new();
        for (_, scm) in candidates {
            let key = MemoKey::new(&default.url, scm);
            let pending = match memo.get(&key, now).map(|read| read.freshness) {
                Some(Freshness::Fresh) => continue,
                Some(Freshness::Stale) => &mut stale,
                None => &mut missing,
            };
            if !pending.iter().any(|(seen, _)| *seen == key) {
                pending.push((key, scm.clone()));
            }
        }

        let mut report = ProbeReport::default();
        let refreshing = stale.len().min(concurrency / 2);
        for (key, scm) in stale.iter().take(refreshing) {
            report.issued += self
                .start_lookup(key, timeout, scm)
                .map_or(0, |h| usize::from(h.issued()));
        }
        let missing_keys: Vec<MemoKey> = missing.iter().map(|(key, _)| key.clone()).collect();
        let issued: Vec<usize> = futures::stream::iter(missing)
            .map(|(key, scm)| async move {
                match self.start_lookup(&key, timeout, &scm) {
                    Some(handle) => {
                        let issued = usize::from(handle.issued());
                        handle.wait(wait_budget(timeout)).await;
                        issued
                    }
                    None => 0,
                }
            })
            .buffer_unordered((concurrency - refreshing).max(1))
            .collect()
            .await;
        report.issued += issued.iter().sum::<usize>();

        let now = Instant::now();
        report.incomplete_identity_lookups = missing_keys
            .iter()
            .filter(|key| {
                memo.get(key, now)
                    .is_none_or(|read| read.answer == IdentityLookup::Failed)
            })
            .count();
        report
    }

    fn start_lookup(
        &self,
        key: &MemoKey,
        timeout: std::time::Duration,
        scm: &ScmLookupUrl,
    ) -> Option<deps_core::FlightHandle> {
        self.registry.lookup_identity(key, timeout, scm)
    }

    /// One information notice per eligible dependency that stayed on source control because its
    /// identity lookup failed (spec 088 US-002).
    pub(crate) fn lookup_failed_notices(&self, parsed: &SwiftParseResult) -> Vec<Diagnostic> {
        match self.context.scm_mode() {
            ScmSwizzleMode::Replace => {}
            ScmSwizzleMode::Disabled => return Vec::new(),
        }
        let config = self.context.resolve_user_tier();
        let Some(lookup) = config.trusted_lookup() else {
            return Vec::new();
        };
        let memo = self.registry.identity_memo();
        let now = Instant::now();
        eligible_dependencies(parsed)
            .into_iter()
            .filter(|(dependency, _)| dependency.origin == SwiftOrigin::Declared)
            .filter(|(_, scm)| {
                memo.get(&MemoKey::new(&lookup.default_registry().url, scm), now)
                    .is_some_and(|read| read.answer == IdentityLookup::Failed)
            })
            .map(|(dependency, _)| {
                Diagnostic::new(
                    DiagnosticKind::Notice,
                    dependency.name_range,
                    "registry identity lookup failed; showing source-control versions",
                )
                .with_severity(Severity::Information)
            })
            .collect()
    }

    #[cfg(feature = "lsp-responses")]
    async fn complete_package_urls(
        &self,
        typed: &deps_core::search_gate::PublicQuery,
        replace_range: Option<LspRange>,
    ) -> Vec<CompletionItem> {
        let query = strip_github_prefix(typed.as_str());
        if !deps_core::completion::is_valid_completion_prefix_len(query) {
            return vec![];
        }
        // #1206: `query` is a raw `.package(url: "...")` literal — reject before it reaches `SwiftRegistry::search`.
        if let Some(rejected) = deps_core::completion::reject_credential_bearing_value(
            query,
            "swift url completion prefix",
        ) {
            return rejected;
        }

        let results = match self
            .registry
            .search(query, deps_core::completion::PACKAGE_NAME_COMPLETION_LIMIT)
            .await
        {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(
                    "Swift registry search failed for '{}': {}",
                    deps_core::net_policy::url_for_tracing(query),
                    e
                );
                return vec![];
            }
        };

        results
            .iter()
            .enumerate()
            .filter_map(|(index, package)| {
                build_url_completion(package, replace_range, index, query)
            })
            .collect()
    }
}

impl deps_core::ecosystem::private::Sealed for SwiftEcosystem {}

const WATCHED_CONFIGS: [WatchedConfig; 1] = [WatchedConfig::new(
    crate::config::PROJECT_REGISTRIES_SUFFIX,
    WatchedConfigEffect::ChangesRouting,
    ConfigReach::OwnerDirectory,
)];

impl EcosystemBase for SwiftEcosystem {
    /// Only `owner/repo` can be listed by name; another repository URL has no registry route,
    /// which a retry does not change.
    fn registry_lookup(&self, name: &PackageName) -> Option<RegistryLookup> {
        crate::formatter::is_valid_owner_repo(name.as_str())
            .then(|| RegistryLookup::new(name.clone(), DependencySource::Registry))
    }

    fn ecosystem_id(&self) -> deps_core::EcosystemId {
        deps_core::EcosystemId::Swift
    }

    fn display_name(&self) -> &'static str {
        "Swift (SPM)"
    }

    fn manifest_filenames(&self) -> &[&'static str] {
        &["Package.swift"]
    }

    fn lockfile_filenames(&self) -> &[&'static str] {
        &["Package.resolved"]
    }

    fn watched_configs(&self) -> &[WatchedConfig] {
        &WATCHED_CONFIGS
    }

    fn registry(&self) -> Arc<dyn Registry> {
        self.registry.clone() as Arc<dyn Registry>
    }

    /// `ReparseOpenDocuments` whenever a repository URL's identity answer changes, `TagIndex`
    /// whenever a repository's canonical name is learned.
    fn refresh_events(&self) -> Option<deps_core::RefreshEvents> {
        Some(self.registry.identity_memo().subscribe())
    }

    fn lockfile_provider(&self) -> Option<Arc<dyn deps_core::lockfile::LockFileProvider>> {
        Some(self.lockfile_provider.clone() as Arc<dyn deps_core::lockfile::LockFileProvider>)
    }

    fn completion_insert_text(&self, metadata: &dyn deps_core::Metadata) -> Option<String> {
        let name = metadata.name();
        let latest = metadata.latest_version().as_str();
        let url = metadata.repository().map_or_else(
            || format!("https://github.com/{}", name.as_str()),
            str::to_string,
        );
        if !is_safe_registry_url(&url) {
            warn_rejected_value(
                "is_safe_registry_url",
                "swift package name completion item",
                &url,
            );
            return None;
        }
        if latest.is_empty() {
            Some(format!(".package(url: \"{url}\")"))
        } else {
            Some(format!(".package(url: \"{url}\", from: \"{latest}\")"))
        }
    }

    /// Fetches `name`'s (`owner/repo`) SPDX license identifier from GitHub (issue
    /// #660/#688) — `version` is unused, since GitHub's `GET /repos/{owner}/{repo}`
    /// reflects the repository's default branch, not a resolved tag. See
    /// [`crate::registry::SwiftRegistry::get_license`].
    fn fetch_license<'a>(
        &'a self,
        name: &'a deps_core::PackageName,
        _version: &'a deps_core::ConcreteVersion,
    ) -> deps_core::ecosystem::BoxFuture<'a, Vec<String>> {
        Box::pin(self.registry.get_license(name.as_str()))
    }

    /// GitHub's `license.spdx_id` is `licensee` detector output on the repo's default
    /// branch, not an author-declared registry field — see
    /// [`deps_core::LicenseSource::DetectedSpdx`].
    fn license_source(&self) -> deps_core::LicenseSource {
        deps_core::LicenseSource::DetectedSpdx
    }
}

impl TypedEcosystem for SwiftEcosystem {
    type Parsed = SwiftParseResult;
    type Formatter = SwiftFormatter;

    fn own_formatter(&self) -> &SwiftFormatter {
        &self.formatter
    }

    fn parse<'a>(
        &'a self,
        content: &'a str,
        uri: &'a Url,
    ) -> deps_core::ecosystem::BoxFuture<'a, Result<SwiftParseResult>> {
        Box::pin(async move {
            let mut result =
                crate::parser::parse_package_swift_with_context(content, uri, &self.context);
            let refused: Vec<String> = result
                .resolved_registries
                .iter()
                .filter(|registry| {
                    self.registry.register_alternate((*registry).clone())
                        == CapResult::RefusedAtCapacity
                })
                .map(|registry| registry.url.as_str().to_string())
                .collect();
            for dependency in &mut result.dependencies {
                if let DependencySource::AlternateRegistry { index, .. } = &dependency.source
                    && refused.contains(index)
                {
                    match dependency.origin {
                        SwiftOrigin::Swizzled { .. } => dependency.revert_to_scm(),
                        SwiftOrigin::Declared => {
                            dependency.source =
                                DependencySource::CustomRegistry { url: index.clone() };
                        }
                    }
                }
            }
            Ok(result)
        })
    }

    /// A document depends on a repository's identity answer when one of its swappable
    /// dependencies (a version requirement on an `http(s)` URL, swizzled or not) names it.
    fn depends_on(
        &self,
        parsed: ParsedView<'_, SwiftParseResult>,
        input: &deps_core::ParseInputKey,
    ) -> bool {
        eligible_dependencies(parsed.typed())
            .iter()
            .any(|(_, scm)| scm.canonical().to_parse_input() == *input)
    }

    /// Before the fetch, warms the SCM-to-registry identity memo and reports `Reparse` when a
    /// dependency's form changed; nothing to do after it.
    fn probes<'a>(
        &'a self,
        parsed: ParsedView<'a, SwiftParseResult>,
        phase: ProbePhase,
    ) -> deps_core::ecosystem::BoxFuture<'a, ProbeReport> {
        match phase {
            ProbePhase::PreFetch => Box::pin(self.warm_identities(parsed.typed())),
            ProbePhase::PostFetch => Box::pin(self.confirm_swizzled_repositories(parsed.typed())),
        }
    }

    /// A notice for each eligible dependency whose identity lookup failed.
    fn decorate_diagnostics<'a>(
        &'a self,
        parsed: ParsedView<'a, SwiftParseResult>,
        _severities: DiagnosticSeverities,
        out: &'a mut Vec<Diagnostic>,
    ) -> deps_core::ecosystem::BoxFuture<'a, ()> {
        out.extend(self.lookup_failed_notices(parsed.typed()));
        Box::pin(std::future::ready(()))
    }

    #[cfg(feature = "lsp-responses")]
    fn complete_package_name<'a>(
        &'a self,
        request: deps_core::completion::CompletionRequest<'a, SwiftParseResult>,
        query: deps_core::search_gate::PublicQuery,
        range: LspRange,
    ) -> deps_core::ecosystem::BoxFuture<'a, Completions> {
        let is_url_literal = name_completion_targets_url(&request.parsed, request.position);
        // `range` (the dependency's `name_range()`, computed by `detect_completion_context`)
        // is already the exact span the completion must replace.
        Box::pin(async move {
            if !is_url_literal {
                return Completions::default();
            }
            self.complete_package_urls(&query, Some(range)).await.into()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;

    /// Spec 076 FR-026/SC-018/SC-015 (T005): `fallback_edit_excludes_newer` against Swift's
    /// REAL formatter and a real `EcosystemReparse`. The edited SPAN is only the quoted
    /// version literal — the surrounding `.upToNextMajor(from:)`/`.upToNextMinor(from:)`/
    /// `.exact(...)` label survives the edit unchanged, so re-parsing recovers the correct
    /// EFFECTIVE requirement shape (round-2 critic S2, the exact grammar FR-024's re-parse
    /// mechanism exists for — compiling the replacement span's own text in isolation would be
    /// wrong here).
    async fn fallback_edit_outcome(
        content: &str,
        fallback: &str,
        available: &[&str],
    ) -> deps_core::lsp_helpers::FallbackEditVerdict {
        let ecosystem: Arc<dyn deps_core::Ecosystem> =
            Arc::new(SwiftEcosystem::new(Arc::new(deps_core::HttpCache::new())));
        let uri = deps_core::test_util::test_uri("/test/Package.swift");
        deps_core::test_util::fallback_edit_outcome(
            &ecosystem,
            &SwiftFormatter::default(),
            &uri,
            content,
            "acme/pkg",
            fallback,
            available,
        )
        .await
    }

    #[tokio::test]
    async fn test_fallback_edit_excludes_newer_pins_writable_exact() {
        // `.exact(...)` is an exact pin (unconditional, FR-025) — outcome doesn't depend on
        // the fresh version's position.
        let content = r#".package(url: "https://github.com/acme/pkg", .exact("1.0.0"))"#;
        assert_eq!(
            fallback_edit_outcome(content, "1.1.0", &["1.2.0", "1.1.0", "1.0.0"]).await,
            deps_core::lsp_helpers::FallbackEditVerdict::Writable
        );
    }

    #[tokio::test]
    async fn test_fallback_edit_excludes_newer_pins_from_d1_in_range() {
        // Bare `from:` is implicit `.upToNextMajor` — the written `from: "2.1.0"` auto-follows
        // into the fresh, same-major 2.5.0.
        let content = r#".package(url: "https://github.com/acme/pkg", from: "1.0.0")"#;
        assert_eq!(
            fallback_edit_outcome(content, "2.1.0", &["2.5.0", "2.1.0", "1.0.0"]).await,
            deps_core::lsp_helpers::FallbackEditVerdict::Rejected(
                deps_core::lsp_helpers::FallbackEditRejection::EditedAdmitsNewer
            )
        );
    }

    #[tokio::test]
    async fn test_fallback_edit_excludes_newer_pins_from_writable_out_of_range() {
        // The written `from: "2.1.0"` excludes the fresh, next-major 3.5.0.
        let content = r#".package(url: "https://github.com/acme/pkg", from: "1.0.0")"#;
        assert_eq!(
            fallback_edit_outcome(content, "2.1.0", &["3.5.0", "2.1.0", "1.0.0"]).await,
            deps_core::lsp_helpers::FallbackEditVerdict::Writable
        );
    }

    #[tokio::test]
    async fn test_fallback_edit_excludes_newer_pins_up_to_next_minor_d1_in_range() {
        // `.upToNextMinor(from: "2.1.0")` admits only same-minor [2.1.0,2.2.0) — the fresh
        // 2.1.5 is still inside it.
        let content =
            r#".package(url: "https://github.com/acme/pkg", .upToNextMinor(from: "1.0.0"))"#;
        assert_eq!(
            fallback_edit_outcome(content, "2.1.0", &["2.1.5", "2.1.0", "1.0.0"]).await,
            deps_core::lsp_helpers::FallbackEditVerdict::Rejected(
                deps_core::lsp_helpers::FallbackEditRejection::EditedAdmitsNewer
            )
        );
    }

    #[tokio::test]
    async fn test_fallback_edit_excludes_newer_pins_up_to_next_minor_writable_out_of_range() {
        // `.upToNextMinor(from: "2.1.0")` excludes the fresh, next-minor 2.2.0 — FR-025's "no
        // newer same-minor version exists" case.
        let content =
            r#".package(url: "https://github.com/acme/pkg", .upToNextMinor(from: "1.0.0"))"#;
        assert_eq!(
            fallback_edit_outcome(content, "2.1.0", &["2.2.0", "2.1.0", "1.0.0"]).await,
            deps_core::lsp_helpers::FallbackEditVerdict::Writable
        );
    }

    #[test]
    fn test_project_registries_json_is_watched_and_routing_affecting() {
        let ecosystem = SwiftEcosystem::new(Arc::new(deps_core::HttpCache::new()));
        let [config] = ecosystem.watched_configs() else {
            panic!("swift watches exactly the project registries.json");
        };
        assert_eq!(config.effect(), WatchedConfigEffect::ChangesRouting);
        assert_eq!(config.reach(), ConfigReach::OwnerDirectory);
        assert!(config.matches(std::path::Path::new(
            "/p/.swiftpm/configuration/registries.json"
        )));
        assert!(!config.matches(std::path::Path::new("/p/docs/registries.json")));
    }

    #[test]
    fn test_formatter_resolves_alternate_but_not_custom_registries() {
        use deps_core::lsp_helpers::SourcePolicy;
        use deps_core::parser::DependencySource;

        let alternate = DependencySource::AlternateRegistry {
            index: "https://swift.acme.dev".into(),
            mirrors_public_registry: false,
        };
        let custom = DependencySource::CustomRegistry { url: "acme".into() };
        assert!(SwiftFormatter::default().can_resolve_source(&alternate));
        assert!(!SwiftFormatter::default().can_resolve_source(&custom));
    }

    #[cfg(feature = "lsp-responses")]
    #[test]
    fn test_name_completion_never_rewrites_an_alternate_registry_id_literal() {
        assert!(!is_url_source(
            &deps_core::parser::DependencySource::AlternateRegistry {
                index: "https://swift.acme.dev".into(),
                mirrors_public_registry: false,
            }
        ));
    }

    #[tokio::test]
    async fn test_registry_refused_at_the_client_cap_leaves_the_dependency_unresolved() {
        use deps_core::net_policy::{RegistryAccessPolicy, WorkspaceRegistryAccess};

        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join(".swiftpm/configuration/registries.json");
        std::fs::create_dir_all(config.parent().unwrap()).unwrap();
        std::fs::write(
            &config,
            r#"{"registries": {"acme": {"url": "https://over-cap.example/api"}}, "version": 1}"#,
        )
        .unwrap();

        let registry = Arc::new(SwiftRegistry::new(Arc::new(deps_core::HttpCache::new())));
        let context = SwiftParseContext::new(
            Arc::new(RegistryAccessPolicy::new(WorkspaceRegistryAccess::All)),
            Arc::default(),
            crate::config::UserConfigPath::NoUserTier,
            None,
        );
        let ecosystem = SwiftEcosystem::with_context(Arc::clone(&registry), context);
        let uri = Url::from_file_path(dir.path().join("Package.swift")).unwrap();
        let manifest = r#".package(id: "Acme.Net", from: "1.0.0")"#;

        for i in 0..deps_core::registry::MAX_ALTERNATE_REGISTRIES {
            let url = crate::config::SwiftRegistryUrl::for_test(
                &format!("https://filler-{i}.example"),
                crate::config::RegistryTrust::WorkspaceDeclared,
            );
            assert_eq!(
                registry
                    .register_alternate(crate::config::ResolvedSwiftRegistry { url, auth: None }),
                CapResult::Inserted
            );
        }

        let parsed = ecosystem.parse(manifest, &uri).await.unwrap();
        assert_eq!(
            parsed.dependencies()[0].source(),
            DependencySource::CustomRegistry {
                url: "https://over-cap.example/api".into()
            }
        );
    }

    #[tokio::test]
    async fn test_parse_manifest_registers_the_registry_and_resolves_the_id_dependency() {
        use deps_core::net_policy::{RegistryAccessPolicy, WorkspaceRegistryAccess};

        let mut server = mockito::Server::new_async().await;
        let listing = server
            .mock("GET", "/acme/net")
            .with_status(200)
            .with_body(r#"{"releases": {"1.0.0": {"url": "u"}, "1.4.0": {"url": "u"}}}"#)
            .create_async()
            .await;

        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join(".swiftpm/configuration/registries.json");
        std::fs::create_dir_all(config.parent().unwrap()).unwrap();
        std::fs::write(
            &config,
            format!(
                r#"{{"registries": {{"acme": {{"url": "{}"}}}}, "version": 1}}"#,
                server.url()
            ),
        )
        .unwrap();

        let registry = Arc::new(SwiftRegistry::new(Arc::new(deps_core::HttpCache::new())));
        let context = SwiftParseContext::new(
            Arc::new(RegistryAccessPolicy::new(WorkspaceRegistryAccess::All)),
            Arc::default(),
            crate::config::UserConfigPath::NoUserTier,
            None,
        );
        let ecosystem = SwiftEcosystem::with_context(Arc::clone(&registry), context);
        let uri = Url::from_file_path(dir.path().join("Package.swift")).unwrap();

        let parsed = ecosystem
            .parse(r#".package(id: "Acme.Net", from: "1.0.0")"#, &uri)
            .await
            .unwrap();
        let dependency = &parsed.dependencies()[0];
        let source = dependency.source();
        assert_matches!(
            source,
            deps_core::parser::DependencySource::AlternateRegistry { .. }
        );

        let versions = deps_core::Registry::fetch_versions(
            registry.as_ref(),
            deps_core::VersionQuery {
                name: dependency.name(),
                source: &source,
                freshness: deps_core::FreshnessSettings::default(),
                demand: deps_core::PublishTimeDemand::NotRequired,
                deadline: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(versions.len(), 2);
        listing.assert_async().await;
    }

    // #758: exact-value `Ecosystem` conformance, replacing test_ecosystem_id,
    // test_ecosystem_display_name, test_manifest_filenames, and test_as_any.
    deps_core::ecosystem_conformance! {
        mod swift_ecosystem_conformance;
        build: SwiftEcosystem::new(Arc::new(deps_core::HttpCache::new()));
        ty: SwiftEcosystem;
        id: "swift";
        display_name: "Swift (SPM)";
        manifest_filenames: &["Package.swift"];
        lockfile_filenames: &["Package.resolved"];
        non_registry_fixture: "Package.swift" => r#".package(url: "https://github.com/dev/tool", .branch("main"))"#;
    }

    // #1354/#1391 security audit: `deps-swift`'s parser does not degrade an unexpanded Swift
    // string interpolation (`\(...)`) to `version_requirement: None` — it reaches
    // `deps_core::edit::plan_vulnerability_fix` directly, so `SwiftFormatter`'s
    // `requirement_is_placeholder` (see `formatter::requirement_contains_unresolved_interpolation`)
    // must actually hold.
    deps_core::unresolved_requirement_conformance! {
        mod swift_unresolved_requirement_conformance;
        build: SwiftEcosystem::new(Arc::new(deps_core::HttpCache::new()));
        reachable: true;
        fixture: "Package.swift" =>
            r#".package(url: "https://github.com/apple/swift-nio", from: "\(v)")"#;
    }

    #[test]
    fn test_lockfile_provider_some() {
        let cache = Arc::new(deps_core::HttpCache::new());
        let eco = SwiftEcosystem::new(cache);
        assert!(eco.lockfile_provider().is_some());
    }

    #[tokio::test]
    async fn test_parse_manifest_valid() {
        let cache = Arc::new(deps_core::HttpCache::new());
        let eco = SwiftEcosystem::new(cache);
        let uri = deps_core::test_util::test_uri("/test/Package.swift");
        let content = r#".package(url: "https://github.com/apple/swift-nio.git", from: "2.40.0")"#;
        let result = eco.parse(content, &uri).await;
        assert!(result.is_ok());
        assert_eq!(result.unwrap().dependencies().len(), 1);
    }

    #[tokio::test]
    async fn test_parse_depends_on_matches_canonical_repository_of_swappable_dependencies() {
        let eco = SwiftEcosystem::new(Arc::new(deps_core::HttpCache::new()));
        let uri = deps_core::test_util::test_uri("/test/Package.swift");
        let content = r#"
            .package(url: "https://GitHub.com/apple/swift-nio.git", from: "2.40.0"),
            .package(url: "https://github.com/apple/swift-log/", from: "1.0.0"),
            .package(url: "https://github.com/apple/swift-branch", branch: "main"),
            .package(url: "git@github.com:apple/swift-ssh.git", from: "1.0.0"),
        "#;
        let parsed = eco.parse(content, &uri).await.unwrap();
        let input = |written: &str| {
            ScmLookupUrl::parse(written)
                .unwrap()
                .canonical()
                .to_parse_input()
        };

        assert!(eco.depends_on(
            ParsedView::new(&parsed),
            &input("https://github.com/apple/swift-nio")
        ));
        assert!(eco.depends_on(
            ParsedView::new(&parsed),
            &input("https://github.com/apple/swift-log.git")
        ));
        assert!(!eco.depends_on(
            ParsedView::new(&parsed),
            &input("https://github.com/apple/swift-branch")
        ));
        assert!(!eco.depends_on(
            ParsedView::new(&parsed),
            &input("https://github.com/apple/other")
        ));
    }

    #[tokio::test]
    async fn test_parse_manifest_empty() {
        let cache = Arc::new(deps_core::HttpCache::new());
        let eco = SwiftEcosystem::new(cache);
        let uri = deps_core::test_util::test_uri("/test/Package.swift");
        let result = eco.parse("// empty file", &uri).await;
        assert!(result.is_ok());
        assert!(result.unwrap().dependencies().is_empty());
    }

    /// `Package.swift` dependencies are `.package(...)` calls matched anywhere in the
    /// file, not confined to a `dependencies: [...]` array — no raw-text section
    /// boundary, so no override.
    #[test]
    fn test_fallback_completion_prefix_default_none() {
        let cache = Arc::new(deps_core::HttpCache::new());
        let eco = SwiftEcosystem::new(cache);
        assert!(
            eco.fallback_completion_prefix(
                "anything at all\n",
                deps_core::position::Position::new(0, 0)
            )
            .is_none()
        );
    }

    struct MockMetadata {
        name: deps_core::PackageName,
        repository: Option<&'static str>,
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
            self.repository
        }
        fn documentation(&self) -> Option<&str> {
            None
        }
        fn latest_version(&self) -> &deps_core::ConcreteVersion {
            &self.latest_version
        }
    }

    #[test]
    fn test_completion_insert_text_with_repository() {
        let cache = Arc::new(deps_core::HttpCache::new());
        let eco = SwiftEcosystem::new(cache);
        let meta = MockMetadata {
            name: deps_core::PackageName::new("apple/swift-nio"),
            repository: Some("https://github.com/apple/swift-nio"),
            latest_version: "2.62.0".into(),
        };
        assert_eq!(
            eco.completion_insert_text(&meta),
            Some(
                ".package(url: \"https://github.com/apple/swift-nio\", from: \"2.62.0\")"
                    .to_string()
            )
        );
    }

    #[test]
    fn test_completion_insert_text_empty_latest_omits_from_clause() {
        let cache = Arc::new(deps_core::HttpCache::new());
        let eco = SwiftEcosystem::new(cache);
        let meta = MockMetadata {
            name: deps_core::PackageName::new("apple/swift-nio"),
            repository: Some("https://github.com/apple/swift-nio"),
            latest_version: "".into(),
        };
        assert_eq!(
            eco.completion_insert_text(&meta),
            Some(".package(url: \"https://github.com/apple/swift-nio\")".to_string())
        );
    }

    #[test]
    fn test_completion_insert_text_no_repository_falls_back_to_name() {
        let cache = Arc::new(deps_core::HttpCache::new());
        let eco = SwiftEcosystem::new(cache);
        let meta = MockMetadata {
            name: deps_core::PackageName::new("apple/swift-nio"),
            repository: None,
            latest_version: "2.62.0".into(),
        };
        assert_eq!(
            eco.completion_insert_text(&meta),
            Some(
                ".package(url: \"https://github.com/apple/swift-nio\", from: \"2.62.0\")"
                    .to_string()
            )
        );
    }

    #[test]
    fn test_completion_insert_text_rejects_string_literal_breakout_repository() {
        let cache = Arc::new(deps_core::HttpCache::new());
        let eco = SwiftEcosystem::new(cache);
        let meta = MockMetadata {
            name: deps_core::PackageName::new("apple/swift-nio"),
            repository: Some(
                "https://evil.example\", .exact(\"1.0.0\")), .package(url: \"https://real",
            ),
            latest_version: "2.62.0".into(),
        };
        assert!(eco.completion_insert_text(&meta).is_none());
    }

    #[cfg(feature = "lsp-responses")]
    mod lsp_tests {
        use super::*;

        use tower_lsp_server::ls_types::Position;

        deps_core::complete_versions_test_shim!(SwiftEcosystem);

        fn test_package(repository: Option<&str>) -> SwiftPackage {
            SwiftPackage {
                name: "apple/swift-nio".to_string().into(),
                description: Some("Networking framework".to_string()),
                repository: repository.map(str::to_string),
                homepage: None,
                latest_version: deps_core::ConcreteVersion::new(""),
            }
        }

        fn test_range() -> LspRange {
            LspRange {
                start: Position::new(3, 20),
                end: Position::new(3, 45),
            }
        }

        #[test]
        fn test_build_url_completion_uses_repository_url() {
            let package = test_package(Some("https://github.com/apple/swift-nio"));
            let item = build_url_completion(&package, None, 0, "").unwrap();

            assert_eq!(
                item.insert_text,
                Some("https://github.com/apple/swift-nio".to_string())
            );
        }

        #[test]
        fn test_build_url_completion_falls_back_to_constructed_url() {
            let package = test_package(None);
            let item = build_url_completion(&package, None, 0, "").unwrap();

            assert_eq!(
                item.insert_text,
                Some("https://github.com/apple/swift-nio".to_string())
            );
        }

        #[test]
        fn test_build_url_completion_preserves_shared_sort_text() {
            // #1282 S1: `build_url_completion` must not overwrite the `sort_text` that
            // `build_package_completion` computed from `index`/`prefix` — `query` here is
            // already GitHub-scheme-stripped (see `strip_github_prefix`), matching
            // `package.name()`'s bare `owner/repo` shape, so the shared tiering is correct
            // as-is and must survive unmodified.
            let package = test_package(Some("https://github.com/apple/swift-nio"));
            let item = build_url_completion(&package, None, 4, "apple/swift-n").unwrap();

            assert_eq!(item.sort_text, Some("00000000004".to_string()));
        }

        #[test]
        fn test_build_url_completion_with_range_sets_text_edit() {
            let package = test_package(Some("https://github.com/apple/swift-nio"));
            let range = test_range();
            let item = build_url_completion(&package, Some(range), 0, "").unwrap();

            assert_eq!(
                item.text_edit,
                Some(CompletionTextEdit::Edit(TextEdit {
                    range,
                    new_text: "https://github.com/apple/swift-nio".to_string(),
                }))
            );
        }

        #[test]
        fn test_build_url_completion_without_range_has_no_text_edit() {
            // Defensive fallback: when the containing dependency's range can't be resolved,
            // insert_text-only is safer than guessing a range that might not contain the cursor.
            let package = test_package(Some("https://github.com/apple/swift-nio"));
            let item = build_url_completion(&package, None, 0, "").unwrap();

            assert_eq!(item.text_edit, None);
        }

        #[test]
        fn test_build_url_completion_clears_detail_when_latest_version_empty() {
            let package = test_package(Some("https://github.com/apple/swift-nio"));
            assert!(package.latest_version.as_str().is_empty());
            let item = build_url_completion(&package, None, 0, "").unwrap();

            assert_eq!(item.detail, None);
        }

        #[test]
        fn test_build_url_completion_keeps_detail_when_latest_version_present() {
            let mut package = test_package(Some("https://github.com/apple/swift-nio"));
            package.latest_version = "2.40.0".into();
            let item = build_url_completion(&package, None, 0, "").unwrap();

            assert_eq!(item.detail, Some("v2.40.0".to_string()));
        }

        #[test]
        fn test_build_url_completion_rejects_string_literal_breakout_repository() {
            let package = test_package(Some(
                "https://evil.example\", .exact(\"1.0.0\")), .package(url: \"https://real",
            ));

            assert!(build_url_completion(&package, None, 0, "").is_none());
        }

        #[test]
        fn test_build_url_completion_rejects_non_http_scheme() {
            let package = test_package(Some("file:///etc/passwd"));

            assert!(build_url_completion(&package, None, 0, "").is_none());
        }

        #[test]
        fn test_build_url_completion_rejects_malicious_name_in_fallback_url() {
            let mut package = test_package(None);
            package.name = "apple/swift-nio\", .exact(\"1\")) //".to_string().into();

            assert!(build_url_completion(&package, None, 0, "").is_none());
        }

        #[test]
        fn test_build_url_completion_rejects_when_base_builder_rejects_name() {
            // `repository` is a safe URL (passes `is_safe_registry_url`), but
            // `package.name` fails `is_safe_package_name` (space, quote) — the base
            // builder must reject it, and that rejection must propagate through
            // `build_url_completion` even though the URL itself is fine.
            let mut package = test_package(Some("https://github.com/apple/swift-nio"));
            package.name = "apple swift-nio\" evil".to_string().into();

            assert!(build_url_completion(&package, None, 0, "").is_none());
        }

        #[test]
        fn test_strip_github_prefix_with_trailing_slash() {
            assert_eq!(
                strip_github_prefix("https://github.com/apple/swift-n"),
                "apple/swift-n"
            );
        }

        #[test]
        fn test_strip_github_prefix_without_trailing_slash() {
            assert_eq!(strip_github_prefix("https://github.com"), "");
        }

        #[test]
        fn test_strip_github_prefix_no_scheme_typed_yet() {
            // Cursor is still within the scheme itself (e.g. "htt|"), so nothing to strip —
            // the raw partial text becomes the (short-lived, low-value) search query.
            assert_eq!(strip_github_prefix("htt"), "htt");
        }

        /// #1206: a credential-shaped `.package(url: "...")` literal must never reach
        /// `SwiftRegistry::search` as a GitHub search query. No mock/network setup is needed here —
        /// if the gate in `complete_package_urls` works, `self.registry.search` is never called at
        /// all, so a real (unmockable) `SwiftRegistry` can be used directly and the test still runs
        /// fast and offline.
        #[tokio::test]
        async fn test_complete_package_urls_rejects_credential_bearing_query() {
            let cache = Arc::new(deps_core::HttpCache::new());
            let eco = SwiftEcosystem::new(cache);
            let query = "deploy:AUDITSENTINEL0000@git.internal.corp/team/x.git";

            let query = deps_core::test_util::public_query(query).await;
            let items = eco.complete_package_urls(&query, None).await;

            assert!(items.is_empty());
        }

        // #794: `complete_package_urls` guards on the exact same `is_valid_completion_prefix_len`
        // predicate `complete_package_names_generic` uses before calling `registry.search` — this
        // proves that shared guard predicate behaves correctly, mirroring every other ecosystem's
        // `completion_guard_conformance!` invocation (see that macro's doc for why the substitute
        // closure calls `complete_package_names_generic` directly rather than through Swift's own
        // URL-completion wiring).
        //
        // Wiring the substitute closure through the real `complete_package_urls` instead (#794
        // impl-critic minor) is not feasible without a production change: that method is
        // `&self`-based over `self.registry: Arc<SwiftRegistry>` (a concrete type), while this
        // macro's `complete:` closure only ever receives a substituted `&dyn Registry` — the
        // fixture registry can't be threaded into `self.registry`'s concrete type without
        // widening that field to `Arc<dyn Registry>`, out of scope for this test-only change.
        deps_core::completion_guard_conformance! {
            mod swift_completion_guard_conformance;
            complete: |registry: &dyn deps_core::Registry, prefix: deps_core::search_gate::PublicQuery| -> std::pin::Pin<
                Box<dyn std::future::Future<Output = Vec<CompletionItem>> + Send + '_>,
            > {
                Box::pin(async move {
                    deps_core::completion::complete_package_names_generic(
                        registry,
                        &prefix,
                        20,
                        tower_lsp_server::ls_types::Range::default(),
                    )
                    .await
                })
            };
        }

        // #1137: regression guard, not independent parser verification (see
        // `operator_chars_conformance!`'s doc) — `required` mirrors `Ecosystem::
        // version_operator_chars`'s trait-default doc comment (`Package.swift` has no
        // leading-operator syntax, so this crate never overrides it), so an edit to one
        // without the other fails loudly instead of silently degrading completion. Calls
        // through the real `version_operator_chars()` method (not a bare `&[]` literal) so a
        // future override in this crate is caught by this test instead of silently diverging
        // from it.
        deps_core::operator_chars_conformance! {
            mod swift_operator_chars_conformance;
            ecosystem: "swift";
            operator_chars: SwiftEcosystem::new(Arc::new(deps_core::HttpCache::new())).version_operator_chars();
            required: &[];
        }

        // --- #793 characterization: `generate_completions` dispatch, pinned before the
        // wildcard-match refactor.

        /// #793 S1/M8: pins that the `PackageName` arm strips the `https://github.com/` scheme
        /// off the raw prefix *before* the length guard runs — a migration that dropped or
        /// reordered `strip_github_prefix` would turn this deterministic empty result into a
        /// (still deterministic, but wrong) non-empty one, or vice versa.
        #[tokio::test]
        async fn test_generate_completions_package_name_context_strips_github_prefix_before_dispatch()
         {
            // `let x = "https://github.com/a"` — name_range spans the quoted content
            // (excluding quotes), byte-for-byte (ASCII, so UTF-16 offsets equal byte offsets).
            let content = "let x = \"https://github.com/a\"";
            let name_range = deps_core::position::Range::new(
                deps_core::position::Position::new(0, 9),
                deps_core::position::Position::new(0, 29),
            );
            let dep = crate::types::SwiftDependency {
                name: "unresolved/a".into(),
                name_range,
                version_req: None,
                version_range: None,
                version_literal: None,
                url: Some("https://github.com/a".into()),
                source: deps_core::parser::DependencySource::Registry,
                requirement_form: SwiftRequirementForm::Version,
                origin: SwiftOrigin::Declared,
            };
            let uri = deps_core::test_util::test_uri("/test/Package.swift");
            let parse_result = crate::parser::SwiftParseResult {
                dependencies: vec![dep],
                uri,
                dependency_truncation: None,
                resolved_registries: Vec::new(),
                blocked_registries: Vec::new(),
                rejected_registries: Vec::new(),
                invalid_declarations: Vec::new(),
            };
            let cache = Arc::new(deps_core::HttpCache::new());
            let eco = SwiftEcosystem::new(cache);

            // Cursor right after "a" — inside the name range, one prefix character past the
            // stripped scheme, below `is_valid_completion_prefix_len`'s 2-char minimum.
            let result = eco
                .completions(
                    ParsedView::new(&parse_result),
                    Position::new(0, 29),
                    content,
                    deps_core::FreshnessSettings::default(),
                    &deps_core::search_gate::SearchGate::unrestricted(),
                )
                .await;
            assert_eq!(
                result,
                Completions::default()
                    .with_origin(deps_core::completion::CompletionOrigin::PackageName)
            );
        }

        async fn complete_at(content: &str, needle: &str) -> Completions {
            let parse_result = crate::parser::parse_package_swift(
                content,
                &deps_core::test_util::test_uri("/test/Package.swift"),
            );
            let offset = content.find(needle).unwrap() + 1;
            let eco = SwiftEcosystem::new(Arc::new(deps_core::HttpCache::new()));
            eco.completions(
                ParsedView::new(&parse_result),
                Position::new(0, u32::try_from(offset).unwrap()),
                content,
                deps_core::FreshnessSettings::default(),
                &deps_core::search_gate::SearchGate::unrestricted(),
            )
            .await
        }

        #[test]
        fn test_is_url_source_only_registry_and_git() {
            use deps_core::parser::DependencySource as S;
            assert!(is_url_source(&S::Registry));
            assert!(is_url_source(&S::Git {
                url: "u".into(),
                rev: None
            }));
            assert!(!is_url_source(&S::CustomRegistry { url: "mona".into() }));
            assert!(!is_url_source(&S::Path {
                path: "../p".into()
            }));
        }

        #[test]
        fn test_name_completion_targets_url_by_position() {
            let content = "\
.package(id: \"mona.LinkedList\", from: \"1.0.0\"),
.package(url: \"https://github.com/apple/swift-nio.git\", from: \"1.0.0\"),
.package(path: \"../Local\"),";
            let parsed = crate::parser::parse_package_swift(
                content,
                &deps_core::test_util::test_uri("/test/Package.swift"),
            );
            let at = |line: u32, character: u32| {
                name_completion_targets_url(&parsed, Position::new(line, character))
            };
            assert!(!at(0, 20));
            assert!(at(1, 25));
            assert!(!at(2, 18));
        }

        /// #1679 critic M5: an `id:` literal is not a URL — name completion must not offer a
        /// GitHub URL replacement (offline: the gate returns before any registry search).
        #[tokio::test]
        async fn test_name_completion_at_id_literal_is_empty() {
            let content = r#".package(id: "mona.LinkedList", from: "1.0.0")"#;
            let result = complete_at(content, "mona.LinkedList").await;
            assert!(result.items.is_empty());
        }

        /// Same corruption class for `path:` literals (pre-existing before #1679).
        #[tokio::test]
        async fn test_name_completion_at_path_literal_is_empty() {
            let content = r#".package(path: "../LocalPackage")"#;
            let result = complete_at(content, "LocalPackage").await;
            assert!(result.items.is_empty());
        }

        /// #1679 critic M5: version completion on an unresolvable `id:` dependency stays empty.
        #[tokio::test]
        async fn test_version_completion_at_id_literal_is_empty() {
            let content = r#".package(id: "mona.LinkedList", from: "1.0.0")"#;
            let result = complete_at(content, "1.0.0").await;
            assert!(result.items.is_empty());
        }

        /// #793 S1: the `Feature` and `None` contexts (swift has no feature-flag syntax) must
        /// still fall through to an untouched empty result.
        #[tokio::test]
        async fn test_generate_completions_none_context_returns_empty() {
            let uri = deps_core::test_util::test_uri("/test/Package.swift");
            let parse_result = crate::parser::SwiftParseResult {
                dependencies: vec![],
                uri,
                dependency_truncation: None,
                resolved_registries: Vec::new(),
                blocked_registries: Vec::new(),
                rejected_registries: Vec::new(),
                invalid_declarations: Vec::new(),
            };
            let cache = Arc::new(deps_core::HttpCache::new());
            let eco = SwiftEcosystem::new(cache);

            let result = eco
                .completions(
                    ParsedView::new(&parse_result),
                    Position::new(0, 0),
                    "",
                    deps_core::FreshnessSettings::default(),
                    &deps_core::search_gate::SearchGate::unrestricted(),
                )
                .await;
            assert_eq!(result, Completions::default());
        }

        /// #793 S1 gap (flagged in review): the `Version` context had zero coverage —
        /// `complete_versions` has no offline guard and `SwiftRegistry` has no test-mockable
        /// constructor (unlike `deps_github_actions::registry::GithubActionsRegistry::
        /// for_test`), so this needs live GitHub API access. `#[ignore]`d rather than routed
        /// through an "unknown package" 404 (this crate's own convention, see
        /// `registry::tests::test_fetch_real_versions`) — an unauthenticated GitHub API call has
        /// a much tighter rate limit than crates.io/pub.dev/rubygems.org, so this crate never
        /// runs one un-ignored.
        #[tokio::test]
        #[ignore = "requires network access"]
        async fn test_generate_completions_version_context_dispatches_to_registry() {
            let name_range = deps_core::position::Range::new(
                deps_core::position::Position::new(0, 9),
                deps_core::position::Position::new(0, 40),
            );
            let dep = crate::types::SwiftDependency {
                name: "apple/swift-nio".into(),
                name_range,
                // Must agree with the text at `version_range` below (`"2.0.0"` on line 2 of
                // `content`) — #924: a mismatched `version_req` here doesn't fail this
                // `#[ignore]`d test itself, but silently makes the fixture no longer represent
                // a real Version-context dispatch.
                version_req: Some("2.0.0".into()),
                version_range: Some(deps_core::position::Range::new(
                    deps_core::position::Position::new(1, 0),
                    deps_core::position::Position::new(1, 5),
                )),
                version_literal: None,
                url: Some("https://github.com/apple/swift-nio".into()),
                source: deps_core::parser::DependencySource::Registry,
                requirement_form: SwiftRequirementForm::Version,
                origin: SwiftOrigin::Declared,
            };
            let uri = deps_core::test_util::test_uri("/test/Package.swift");
            let parse_result = crate::parser::SwiftParseResult {
                dependencies: vec![dep],
                uri,
                dependency_truncation: None,
                resolved_registries: Vec::new(),
                blocked_registries: Vec::new(),
                rejected_registries: Vec::new(),
                invalid_declarations: Vec::new(),
            };
            let content = "let x = \"https://github.com/apple/swift-nio\"\n2.0.0";
            let cache = Arc::new(deps_core::HttpCache::new());
            let eco = SwiftEcosystem::new(cache);
            let freshness = deps_core::FreshnessSettings::default();
            let position = Position::new(1, 3);

            let context =
                deps_core::completion::detect_completion_context(&parse_result, position, content);
            let deps_core::completion::CompletionContext::Version { prefix, .. } = context else {
                panic!("expected Version context, got {context:?}");
            };
            let direct = eco
                .complete_versions(&parse_result, position, &prefix, freshness)
                .await;
            // #1283 S2: `complete_versions` swallows *any* registry error to an empty `Vec`, so
            // an empty `direct` alone can't tell an expected rate limit apart from a real bug —
            // see `should_skip_on_empty_result`'s doc.
            if deps_core::test_util::should_skip_on_empty_result(
                direct.is_empty(),
                "test_generate_completions_version_context_dispatches_to_registry",
                eco.registry().fetch_versions(deps_core::VersionQuery {
                    name: &deps_core::PackageName::new("apple/swift-nio"),
                    source: &deps_core::DependencySource::Registry,
                    freshness: deps_core::FreshnessSettings::default(),
                    demand: deps_core::PublishTimeDemand::NotRequired,
                    deadline: None,
                }),
            )
            .await
            {
                return;
            }
            let via_dispatch = eco
                .completions(
                    ParsedView::new(&parse_result),
                    position,
                    content,
                    freshness,
                    &deps_core::search_gate::SearchGate::unrestricted(),
                )
                .await;
            // #924 critic S3: without this, a rate-limited/offline run where the live GitHub
            // API returns nothing would make `direct` and `via_dispatch` both trivially empty,
            // and the route-equivalence assertion below would pass without ever having
            // exercised the dispatch it's meant to check.
            assert!(
                !direct.is_empty(),
                "expected non-empty version list from registry"
            );
            // Route equivalence, not a specific live-data assertion: the point is that
            // `generate_completions`'s `Version` arm threads the same `package_name`/`prefix`
            // to the same `complete_versions` call the pre-#793 match did — not what GitHub's
            // API happens to return for `apple/swift-nio` today (a real GitHub API round trip,
            // subject to its own rate limiting).
            assert_eq!(via_dispatch.items, direct);
        }

        /// #919 S2 (critic follow-up): a range-form dependency (`"lower"..<"upper"` /
        /// `"lower"..."upper"`) must withhold version completion entirely, not just quickfix
        /// edits. `version_range` spans only the lower bound and `version_literal` is
        /// deliberately `None` (#367 C1) — offering a completion there would let the client
        /// splice a version string into the middle of the lower-bound literal, which is exactly
        /// as destructive as the quickfix edit #367 already guards against (it does not merely
        /// fail to match the synthesized `>=lower, <upper` requirement — nothing about
        /// completion is safe here, since even inserting *at* the cursor still corrupts the
        /// range once the trailing `"..<...")` is read back). This is a deliberate decision, not
        /// an accidental side effect of the #919 guard: no single position within a two-literal
        /// range is unambiguously safe to complete into.
        #[tokio::test]
        async fn test_generate_completions_version_context_withheld_for_range_form() {
            let content = r#".package(url: "https://github.com/foo/bar", "1.0.0"..<"2.0.0")"#;
            let uri = deps_core::test_util::test_uri("/test/Package.swift");
            let parse_result = crate::parser::parse_package_swift(content, &uri);
            let dep = &parse_result.dependencies[0];
            assert_eq!(
                dep.version_literal, None,
                "fixture no longer exercises the #367 range-form shape: {content}"
            );
            let position: Position = dep.version_range.unwrap().start.into();

            let context =
                deps_core::completion::detect_completion_context(&parse_result, position, content);
            assert_eq!(context, deps_core::completion::CompletionContext::None);

            let cache = Arc::new(deps_core::HttpCache::new());
            let eco = SwiftEcosystem::new(cache);
            let freshness = deps_core::FreshnessSettings::default();
            let result = eco
                .completions(
                    ParsedView::new(&parse_result),
                    position,
                    content,
                    freshness,
                    &deps_core::search_gate::SearchGate::unrestricted(),
                )
                .await;
            assert_eq!(result, Completions::default());
        }
    }
}
