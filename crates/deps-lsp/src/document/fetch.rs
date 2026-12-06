//! Registry fetch orchestration: fans a document-change diff out to the classification
//! layer's concurrent fetch, then merges the result back into `DocumentState`.
//!
//! The pure fetch/classify decisions themselves (`prepare_fetch`, `dedup_dependencies_by_source`,
//! `fetch_latest_versions_parallel`, `fetch_and_classify_package`)
//! live in `deps_engine::classify::fetch` (issue #1059) — this module owns only what depends on
//! `ServerState`/`DocumentState`/`Client`: marking a document loading, opening an LSP progress
//! notification, and merging a completed fetch's result back into document state.

use super::diff::{DeclaredRequirements, drop_cache_for_forced_refetch};
use super::resolved::RefetchPolicy;
use super::state::ServerState;
use crate::progress::{RegistryProgress, start_registry_progress};
use deps_core::ConcreteVersion;
use deps_core::Ecosystem;
use deps_core::NormalizedName;
use deps_core::ResolvedCandidatesMap;
use deps_core::ResolvedVersionsMap;
use deps_core::policy_config::FetchConcurrency;
use deps_core::policy_config::FetchTimeout;
use deps_engine::classify::diff::{
    merge_deprecations_after_fetch, merge_lookup_misses_after_fetch, merge_quarantines_after_fetch,
};
use deps_engine::classify::fetch::{
    DepSources, FailureSummary, FetchResult, apply_fetch_outcomes, fetch_latest_versions_parallel,
    prepare_fetch,
};
use deps_engine::classify::resolved::{dependency_version_map, forget_local_locked_misses};
use std::collections::{HashMap, HashSet};
use tower_lsp_server::Client;
use tower_lsp_server::ls_types::Uri;

/// Decides whether a fetch-failure toast should be shown for this fetch cycle, and what
/// its message should be — a pure decision, factored out of the two call sites in
/// `handle_document_open` and `handle_document_change` so both share one policy and the
/// policy itself is unit-testable without an LSP transport.
///
/// `failure.count()` counts both genuine fetch failures and not-found lookups (see #276
/// S2), so the message deliberately says "could not be resolved" rather than "failed to
/// fetch" or anything containing "lookup failed" — that phrasing is the exact inline
/// "Registry lookup failed" diagnostic text, which excludes not-found by design (#267 C1),
/// so reusing it here would recreate the same overcount confusion in different words.
/// "could not be resolved" covers both the "Registry lookup failed" and "Unknown package"
/// diagnostic outcomes, so the count stays checkable against their union (#490).
///
/// Returns `None` when there were no failures at all, or when `offline` is set (issue
/// #483): every fetch fails by design while `network.offline` is set, so toasting on every
/// document open/change would make offline mode unusable.
pub(crate) fn fetch_failure_toast(
    failure: Option<&FailureSummary>,
    offline: bool,
) -> Option<String> {
    if offline {
        return None;
    }
    let failure = failure?;
    Some(format!(
        "deps-lsp: {} package(s) could not be resolved: {}",
        failure.count(),
        failure.message()
    ))
}

/// Keeps only the sources whose package is in `requested`.
///
/// Matches on the normalized name: dedup keeps one source per package under the first
/// occurrence's declared spelling, which need not be the spelling the edit touched.
fn retain_requested(dep_sources: &mut DepSources, requested: &[NormalizedName]) {
    let requested: HashSet<&NormalizedName> = requested.iter().collect();
    dep_sources.retain(|(key, _)| requested.contains(key.normalized()));
}

/// What [`fetch_registry_versions_for_change`] fetched, as [`merge_registry_fetch_result`]
/// consumes it.
pub(crate) struct ChangeFetch {
    pub(crate) fetch_result: FetchResult,
    /// Every normalized name a fetch was attempted for this round.
    pub(crate) attempted_names: Vec<NormalizedName>,
    pub(crate) collided_names: HashSet<NormalizedName>,
    /// Requirements of every requested name (also the non-resolvable and collided ones) as
    /// declared when the fetch started, recorded as committed by the merge (issue #1987).
    pub(crate) requested: DeclaredRequirements,
}

/// What a diff-scoped fetch needs from the freshly committed parse result.
type SubsetFetchInputs = (
    HashMap<NormalizedName, Vec<ConcreteVersion>>,
    deps_core::SelectionContext,
    DepSources,
    HashSet<NormalizedName>,
    DeclaredRequirements,
    deps_core::PublishTimeDemand,
);

/// Fans the registry fetch out for the dependencies the caller determined are pending: marks
/// the document loading, opens an LSP progress notification when the client supports it,
/// resolves each dependency occurrence to a fetchable source (deduping
/// same-name collisions across different resolved sources), and fetches latest versions in
/// parallel. Returns everything the caller needs to merge the result and end the progress
/// notification, without exposing the intermediate `in_use`/`dep_sources` bookkeeping.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn fetch_registry_versions_for_change(
    uri: &Uri,
    state: &ServerState,
    client: &Client,
    ecosystem: &dyn Ecosystem,
    resolved_versions: &ResolvedVersionsMap,
    resolved_version_candidates: &ResolvedCandidatesMap,
    deps_to_fetch: Vec<NormalizedName>,
    freshness_settings: deps_core::FreshnessSettings,
    fetch_timeout: FetchTimeout,
    max_concurrent_fetches: FetchConcurrency,
    refetch: RefetchPolicy,
) -> (Option<RegistryProgress>, ChangeFetch) {
    tracing::info!(
        count = deps_to_fetch.len(),
        "fetching versions for added/version-changed dependencies"
    );

    // Mark as loading and start progress. Under `RefetchPolicy::AllDependencies` the
    // routing itself changed (issue #592), not just the manifest, so the cache built under
    // the *old* routing can no longer be vouched for — drop it under the same lock that
    // sets `Loading`, so no reader ever observes a half-updated state (critic M2: this
    // replaces a separate drop-then-set_loading sequence, which would leave a window
    // between two independent `get_mut` acquisitions).
    if let Some(mut doc) = state.documents.get_mut(uri) {
        if refetch == RefetchPolicy::AllDependencies {
            drop_cache_for_forced_refetch(&mut doc, &deps_to_fetch);
        }
        doc.set_loading();
    }

    let (progress, progress_sender) =
        start_registry_progress(state, client, uri, deps_to_fetch.len()).await;

    // Build the in-use-version map (§4.6), the manifest's own `SelectionContext` (#1433),
    // and the added/changed dependencies' resolved sources (spec FR-001/FR-011) from the
    // freshly-committed parse result and the resolved versions just loaded above.
    let (in_use, selection_context, dep_sources, collided_names, requested, demand): SubsetFetchInputs = match state.get_document(uri) {
        Some(doc) => match doc.manifest() {
            Some(pr) => {
                let mut prep = prepare_fetch(pr, resolved_versions, resolved_version_candidates);
                // This call only fetches the added/version-changed subset the caller's diff
                // determined, unlike `prepare_fetch`'s default full-manifest set.
                retain_requested(&mut prep.dep_sources, &deps_to_fetch);
                let mut requested = dependency_version_map(pr, ecosystem.formatter());
                requested.retain(|name, _| deps_to_fetch.contains(name));
                (
                    prep.in_use,
                    prep.selection_context,
                    prep.dep_sources,
                    prep.collided_names,
                    requested,
                    prep.demand,
                )
            }
            None => (
                HashMap::new(),
                deps_core::SelectionContext::none(),
                Vec::new(),
                HashSet::new(),
                HashMap::new(),
                deps_core::PublishTimeDemand::NotRequired,
            ),
        },
        None => (
            HashMap::new(),
            deps_core::SelectionContext::none(),
            Vec::new(),
            HashSet::new(),
            HashMap::new(),
            deps_core::PublishTimeDemand::NotRequired,
        ),
    };

    // Captured before `dep_sources` is moved into the call below: every normalized name a
    // fetch was actually attempted for this round, used by the #550
    // no-comparable-versions merge further down to distinguish "attempted and
    // resolved fine this round" (clear any stale marker) from "not attempted this
    // round" (leave any existing marker untouched) — unlike `fetched_names` in the
    // merge step, this can't be derived from `fetch_result.versions`'s keys, since a
    // no-comparable-versions package is by definition never one of them.
    let attempted_names: Vec<NormalizedName> = dep_sources
        .iter()
        .map(|(key, _)| key.normalized().clone())
        .collect();
    let registry = ecosystem.registry();
    let mut fetch_result = fetch_latest_versions_parallel(
        ecosystem.ecosystem_id(),
        registry,
        dep_sources,
        &in_use,
        progress_sender,
        freshness_settings,
        demand,
        fetch_timeout,
        max_concurrent_fetches,
        &selection_context,
        // See `lifecycle.rs`'s identical call site — deps-lsp's own GOSSIP surfacing (spec
        // 072) does not go through this fetch-level filter.
        None,
    )
    .await;
    if let Some(domain_uri) = crate::lsp_types_interop::from_lsp_uri(uri) {
        forget_local_locked_misses(
            &mut fetch_result,
            &domain_uri,
            &state.lockfile_cache,
            ecosystem,
        )
        .await;
    }

    (
        progress,
        ChangeFetch {
            fetch_result,
            attempted_names,
            collided_names,
            requested,
        },
    )
}

/// Merges a completed registry fetch into the document's cache and outcome maps —
/// newly fetched versions, yanked/fetch-failure markers,
/// collided names recorded as not-attempted, and deprecation / no-comparable-versions
/// bookkeeping — records `requested` as committed in the document's
/// [`RegistryBaseline`](super::diff::RegistryBaseline) (a failure or miss counts, issue #1987),
/// then marks the document loaded or failed depending on `success`. Returns
/// `fetch_result.failure_summary`, the one `FetchResult` field this function does not
/// consume, so the caller can still raise the fetch-failure toast after `fetch_result`
/// itself has been moved in here.
pub(crate) fn merge_registry_fetch_result(
    state: &ServerState,
    uri: &Uri,
    fetched: ChangeFetch,
    success: bool,
) -> Option<FailureSummary> {
    let ChangeFetch {
        fetch_result,
        attempted_names,
        collided_names,
        requested,
    } = fetched;
    if let Some(mut doc) = state.documents.get_mut(uri) {
        doc.signals.registry_baseline.record(requested);
        // Captured before `fetch_result.versions` and `fetch_result.fetch_failed` are consumed
        // below: every attempted name whose fetch actually completed (including `"versions": []`
        // packages, excluding `fetch_failed`), so clean re-fetches clear stale findings while
        // transient failures preserve them (#2324).
        let completed_names: Vec<NormalizedName> = attempted_names
            .iter()
            .filter(|name| !fetch_result.fetch_failed.contains_key(*name))
            .cloned()
            .collect();
        for (name, version) in fetch_result.versions {
            doc.signals.cached_versions.insert(name, version);
        }
        // Issue #660/#661 tier-1 backfill: merge (never replace — see
        // `DocumentState::merge_licenses`'s docs), so this coexists safely with the
        // independent tier-3 background pre-fetch's own write to the same map.
        doc.merge_licenses(fetch_result.licenses);
        apply_fetch_outcomes(
            &mut doc.signals.outcomes,
            fetch_result.yanked_versions,
            fetch_result.fetch_failed,
            collided_names,
        );
        merge_deprecations_after_fetch(
            &mut doc.signals.outcomes,
            &completed_names,
            fetch_result.deprecations,
        );
        merge_quarantines_after_fetch(
            &mut doc.signals.outcomes,
            &completed_names,
            fetch_result.quarantines,
        );
        merge_lookup_misses_after_fetch(
            &mut doc.signals.outcomes,
            &attempted_names,
            fetch_result.lookup_misses,
        );
        if success {
            doc.set_loaded();
        } else {
            doc.set_failed();
        }
    }

    fetch_result.failure_summary
}
#[cfg(test)]
mod tests {
    // Only `pypi_tests`/`pypi_yanked_key_guard_tests` below consume these.
    #[cfg(feature = "pypi")]
    use super::super::state::DocumentState;
    use super::*;
    #[cfg(feature = "pypi")]
    use deps_core::DependencyOutcomes;
    #[cfg(feature = "pypi")]
    use deps_core::EcosystemId;
    #[cfg(feature = "pypi")]
    use deps_core::NormalizeName;
    use deps_core::PackageKey;
    use deps_core::PackageName;
    #[cfg(feature = "pypi")]
    use deps_core::Registry;
    #[cfg(feature = "pypi")]
    use deps_core::RemovalStatus;
    #[cfg(feature = "pypi")]
    use deps_core::VersionReq;
    use deps_core::parser::DependencySource;
    use deps_core::test_util::package_key;
    use std::sync::Arc;

    /// Pairs every name with the plain `Registry` source — the shape every pre-existing
    /// `fetch_latest_versions_parallel` test used before that function became source-aware
    /// (spec FR-001). Production call sites build real `(name, source)` pairs from a
    /// parsed manifest via `dedup_dependencies_by_source` instead.
    fn with_registry_source(keys: Vec<PackageKey>) -> DepSources {
        keys.into_iter()
            .map(|key| (key, DependencySource::Registry))
            .collect()
    }

    /// `Django==4.0` (first) and `django==4.1` share one deduped source keyed by the first
    /// spelling; editing only `django` must still select it.
    #[test]
    fn retain_requested_matches_on_the_normalized_name_not_the_declared_spelling() {
        let formatter = deps_core::test_util::StubFormatter::new().with_lowercase_names();
        let upper = PackageKey::new(&PackageName::new("Django"), &formatter);
        let other = PackageKey::new(&PackageName::new("flask"), &formatter);
        let mut sources = with_registry_source(vec![upper, other]);

        retain_requested(&mut sources, &[NormalizedName::for_test("django")]);

        let kept: Vec<&str> = sources.iter().map(|(k, _)| k.declared().as_str()).collect();
        assert_eq!(kept, ["Django"]);
    }

    /// Issue #483: `fetch_failure_toast` is the pure decision both `handle_document_open`
    /// and `handle_document_change` delegate to, factored out specifically so the
    /// suppress-while-offline policy is unit-testable without an LSP transport to capture
    /// `show_message` calls over.
    mod fetch_failure_toast_tests {
        use super::*;
        use std::num::NonZeroUsize;

        #[test]
        fn test_no_failures_produces_no_toast_regardless_of_offline() {
            assert_eq!(fetch_failure_toast(None, false), None);
            assert_eq!(fetch_failure_toast(None, true), None);
        }

        #[test]
        fn test_offline_suppresses_toast_even_with_failures() {
            let summary = FailureSummary::new(
                NonZeroUsize::new(3).unwrap(),
                "offline: request to https://x was blocked".to_string(),
            );
            assert_eq!(
                fetch_failure_toast(Some(&summary), true),
                None,
                "every fetch fails by design while offline; toasting would make it unusable"
            );
        }

        #[test]
        fn test_online_failure_with_first_error_uses_it_verbatim() {
            let summary = FailureSummary::new(
                NonZeroUsize::new(1).unwrap(),
                "HTTP 503 for https://example.com".to_string(),
            );
            assert_eq!(
                fetch_failure_toast(Some(&summary), false),
                Some(
                    "deps-lsp: 1 package(s) could not be resolved: HTTP 503 for https://example.com"
                        .to_string()
                )
            );
        }
    }
    /// #490: this is the real-world shape of the toast-overcount bug — a mixed batch of
    /// one not-found package and one genuinely-failed package leaves `failed_count` (2)
    /// exceeding `fetch_failed.len()` (1), since the not-found package never gets a
    /// "Registry lookup failed" diagnostic. The toast must still report the full count
    /// without wording itself as if both packages failed a fetch. Uses the same fixture
    /// shape as `test_fetch_fallback_error_recorded_as_fetch_failed_unless_not_found`
    /// (kept separate, and that test kept byte-identical, so the #276 S2 contract stays
    /// pinned independently of this wording assertion).
    #[tokio::test]
    async fn test_fetch_failure_toast_wording_for_mixed_not_found_and_genuine_failure_batch() {
        use deps_core::{Metadata, Registry, Version};

        struct FallbackErrorRegistry;

        impl Registry for FallbackErrorRegistry {
            fn get_versions<'a>(
                &'a self,
                _name: &'a deps_core::PackageName,
            ) -> deps_core::ecosystem::BoxFuture<'a, deps_core::Result<Vec<Box<dyn Version>>>>
            {
                Box::pin(async move { Ok(vec![]) })
            }

            fn get_latest_matching<'a>(
                &'a self,
                name: &'a deps_core::PackageName,
                _req: &'a deps_core::VersionReq,
                _selection_context: &'a deps_core::SelectionContext,
            ) -> deps_core::ecosystem::BoxFuture<'a, deps_core::Result<Option<Box<dyn Version>>>>
            {
                let name = name.clone();
                Box::pin(async move {
                    if name.as_str() == "not-found" {
                        Err(deps_core::error::DepsError::not_found_locally(
                            name.as_str(),
                            "mock",
                        ))
                    } else {
                        Err(deps_core::error::DepsError::Io(std::io::Error::other(
                            "mock fallback failure",
                        )))
                    }
                })
            }

            fn search_raw<'a>(
                &'a self,
                _query: &'a str,
                _limit: usize,
            ) -> deps_core::ecosystem::BoxFuture<'a, deps_core::Result<Vec<Box<dyn Metadata>>>>
            {
                Box::pin(async move { Ok(vec![]) })
            }
        }

        let registry: Arc<dyn Registry> = Arc::new(FallbackErrorRegistry);
        let packages = vec![package_key("flaky"), package_key("not-found")];

        let result = fetch_latest_versions_parallel(
            deps_core::EcosystemId::Cargo,
            registry,
            with_registry_source(packages),
            &HashMap::new(),
            None,
            deps_core::freshness::FreshnessSettings::default(),
            deps_core::PublishTimeDemand::NotRequired,
            FetchTimeout::constant::<5>(),
            FetchConcurrency::constant::<10>(),
            &deps_core::SelectionContext::none(),
            None,
        )
        .await;

        assert_eq!(result.failed_count(), 2);
        assert_eq!(
            result.fetch_failed.len(),
            1,
            "not-found must not be in fetch_failed"
        );

        let toast = fetch_failure_toast(result.failure_summary.as_ref(), false)
            .expect("failed_count > 0 and not offline, so a toast must be produced");
        assert!(
            toast.starts_with("deps-lsp: 2 package(s) could not be resolved:"),
            "got: {toast}"
        );
        assert!(
            !toast.contains("lookup failed"),
            "must not reuse the 'Registry lookup failed' diagnostic wording, which \
             excludes not-found and would misrepresent this mixed batch: {toast}"
        );
    }

    #[cfg(feature = "pypi")]
    mod pypi_tests {
        use super::*;

        #[test]
        fn test_ecosystem_registry_lookup() {
            let state = ServerState::new();
            let pypi_uri = deps_core::test_util::test_uri("/test/pyproject.toml");
            assert!(state.ecosystem_registry.for_uri(&pypi_uri).is_some());
        }

        #[test]
        fn test_document_parsing() {
            deps_core::test_util::block_on_guarded(async {
                let state = Arc::new(ServerState::new());
                let url = deps_core::test_util::test_uri("/test/pyproject.toml");
                let uri = crate::lsp_types_interop::to_lsp_uri(&url);
                let content = r#"[project]
dependencies = ["requests>=2.0.0"]
"#;

                let ecosystem = state
                    .ecosystem_registry
                    .for_uri(&url)
                    .expect("pypi ecosystem not found");

                let parse_result = Arc::clone(&ecosystem).parse_manifest(content, &url).await;
                assert!(parse_result.is_ok());

                let doc_state = DocumentState::new_from_parse_result(
                    EcosystemId::Pypi,
                    content.to_string(),
                    parse_result.unwrap(),
                );
                state.update_document(uri.clone(), doc_state);

                let doc = state.get_document(&uri).unwrap();
                assert_eq!(doc.ecosystem, EcosystemId::Pypi);
            });
        }
    }

    /// End-to-end PyPI key guard (critic S4): drives the *real* pypi parser
    /// and formatter (not a hand-rolled mock) through the full
    /// fetch -> store -> diagnostic pipeline for an `==`-pinned
    /// dependency with no lock file, declared as a Poetry
    /// `[tool.poetry.dependencies]` table key. Poetry's table-key path keeps
    /// `Dependency::name()` exactly as written in the manifest (unlike a PEP
    /// 508 requirement *string* — `pyproject.toml`'s PEP 621 array or
    /// `requirements.txt` — where `pep508_rs::PackageName` already
    /// PEP 503-normalizes at construction, so declared and normalized already
    /// coincide there and could not exercise this guard); the Poetry path is
    /// therefore the one place a manifest-declared underscore/dotted name
    /// differs from the key `FetchResult::yanked_versions` is stored under.
    /// Asserts BOTH that `DocumentState::yanked_versions` ends up keyed by
    /// the *normalized* name and that the diagnostic actually reaches
    /// `generate_diagnostics_from_cache`'s output — either alone would miss
    /// a regression the other half could hide (a normalized key with a
    /// diagnostic-generation bug that never reads it, or a working
    /// diagnostic built by accident on a raw key that happens to already be
    /// normalized).
    #[cfg(feature = "pypi")]
    mod pypi_yanked_key_guard_tests {
        use super::*;
        use deps_core::{DiagnosticSeverities, Metadata, Version, VersionData};
        use deps_engine::classify::resolved::collect_in_use_versions;

        #[derive(Debug, Clone)]
        struct MockYankVersion {
            version: ConcreteVersion,
            yanked: bool,
        }

        impl Version for MockYankVersion {
            fn version_string(&self) -> &ConcreteVersion {
                &self.version
            }
            fn removal_status(&self) -> deps_core::RemovalStatus {
                deps_core::RemovalStatus::from_yanked(self.yanked)
            }
        }

        /// Reports `pinned_version` as yanked and a different, non-yanked
        /// `"9.9.9"` as latest, for every package name it's asked about —
        /// good enough for a single-dependency guard case.
        struct MockYankedRegistry {
            pinned_version: &'static str,
        }

        impl Registry for MockYankedRegistry {
            fn get_versions<'a>(
                &'a self,
                _name: &'a PackageName,
            ) -> deps_core::ecosystem::BoxFuture<'a, deps_core::Result<Vec<Box<dyn Version>>>>
            {
                let versions = vec![
                    Box::new(MockYankVersion {
                        version: "9.9.9".into(),
                        yanked: false,
                    }) as Box<dyn Version>,
                    Box::new(MockYankVersion {
                        version: self.pinned_version.into(),
                        yanked: true,
                    }) as Box<dyn Version>,
                ];
                Box::pin(async move { Ok(versions) })
            }

            fn get_latest_matching<'a>(
                &'a self,
                _name: &'a PackageName,
                _req: &'a VersionReq,
                _selection_context: &'a deps_core::SelectionContext,
            ) -> deps_core::ecosystem::BoxFuture<'a, deps_core::Result<Option<Box<dyn Version>>>>
            {
                let latest = Box::new(MockYankVersion {
                    version: "9.9.9".into(),
                    yanked: false,
                }) as Box<dyn Version>;
                Box::pin(async move { Ok(Some(latest)) })
            }

            fn search_raw<'a>(
                &'a self,
                _query: &'a str,
                _limit: usize,
            ) -> deps_core::ecosystem::BoxFuture<'a, deps_core::Result<Vec<Box<dyn Metadata>>>>
            {
                Box::pin(async move { Ok(vec![]) })
            }
        }

        /// Runs the full pipeline for one Poetry `[tool.poetry.dependencies]`
        /// table-key dependency, declared with an `==pinned_version` pin and
        /// no lock file, and returns the generated diagnostics plus the
        /// stored (normalized-keyed) yanked map.
        async fn run_pipeline(
            raw_name: &str,
            pinned_version: &'static str,
        ) -> (
            Vec<deps_core::diagnostic::Diagnostic>,
            HashMap<deps_core::NormalizedName, (ConcreteVersion, RemovalStatus)>,
        ) {
            let state = Arc::new(ServerState::new());
            let url = deps_core::test_util::test_uri("/test/pyproject.toml");
            let uri = crate::lsp_types_interop::to_lsp_uri(&url);
            // The TOML key is quoted so a dotted name (e.g. `zope.interface`)
            // is a literal key rather than TOML's dotted-key table-nesting
            // syntax.
            let content =
                format!("[tool.poetry.dependencies]\n\"{raw_name}\" = \"=={pinned_version}\"\n");

            let ecosystem = state
                .ecosystem_registry
                .for_uri(&url)
                .expect("pypi ecosystem not found");
            let formatter = ecosystem.formatter();

            let parse_result = Arc::clone(&ecosystem)
                .parse_manifest(&content, &url)
                .await
                .expect("a single Poetry table-key dependency must parse");
            assert_eq!(
                parse_result
                    .dependencies()
                    .iter()
                    .map(|d| d.name().as_str().to_string())
                    .collect::<Vec<_>>(),
                vec![raw_name.to_string()],
                "Poetry table-key parsing must keep the manifest-declared name as-is"
            );

            let resolved_versions = HashMap::new();
            let dep_keys: Vec<PackageKey> = parse_result
                .dependencies()
                .into_iter()
                .map(|d| PackageKey::new(d.name(), formatter))
                .collect();
            let in_use =
                collect_in_use_versions(parse_result.as_ref(), &resolved_versions, &HashMap::new());
            // Sanity check on the fix this guard exists for: the pep440
            // `==` comparator must already be stripped here.
            assert_eq!(
                in_use.get(&formatter.normalize_package_name(&PackageName::new(raw_name))),
                Some(&vec![ConcreteVersion::from(pinned_version)])
            );

            let registry: Arc<dyn Registry> = Arc::new(MockYankedRegistry { pinned_version });
            let fetch_result = fetch_latest_versions_parallel(
                deps_core::EcosystemId::Cargo,
                registry,
                with_registry_source(dep_keys),
                &in_use,
                None,
                deps_core::freshness::FreshnessSettings::default(),
                deps_core::PublishTimeDemand::NotRequired,
                FetchTimeout::constant::<5>(),
                FetchConcurrency::constant::<10>(),
                &deps_core::SelectionContext::none(),
                None,
            )
            .await;

            let yanked_versions: HashMap<
                deps_core::NormalizedName,
                (ConcreteVersion, RemovalStatus),
            > = fetch_result.yanked_versions.into_iter().collect();

            let mut doc_state = DocumentState::new_from_parse_result(
                EcosystemId::Pypi,
                content.clone(),
                parse_result,
            );
            doc_state.update_cached_versions(fetch_result.versions);
            let mut outcomes = DependencyOutcomes::new();
            for (name, v) in yanked_versions.clone() {
                outcomes.set_yanked(name, v);
            }
            doc_state.replace_outcomes(outcomes);
            state.update_document(uri.clone(), doc_state);

            let (manifest, cached_versions, resolved_versions, outcomes) = {
                let doc = state.get_document(&uri).unwrap();
                (
                    doc.manifest_arc().unwrap(),
                    doc.signals.cached_versions.clone(),
                    doc.signals.resolved_versions.clone(),
                    doc.signals.outcomes.clone(),
                )
            };
            let diagnostics = manifest
                .generate_diagnostics(
                    VersionData::new(&cached_versions, &resolved_versions).with_outcomes(&outcomes),
                    &url,
                    deps_core::freshness::FreshnessSettings::default(),
                    DiagnosticSeverities::default(),
                )
                .await;

            (diagnostics, yanked_versions)
        }

        #[test]
        fn typing_extensions_underscore_name_resolves_via_normalized_key() {
            deps_core::test_util::block_on_guarded(async {
                let (diagnostics, yanked_versions) =
                    run_pipeline("typing_extensions", "4.9.0").await;

                assert_eq!(
                    yanked_versions.get(&deps_core::NormalizedName::for_test("typing-extensions")),
                    Some(&(ConcreteVersion::new("4.9.0"), RemovalStatus::Yanked)),
                    "must be keyed by the normalized (dash) name, not the raw manifest name"
                );
                assert!(
                    diagnostics.iter().any(|d| d.message().contains("4.9.0")),
                    "yanked diagnostic must reach the generated output: {diagnostics:?}"
                );
            });
        }

        #[test]
        fn zope_interface_dotted_name_resolves_via_normalized_key() {
            deps_core::test_util::block_on_guarded(async {
                let (diagnostics, yanked_versions) = run_pipeline("zope.interface", "5.0.0").await;

                assert_eq!(
                    yanked_versions.get(&deps_core::NormalizedName::for_test("zope-interface")),
                    Some(&(ConcreteVersion::new("5.0.0"), RemovalStatus::Yanked)),
                    "must be keyed by the normalized (dotted -> dash) name"
                );
                assert!(
                    diagnostics.iter().any(|d| d.message().contains("5.0.0")),
                    "yanked diagnostic must reach the generated output: {diagnostics:?}"
                );
            });
        }
    }
}
