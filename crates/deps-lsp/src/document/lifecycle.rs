//! New simplified document lifecycle using ecosystem registry.
//!
//! This module provides unified open/change/close handlers that work with
//! the ecosystem trait architecture, eliminating per-ecosystem duplication.

use super::diff::{DeclaredRequirements, DependencyDiff, preserve_cache, reload_resolved_versions};
use super::fetch::{
    fetch_failure_toast, fetch_registry_versions_for_change, merge_registry_fetch_result,
};
use super::gossip_prefetch::{run_gossip_prefetch, spawn_gossip_mismatch_refetch_if_needed};
use super::loader::{MAX_FILE_SIZE, load_document_from_disk};
use super::osv_scan::{
    OsvScanResult, osv_scan_plan_is_stale, rescan_osv_if_tag_index_now_warm, run_license_prefetch,
    run_osv_phase_b_and_commit, run_osv_scan_phase_a,
};
use super::probes::spawn_background_probes;
use super::resolved::RefetchPolicy;
use super::state::{
    CommitStamp, DocumentState, LicenseRefresh, OpenEpoch, OpenReservation, ParseFailure,
    RefetchEscalation, ServerState, spawn_supervised,
};
use super::typosquat::{current_declared_names, run_typosquat_prefetch};
use crate::config::DepsConfig;
use crate::handlers::diagnostics;
use crate::progress::{RegistryProgress, start_registry_progress};
use deps_core::DependencyOutcomes;
use deps_core::Ecosystem;
use deps_core::FetchFailure;
use deps_core::NormalizeName;
use deps_core::NormalizedName;
use deps_core::ResolvedCandidatesMap;
use deps_core::ResolvedVersionsMap;
use deps_core::Result;
use deps_core::VersionReq;
use deps_core::ecosystem::declares_checked_version;
use deps_core::policy_config::{FetchTimeout, OsvChecks};
use deps_engine::classify::fetch::{
    FailureSummary, FetchPreparation, FetchResult, fetch_latest_versions_parallel, prepare_fetch,
};
use deps_engine::classify::resolved::{
    cached_versions_from_lockfile, dependency_version_map, forget_local_locked_misses,
    load_resolved_versions,
};
use deps_engine::probe::{PreFetchDecision, pre_fetch_decision};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::RwLock;
use tokio::task::JoinHandle;
use tower_lsp_server::Client;
use tower_lsp_server::ls_types::{MessageType, Uri};
use tracing::Instrument;

/// Rejects document content larger than [`MAX_FILE_SIZE`].
///
/// Content from `textDocument/didOpen`/`didChange` reaches this crate directly
/// over the LSP protocol, with no filesystem `metadata()` size check to gate on
/// beforehand (unlike [`load_document_from_disk`], which checks before reading).
/// This applies the same bound so an oversized payload is rejected before it
/// ever reaches `ecosystem.parse_manifest`.
///
/// # Errors
///
/// Returns `Err(DepsError::Io)` of kind [`std::io::ErrorKind::FileTooLarge`] if `content`
/// exceeds `MAX_FILE_SIZE`.
fn check_content_size(content: &str, uri: &Uri) -> Result<()> {
    let size = content.len() as u64;
    if size > MAX_FILE_SIZE {
        tracing::error!(
            "Document content exceeds maximum size: {} bytes (limit: {} bytes) for {:?}",
            size,
            MAX_FILE_SIZE,
            uri
        );
        return Err(deps_core::error::DepsError::Io(std::io::Error::new(
            std::io::ErrorKind::FileTooLarge,
            format!("document too large: {size} bytes (max: {MAX_FILE_SIZE} bytes)"),
        )));
    }
    Ok(())
}

/// Generic document open handler using ecosystem registry.
///
/// Parses manifest using the ecosystem's parser, creates document state,
/// spawns a background task to fetch version information from the registry, and registers
/// that task for the document.
///
/// Returns `Ok(true)` when the document is tracked and its fetch task registered. Returns
/// `Ok(false)` when a `didClose`, a newer `didOpen` or a newer edit of `uri` won the race
/// against this open (during the parse, or between the insert and the task registration); the
/// document is then left to whichever won, and no task from this open remains.
///
/// # Errors
///
/// Returns an error if no ecosystem handler matches `uri`, or if `content` exceeds
/// the configured maximum manifest size. A manifest-parse failure is not an error
/// here: the document is stored without a parse result instead.
pub async fn handle_document_open(
    uri: Uri,
    content: String,
    version: Option<i32>,
    state: Arc<ServerState>,
    client: Client,
    config: Arc<RwLock<DepsConfig>>,
) -> Result<bool> {
    let Some(change) = open_document(
        uri.clone(),
        content,
        version,
        Arc::clone(&state),
        client,
        config,
    )
    .await?
    else {
        return Ok(false);
    };
    Ok(state
        .register_change_task(uri, change.task, change.stamp)
        .await)
}

/// [`handle_document_open`] without registering the spawned task: returns it with the open it
/// belongs to, or `None` when the open lost the race (nothing was inserted or spawned).
///
/// # Errors
///
/// Same as [`handle_document_open`].
pub(crate) async fn open_document(
    uri: Uri,
    content: String,
    version: Option<i32>,
    state: Arc<ServerState>,
    client: Client,
    config: Arc<RwLock<DepsConfig>>,
) -> Result<Option<CommittedChange>> {
    // Validated before reserving: a rejected open must not replace, then release, the
    // reservation of a valid open of the same URI still in flight.
    if let Err(too_large) = check_content_size(&content, &uri) {
        let routed = crate::lsp_types_interop::from_lsp_uri(&uri)
            .is_some_and(|domain_uri| state.ecosystem_registry.for_uri(&domain_uri).is_some());
        return Err(if routed {
            too_large
        } else {
            unsupported_ecosystem(&uri)
        });
    }
    // Remembered before the first await: a `didClose` racing the claim probe then forgets it,
    // and a `didChange` during the probe updates the remembered text.
    if is_claim_candidate(&state, &uri) {
        state.remember_unrouted_open(&uri, &content, version);
    }
    let resolved = reserve_and_resolve(&state, &uri, None).await?;
    state.forget_unrouted_open(&uri);
    open_with_reservation(
        resolved,
        uri,
        content,
        version,
        Arc::clone(&state),
        client,
        config,
    )
    .await
}

/// The open of a document whose ecosystem [`reserve_and_resolve`] already resolved, so a cold
/// start can resolve before reading the file and a probe runs once per open.
///
/// # Errors
///
/// Same as [`handle_document_open`].
#[tracing::instrument(
    skip_all,
    fields(uri = ?uri, ecosystem = tracing::field::Empty, doc_version = ?version)
)]
async fn open_with_reservation(
    resolved: ResolvedOpen<'_>,
    uri: Uri,
    content: String,
    version: Option<i32>,
    state: Arc<ServerState>,
    client: Client,
    config: Arc<RwLock<DepsConfig>>,
) -> Result<Option<CommittedChange>> {
    let ResolvedOpen {
        reservation,
        ecosystem,
        domain_uri,
    } = resolved;
    tracing::Span::current().record("ecosystem", ecosystem.id());

    check_content_size(&content, &uri)?;

    tracing::info!(
        "Opening {:?} with ecosystem: {}",
        uri,
        ecosystem.display_name()
    );

    let parsed =
        deps_core::ecosystem::parse_manifest_blocking(&ecosystem, &content, &domain_uri).await;

    let mut doc_state = match parsed {
        Ok(pr) => DocumentState::new_from_parse_result(ecosystem.ecosystem_id(), content, pr),
        Err(error) => {
            tracing::debug!(
                %error,
                "Failed to parse manifest, storing document without parse result"
            );
            DocumentState::new_parse_failed(
                ecosystem.ecosystem_id(),
                content,
                ParseFailure::from_error(&error),
            )
        }
    };
    doc_state.set_version(version);

    // An open is a commit of every dependency it holds, so it owes their license fetch too.
    if ecosystem.license_source().requires_dedicated_fetch()
        && !state.license_policy().is_empty()
        && doc_state
            .manifest()
            .is_some_and(|manifest| !manifest.dependencies().is_empty())
    {
        doc_state.set_license_refresh(LicenseRefresh::Pending);
    }

    let epoch = reservation.epoch();
    let stamp = CommitStamp {
        epoch,
        ..doc_state.commit_stamp()
    };
    if !state.insert_opened(reservation, doc_state) {
        tracing::debug!("open of {:?} superseded by a close or a newer open", uri);
        return Ok(None);
    }

    // Read before any OSV request is built, so disabling the feature (or being offline)
    // suppresses the network call itself (FR-011; issue #1517 critique S3 — an explicit
    // offline condition must degrade phase A/B the same way disabling the feature already
    // does, not attempt the network call and fail transiently instead).
    let diagnostics_snapshot =
        diagnostics::DiagnosticsSnapshot::capture(&state, &uri, &config).await;

    // Spawn background task to fetch versions. Captured before `tokio::spawn` so this
    // task's own span (and everything it spawns in turn) nests under whichever request
    // span triggered this open, instead of opening as an unparented root span (#756 S1).
    let span = tracing::Span::current();
    let task = tokio::spawn(
        run_document_open_background_task(
            uri.clone(),
            Arc::clone(&state),
            Arc::clone(&ecosystem),
            client.clone(),
            Arc::clone(&config),
            diagnostics_snapshot,
        )
        .instrument(span),
    );

    Ok(Some(CommittedChange { task, stamp }))
}

/// [`open_document`] for tests that drive the spawned task themselves: the task is returned
/// unregistered, and an open that lost a race fails the test.
#[cfg(test)]
#[allow(dead_code, reason = "used only by feature-gated test modules")]
pub(crate) async fn open_document_task(
    uri: Uri,
    content: String,
    version: Option<i32>,
    state: Arc<ServerState>,
    client: Client,
    config: Arc<RwLock<DepsConfig>>,
) -> Result<JoinHandle<()>> {
    Ok(open_document(uri, content, version, state, client, config)
        .await?
        .expect("open must not lose a race in this test")
        .task)
}

/// The background task [`handle_document_open`] spawns: loads lockfile-resolved
/// versions instantly (no network), seeds them as cached versions, kicks off the OSV
/// Phase A scan concurrently with the registry fetch, runs the registry fetch,
/// commits its results (cached versions, outcomes, loading state), then refreshes
/// inlay hints, joins OSV Phase B, and publishes diagnostics.
#[allow(
    clippy::too_many_arguments,
    reason = "mirrors the async move closure this was extracted from — every parameter \
              is config already read (and thus fixed) before the task was spawned in \
              handle_document_open, so a config struct here would only relocate, not \
              reduce, the parameter list"
)]
#[expect(
    clippy::too_many_lines,
    reason = "one linear open sequence (probe, load locks, fetch, commit, publish); the \
              demand argument added two lines to the single fetch call"
)]
#[tracing::instrument(skip_all, fields(uri = ?uri, ecosystem = ecosystem.id()))]
async fn run_document_open_background_task(
    uri: Uri,
    state: Arc<ServerState>,
    ecosystem: Arc<dyn Ecosystem>,
    client: Client,
    config: Arc<RwLock<DepsConfig>>,
    diagnostics_snapshot: diagnostics::DiagnosticsSnapshot,
) {
    tracing::debug!("background task started");

    // Pre-fetch probes run first; a re-parse they ask for is committed in place.
    apply_pre_fetch_reparse(&uri, &state, &ecosystem).await;

    // `handle_document_open` already validated this exact `uri` converts successfully
    // before spawning this task, so `None` here is unreachable in practice — handled
    // defensively rather than unwrapped.
    let Some(domain_uri) = crate::lsp_types_interop::from_lsp_uri(&uri) else {
        tracing::warn!(
            "URI is not representable as a url::Url, aborting fetch: {:?}",
            uri
        );
        return;
    };

    // Lock file read is instant and network-free, so it runs before the registry fetch below.
    // The reload-ok signal (issue #1407) isn't needed on this cold-open path: there is no
    // prior in-memory `resolved_versions` yet for a transient parse failure to clobber.
    let (resolved_versions, resolved_version_candidates) =
        load_resolved_versions(&domain_uri, &state.lockfile_cache, ecosystem.as_ref())
            .await
            .into_maps();

    seed_cached_versions_from_lockfile(
        &uri,
        &state,
        ecosystem.as_ref(),
        &resolved_versions,
        &resolved_version_candidates,
    );

    // Phase A OSV scan and tier-3 license pre-fetch (issue #660), both spawned so they run
    // concurrently with the registry fetch below rather than gating the inlay-hint refresh
    // that must happen immediately after (critique S2). The license pre-fetch is joined
    // (round 3 finding #3) just before this function's diagnostics publish so a tier-3
    // license-policy violation can appear in the *first* publish after this open, not only
    // whenever some later, unrelated event happens to regenerate diagnostics; a no-op for
    // every ecosystem but Dart/Swift/Gradle/Deno. The open path always runs both (no prior
    // state to gate against) — see `spawn_osv_and_license_prefetch`'s own doc for the
    // change-task counterpart, which gates each independently.
    let (osv_task, license_task) = spawn_osv_and_license_prefetch(
        &uri,
        &state,
        &ecosystem,
        diagnostics_snapshot.fetch_timeout,
        PrefetchGates {
            run_osv: diagnostics_snapshot.osv_checks().is_active(),
            run_license: true,
        },
    );

    // Typosquat pre-fetch (issue #1437) — unlike `license_task` above, deliberately *not*
    // joined before this function's diagnostics publish (impl-critic N2). See
    // `spawn_typosquat_prefetch_and_republish`'s own doc for why. Forced (the open path has
    // no previous state to gate against), but still seeds
    // `PackageSignals::typosquat_checked_names` from the just-opened content (issue #1455
    // critic S1) so the *first* debounced edit afterward compares against a real baseline
    // instead of an empty one, which would otherwise make that first edit's gate fire even
    // for a version-only change.
    refresh_and_maybe_spawn_typosquat(
        &uri,
        &state,
        &client,
        &ecosystem,
        &config,
        diagnostics_snapshot.fetch_timeout,
        true,
    )
    .await;

    // GOSSIP pre-fetch (issue #1456, spec 072) — same detached, self-guarded shape as the
    // typosquat pre-fetch above, including task tracking (finding #4).
    spawn_and_track_gossip(
        &uri,
        &state,
        &client,
        &ecosystem,
        &config,
        diagnostics_snapshot.fetch_timeout,
    )
    .await;

    if let Some(failure) = state
        .with_document(&uri, |doc| doc.parse_failure().cloned())
        .flatten()
    {
        tracing::warn!(
            kind = ?failure.kind,
            "manifest rejected by its parser, aborting fetch"
        );
        tracing::debug!(reason = %failure.message, "manifest parse failure reason");
        diagnostics::publish_document_diagnostics(&state, &client, &uri, &config, 0).await;
        return;
    }

    // Collect dependency names+sources, the in-use-version map (§4.6), and the manifest's own
    // `SelectionContext` (#1433) in one pass while holding the reference (can't hold across
    // await). Deduped by name (critique M3): a duplicated name shares one registry fetch
    // across all its occurrences — the result is name-keyed anyway (`FetchResult::versions`),
    // so fetching it more than once would only issue wasted extra registry calls and inflate
    // `RegistryProgress`'s total. A non-resolvable source is dropped entirely, and two
    // occurrences of the same name resolving to *different* sources are dropped and recorded
    // as collided instead (spec FR-011) — see `prepare_fetch`/`dedup_dependencies_by_source`.
    let Some((
        FetchPreparation {
            dep_sources,
            in_use,
            selection_context,
            collided_names,
            demand,
            ..
        },
        declared,
    )) = prepare_open_fetch(
        &uri,
        &state,
        ecosystem.as_ref(),
        &resolved_versions,
        &resolved_version_candidates,
    )
    else {
        return;
    };

    let dep_count = dep_sources.len();
    tracing::debug!(count = dep_count, "starting registry fetch");

    // Bounds total outbound fetch concurrency across every open/changed document
    // server-wide (issue #592 critic S2/M1). Acquired *before* `set_loading()`/
    // `RegistryProgress::start` below, not just around the fetch: acquiring only around
    // the fetch would set every queued document to `Loading` (and open a progress bar for
    // each) up front during a cold-start burst, before any permit arrives — reproducing
    // the same diagnostic-suppression shape this cap exists to bound, plus N stuck
    // progress notifications. `P` is deliberately independent of
    // `cache.max_concurrent_fetches` (that bounds dependencies within one document's
    // fetch; this bounds documents fetching at once).
    // `state.fetch_permits` is never `.close()`d anywhere in deps-lsp, so `acquire()`
    // cannot return `Closed`.
    #[expect(
        clippy::expect_used,
        reason = "`fetch_permits` is never closed, so `acquire` cannot fail"
    )]
    let fetch_permit = state
        .fetch_permits
        .acquire()
        .await
        .expect("fetch_permits semaphore is never closed");

    if let Some(mut doc) = state.documents.get_mut(&uri) {
        doc.set_loading();
    }

    let (progress, progress_sender) =
        start_registry_progress(&state, &client, &uri, dep_sources.len()).await;

    tracing::debug!("progress started, fetching versions");

    let registry = ecosystem.registry();
    let mut fetch_result = fetch_latest_versions_parallel(
        ecosystem.ecosystem_id(),
        registry,
        dep_sources,
        &in_use,
        progress_sender,
        diagnostics_snapshot.freshness,
        demand,
        diagnostics_snapshot.fetch_timeout,
        diagnostics_snapshot.max_concurrent_fetches,
        &selection_context,
        // deps-lsp surfaces GOSSIP via its own prefetch (spec 072), not this filter (spec 074).
        None,
    )
    .await;
    drop(fetch_permit);
    forget_local_locked_misses(
        &mut fetch_result,
        &domain_uri,
        &state.lockfile_cache,
        ecosystem.as_ref(),
    )
    .await;

    let success = !fetch_result.versions.is_empty();
    tracing::debug!(
        fetched = fetch_result.versions.len(),
        failed = fetch_result.failed_count(),
        yanked = fetch_result.yanked_versions.len(),
        "registry fetch complete"
    );

    let failure_summary = commit_open_fetch_result(
        &state,
        &uri,
        fetch_result,
        collided_names,
        declared,
        success,
    );

    finish_after_fetch(
        progress,
        success,
        failure_summary.as_ref(),
        FetchTail {
            uri: &uri,
            state: &state,
            client: &client,
            ecosystem: &ecosystem,
            config: &config,
            fetch_timeout: diagnostics_snapshot.fetch_timeout,
            osv_task,
            license_task,
            dep_count,
        },
    )
    .await;
}

/// Seeds the lockfile-resolved versions as the document's resolved and cached versions, so
/// hints render before the registry fetch completes.
fn seed_cached_versions_from_lockfile(
    uri: &Uri,
    state: &ServerState,
    ecosystem: &dyn Ecosystem,
    resolved_versions: &ResolvedVersionsMap,
    resolved_version_candidates: &ResolvedCandidatesMap,
) {
    // Candidates can exist without collapsed entries (a name locked only in a scope-restricted
    // file), and the document still needs them.
    if resolved_versions.is_empty() && resolved_version_candidates.is_empty() {
        return;
    }
    let Some(mut doc) = state.documents.get_mut(uri) else {
        return;
    };
    doc.update_resolved_versions(
        resolved_versions.clone(),
        resolved_version_candidates.clone(),
        state.next_resolved_versions_generation(),
    );

    // Use resolved versions as cached versions for instant display,
    // except for a dependency whose manifest requirement is itself
    // already the resolved version (Go's `require` lines), or not a
    // version in use (an overridden `require`) — for those, go.sum can
    // hold a stale, no-longer-selected version (#235), so seeding it as
    // the "latest" comparison operand would
    // desync hover/inlay-hint status against the go.mod-accurate
    // `resolved` value during the cold-open window before the
    // registry fetch completes (critique S1).
    let formatter = ecosystem.formatter();
    let instant_resolved: ResolvedVersionsMap = match doc.manifest() {
        Some(manifest) => {
            let mut pinned_by_manifest = HashSet::<NormalizedName>::new();
            manifest.for_each_formatted_dependency(&mut |bound| {
                if bound.manifest_requirement_is_resolved_version()
                    || !declares_checked_version(bound.dependency())
                {
                    pinned_by_manifest
                        .insert(formatter.normalize_package_name(bound.dependency().name()));
                }
            });
            resolved_versions
                .iter()
                .filter(|(name, _)| !pinned_by_manifest.contains(*name))
                .map(|(name, version)| (name.clone(), version.clone()))
                .collect()
        }
        None => resolved_versions.clone(),
    };
    doc.update_cached_versions(cached_versions_from_lockfile(&instant_resolved));
}

/// Collects dependency names+sources, the in-use-version map (§4.6), and the manifest's own
/// `SelectionContext` (#1433) in one pass while holding the reference (can't hold across
/// await). Deduped by name (critique M3): a duplicated name shares one registry fetch
/// across all its occurrences — the result is name-keyed anyway (`FetchResult::versions`),
/// so fetching it more than once would only issue wasted extra registry calls and inflate
/// `RegistryProgress`'s total. A non-resolvable source is dropped entirely, and two
/// occurrences of the same name resolving to *different* sources are dropped and recorded
/// as collided instead (spec FR-011) — see `prepare_fetch`/`dedup_dependencies_by_source`.
///
/// Also returns the requirements every package is declared with at this moment, which
/// [`commit_open_fetch_result`] records as the committed baseline (issue #1987).
///
/// `None` when the document or its parse result is gone, which aborts the fetch.
fn prepare_open_fetch(
    uri: &Uri,
    state: &ServerState,
    ecosystem: &dyn Ecosystem,
    resolved_versions: &ResolvedVersionsMap,
    resolved_version_candidates: &ResolvedCandidatesMap,
) -> Option<(FetchPreparation, DeclaredRequirements)> {
    let Some(doc) = state.get_document(uri) else {
        tracing::warn!("document not found, aborting fetch");
        return None;
    };
    let Some(manifest) = doc.manifest() else {
        tracing::warn!("no parse result, aborting fetch");
        return None;
    };
    Some((
        prepare_fetch(manifest, resolved_versions, resolved_version_candidates),
        dependency_version_map(manifest, ecosystem.formatter()),
    ))
}

/// Commits a completed open-path registry fetch into the document (cached versions, outcomes,
/// loading state), then returns `fetch_result.failure_summary`, the one field it does not
/// consume, so the caller can still raise the fetch-failure toast.
///
/// `declared` replaces the document's registry baseline: it is what this fetch was prepared
/// from, so a failure or miss counts as committed too (issue #1987).
fn commit_open_fetch_result(
    state: &ServerState,
    uri: &Uri,
    fetch_result: FetchResult,
    collided_names: HashSet<NormalizedName>,
    declared: DeclaredRequirements,
    success: bool,
) -> Option<FailureSummary> {
    if let Some(mut doc) = state.documents.get_mut(uri) {
        doc.signals.registry_baseline.replace(declared);
        doc.update_cached_versions(fetch_result.versions);
        let mut outcomes = DependencyOutcomes::new();
        for (name, d) in fetch_result.deprecations {
            outcomes.set_deprecation(name, d);
        }
        for (name, q) in fetch_result.quarantines {
            outcomes.set_quarantine(name, q);
        }
        for (name, v) in fetch_result.yanked_versions {
            outcomes.set_yanked(name, v);
        }
        for (name, failure) in fetch_result.fetch_failed {
            outcomes.set_fetch_failure(name, failure);
        }
        for (name, miss) in fetch_result.lookup_misses {
            outcomes.set_lookup_miss(name, miss);
        }
        // `collided_names` (spec FR-011) are merged in alongside genuine fetch
        // failures so `generate_diagnostics_from_cache` reports "lookup could not
        // be determined" rather than a false "Unknown package" for a name that
        // was deliberately never queried, not one that doesn't exist. Genuine
        // failures are inserted first and `collided_names` uses
        // `set_fetch_failure_if_absent` so a collided name that normalizes to the
        // same key as a genuine `Actionable`/`Transient` failure never clobbers it
        // (impl-critic M2).
        for name in collided_names {
            outcomes.set_fetch_failure_if_absent(name, FetchFailure::NotAttempted);
        }
        doc.replace_outcomes(outcomes);
        if success {
            doc.set_loaded();
        } else {
            doc.set_failed();
        }
    }
    fetch_result.failure_summary
}

/// What the tail shared by the open and change tasks needs once the registry data is committed.
struct FetchTail<'a> {
    uri: &'a Uri,
    state: &'a Arc<ServerState>,
    client: &'a Client,
    ecosystem: &'a Arc<dyn Ecosystem>,
    config: &'a Arc<RwLock<DepsConfig>>,
    fetch_timeout: FetchTimeout,
    osv_task: Option<JoinHandle<Option<OsvScanResult>>>,
    license_task: Option<JoinHandle<()>>,
    dep_count: usize,
}

/// The tail of a task whose registry fetch just committed: refreshes the GOSSIP mismatch
/// check, closes the progress report, toasts failures, then runs
/// [`publish_after_prefetches`].
async fn finish_after_fetch(
    progress: Option<RegistryProgress>,
    success: bool,
    failure_summary: Option<&FailureSummary>,
    tail: FetchTail<'_>,
) {
    // Issue #1456, spec 072 FR-011/M21b: detect a GOSSIP version-equality mismatch now that
    // `cached_versions` reflects this registry fetch's fresh latest — after any `get_mut`
    // guard on the document has been dropped, since this call takes its own
    // `with_document`/`get_mut` guards on potentially the same and other documents. `config`
    // is the live config handle, so the eventual republish re-reads current settings.
    spawn_gossip_mismatch_refetch_if_needed(
        tail.uri,
        tail.state,
        tail.client,
        tail.ecosystem,
        tail.config,
    );

    if let Some(progress) = progress {
        progress.end(success).await;
    }

    // Notify user about failed packages — suppressed when offline, see
    // `fetch_failure_toast`'s docs. `failure_summary` is a single typed value (issue #1470),
    // so there's no longer a separate count/message pair that can drift out of sync (#480,
    // #490).
    match fetch_failure_toast(failure_summary, tail.state.cache.is_offline()) {
        Some(message) => {
            tail.client
                .show_message(MessageType::WARNING, message)
                .await;
        }
        None => {
            if let Some(summary) = failure_summary {
                tracing::debug!(
                    failed_count = summary.count(),
                    "suppressing fetch-failure toast: offline"
                );
            }
        }
    }

    publish_after_prefetches(tail).await;
}

/// Refreshes hints, joins the OSV and license pre-fetches, and publishes diagnostics.
async fn publish_after_prefetches(tail: FetchTail<'_>) {
    let FetchTail {
        uri,
        state,
        client,
        ecosystem,
        config,
        fetch_timeout,
        osv_task,
        license_task,
        dep_count,
    } = tail;

    // Kick off inlay hint / code lens refresh as soon as loading completes, so
    // clients see updated hints as early as possible — typically before
    // diagnostics, which may take longer due to additional network calls, though
    // that ordering is scheduler-dependent, not guaranteed, since the requests
    // are detached (issue #493: nothing downstream depends on their result, and a
    // client that never declared refresh support, or stops replying, must not
    // hang this task's critical path — including the OSV commit and diagnostics
    // publish below — forever).
    state.spawn_refresh_requests(client);

    // Join phase A (already running concurrently since it was spawned earlier) and, only now
    // that `cached_versions` holds the registry's actual latest (not the lockfile-seeded
    // placeholder — critique S1), run phase B and commit before generating diagnostics.
    await_and_commit_osv_phase_b(
        osv_task,
        uri,
        state,
        client,
        ecosystem.as_ref(),
        fetch_timeout,
    )
    .await;

    // #1556 critic S2: phase A ran concurrently with (not after) any registry fetch, so a
    // GitHub Actions/GitLab CI `TagIndex`-dependent resolution can have missed that fetch's own
    // tags — re-check now that they're warm. No-op unless this ecosystem opts in and phase A
    // actually left something unresolved.
    rescan_osv_if_tag_index_now_warm(uri, state, client, ecosystem, fetch_timeout).await;

    // Join the tier-3 license pre-fetch too (round 3 finding #3), for the same reason:
    // its commit must land before this publish, not after. The typosquat pre-fetch is
    // deliberately *not* joined here (impl-critic N2) — it republishes on its own once it
    // resolves.
    await_license_prefetch(license_task).await;

    // Publish diagnostics (may be slower, runs after hints are already visible)
    diagnostics::publish_document_diagnostics(state, client, uri, config, dep_count).await;

    // Any fetch that ran populated the tag index the probes need.
    spawn_background_probes(state, uri);
}

/// What caused a parse, which decides whether the pre-fetch probes run before it is committed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ParseTrigger {
    /// The document's own content changed: pre-fetch probes run and may ask for one re-parse
    /// (spec 088 FR-017).
    Content,
    /// A config or watched-file change re-parses unchanged content: the pre-fetch probes run
    /// too, because the change may be what makes them applicable (Swift's SCM-to-registry
    /// setting going from `Disabled` to `Replace` finds a cold memo). Still one re-parse at
    /// most, and that re-parse runs no probe, so this cannot loop.
    Config,
    /// An announcement that a probe input changed ([`deps_core::RefreshEvent::ReparseOpenDocuments`])
    /// re-parses unchanged content: no probe runs, since the probe is what announced it.
    Memo,
}

impl ParseTrigger {
    /// Whether the pre-fetch probes may run for a parse caused by this trigger.
    const fn runs_pre_fetch_probes(self) -> bool {
        match self {
            Self::Content | Self::Config => true,
            Self::Memo => false,
        }
    }
}

/// Runs the pre-fetch probes of `uri`'s ecosystem and, when one asks for it, re-parses and
/// commits the document once (spec 088 FR-017).
///
/// Returns whether an OSV rescan is due after that re-parse; the caller fetches what the
/// re-parse introduced through the registry baseline. `None` when nothing
/// changed, the document moved on, or the network is off. A re-parse runs no probe, so this
/// cannot loop.
async fn apply_pre_fetch_reparse(
    uri: &Uri,
    state: &ServerState,
    ecosystem: &Arc<dyn Ecosystem>,
) -> Option<PreFetchReparse> {
    let (parsed, version, epoch) = state
        .get_document(uri)
        .and_then(|doc| Some((doc.manifest_arc()?, doc.version, doc.open_epoch())))?;
    let decision = pre_fetch_decision(parsed.as_ref(), state.network_mode()).await;
    let report = match decision {
        PreFetchDecision::Skipped => return None,
        PreFetchDecision::Keep(report) | PreFetchDecision::Reparse(report) => report,
    };
    tracing::debug!(
        issued = report.issued,
        skipped_over_budget = report.skipped_over_budget,
        inconclusive = report.inconclusive,
        incomplete_identity_lookups = report.incomplete_identity_lookups,
        effect = ?report.effect,
        "pre-fetch probes finished"
    );
    // Taken once the probe has decided: every input announced before now is reflected in what
    // this document parses to from here on, so the re-parse listener need not redo it. Not
    // taken when skipped: nothing was probed, so an offline run must not look like one.
    state.pre_fetch_stamps.insert(uri.clone(), Instant::now());
    if matches!(decision, PreFetchDecision::Keep(_)) {
        return None;
    }
    let content = state.get_document(uri)?.content.clone();
    let (reparsed, _) = parse_manifest_for_change(uri, &content, state, ecosystem).await;
    // The re-parse belongs to the commit whose task runs it, so it keeps that commit's position.
    let report = commit_parsed_document(
        uri,
        ecosystem.as_ref(),
        content,
        reparsed,
        version,
        state,
        CommitOptions {
            guard: CommitGuard::SameOpenAndVersion { epoch, version },
            position: CommitPosition::Keep,
        },
    )
    .ok()?;
    Some(PreFetchReparse {
        needs_osv_rescan: report.diff.needs_osv_rescan(),
    })
}

/// What a pre-fetch re-parse introduced, see [`apply_pre_fetch_reparse`]. The names it makes
/// pending need no field: they are read from the document's registry baseline.
struct PreFetchReparse {
    needs_osv_rescan: bool,
}

/// Parses the freshly-edited manifest content and reports whether its
/// [`deps_core::SelectionContext`] (e.g. Composer's `minimum-stability`, #1433) differs from the
/// document's previously stored parse result.
///
/// The commit computes the dependency diff itself (#2183); the context change is reported here
/// because it must be recorded as a sticky full refetch even when the commit is later refused.
/// The diff alone cannot see it: editing only `minimum-stability` changes neither the dependency
/// name set nor any single requirement, so every "latest" pick could change under an empty diff.
async fn parse_manifest_for_change(
    uri: &Uri,
    content: &str,
    state: &ServerState,
    ecosystem: &Arc<dyn Ecosystem>,
) -> (ParseOutcome, bool) {
    let old_selection_context = state.get_document(uri).and_then(|doc| {
        doc.parse_result()
            .map(deps_core::ParseResult::selection_context)
    });

    // Try to parse manifest (may fail for incomplete syntax, or for a URI shape
    // `url::Url` rejects — both are treated the same as "no parse result").
    let parse_result: ParseOutcome = match crate::lsp_types_interop::from_lsp_uri(uri) {
        Some(domain_uri) => {
            deps_core::ecosystem::parse_manifest_blocking(ecosystem, content, &domain_uri)
                .await
                .map_err(|error| {
                    tracing::debug!(
                        %error,
                        "Failed to parse manifest, storing document without parse result"
                    );
                    ParseFailure::from_error(&error)
                })
        }
        None => {
            tracing::debug!("URI is not representable as a url::Url: {:?}", uri);
            Err(ParseFailure {
                kind: deps_core::ParseFailureKind::Malformed,
                message: "document URI is not a valid URL".to_owned(),
            })
        }
    };

    let new_selection_context = parse_result
        .as_deref()
        .ok()
        .map_or_else(deps_core::SelectionContext::none, |pr| {
            pr.selection_context()
        });
    let selection_context_changed = old_selection_context
        .unwrap_or_else(deps_core::SelectionContext::none)
        != new_selection_context;

    (parse_result, selection_context_changed)
}

/// What a commit replaced: the dependencies as the previous entry held them, and its
/// publish-time demand.
struct ReplacedEntry {
    deps: HashMap<NormalizedName, Vec<Option<VersionReq>>>,
    demand: deps_core::PublishTimeDemand,
}

impl ReplacedEntry {
    fn of(doc: &DocumentState, formatter: &dyn deps_core::EcosystemFormatter) -> Self {
        Self {
            deps: doc
                .parse_result()
                .map_or_default(|pr| dependency_version_map(pr, formatter)),
            demand: doc.manifest().map_or(
                deps_core::PublishTimeDemand::NotRequired,
                deps_core::PublishTimeDemand::for_document,
            ),
        }
    }
}

/// A manifest parse: the result, or why the parser rejected the content.
type ParseOutcome = std::result::Result<Box<dyn deps_core::ParsedManifest>, ParseFailure>;

/// Why a commit did not land.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CommitRefusal {
    /// The document is not tracked: closed meanwhile, or its open was rejected.
    Untracked,
    /// The commit guard refused it: a newer version or another open owns the document.
    Superseded,
}

/// Whether [`commit_parsed_document`] should verify the document's current version before
/// committing — see that function's doc for why this exists.
#[derive(Debug, Clone, Copy)]
pub(crate) enum CommitGuard {
    /// Commit while the document is still tracked — a real edit's own version is authoritative,
    /// so no version check applies, but an edit whose document was closed meanwhile must not
    /// resurrect it.
    #[cfg(test)]
    #[allow(dead_code, reason = "constructed only by feature-gated test modules")]
    IfTracked,
    /// Commit only if the document is still tracked and its *current* version in `state` still
    /// equals this value; otherwise skip the commit entirely (impl-critic S1).
    #[cfg(test)]
    #[allow(dead_code, reason = "constructed only by feature-gated test modules")]
    ExpectVersion(Option<i32>),
    /// Commit only if the document is still the same open as `epoch` and the incoming version
    /// is not older than the stored one (#2166): parses of consecutive edits can finish in any
    /// order, and the older one must not overwrite the newer commit. An equal version, or a
    /// missing version on either side, is admitted.
    SameOpen(OpenEpoch),
    /// Commit only if the document is still the same open and at `version`.
    SameOpenAndVersion {
        /// Open the reparse started under.
        epoch: OpenEpoch,
        /// Version the reparse started at.
        version: Option<i32>,
    },
}

impl CommitGuard {
    /// Whether a commit carrying `incoming` may overwrite `current`, the entry it would replace.
    pub(crate) fn admits(self, current: &DocumentState, incoming: Option<i32>) -> bool {
        match self {
            #[cfg(test)]
            Self::IfTracked => true,
            #[cfg(test)]
            Self::ExpectVersion(version) => current.version == version,
            Self::SameOpen(epoch) => {
                current.open_epoch() == epoch
                    && !matches!((incoming, current.version), (Some(new), Some(stored)) if new < stored)
            }
            Self::SameOpenAndVersion { epoch, version } => {
                current.open_epoch() == epoch && current.version == version
            }
        }
    }
}

/// Whether a commit is a new position of its open (a change or reparse) or a refinement of the
/// current one (the pre-fetch re-parse the commit's own task runs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CommitPosition {
    Advance,
    Keep,
}

/// Bundles [`commit_parsed_document`]'s two commit-behavior parameters — kept as one struct
/// (rather than two more positional parameters) to stay under `clippy::too_many_arguments`.
struct CommitOptions {
    guard: CommitGuard,
    position: CommitPosition,
}

/// What a landed commit produced.
struct CommitReport {
    /// Identity of the committed state.
    stamp: CommitStamp,
    /// The dependency diff against the entry the commit replaced (#2183).
    diff: DependencyDiff,
    /// The full refetch owed to the document as of this commit, read under the same
    /// `documents` entry, so a concurrent commit's request is never missed.
    escalation: Option<RefetchEscalation>,
}

/// Parses `content` and commits it to the tracked document, as a change does, returning the
/// diff against the replaced entry and whether the selection context changed.
#[cfg(test)]
#[cfg(any(
    feature = "cargo",
    feature = "composer",
    feature = "dart",
    feature = "pypi"
))]
async fn parse_and_commit(
    state: &ServerState,
    uri: &Uri,
    ecosystem: &Arc<dyn Ecosystem>,
    content: &str,
) -> (DependencyDiff, bool) {
    let (parsed, selection_context_changed) =
        parse_manifest_for_change(uri, content, state, ecosystem).await;
    let report = commit_parsed_document(
        uri,
        ecosystem.as_ref(),
        content.to_string(),
        parsed,
        None,
        state,
        CommitOptions {
            guard: CommitGuard::IfTracked,
            position: CommitPosition::Advance,
        },
    )
    .expect("the document is tracked");
    (report.diff, selection_context_changed)
}

/// Builds the new `DocumentState` from the parsed manifest (or a parse-result-less
/// placeholder when parsing failed), diffs it against the entry it replaces, carries over cache
/// entries the previous state already held, prunes/invalidates the entries the diff says are
/// stale, and commits the result into `state` — unless the document is no longer tracked, or
/// `options.guard` is
/// [`CommitGuard::SameOpenAndVersion`] and the document's *current* version in `state` no longer
/// matches, in which case the commit is skipped entirely. Both checks
/// run inside the one `documents` entry the commit then writes through, so a `did_close` cannot
/// slip in between the check and the write (#2009).
///
/// The guard exists for a reparse whose trigger is *not* the document's own edit stream —
/// e.g. [`crate::server::Backend::handle_watched_config_change`] (issue #590), which reparses
/// every open document of an ecosystem using content it snapshotted before the (awaited)
/// re-parse ran. Without this check, a `did_change` notification landing while that reparse
/// is in flight gets silently reverted: this function would otherwise commit unconditionally,
/// overwriting the newer edit with the older, watched-config-triggered content (impl-critic
/// S1). [`handle_document_change`] passes [`CommitGuard::SameOpen`] — a real edit's own
/// version is authoritative, so only a closed or reopened document skips the commit.
///
/// Returns what landed, so the caller can register follow-up work against exactly that commit
/// (#2022, #2184) and react to the diff against the replaced entry (#2183). A publish-time demand
/// rising from `NotRequired` to `NativeWindow` (a native release-age window appeared, so cached
/// versions carry no publish times to judge them by) records a full refetch. All of it happens
/// inside the same `documents` entry the commit writes through.
///
/// # Errors
///
/// [`CommitRefusal::Untracked`] when no document is tracked for `uri`,
/// [`CommitRefusal::Superseded`] when the guard refuses; nothing is written in either case.
fn commit_parsed_document(
    uri: &Uri,
    ecosystem: &dyn Ecosystem,
    content: String,
    parse_result: ParseOutcome,
    version: Option<i32>,
    state: &ServerState,
    options: CommitOptions,
) -> std::result::Result<CommitReport, CommitRefusal> {
    let mut doc_state = match parse_result {
        Ok(pr) => DocumentState::new_from_parse_result(ecosystem.ecosystem_id(), content, pr),
        Err(failure) => DocumentState::new_parse_failed(ecosystem.ecosystem_id(), content, failure),
    };
    doc_state.set_version(version);

    // Held across `preserve_cache` *and* the final `state.update_document` replacement below
    // (issue #1463 impl-critic M2) — reading the old state via a short-lived `get_document`
    // and only inserting the new one at the very end of this function left a window in
    // which a concurrent `documents.get_mut` write (e.g.
    // `typosquat::run_typosquat_prefetch`'s timeout path clearing
    // `PackageSignals::typosquat_checked_names`) could land on the *old* entry after this
    // function already read it but before it replaces it, silently discarding that write the
    // moment this commit lands. One `Entry` held for the whole read-preserve-prune-write
    // sequence makes it atomic with respect to any other `state.documents` access for this
    // same `uri`, since nothing below re-enters `state.documents`.
    let dashmap::mapref::entry::Entry::Occupied(mut old_doc) = state.documents.entry(uri.clone())
    else {
        tracing::debug!(
            ?uri,
            "skipping reparse commit: document is no longer tracked"
        );
        return Err(CommitRefusal::Untracked);
    };
    if !options.guard.admits(old_doc.get(), version) {
        tracing::debug!(
            ?uri,
            guard = ?options.guard,
            current_version = ?old_doc.get().version,
            "skipping stale reparse commit: document version or open changed since it started"
        );
        return Err(CommitRefusal::Superseded);
    }
    let formatter = ecosystem.formatter();
    let replaced = ReplacedEntry::of(old_doc.get(), formatter);
    let new_deps = doc_state
        .parse_result()
        .map_or_default(|pr| dependency_version_map(pr, formatter));
    let new_demand = doc_state.manifest().map_or(
        deps_core::PublishTimeDemand::NotRequired,
        deps_core::PublishTimeDemand::for_document,
    );
    let demand_rose = replaced.demand == deps_core::PublishTimeDemand::NotRequired
        && new_demand == deps_core::PublishTimeDemand::NativeWindow
        && ecosystem.registry().honors_publish_time_demand();
    let diff = DependencyDiff::compute(&replaced.deps, &new_deps);
    tracing::debug!(
        added = diff.added.len(),
        removed = diff.removed.len(),
        version_changed = diff.version_changed.len(),
        demand_rose,
        "dependency diff"
    );

    doc_state.inherit_commit_lineage(old_doc.get(), options.position == CommitPosition::Advance);
    preserve_cache(&mut doc_state, old_doc.get());
    if ecosystem.license_source().requires_dedicated_fetch()
        && !state.license_policy().is_empty()
        && !(diff.added.is_empty() && diff.version_changed.is_empty())
    {
        doc_state.set_license_refresh(LicenseRefresh::Pending);
    }

    // Prune stale cache entries for packages no longer declared under any spelling.
    doc_state.signals.prune_removed(&diff.removed);

    // A version-only edit (name unchanged, requirement changed) invalidates
    // any yanked finding recorded against the dependency's *old* version —
    // e.g. editing a yanked pin to a safe one must not leave a stale
    // diagnostic anchored on the new range (security F1 / impl-critic S1).
    // Drop rather than try to refresh in place; the registry re-fetch that
    // follows in the caller (`deps_to_fetch` includes `version_changed`)
    // repopulates the entry if the *new* version also turns out to be
    // yanked. Same for `fetch_failed` (#267): a stale fetch-error marker
    // must not survive an edit that gets re-fetched below.
    //
    // Deliberately NOT mirrored for `deprecations`: #205's finding is
    // package-level, derived from `latest`, not the dependency's declared
    // version — editing which version is pinned does not make the package
    // any less (or more) deprecated, so there is nothing stale to drop here.
    for changed_dep in &diff.version_changed {
        doc_state.signals.outcomes.clear_yanked(changed_dep);
        doc_state.signals.outcomes.clear_fetch_failure(changed_dep);
    }
    doc_state
        .signals
        .registry_baseline
        .invalidate(&diff.version_changed);

    // Issue #1424 (impl-critic round 2, S2): a manifest edit that changes a dependency's
    // version requirement is this document's *only* resolved-version-move signal while it has
    // no lock file (none written yet, or an ecosystem without a `LockFileProvider`, so
    // `document::diff::reload_resolved_versions`'s lock-file-driven eviction never runs) and
    // can also race a lock-file-driven eviction for the same dependency. Same tier-3-only gate and rationale
    // as `document::diff::reload_resolved_versions`'s own license eviction.
    if ecosystem.license_source().requires_dedicated_fetch() {
        for changed_dep in &diff.version_changed {
            doc_state.signals.licenses.remove(changed_dep);
        }
    }

    // Writes through the same entry acquired above — see its comment for why this must not be
    // a fresh `state.update_document` lookup.
    let stamp = doc_state.commit_stamp();
    old_doc.insert(doc_state);
    // Recorded and read while `old_doc` is still held: the next commit of this URI sees it.
    if demand_rose {
        state.escalate_refetch(uri);
    }
    let escalation = state.pending_refetch_escalation(uri);
    Ok(CommitReport {
        stamp,
        diff,
        escalation,
    })
}

/// Generic document change handler using ecosystem registry.
///
/// Re-parses manifest when document content changes and spawns a debounced
/// task to update diagnostics and request inlay hint refresh.
///
/// # Errors
///
/// Returns an error if no ecosystem handler matches `uri`, or if `content` exceeds
/// the configured maximum manifest size. A manifest-parse failure is not an error
/// here: the document is stored without a parse result instead.
///
/// Returns `Ok(None)` when the change was dropped and no task is returned for the caller to
/// register: the document is not tracked at commit time (a close that raced the change, or a
/// `didOpen` that was rejected, for example for size, after which every edit is dropped until the
/// document is closed and reopened), or a newer version already committed (#2166).
#[tracing::instrument(skip_all, fields(uri = ?uri, doc_version = ?version))]
pub async fn handle_document_change(
    uri: Uri,
    content: String,
    version: Option<i32>,
    state: Arc<ServerState>,
    client: Client,
    config: Arc<RwLock<DepsConfig>>,
) -> Result<Option<JoinHandle<()>>> {
    Ok(
        handle_document_change_for_open(uri, content, version, state, client, config)
            .await?
            .committed()
            .map(|change| change.task),
    )
}

/// A committed change or open: the background task it spawned and the commit it belongs to.
#[derive(Debug)]
pub(crate) struct CommittedChange {
    /// The debounced fetch/diagnostics task, not yet registered.
    pub(crate) task: JoinHandle<()>,
    /// The commit (or open) that spawned the task; register `task` with
    /// [`ServerState::register_change_task`] using it (#2022, #2184).
    pub(crate) stamp: CommitStamp,
}

/// What became of a change or reparse: committed, or dropped for a typed reason.
#[derive(Debug)]
pub(crate) enum ChangeOutcome {
    /// The change committed; register its task for the reported open.
    Committed(CommittedChange),
    /// The change did not commit, see [`CommitRefusal`].
    Dropped(CommitRefusal),
}

impl ChangeOutcome {
    /// The committed change, if any.
    pub(crate) fn committed(self) -> Option<CommittedChange> {
        match self {
            Self::Committed(change) => Some(change),
            Self::Dropped(_) => None,
        }
    }
}

/// [`handle_document_change`], also reporting the open the change committed against so the
/// caller can register the task only for that open.
///
/// # Errors
///
/// Same as [`handle_document_change`].
pub(crate) async fn handle_document_change_for_open(
    uri: Uri,
    content: String,
    version: Option<i32>,
    state: Arc<ServerState>,
    client: Client,
    config: Arc<RwLock<DepsConfig>>,
) -> Result<ChangeOutcome> {
    // Read before the parse, so a close and reopen that land while it runs make the commit skip
    // instead of overwriting the new open (#2022). A document that is not open still has its
    // change validated (unsupported URI, oversized) before being dropped.
    let Some(epoch) = state.capture_open_epoch(&uri) else {
        match resolve_change_ecosystem(&uri, &content, &state).await {
            Ok(_) | Err(deps_core::error::DepsError::UnsupportedEcosystem(_)) => {}
            Err(error) => return Err(error),
        }
        return Ok(ChangeOutcome::Dropped(CommitRefusal::Untracked));
    };
    if !wait_for_open_to_land(&state, &uri, epoch).await {
        // The open ended without a document. A URI that no static route handles was only ever
        // a claimed or unsupported candidate: report it as unsupported (debug-level at the
        // server) rather than as a dropped edit of a document that was open.
        let statically_routed = crate::lsp_types_interop::from_lsp_uri(&uri)
            .is_some_and(|domain_uri| state.ecosystem_registry.for_uri(&domain_uri).is_some());
        return if statically_routed {
            Ok(ChangeOutcome::Dropped(CommitRefusal::Untracked))
        } else {
            Err(unsupported_ecosystem(&uri))
        };
    }
    commit_document_change(
        uri,
        content,
        version,
        CommitGuard::SameOpen(epoch),
        ParseTrigger::Content,
        RefetchPolicy::Diff,
        state,
        client,
        config,
    )
    .await
}

/// Poll interval of [`wait_for_open_to_land`] and [`ServerState::settle_pending_change`]; short
/// against an open's or a change's parse and probe.
pub(crate) const OPEN_LANDING_POLL: std::time::Duration = std::time::Duration::from_millis(1);

/// Waits until the open that reserved `epoch` has inserted its document; `false` when it ended
/// without one (closed, superseded or rejected, which releases the reservation).
///
/// A change that captured an in-flight open's epoch would otherwise parse and commit before the
/// open inserts the document, find it untracked and be dropped, leaving the editor's newer text
/// out of the document (#2161 live contract L4r).
///
/// Changes woken on the same tick are not ordered with each other, but the version-monotonic
/// [`CommitGuard::SameOpen`] refuses the older one if it commits last (#2166).
async fn wait_for_open_to_land(state: &Arc<ServerState>, uri: &Uri, epoch: OpenEpoch) -> bool {
    while state.get_document(uri).is_none() {
        if state.capture_open_epoch(uri) != Some(epoch) {
            return false;
        }
        tokio::time::sleep(OPEN_LANDING_POLL).await;
    }
    true
}

/// [`commit_document_change`] without the epoch, for tests that spawn the task themselves.
#[cfg(test)]
#[allow(
    clippy::too_many_arguments,
    reason = "mirrors `commit_document_change`'s parameter list"
)]
#[allow(dead_code, reason = "called only by feature-gated test modules")]
pub(crate) async fn handle_document_change_guarded(
    uri: Uri,
    content: String,
    version: Option<i32>,
    guard: CommitGuard,
    trigger: ParseTrigger,
    refetch: RefetchPolicy,
    state: Arc<ServerState>,
    client: Client,
    config: Arc<RwLock<DepsConfig>>,
) -> Result<Option<JoinHandle<()>>> {
    Ok(commit_document_change(
        uri, content, version, guard, trigger, refetch, state, client, config,
    )
    .await?
    .committed()
    .map(|change| change.task))
}

/// Like [`handle_document_change`], but skips committing the reparse — and spawning its
/// diagnostics-refresh background task — if `guard` is [`CommitGuard::SameOpenAndVersion`] and the
/// document's version in `state` no longer matches by the time this reparse finishes; see
/// [`commit_parsed_document`]'s doc for why.
///
/// Returns [`ChangeOutcome::Dropped`] on a skip, never a sentinel/no-op `JoinHandle` (impl-critic S3): the
/// caller ([`crate::server::Backend::handle_watched_config_change`]) feeds the returned handle
/// straight into [`ServerState::spawn_background_task`], which unconditionally **aborts** any
/// existing task registered for the URI before installing the new one. A sentinel handle for
/// a skipped, superseded reparse would therefore abort the concurrent edit's *real* background
/// task (registry fetch, OSV rescan, `publish_diagnostics`) that a matching-version commit
/// already installed — silently dropping that newer edit's diagnostics until the next
/// keystroke. The caller must treat `Dropped` as "do not touch the task registry for this URI at
/// all", not as "install a no-op task".
///
/// `Dropped(Untracked)` also covers a document closed before the commit, for every guard: the
/// commit never creates an untracked document. [`handle_document_change`] passes
/// [`CommitGuard::SameOpen`], so it observes `Dropped` only for a close, a reopen or a newer
/// version.
#[allow(
    clippy::too_many_arguments,
    reason = "issue #592 added `refetch: RefetchPolicy` alongside the pre-existing `guard: \
              CommitGuard` — both are commit/fetch-behavior switches the caller must set \
              independently; bundling them into one struct would only relocate, not reduce, \
              the parameter list"
)]
#[tracing::instrument(
    skip_all,
    fields(uri = ?uri, ecosystem = tracing::field::Empty, doc_version = ?version)
)]
pub(crate) async fn commit_document_change(
    uri: Uri,
    content: String,
    version: Option<i32>,
    guard: CommitGuard,
    trigger: ParseTrigger,
    refetch: RefetchPolicy,
    state: Arc<ServerState>,
    client: Client,
    config: Arc<RwLock<DepsConfig>>,
) -> Result<ChangeOutcome> {
    let ecosystem = resolve_change_ecosystem(&uri, &content, &state).await?;
    tracing::Span::current().record("ecosystem", ecosystem.id());

    let (parse_result, selection_context_changed) =
        parse_manifest_for_change(&uri, &content, &state, &ecosystem).await;

    // #1433: a `minimum-stability`-only edit changes no dependency name/version, so `diff`
    // alone would see nothing to fetch — escalate so every dependency's "latest" pick is
    // refetched under the new context, matching what hover/completion/code-actions already
    // compute live against the freshly committed parse result (see `parse_manifest_for_change`'s
    // doc).
    // #1994: an escalation is sticky until a committed fetch serves it, so a newer edit that
    // aborts the debounced task before its fetch cannot drop the full refetch. Recorded before
    // the commit guard so a skipped (superseded) reparse does not lose it either.
    if selection_context_changed || refetch == RefetchPolicy::AllDependencies {
        state.escalate_refetch(&uri);
    }

    let committed = commit_parsed_document(
        &uri,
        ecosystem.as_ref(),
        content,
        parse_result,
        version,
        &state,
        CommitOptions {
            guard,
            position: CommitPosition::Advance,
        },
    );
    // A close that raced the recording above already removed the document and cleared the
    // entry before it existed; without this the entry would outlive the document.
    state.drop_refetch_escalation_if_untracked(&uri);
    let CommitReport {
        stamp,
        diff,
        escalation,
    } = match committed {
        Ok(report) => report,
        Err(refusal) => return Ok(ChangeOutcome::Dropped(refusal)),
    };
    let refetch = if escalation.is_some() {
        RefetchPolicy::AllDependencies
    } else {
        refetch
    };

    // Read before any OSV request is built (FR-011; issue #1517 critique S3 — see the
    // open-path's identical read for why offline is folded in here too).
    let diagnostics_snapshot =
        diagnostics::DiagnosticsSnapshot::capture(&state, &uri, &config).await;

    let needs_osv_rescan = diff.needs_osv_rescan();

    // `commit_parsed_document` always installs a fresh `Idle` state, which would otherwise let
    // a document with pending registry data publish "Unknown package" until the debounced
    // task fetches (FR-008, issue #1987). The task recomputes the pending names itself.
    let has_pending_fetch = state
        .with_document(&uri, |doc| {
            !pending_fetch_names(doc, ecosystem.formatter(), refetch).is_empty()
        })
        .unwrap_or(false);
    if has_pending_fetch && let Some(mut doc) = state.documents.get_mut(&uri) {
        doc.set_loading();
    }

    // Spawn background task to update diagnostics. Captured before `tokio::spawn` so
    // this task's own span (and everything it spawns in turn) nests under whichever
    // request span triggered this change, instead of opening as an unparented root
    // span (#756 S1).
    let span = tracing::Span::current();
    let task = tokio::spawn(
        run_document_change_task(
            uri,
            state,
            ecosystem,
            client,
            ChangeTaskConfig {
                diagnostics: diagnostics_snapshot,
                refetch,
                escalation,
                trigger,
            },
            Arc::clone(&config),
            needs_osv_rescan,
        )
        .instrument(span),
    );

    Ok(ChangeOutcome::Committed(CommittedChange { task, stamp }))
}

/// The ecosystem that handles a change to `uri`, after rejecting a URI no ecosystem handles and
/// content over the size cap.
///
/// # Errors
///
/// [`deps_core::error::DepsError::UnsupportedEcosystem`] when no ecosystem handles `uri`; an I/O
/// error of kind `FileTooLarge` when `content` exceeds the cap.
async fn resolve_change_ecosystem(
    uri: &Uri,
    content: &str,
    state: &Arc<ServerState>,
) -> Result<Arc<dyn Ecosystem>> {
    // `from_lsp_uri` returning `None` (a URI shape `url::Url` rejects) is treated the
    // same as "no ecosystem handles this URI".
    let Some(domain_uri) = crate::lsp_types_interop::from_lsp_uri(uri) else {
        tracing::debug!("URI is not representable as a url::Url: {:?}", uri);
        return Err(unsupported_ecosystem(uri));
    };
    let Some(ecosystem) = change_ecosystem(state, uri, &domain_uri).await else {
        tracing::debug!("No ecosystem handler for {:?}", uri);
        return Err(unsupported_ecosystem(uri));
    };
    check_content_size(content, uri)?;
    Ok(ecosystem)
}

/// The packages `doc` still needs a registry outcome for: under [`RefetchPolicy::Diff`] those
/// the document's registry baseline has not committed for their current requirements (issue
/// #1987), under [`RefetchPolicy::AllDependencies`] every declared package (issue #592: a
/// routing-only change leaves the declaration unchanged, so only a forced full refetch sees it).
fn pending_fetch_names(
    doc: &DocumentState,
    formatter: &dyn deps_core::EcosystemFormatter,
    refetch: RefetchPolicy,
) -> Vec<NormalizedName> {
    let Some(manifest) = doc.manifest() else {
        return Vec::new();
    };
    let declared = dependency_version_map(manifest, formatter);
    match refetch {
        RefetchPolicy::Diff => doc.signals.registry_baseline.pending(&declared),
        RefetchPolicy::AllDependencies => declared.into_keys().collect(),
    }
}

/// Config values snapshotted from `DepsConfig` before spawning [`run_document_change_task`]
/// (FR-011: all read before any OSV request is built), so the task never needs to hold the
/// config lock itself. Bundled into one struct rather than four parameters since every field
/// is captured together by the same snapshot in [`handle_document_change`].
///
/// `diagnostics` (issue #1399 critic M6) doubles as this task's fetch-timeout/concurrency
/// source, not just its diagnostics-ceiling one: `CacheConfig`'s only other field,
/// `enabled`, isn't read anywhere in [`run_document_change_task`], so keeping a separate
/// `CacheConfig` snapshot here would only duplicate `diagnostics.fetch_timeout`/
/// `max_concurrent_fetches` under a second name.
struct ChangeTaskConfig {
    diagnostics: diagnostics::DiagnosticsSnapshot,
    refetch: RefetchPolicy,
    /// The sticky full-refetch request `refetch` serves, cleared once its fetch commits (#1994).
    escalation: Option<RefetchEscalation>,
    /// Whether the pre-fetch probes may run (only for the document's own content events).
    trigger: ParseTrigger,
}

/// Debounce window before [`run_document_change_task`] starts its fetch work. This is a
/// *debounce*, not a plain delay: a newer `did_change` for the same URI aborts the prior
/// task (see [`crate::document::ServerState::spawn_background_task`]) while it is still
/// parked in this sleep, so a keystroke burst costs one fetch round instead of one per edit.
pub(crate) const DID_CHANGE_DEBOUNCE: std::time::Duration = std::time::Duration::from_millis(100);

/// Whether this debounced edit observed a resolved-version move, from either signal
/// (`clippy::struct_excessive_bools` splits [`change_task_triggers`]'s bools into this
/// plus [`ChangeTaskTriggerGates`]).
///
/// `pub(crate)`: shared with `server::handle_lockfile_change`, which computes the same
/// triggers for its own lock-file-only path (issue #1407 code-review should-fix — the
/// two call sites were duplicating this formula by hand, with no shared test coverage
/// for the duplicate).
pub(crate) struct ResolvedVersionMove {
    /// The manifest-diff-derived flag (this function's own `needs_osv_rescan`
    /// parameter) — fires from the manifest text alone, independent of whether a
    /// lock file was resolved at all. `server::handle_lockfile_change` has no manifest
    /// diff of its own, so it always passes `false` here.
    pub(crate) diff_needs_rescan: bool,
    /// Whether the lock-file reload changed a resolved version, only ever computed
    /// when one was actually resolved (see the caller).
    pub(crate) resolved_changed: bool,
}

/// The independent config/ecosystem gates [`change_task_triggers`] applies on top of a
/// [`ResolvedVersionMove`] (split out from it too, for the same
/// `clippy::struct_excessive_bools` reason). `pub(crate)`: see [`ResolvedVersionMove`]'s
/// doc.
///
/// Deliberately does *not* carry a license-policy-non-empty gate (issue #1407
/// code-review should-fix): that precondition now lives as a second early-return inside
/// [`super::osv_scan::run_license_prefetch`] itself, rather than being duplicated at
/// every call site that used to check it before deciding whether to trigger a refresh.
pub(crate) struct ChangeTaskTriggerGates {
    pub(crate) osv_checks: OsvChecks,
    pub(crate) requires_dedicated_fetch: bool,
    /// The document's carried license obligation, which survives aborted edits.
    pub(crate) license_refresh: LicenseRefresh,
}

/// Computes [`run_document_change_task`]'s OSV-rescan and license-refresh triggers
/// (and, by extension, whether `resolved_versions_generation` should bump) from the
/// raw manifest-diff flag and whether the lock-file reload itself changed anything —
/// pulled out as a pure function (issue #1407 R1) so every combination of inputs is
/// covered by a truth-table unit test instead of only whichever paths a live edit
/// happens to exercise. Shared with `server::handle_lockfile_change` (issue #1407
/// code-review should-fix), which is algebraically this function with
/// `diff_needs_rescan` fixed to `false` (it has no manifest diff of its own).
///
/// `diff_needs_rescan` and `resolved_changed` are deliberately independent: either one
/// alone must be able to trigger a rescan/refresh, since `resolved_changed` is only
/// ever computed when a lock file resolved something, while `diff_needs_rescan` is the
/// *only* signal available for the ecosystems that have no lock file to reload at all.
/// The license refresh follows the carried obligation ([`LicenseRefresh`]) instead of the
/// diff, so a newer edit that aborts a task cannot drop it.
///
/// Returns `(needs_osv_rescan, needs_license_refresh)`.
pub(crate) fn change_task_triggers(
    mv: ResolvedVersionMove,
    gates: ChangeTaskTriggerGates,
) -> (bool, bool) {
    let any_resolved_move = mv.diff_needs_rescan || mv.resolved_changed;
    let needs_osv_rescan = gates.osv_checks.is_active() && any_resolved_move;
    let needs_license_refresh = (gates.license_refresh == LicenseRefresh::Pending
        || mv.resolved_changed)
        && gates.requires_dedicated_fetch;
    (needs_osv_rescan, needs_license_refresh)
}

/// Whether OSV phase A should run for this debounced edit (issue #1517 critique S5): either
/// [`change_task_triggers`]'s own `needs_osv_rescan` fires, or a registry refetch is about to
/// happen for at least one dependency for a reason `needs_osv_rescan`'s manifest-diff/lock-file
/// signals never see at all — `RefetchPolicy::AllDependencies` (composer `minimum-stability`
/// #1433, routing-only config changes #592) refetches every dependency's registry-cached
/// "latest" without touching the manifest text or the lock file, so `needs_osv_rescan` alone
/// would leave phase B never re-verifying a "latest" that may have just changed. Pulled out as
/// a pure function for the same truth-table-testability reason [`change_task_triggers`] itself
/// gives (issue #1407 R1).
#[must_use]
pub(crate) const fn osv_phase_a_should_run(
    needs_osv_rescan: bool,
    osv_checks: OsvChecks,
    deps_to_fetch_is_empty: bool,
) -> bool {
    needs_osv_rescan || (osv_checks.is_active() && !deps_to_fetch_is_empty)
}

/// Whether `uri`'s committed OSV scan plan is stale while OSV checks are active (FR-005,
/// issue #1987); see [`osv_scan_plan_is_stale`].
fn osv_plan_is_stale(state: &ServerState, uri: &Uri, osv_checks: OsvChecks) -> bool {
    osv_checks.is_active()
        && state
            .with_document(uri, osv_scan_plan_is_stale)
            .unwrap_or(false)
}

/// Which of [`spawn_osv_and_license_prefetch`]'s two independent spawns should run — named
/// fields instead of two adjacent same-typed `bool` parameters, which would otherwise invite
/// the transposition risk this PR fixes elsewhere via `ResolvedPick` (fetch.rs).
struct PrefetchGates {
    run_osv: bool,
    run_license: bool,
}

/// Spawns the OSV phase-A scan and the tier-3 license pre-fetch per `gates`, extracted from
/// [`run_document_open_background_task`] and [`run_document_change_task`] (issue #1560): the
/// two spawn blocks were near-identical, differing only in which boolean gates each spawn —
/// the open task always runs the license pre-fetch (`run_license: true`) and gates OSV on
/// `vulnerabilities_enabled` alone, while the change task gates both independently
/// ([`osv_phase_a_should_run`] and `needs_license_refresh`).
fn spawn_osv_and_license_prefetch(
    uri: &Uri,
    state: &Arc<ServerState>,
    ecosystem: &Arc<dyn Ecosystem>,
    fetch_timeout: FetchTimeout,
    gates: PrefetchGates,
) -> (
    Option<JoinHandle<Option<OsvScanResult>>>,
    Option<JoinHandle<()>>,
) {
    let osv_task = gates.run_osv.then(|| {
        tokio::spawn(
            run_osv_scan_phase_a(
                uri.clone(),
                Arc::clone(state),
                Arc::clone(ecosystem),
                fetch_timeout,
            )
            .instrument(tracing::Span::current()),
        )
    });

    let license_task = gates.run_license.then(|| {
        tokio::spawn(
            run_license_prefetch(
                uri.clone(),
                Arc::clone(state),
                Arc::clone(ecosystem),
                fetch_timeout,
            )
            .instrument(tracing::Span::current()),
        )
    });

    (osv_task, license_task)
}

/// Refreshes `PackageSignals::typosquat_checked_names` from the document's current declared
/// names, then spawns and tracks the typosquat pre-fetch (issue #1437) when `force` is true
/// or the refresh itself detected a change — extracted from
/// [`run_document_open_background_task`] and [`run_document_change_task`] (issue #1560): the
/// open path forces a spawn (no prior state to diff against, `force: true`), the change path
/// only spawns on an actual name-set drift (issue #1455 batch item 1, `force: false`).
async fn refresh_and_maybe_spawn_typosquat(
    uri: &Uri,
    state: &Arc<ServerState>,
    client: &Client,
    ecosystem: &Arc<dyn Ecosystem>,
    config: &Arc<RwLock<DepsConfig>>,
    fetch_timeout: FetchTimeout,
    force: bool,
) {
    let names_changed = state.documents.get_mut(uri).is_some_and(|mut doc| {
        let current_names = current_declared_names(&doc, ecosystem.formatter());
        doc.signals
            .typosquat_checked_names
            .refresh_from(current_names)
    });

    if force || names_changed {
        // Drawn synchronously, immediately before spawning (issue #1455 critic M2) — see
        // `ServerState::next_typosquat_task_generation`'s own doc for why the ordering
        // matters.
        let typosquat_generation = state.next_typosquat_task_generation();
        let typosquat_task = spawn_typosquat_prefetch_and_republish(
            uri.clone(),
            Arc::clone(state),
            client.clone(),
            Arc::clone(ecosystem),
            Arc::clone(config),
            fetch_timeout,
        );
        state
            .track_typosquat_task(uri.clone(), typosquat_generation, typosquat_task)
            .await;
    }
}

/// Spawns and tracks the GOSSIP pre-fetch (issue #1456, spec 072) — extracted from
/// [`run_document_open_background_task`] and [`run_document_change_task`] (issue #1560):
/// identical, unconditional shape in both.
async fn spawn_and_track_gossip(
    uri: &Uri,
    state: &Arc<ServerState>,
    client: &Client,
    ecosystem: &Arc<dyn Ecosystem>,
    config: &Arc<RwLock<DepsConfig>>,
    fetch_timeout: FetchTimeout,
) {
    let gossip_generation = state.next_gossip_task_generation();
    let gossip_task = spawn_gossip_prefetch_and_republish(
        uri.clone(),
        Arc::clone(state),
        client.clone(),
        Arc::clone(ecosystem),
        Arc::clone(config),
        fetch_timeout,
    );
    state
        .track_gossip_task(uri.clone(), gossip_generation, gossip_task)
        .await;
}

/// Background task spawned by [`handle_document_change`] once the new document state has
/// been committed: reloads lock-file-resolved versions, then runs the OSV rescan
/// concurrently with any registry fetch the diff calls for, and finally publishes the
/// resulting diagnostics.
#[allow(
    clippy::too_many_arguments,
    reason = "issue #1437 added `live_config` alongside the pre-existing, already-bundled \
              `config: ChangeTaskConfig` — it must stay a separate parameter (not folded into \
              that struct) specifically so `ChangeTaskConfig`'s own \"the task never needs to \
              hold the config lock itself\" property keeps holding for every other read in \
              this task; bundling it in would just relocate, not reduce, the parameter list"
)]
#[tracing::instrument(skip_all, fields(uri = ?uri, ecosystem = ecosystem.id()))]
async fn run_document_change_task(
    uri: Uri,
    state: Arc<ServerState>,
    ecosystem: Arc<dyn Ecosystem>,
    client: Client,
    config: ChangeTaskConfig,
    // Issue #1437 impl-critic M1: the *live* config handle, threaded through separately
    // from the already-snapshotted `config: ChangeTaskConfig` above — needed only so
    // `spawn_typosquat_prefetch_and_republish`'s eventual republish (up to ~10s later) can
    // re-read current settings rather than this task's own spawn-time snapshot. Every other
    // use in this task deliberately reads only `config: ChangeTaskConfig`, preserving that
    // struct's own "the task never needs to hold the config lock itself" property.
    live_config: Arc<RwLock<DepsConfig>>,
    mut needs_osv_rescan: bool,
) {
    tokio::time::sleep(DID_CHANGE_DEBOUNCE).await;

    // Only a content event runs the pre-fetch probes; a re-parse from anything else does not.
    if config.trigger.runs_pre_fetch_probes()
        && let Some(reparsed) = apply_pre_fetch_reparse(&uri, &state, &ecosystem).await
    {
        needs_osv_rescan |= reparsed.needs_osv_rescan;
    }

    // Computed here, after the debounce and the re-parse, from what the document has committed
    // — not handed in by the handler from a parse-to-parse diff, which cannot see a fetch that
    // an earlier, aborted task never committed (issue #1987).
    let deps_to_fetch = state
        .with_document(&uri, |doc| {
            pending_fetch_names(doc, ecosystem.formatter(), config.refetch)
        })
        .unwrap_or_default();

    // `commit_document_change` already validated this exact `uri` converts
    // successfully before spawning this task, so `None` here is unreachable in
    // practice — handled defensively rather than unwrapped.
    let Some(domain_uri) = crate::lsp_types_interop::from_lsp_uri(&uri) else {
        tracing::warn!(
            "URI is not representable as a url::Url, aborting fetch: {:?}",
            uri
        );
        return;
    };

    let ReloadedLockfile {
        versions: resolved_versions,
        candidates: resolved_version_candidates,
        moved: resolved_changed,
    } = reload_lockfile_for_change(&uri, &state, ecosystem.as_ref(), &domain_uri).await;
    let diff_needs_rescan = needs_osv_rescan;

    let (needs_osv_rescan, needs_license_refresh) = change_task_triggers(
        ResolvedVersionMove {
            diff_needs_rescan,
            resolved_changed,
        },
        ChangeTaskTriggerGates {
            osv_checks: config.diagnostics.osv_checks(),
            requires_dedicated_fetch: ecosystem.license_source().requires_dedicated_fetch(),
            license_refresh: state
                .with_document(&uri, DocumentState::license_refresh)
                .unwrap_or_default(),
        },
    );

    // Bump only when a rescan/refresh below is actually about to spawn (issue #1395
    // critic bidirectional-race finding, N2 invariant): this function runs on *every*
    // debounced edit, including ones that touch no dependency at all and have no
    // lock-file drift either — an unconditional bump here would silently invalidate any
    // *other* in-flight OSV scan or license pre-fetch for this same document (e.g. a
    // concurrent lock-file-triggered rescan, `server::handle_lockfile_change`) via their
    // shared staleness guards, with no rescan of this call's own to pair with it and
    // produce a fresh replacement. Also covers the reparse path (`reparse.rs`), which
    // reuses this same function: a reparse's `DependencyDiff` is always empty (the
    // manifest text itself is untouched), so it now correctly never bumps unless the
    // lock file itself drifted.
    if (needs_osv_rescan || needs_license_refresh)
        && let Some(mut doc) = state.documents.get_mut(&uri)
    {
        doc.bump_resolved_generation(state.next_resolved_versions_generation());
    }

    // Phase A OSV scan, spawned so it runs concurrently with the registry fetch below. See
    // `osv_phase_a_should_run`'s own doc for the two independent triggers. Tier-3 license
    // pre-fetch (issue #660/#1407) gated on `needs_license_refresh` — fires from either a
    // manifest-diff-level dependency add/version-change or a lock-only drift
    // (`change_task_triggers`'s `any_resolved_move`), independently of the OSV gate. Joined
    // (round 3 finding #3) via `await_license_prefetch` below, same shape as `osv_task`, so
    // its commit lands before either of this function's diagnostics publishes, not after.
    // See `spawn_osv_and_license_prefetch`'s own doc for the open-task counterpart, which
    // always runs both.
    // A stale plan also covers an OSV outcome an aborted predecessor never committed (FR-005,
    // issue #1987); it is false for an unchanged, fully scanned document.
    let plan_stale = osv_plan_is_stale(&state, &uri, config.diagnostics.osv_checks());
    let should_run_osv_phase_a = osv_phase_a_should_run(
        needs_osv_rescan || plan_stale,
        config.diagnostics.osv_checks(),
        deps_to_fetch.is_empty(),
    );
    let (osv_task, license_task) = spawn_osv_and_license_prefetch(
        &uri,
        &state,
        &ecosystem,
        config.diagnostics.fetch_timeout,
        PrefetchGates {
            run_osv: should_run_osv_phase_a,
            run_license: needs_license_refresh,
        },
    );

    // Typosquat pre-fetch (issue #1437), gated on the declared name set actually having
    // drifted from `PackageSignals::typosquat_checked_names` (issue #1455 batch item 1,
    // critic S1 — previously gated on *this edit's own* `DependencyDiff`, which missed a name
    // added by an edit whose change task got superseded/aborted before ever reaching this
    // spawn; see `PackageSignals::typosquat_checked_names`' own doc). Comparing against the
    // persisted set self-corrects regardless of how many aborted edits happened in between.
    // The pre-fetch's result depends only on declared package *names* (see
    // `run_typosquat_prefetch`'s own doc), so a version-only edit can never change its
    // outcome. Self-guards internally too (`ServerState::typosquat_checks`), so
    // this remains a no-op spawn for the common (disabled) case, same as the open-path spawn.
    // Deliberately *not* joined before either of this function's diagnostics publishes below
    // (impl-critic N2) — see `spawn_typosquat_prefetch_and_republish`'s own doc for why.
    refresh_and_maybe_spawn_typosquat(
        &uri,
        &state,
        &client,
        &ecosystem,
        &live_config,
        config.diagnostics.fetch_timeout,
        false,
    )
    .await;

    // GOSSIP pre-fetch (issue #1456, spec 072) — same unconditional, self-guarded,
    // not-joined-before-publish shape as the typosquat pre-fetch above, including task
    // tracking (finding #4).
    spawn_and_track_gossip(
        &uri,
        &state,
        &client,
        &ecosystem,
        &live_config,
        config.diagnostics.fetch_timeout,
    )
    .await;

    // Known limitation (#424 N2): editing composer.json's `minimum-stability` field alone
    // adds no dependency and changes no requirement string, so `deps_to_fetch` stays empty
    // and this early-return skips the fetch — existing dependencies keep their
    // `cached_versions` computed under the *previous* stability floor until the document
    // is closed and reopened. Not fixed here: doing so would mean treating a
    // `minimum_stability` change as its own full-refetch trigger in the diff above, a
    // separate concern from #424's parse+thread scope.
    if deps_to_fetch.is_empty() {
        tracing::debug!("no added or version-changed dependencies, skipping registry fetch");

        if let Some(mut doc) = state.documents.get_mut(&uri) {
            doc.set_loaded();
        }
        if let Some(escalation) = config.escalation {
            state.clear_refetch_escalation(&uri, escalation);
        }

        publish_after_prefetches(FetchTail {
            uri: &uri,
            state: &state,
            client: &client,
            ecosystem: &ecosystem,
            config: &live_config,
            fetch_timeout: config.diagnostics.fetch_timeout,
            osv_task,
            license_task,
            dep_count: 0,
        })
        .await;
        return;
    }

    // Bounds total outbound fetch concurrency across every open/changed document
    // server-wide (issue #592 S2/S3). Held across the fetch and the merge below, released
    // before the failure toast / OSV phase B / diagnostics publish — none of those take a
    // permit themselves, and OSV phase A (spawned separately, above) never does either, so
    // there is no permit-holder-awaits-permit-taker deadlock shape here.
    // `state.fetch_permits` is never `.close()`d anywhere in deps-lsp, so `acquire()`
    // cannot return `Closed`.
    #[expect(
        clippy::expect_used,
        reason = "`fetch_permits` is never closed, so `acquire` cannot fail"
    )]
    let fetch_permit = state
        .fetch_permits
        .acquire()
        .await
        .expect("fetch_permits semaphore is never closed");

    let dep_count = deps_to_fetch.len();
    let (progress, fetched) = fetch_registry_versions_for_change(
        &uri,
        &state,
        &client,
        ecosystem.as_ref(),
        &resolved_versions,
        &resolved_version_candidates,
        deps_to_fetch,
        config.diagnostics.freshness,
        config.diagnostics.fetch_timeout,
        config.diagnostics.max_concurrent_fetches,
        config.refetch,
    )
    .await;

    let success = !fetched.fetch_result.versions.is_empty();

    let failure_summary = merge_registry_fetch_result(&state, &uri, fetched, success);
    drop(fetch_permit);
    if let Some(escalation) = config.escalation {
        state.clear_refetch_escalation(&uri, escalation);
    }

    finish_after_fetch(
        progress,
        success,
        failure_summary.as_ref(),
        FetchTail {
            uri: &uri,
            state: &state,
            client: &client,
            ecosystem: &ecosystem,
            config: &live_config,
            fetch_timeout: config.diagnostics.fetch_timeout,
            osv_task,
            license_task,
            dep_count,
        },
    )
    .await;
}

/// The lock file's resolved versions as seen by a debounced edit, and whether they moved.
struct ReloadedLockfile {
    versions: ResolvedVersionsMap,
    candidates: ResolvedCandidatesMap,
    moved: bool,
}

/// Reloads the lock file for a debounced edit and writes any drift into the document.
async fn reload_lockfile_for_change(
    uri: &Uri,
    state: &ServerState,
    ecosystem: &dyn Ecosystem,
    domain_uri: &url::Url,
) -> ReloadedLockfile {
    // Lock file read is instant and network-free, so it runs before the registry fetch.
    // `lockfile_reload_ok` (issue #1407 E1) distinguishes a lock file that genuinely
    // resolved to nothing (or doesn't apply to this ecosystem) from one that was found
    // but failed to parse — e.g. caught mid-rewrite by the package manager while this
    // edit's own change event was in flight. See its use below.
    let load = load_resolved_versions(domain_uri, &state.lockfile_cache, ecosystem).await;
    let lockfile_reload_ok = load.reload_ok();
    let (resolved_versions, resolved_version_candidates) = load.into_maps();

    // Must not touch cached_versions here — it holds the latest registry versions.
    //
    // Issue #1399/#1407 S1: a lock-file rewrite observed here (e.g. a `cargo build`
    // racing this debounced edit) must trigger an OSV rescan/license refresh even when
    // the edit itself touches no dependency (`diff_needs_rescan == false`) — mirrors
    // `server::handle_lockfile_change`'s own drift check for the lock-file-watcher path.
    // `reload_resolved_versions` (issue #1398/#1399 code review) shares the diff-and-write
    // sequence with that other call site.
    //
    // Gated on `lockfile_reload_ok` alone (issue #1407 R1/E1), not
    // `!resolved_versions.is_empty()`: `load_resolved_versions` only ever returns `false`
    // alongside empty maps (a parse failure — e.g. a lock file caught mid-rewrite by the
    // package manager racing this same debounced edit), so `lockfile_reload_ok` is `true`
    // whenever the reload was a genuine success — including to zero packages, which
    // covers an ecosystem without a `LockFileProvider` and any ecosystem before its first
    // resolve (R1: a manifest edit on those ecosystems must still reach
    // `change_task_triggers` via `diff_needs_rescan`, not be skipped because there
    // was never any lock data to diff) — or `resolved_versions` is non-empty (which
    // itself implies success). Gating on `lockfile_reload_ok` alone therefore both fires
    // the diff/write on a genuine populated-to-empty transition (a lock file deleted,
    // `cargo clean`, a VCS checkout mid-edit — `reload_resolved_versions`'s internal
    // comparison already falls back to each dependency's manifest-declared pin and
    // detects this correctly) and skips it entirely on an actual parse failure, so a
    // transient error never wipes known-good `doc.signals.resolved_versions` or bumps the
    // generation off untrustworthy data (E1 — the exact #1395 M1 failure mode the
    // watcher path's own `lockfile_reload_ok` already guards against).
    let resolved_changed = lockfile_reload_ok
        && reload_resolved_versions(
            uri,
            state,
            ecosystem,
            &resolved_versions,
            &resolved_version_candidates,
        );
    ReloadedLockfile {
        versions: resolved_versions,
        candidates: resolved_version_candidates,
        moved: resolved_changed,
    }
}

/// Awaits the concurrently-spawned OSV phase-A scan, if one was started, and — when it
/// produced a result — runs phase B against the now-resolved registry versions and commits
/// the outcome. Shared by both branches of [`run_document_change_task`] (nothing to fetch
/// vs. a full registry fetch), which otherwise diverge before OSV handling but must treat
/// it identically.
///
/// Issue #1517 (design point 5): the caller's own inlay-hint/code-lens refresh notification
/// fires *before* this function's phase-B commit lands (it must, to show hints as early as
/// possible for everything else phase B doesn't touch) — a client that re-requests hints in
/// response to that notification would otherwise render the pre-phase-B (possibly
/// still-"safe"-looking) state until some unrelated later event happens to refresh again. This
/// function fires a second refresh itself, after phase B actually commits, so a flagged/
/// malicious "latest" phase B just found is reflected without waiting on that.
async fn await_and_commit_osv_phase_b(
    osv_task: Option<JoinHandle<Option<OsvScanResult>>>,
    uri: &Uri,
    state: &Arc<ServerState>,
    client: &Client,
    ecosystem: &dyn Ecosystem,
    fetch_timeout: FetchTimeout,
) {
    let Some(osv_task) = osv_task else {
        return;
    };
    match osv_task.await {
        Ok(Some(phase_a_result)) => {
            let ecosystem_id = ecosystem.ecosystem_id();
            run_osv_phase_b_and_commit(
                uri,
                state,
                ecosystem_id,
                ecosystem.formatter(),
                fetch_timeout,
                phase_a_result,
            )
            .await;
            state.spawn_refresh_requests(client);
        }
        Ok(None) => {}
        Err(e) => tracing::warn!("OSV scan task failed: {e}"),
    }
}

/// Awaits a concurrently-spawned [`run_license_prefetch`] task, if one was started, so
/// its commit lands before the caller's own diagnostics publish (round 3 finding #3) —
/// mirrors [`await_and_commit_osv_phase_b`]'s join shape, minus the phase-B step
/// `run_license_prefetch` doesn't have (it commits directly, no separate phase). `task`
/// is `Option`-wrapped for the change-path call site, which only spawns the pre-fetch
/// when a rescan is actually needed; the open-path call site always spawns one, so it
/// wraps its `JoinHandle` in `Some` itself.
async fn await_license_prefetch(task: Option<JoinHandle<()>>) {
    let Some(task) = task else {
        return;
    };
    if let Err(e) = task.await {
        tracing::warn!("license pre-fetch task failed: {e}");
    }
}

/// Shared spawn+republish scaffolding behind [`spawn_typosquat_prefetch_and_republish`] and
/// [`spawn_gossip_prefetch_and_republish`] (issue #1476 finding #4): both pre-fetches are an
/// opt-in, best-effort signal (NFR-001) run fully detached — never joined before the caller's
/// own diagnostics publish — and, only if the pre-fetch actually commits a non-empty result,
/// followed by their own `publish_document_diagnostics` call rather than blocking the publish
/// the caller was already about to make. They differ only in which `prefetch` future they run
/// and the `label` identifying them in the panic log.
///
/// `publish_document_diagnostics` snapshots the live `config` itself when it publishes: the
/// pre-fetch can take up to ~10s, and a spawn-time snapshot would show the user's
/// severity/freshness/offline settings as they were when the pre-fetch *started*.
///
/// Supervised via [`spawn_supervised`] (issue #1455 batch item 1, following #1399's precedent
/// for detached background work) so a panic surfaces in the logs instead of vanishing
/// silently, and returns the worker's own [`tokio::task::AbortHandle`] so the caller can
/// register it with its own generation-ordered task registry. What that registration then
/// does with a superseded task differs by caller: typosquat's
/// ([`ServerState::track_typosquat_task`]) cancels it, since its own content/name-set
/// staleness guard would otherwise just discard the stale result anyway; GOSSIP's
/// ([`ServerState::track_gossip_task`]) deliberately never does (critic S1 — see that
/// method's own doc).
fn spawn_prefetch_and_republish<Fut>(
    uri: Uri,
    state: Arc<ServerState>,
    client: Client,
    config: Arc<RwLock<DepsConfig>>,
    label: &'static str,
    prefetch: Fut,
) -> tokio::task::AbortHandle
where
    Fut: std::future::Future<Output = bool> + Send + 'static,
{
    let log_uri = uri.clone();
    spawn_supervised(
        async move {
            let changed = prefetch.await;
            if changed {
                let dep_count = diagnostics::document_dependency_count(&state, &uri);
                diagnostics::publish_document_diagnostics(
                    &state, &client, &uri, &config, dep_count,
                )
                .await;
            }
        }
        .instrument(tracing::Span::current()),
        move |e| {
            tracing::error!(
                "{label} pre-fetch for {:?} panicked ({e}); its {label} diagnostic may be stale",
                log_uri
            );
        },
    )
}

/// Spawns [`run_typosquat_prefetch`] via [`spawn_prefetch_and_republish`] — never joined before
/// the caller's own diagnostics publish (issue #1437 impl-critic N2, correcting an earlier
/// design that mirrored [`await_license_prefetch`]'s join-before-publish shape for typosquat
/// too): `run_license_prefetch`'s join is a deliberate tradeoff justified by its four small
/// tier-3 ecosystems and license violations needing to appear immediately, but typosquat's
/// fan-out covers all eight major deps.dev ecosystems, can cost up to `2 + 2N`
/// sequential-per-candidate deps.dev round trips per dependency, and its diagnostic is only an
/// opt-in, best-effort `Severity::Hint` — gating real OSV/outdated diagnostics on it would
/// violate spec 071 NFR-001. `fetch_timeout` bounds the pre-fetch itself and is taken as
/// the caller's spawn-time value (matching every other background task's timeout parameter).
/// See [`spawn_prefetch_and_republish`]'s doc for the rest of the shared
/// spawn/republish/panic-supervision shape.
fn spawn_typosquat_prefetch_and_republish(
    uri: Uri,
    state: Arc<ServerState>,
    client: Client,
    ecosystem: Arc<dyn Ecosystem>,
    config: Arc<RwLock<DepsConfig>>,
    fetch_timeout: FetchTimeout,
) -> tokio::task::AbortHandle {
    let prefetch =
        run_typosquat_prefetch(uri.clone(), Arc::clone(&state), ecosystem, fetch_timeout);
    spawn_prefetch_and_republish(uri, state, client, config, "typosquat", prefetch)
}

/// Spawns [`run_gossip_prefetch`] via [`spawn_prefetch_and_republish`] — GOSSIP (issue #1456,
/// spec 072) migrated from a bare `tokio::spawn` to [`spawn_supervised`] by issue #1476 finding
/// #4, mirroring [`spawn_typosquat_prefetch_and_republish`]'s panic supervision. See that
/// function's doc for the rest of the shared spawn/republish/panic-supervision shape, and
/// [`ServerState::track_gossip_task`]'s doc (critic S1) for why this one's superseded-task
/// handling deliberately differs from typosquat's.
fn spawn_gossip_prefetch_and_republish(
    uri: Uri,
    state: Arc<ServerState>,
    client: Client,
    ecosystem: Arc<dyn Ecosystem>,
    config: Arc<RwLock<DepsConfig>>,
    fetch_timeout: FetchTimeout,
) -> tokio::task::AbortHandle {
    let prefetch = run_gossip_prefetch(uri.clone(), Arc::clone(&state), ecosystem, fetch_timeout);
    spawn_prefetch_and_republish(uri, state, client, config, "GOSSIP", prefetch)
}

/// Every currently open document's `Uri` paired with its resolved [`Ecosystem`] — shared
/// enumeration behind [`trigger_gossip_prefetch_for_open_documents`] and
/// [`trigger_typosquat_prefetch_for_open_documents`]. A document whose ecosystem has since been
/// unregistered (should not happen in practice) is silently skipped rather than panicking.
fn open_documents_with_ecosystem(state: &Arc<ServerState>) -> Vec<(Uri, Arc<dyn Ecosystem>)> {
    // Critic M3: collects every key into an owned `Vec` — and so drops every `documents.iter()`
    // shard guard — *before* the second pass below takes its own `documents.get` guard via
    // `with_document`, rather than chaining both lazily in one iterator (which would call
    // `with_document` on a shard `iter()` is still holding a read guard on).
    let uris: Vec<Uri> = state
        .documents
        .iter()
        .map(|entry| entry.key().clone())
        .collect();
    uris.into_iter()
        .filter_map(|uri| {
            let ecosystem_id = state.with_document(&uri, |doc| doc.ecosystem)?;
            let ecosystem = state.ecosystem_registry.get(ecosystem_id)?;
            Some((uri, ecosystem))
        })
        .collect()
}

/// Triggers the GOSSIP pre-fetch for every currently open document (issue #1456, spec 072)
/// — intended to be called once, from `Backend::did_change_configuration`, exactly when
/// `policy.gossip.enabled` transitions from `false` to `true`, mirroring
/// [`trigger_typosquat_prefetch_for_open_documents`]'s identical rationale and shape. Fires-and-
/// forgets one [`spawn_gossip_prefetch_and_republish`] per document, registering each task's
/// handle (issue #1476 finding #4) so `did_close` can still cancel it — this function itself
/// returns as soon as every per-document task is spawned and tracked, without waiting for any
/// of them to resolve.
pub(crate) async fn trigger_gossip_prefetch_for_open_documents(
    state: &Arc<ServerState>,
    client: &Client,
    config: Arc<RwLock<DepsConfig>>,
    fetch_timeout: FetchTimeout,
) {
    for (uri, ecosystem) in open_documents_with_ecosystem(state) {
        let gossip_generation = state.next_gossip_task_generation();
        let gossip_task = spawn_gossip_prefetch_and_republish(
            uri.clone(),
            Arc::clone(state),
            client.clone(),
            ecosystem,
            Arc::clone(&config),
            fetch_timeout,
        );
        state
            .track_gossip_task(uri, gossip_generation, gossip_task)
            .await;
    }
}

/// Triggers the typosquat pre-fetch for every currently open document (issue #1437 M1) —
/// intended to be called once, from `Backend::did_change_configuration`, exactly when
/// `policy.typosquat.enabled` transitions from `false` to `true`, so an already-open
/// document picks up the signal immediately instead of waiting for its next edit or
/// reopen. Fires-and-forgets one [`spawn_typosquat_prefetch_and_republish`] per document —
/// this function itself returns as soon as every per-document task is spawned, without
/// waiting for any of them to resolve.
pub(crate) async fn trigger_typosquat_prefetch_for_open_documents(
    state: &Arc<ServerState>,
    client: &Client,
    config: Arc<RwLock<DepsConfig>>,
    fetch_timeout: FetchTimeout,
) {
    for (uri, ecosystem) in open_documents_with_ecosystem(state) {
        // Seeds `PackageSignals::typosquat_checked_names` from the current content (issue
        // #1455 critic S1), mirroring the open path — this call always spawns regardless
        // (the feature just transitioned on, so every open document needs its first check),
        // but the *next* debounced edit still needs a real baseline to gate against.
        if let Some(mut doc) = state.documents.get_mut(&uri) {
            let current_names = current_declared_names(&doc, ecosystem.formatter());
            doc.signals
                .typosquat_checked_names
                .refresh_from(current_names);
        }
        let typosquat_generation = state.next_typosquat_task_generation();
        let typosquat_task = spawn_typosquat_prefetch_and_republish(
            uri.clone(),
            Arc::clone(state),
            client.clone(),
            ecosystem,
            Arc::clone(&config),
            fetch_timeout,
        );
        // Only registers the task handle (issue #1455 batch item 1) — does not await the
        // pre-fetch itself, preserving this function's own "returns as soon as every
        // per-document task is spawned" contract.
        state
            .track_typosquat_task(uri, typosquat_generation, typosquat_task)
            .await;
    }
}

/// Triggers an OSV phase A + phase B rescan for every currently open document (issue #1517
/// critique S5) — intended to be called once, from `Backend::did_change_configuration`,
/// exactly when the OSV latest-check becomes effectively enabled
/// (`policy.diagnostics.vulnerabilities_enabled && !policy.network.offline` transitions from
/// `false` to `true`), mirroring [`trigger_typosquat_prefetch_for_open_documents`]'s rationale:
/// toggling either flag is not a parse-affecting config change (`config::reparse_scope`), so it
/// schedules no reparse/refetch of its own, and without this trigger an already-open document's
/// `latest_status` stays permanently empty (`Unverified` for every outdated dependency, per
/// [`deps_core::lsp_helpers::latest_verdict`]'s fail-closed contract) until its next edit or
/// reopen.
///
/// Unlike the typosquat/gossip triggers, this fires-and-forgets a single [`spawn_supervised`]
/// task per document that runs phase A, then (if it produced a result) phase B, then republishes
/// both the inlay-hint/code-lens refresh and diagnostics for that document — the full commit
/// shape [`await_and_commit_osv_phase_b`] gives the ordinary edit paths, since a phase-B commit
/// changes more than just the diagnostics set. Not registered with a generation-ordered task
/// registry (unlike typosquat/gossip): this is a one-off catch-up per enable transition, not a
/// per-edit debounced signal that a later edit could supersede, and every commit site it feeds
/// is already staleness-guarded by `resolved_versions_generation`/content matching, so a document
/// closed mid-rescan simply finds nothing left to commit against.
pub(crate) async fn trigger_osv_rescan_for_open_documents(
    state: &Arc<ServerState>,
    client: &Client,
    config: Arc<RwLock<DepsConfig>>,
    fetch_timeout: FetchTimeout,
) {
    for (uri, ecosystem) in open_documents_with_ecosystem(state) {
        let state = Arc::clone(state);
        let client = client.clone();
        let config = Arc::clone(&config);
        spawn_supervised(
            async move {
                let ecosystem_id = ecosystem.ecosystem_id();
                let Some(phase_a_result) = run_osv_scan_phase_a(
                    uri.clone(),
                    Arc::clone(&state),
                    Arc::clone(&ecosystem),
                    fetch_timeout,
                )
                .await
                else {
                    return;
                };
                run_osv_phase_b_and_commit(
                    &uri,
                    &state,
                    ecosystem_id,
                    ecosystem.formatter(),
                    fetch_timeout,
                    phase_a_result,
                )
                .await;
                state.spawn_refresh_requests(&client);
                let dep_count = diagnostics::document_dependency_count(&state, &uri);
                diagnostics::publish_document_diagnostics(
                    &state, &client, &uri, &config, dep_count,
                )
                .await;
            }
            .instrument(tracing::Span::current()),
            |e| {
                tracing::error!(
                    "OSV rescan-on-enable panicked ({e}); a document's latest-check status may \
                     be stale until its next edit or reopen"
                );
            },
        );
    }
}

/// The open documents whose ecosystem needs a dedicated tier-3 license fetch; the rest get
/// license data on the hot path and have nothing to catch up on.
fn open_tier3_license_documents(state: &Arc<ServerState>) -> Vec<(Uri, Arc<dyn Ecosystem>)> {
    open_documents_with_ecosystem(state)
        .into_iter()
        .filter(|(_, ecosystem)| ecosystem.license_source().requires_dedicated_fetch())
        .collect()
}

/// Starts the tier-3 license pre-fetch for every open document whose ecosystem needs a
/// dedicated license fetch (issue #1831) — intended to be called once, from
/// `Backend::did_change_configuration`, exactly when `license_policy` transitions from empty to
/// non-empty. [`run_license_prefetch`] deliberately does nothing under an empty policy (#1407),
/// so without this trigger an already-open document would keep its license-less state until its
/// next edit or reopen. Fires-and-forgets one supervised task per document, like
/// [`trigger_osv_rescan_for_open_documents`].
pub(crate) async fn trigger_license_prefetch_for_open_documents(
    state: &Arc<ServerState>,
    client: &Client,
    config: Arc<RwLock<DepsConfig>>,
    fetch_timeout: FetchTimeout,
) {
    for (uri, ecosystem) in open_tier3_license_documents(state) {
        // Owed until a fetch round completes, even if this prefetch's result is dropped as stale.
        if let Some(mut doc) = state.documents.get_mut(&uri) {
            doc.set_license_refresh(LicenseRefresh::Pending);
        }
        let state = Arc::clone(state);
        let client = client.clone();
        let config = Arc::clone(&config);
        spawn_supervised(
            async move {
                run_license_prefetch(uri.clone(), Arc::clone(&state), ecosystem, fetch_timeout)
                    .await;
                let dep_count = diagnostics::document_dependency_count(&state, &uri);
                diagnostics::publish_document_diagnostics(
                    &state, &client, &uri, &config, dep_count,
                )
                .await;
            }
            .instrument(tracing::Span::current()),
            |e| {
                tracing::error!(
                    "license pre-fetch-on-policy-enable panicked ({e}); a document's license \
                     data may be missing until its next edit or reopen"
                );
            },
        );
    }
}

/// Why a request could not get its document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DocumentUnavailable {
    /// No static route handles the file, and the claim probe declined it or a cold-start gate
    /// (disabled, rate-limited) skipped the probe. Ordinary traffic for a file such as
    /// `rustfmt.toml`, not a failure.
    Unsupported,
    /// A statically routed file was not loaded because `cold_start.enabled` is off: user
    /// configuration, not a load failure.
    ColdStartDisabled,
    /// A statically routed file could not be loaded (rate-limited, unreadable, rejected).
    NotLoaded,
    /// An open or cold start of this document is still in flight and the document is not tracked
    /// yet. Not a failure: the reservation is shared, so the in-flight load can be a `didOpen` or
    /// another handler's concurrent cold start.
    LoadInFlight,
}

/// Ensures a document is loaded in state; see `load_document` for the typed reason a load can
/// fail.
///
/// This function is idempotent - calling it multiple times with the
/// same URI is safe and will only load once.
///
/// # Returns
///
/// * `true` - Document is now loaded (either already existed or was just loaded)
/// * `false` - Document could not be loaded (unsupported file type, read error, etc.)
///
/// # Examples
///
/// ```no_run
/// use deps_lsp::document::ensure_document_loaded;
/// use deps_lsp::document::ServerState;
/// use tower_lsp_server::ls_types::Uri;
/// use std::sync::Arc;
///
/// # async fn example(
/// #     uri: &Uri,
/// #     state: Arc<ServerState>,
/// #     client: tower_lsp_server::Client,
/// #     config: Arc<tokio::sync::RwLock<deps_lsp::config::DepsConfig>>,
/// # ) {
/// let loaded = ensure_document_loaded(uri, state, client, config).await;
/// if loaded {
///     println!("Document is available for processing");
/// }
/// # }
/// ```
pub async fn ensure_document_loaded(
    uri: &Uri,
    state: Arc<ServerState>,
    client: Client,
    config: Arc<RwLock<DepsConfig>>,
) -> bool {
    load_document(uri, state, client, config).await.is_ok()
}

/// Whether a declaring file could make an ecosystem claim `uri`: only a local TOML file no static
/// route handles can be a settings-declared version catalog.
// ASSUMPTION: Gradle is the only ecosystem with a content claim, so only TOML opens are remembered.
fn is_claim_candidate(state: &ServerState, uri: &Uri) -> bool {
    crate::lsp_types_interop::from_lsp_uri(uri)
        .filter(|url| state.ecosystem_registry.for_uri(url).is_none())
        .and_then(|url| deps_core::lockfile::resolve_manifest_file_path(&url))
        .is_some_and(|path| deps_core::gradle_layout::is_version_catalog_file(&path))
}

/// `Ok` when a document is tracked for `uri`, [`DocumentUnavailable::NotLoaded`] otherwise.
fn require_loaded(state: &ServerState, uri: &Uri) -> std::result::Result<(), DocumentUnavailable> {
    state
        .get_document(uri)
        .is_some()
        .ok_or(DocumentUnavailable::NotLoaded)
}

/// Loads `uri` from disk into `state` unless it is already tracked.
///
/// The route is classified before the cold-start gates only to pick the log level: a file no
/// ecosystem handles is still rate limited, but is reported at debug; only a statically routed
/// file that fails to load warns.
///
/// If the document exists in state this is a no-op; otherwise it is read, parsed, stored, and a
/// background fetch task is spawned.
///
/// # Errors
///
/// [`DocumentUnavailable`] says why no document is tracked on return.
#[tracing::instrument(skip_all, fields(uri = ?uri), level = "debug")]
pub(crate) async fn load_document(
    uri: &Uri,
    state: Arc<ServerState>,
    client: Client,
    config: Arc<RwLock<DepsConfig>>,
) -> std::result::Result<(), DocumentUnavailable> {
    if state.get_document(uri).is_some() {
        tracing::debug!("Document already loaded: {:?}", uri);
        return Ok(());
    }

    // Reserved before any await below: a `didOpen` arriving meanwhile supersedes this cold start
    // and a `didClose` cancels it, so the disk content can neither overwrite the editor's nor
    // resurrect a closed document (#2036). `None`: an open already owns this URI.
    let Some(reservation) = state.try_reserve_cold_start(uri) else {
        tracing::debug!(
            "An open or cold start is in flight, skipping cold start: {:?}",
            uri
        );
        return require_loaded(&state, uri).map_err(|_| DocumentUnavailable::LoadInFlight);
    };

    let Some(domain_uri) = crate::lsp_types_interop::from_lsp_uri(uri) else {
        tracing::debug!("URI is not representable as a url::Url: {:?}", uri);
        return Err(DocumentUnavailable::Unsupported);
    };
    let statically_routed = state.ecosystem_registry.for_uri(&domain_uri).is_some();

    // Clone cold start config before async operations to release lock
    let cold_start_config = { config.read().await.cold_start.clone() };

    if !cold_start_config.enabled {
        tracing::debug!("Cold start disabled via configuration: {:?}", uri);
        return Err(if statically_routed {
            DocumentUnavailable::ColdStartDisabled
        } else {
            DocumentUnavailable::Unsupported
        });
    }

    if !state.cold_start_limiter.allow_cold_start(uri) {
        return Err(if statically_routed {
            tracing::warn!("Cold start rate limited: {:?}", uri);
            DocumentUnavailable::NotLoaded
        } else {
            tracing::debug!("Cold start rate limited: {:?}", uri);
            DocumentUnavailable::Unsupported
        });
    }

    let resolved = match reserve_and_resolve(&state, uri, Some(reservation)).await {
        Ok(resolved) => resolved,
        Err(error) => {
            tracing::debug!(%error, "Unsupported file type: {:?}", uri);
            return Err(DocumentUnavailable::Unsupported);
        }
    };
    let domain_uri = resolved.domain_uri.clone();

    tracing::info!("Loading document from disk (cold start): {:?}", uri);
    let content = match load_document_from_disk(&domain_uri).await {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!("Failed to load document {:?}: {}", uri, e);
            client
                .log_message(MessageType::WARNING, format!("Could not load file: {e}"))
                .await;
            return Err(DocumentUnavailable::NotLoaded);
        }
    };

    // `version: None` — content came from disk, not an LSP didOpen, so there is no
    // client-tracked version to record (see `DocumentState::version` and the
    // cold-start refusal in `handlers::code_lens`).
    match open_with_reservation(
        resolved,
        uri.clone(),
        content,
        None,
        Arc::clone(&state),
        client.clone(),
        Arc::clone(&config),
    )
    .await
    {
        Ok(opened) => {
            if let Some(change) = opened {
                state
                    .register_change_task(uri.clone(), change.task, change.stamp)
                    .await;
            }
            tracing::info!("Document loaded successfully from disk: {:?}", uri);
            require_loaded(&state, uri)
        }
        Err(e) => {
            tracing::warn!("Failed to process loaded document {:?}: {}", uri, e);
            Err(DocumentUnavailable::NotLoaded)
        }
    }
}

/// `didClose` of `uri`: forgets it, removes its document publishing empty diagnostics through
/// `send`, and cancels its background task.
pub(crate) async fn close_document<S, SFut>(state: &ServerState, uri: &Uri, send: S)
where
    S: FnOnce(Uri, Vec<tower_lsp_server::ls_types::Diagnostic>) -> SFut,
    SFut: std::future::Future<Output = ()>,
{
    // Forgotten on both sides of the removal: before it, so a re-route that has reserved the
    // URI finds nothing to open; after it, so a re-route that was untracking the document leaves
    // no entry behind.
    state.forget_unrouted_open(uri);
    diagnostics::clear_diagnostics_on_close(state, uri, send).await;
    state.cancel_background_task(uri).await;
    state.forget_unrouted_open(uri);
}

/// Re-checks the content-aware claims after a declaring file changed (#2180): drops the claimed
/// documents nobody claims any more, publishing empty diagnostics for them, and opens the
/// remembered unhandled documents that are now claimed, with the editor's latest text.
pub(crate) async fn reroute_claimed_documents(
    state: &Arc<ServerState>,
    client: &Client,
    config: &Arc<RwLock<DepsConfig>>,
) {
    if let Some(plan) = plan_reroute(state).await {
        apply_reroute(plan, state, client, config).await;
    }
}

/// Which documents the re-checked claims drop and gain, decided from a snapshot.
struct ReroutePlan {
    /// With the open each decision was made about, so a reopened URI is left alone.
    dropped: Vec<(Uri, url::Url, OpenEpoch)>,
    gained: Vec<(Uri, url::Url)>,
}

async fn plan_reroute(state: &Arc<ServerState>) -> Option<ReroutePlan> {
    for id in state.ecosystem_registry.ecosystem_ids() {
        if let Some(ecosystem) = state.ecosystem_registry.get(id) {
            ecosystem.invalidate_claims();
        }
    }

    // Open documents no static rule routes are tracked only because they were claimed.
    let claimed: Vec<(Uri, url::Url, OpenEpoch)> = state
        .documents
        .iter()
        .filter_map(|entry| {
            let domain_uri = crate::lsp_types_interop::from_lsp_uri(entry.key())?;
            state
                .ecosystem_registry
                .for_uri(&domain_uri)
                .is_none()
                .then(|| (entry.key().clone(), domain_uri, entry.value().open_epoch()))
        })
        .collect();
    let unhandled: Vec<(Uri, url::Url)> = state
        .remembered_unrouted_opens()
        .into_iter()
        .filter_map(|uri| {
            let domain_uri = crate::lsp_types_interop::from_lsp_uri(&uri)?;
            Some((uri, domain_uri))
        })
        .collect();

    let probe_state = Arc::clone(state);
    let probed = tokio::task::spawn_blocking(move || {
        let is_claimed = |url: &url::Url| claim_for(&probe_state, url).is_some();
        let dropped: Vec<_> = claimed
            .into_iter()
            .filter(|(_, url, _)| !is_claimed(url))
            .collect();
        let gained: Vec<_> = unhandled
            .into_iter()
            .filter(|(_, url)| is_claimed(url))
            .collect();
        (dropped, gained)
    })
    .await;
    match probed {
        Ok((dropped, gained)) => Some(ReroutePlan { dropped, gained }),
        Err(error) => {
            tracing::error!(%error, "re-routing the declared manifests failed");
            None
        }
    }
}

/// Opens the remembered unhandled `uri` with the editor's latest text, unless it was closed or
/// opened again meanwhile.
async fn open_remembered(
    uri: &Uri,
    state: &Arc<ServerState>,
    client: &Client,
    config: &Arc<RwLock<DepsConfig>>,
) {
    // Reserved before the entry is read: a close that forgets it first leaves nothing to open,
    // and one that follows removes the reservation, so the open cannot land.
    let Some(reservation) = state.try_reserve_cold_start(uri) else {
        return;
    };
    let Some((content, version)) = state.unrouted_open(uri) else {
        return;
    };
    let resolved = match reserve_and_resolve(state, uri, Some(reservation)).await {
        Ok(resolved) => resolved,
        Err(error) => {
            tracing::debug!(?uri, %error, "the claimed document was not opened");
            return;
        }
    };
    match open_with_reservation(
        resolved,
        uri.clone(),
        content,
        version,
        Arc::clone(state),
        client.clone(),
        Arc::clone(config),
    )
    .await
    {
        Ok(Some(change)) => {
            state.forget_unrouted_open(uri);
            state
                .register_change_task(uri.clone(), change.task, change.stamp)
                .await;
        }
        Ok(None) => tracing::debug!(?uri, "claimed open superseded"),
        Err(error) => tracing::warn!(?uri, %error, "could not open the claimed document"),
    }
}

async fn apply_reroute(
    plan: ReroutePlan,
    state: &Arc<ServerState>,
    client: &Client,
    config: &Arc<RwLock<DepsConfig>>,
) {
    let ReroutePlan { dropped, gained } = plan;
    for (uri, _, epoch) in &dropped {
        // Remembered under the document guard, so a close cannot have removed it in between;
        // a close that comes later forgets it again.
        let untracked = state
            .documents
            .get(uri)
            .filter(|doc| doc.open_epoch() == *epoch)
            .map(|doc| {
                if doc.version.is_some() {
                    state.remember_unrouted_open(uri, &doc.content, doc.version);
                }
            });
        if untracked.is_none() {
            continue;
        }
        tracing::info!(?uri, "no longer declared; untracking");
        diagnostics::clear_diagnostics_on_close(state, uri, |uri, cleared| {
            client.publish_diagnostics(uri, cleared, None)
        })
        .await;
        state.cancel_background_task(uri).await;
    }
    for (uri, _) in &gained {
        open_remembered(uri, state, client, config).await;
    }
    if !(dropped.is_empty() && gained.is_empty()) {
        state.spawn_refresh_requests(client);
    }
}

/// An open whose ecosystem is resolved while its reservation is already visible to `capture_open_epoch`.
pub(crate) struct ResolvedOpen<'a> {
    /// The open's reservation, held until the document is inserted.
    pub reservation: OpenReservation<'a>,
    /// Ecosystem that handles the document.
    pub ecosystem: Arc<dyn Ecosystem>,
    /// The URI as a `url::Url`.
    pub domain_uri: url::Url,
}

fn unsupported_ecosystem(uri: &Uri) -> deps_core::error::DepsError {
    deps_core::error::DepsError::UnsupportedEcosystem(deps_core::redact::url_for_tracing(
        uri.as_str(),
    ))
}

/// The ecosystem of `uri` for an open: static routing, else a content-aware claim probed on the
/// blocking pool so a runtime worker never waits on the filesystem (#2161).
async fn resolve_open_ecosystem(
    state: &Arc<ServerState>,
    uri: &url::Url,
) -> Option<Arc<dyn Ecosystem>> {
    if let Some(ecosystem) = state.ecosystem_registry.for_uri(uri) {
        return Some(ecosystem);
    }
    let state = Arc::clone(state);
    let uri = uri.clone();
    tokio::task::spawn_blocking(move || claim_for(&state, &uri))
        .await
        .ok()
        .flatten()
}

/// The content-aware route of `uri`, bounded by its workspace folder. Blocking.
fn claim_for(state: &ServerState, uri: &url::Url) -> Option<Arc<dyn Ecosystem>> {
    let bound = deps_core::lockfile::resolve_manifest_file_path(uri)
        .and_then(|path| state.claim_bound(&path));
    state
        .ecosystem_registry
        .for_uri_blocking(uri, bound.as_ref())
}

/// Reserves the open (reusing `reservation` when given), then resolves its ecosystem.
///
/// The reservation is taken before the first await, so `capture_open_epoch` sees the open while
/// the probe runs and a racing `didChange` is committed under `SameOpen`. On error, or when the
/// future is dropped, the reservation is released.
///
/// # Errors
///
/// `UnsupportedEcosystem` when no ecosystem handles `uri`.
pub(crate) async fn reserve_and_resolve<'a>(
    state: &'a Arc<ServerState>,
    uri: &Uri,
    reservation: Option<OpenReservation<'a>>,
) -> Result<ResolvedOpen<'a>> {
    // A URI shape `url::Url` rejects is treated as "no ecosystem handles this URI".
    let domain_uri = crate::lsp_types_interop::from_lsp_uri(uri);
    let reservation = reservation.unwrap_or_else(|| state.reserve_open(uri));
    let Some(domain_uri) = domain_uri else {
        tracing::debug!("URI is not representable as a url::Url: {:?}", uri);
        return Err(unsupported_ecosystem(uri));
    };
    let Some(ecosystem) = resolve_open_ecosystem(state, &domain_uri).await else {
        tracing::debug!("No ecosystem handler for {:?}", uri);
        return Err(unsupported_ecosystem(uri));
    };
    Ok(ResolvedOpen {
        reservation,
        ecosystem,
        domain_uri,
    })
}

/// Ecosystem of a tracked document, else the static route; performs no I/O.
pub(crate) fn tracked_ecosystem(
    state: &ServerState,
    uri: &Uri,
    domain_uri: &url::Url,
) -> Option<Arc<dyn Ecosystem>> {
    let stored = state
        .get_document(uri)
        .and_then(|doc| state.ecosystem_registry.get(doc.ecosystem));
    stored.or_else(|| state.ecosystem_registry.for_uri(domain_uri))
}

/// Ecosystem for a change: tracked, else probed only while an open of `uri` is in flight.
pub(crate) async fn change_ecosystem(
    state: &Arc<ServerState>,
    uri: &Uri,
    domain_uri: &url::Url,
) -> Option<Arc<dyn Ecosystem>> {
    if let Some(ecosystem) = tracked_ecosystem(state, uri, domain_uri) {
        return Some(ecosystem);
    }
    state.capture_open_epoch(uri)?;
    resolve_open_ecosystem(state, domain_uri).await
}

#[cfg(all(test, feature = "gradle"))]
#[path = "lifecycle_claimed_open_tests.rs"]
mod claimed_open_tests;

#[cfg(all(test, feature = "gradle"))]
#[path = "lifecycle_change_during_open_tests.rs"]
mod change_during_open_tests;

#[cfg(all(test, feature = "gradle"))]
#[path = "lifecycle_oversized_open_tests.rs"]
mod oversized_open_tests;

#[cfg(all(test, feature = "pypi"))]
#[path = "lifecycle_rekey_signals_tests.rs"]
mod rekey_signals_tests;

#[cfg(all(test, feature = "npm"))]
#[path = "lifecycle_open_epoch_tests.rs"]
mod open_epoch_tests;

#[cfg(test)]
#[cfg(any(feature = "cargo", feature = "dart"))]
#[path = "lifecycle_commit_lineage_tests.rs"]
mod commit_lineage_tests;

#[cfg(all(test, feature = "gradle"))]
#[path = "lifecycle_reroute_tests.rs"]
mod reroute_tests;

#[cfg(test)]
#[path = "lifecycle_load_in_flight_tests.rs"]
mod load_in_flight_tests;

#[cfg(all(test, feature = "npm"))]
#[path = "lifecycle_open_window_tests.rs"]
mod open_window_tests;

#[cfg(all(test, feature = "npm"))]
#[path = "lifecycle_refresh_tests.rs"]
mod refresh_tests;

#[cfg(all(
    test,
    any(feature = "npm", feature = "cargo", feature = "github-actions")
))]
#[path = "lifecycle_initial_fetch_tests.rs"]
mod initial_fetch_tests;

#[cfg(test)]
mod tests {
    use super::super::diff::drop_cache_for_forced_refetch;
    #[cfg(feature = "cargo")]
    use super::super::fetch::ChangeFetch;
    use super::*;
    use deps_core::ConcreteVersion;
    use deps_core::EcosystemId;
    #[cfg(feature = "cargo")]
    use deps_core::Registry;
    use deps_core::RemovalStatus;
    #[cfg(feature = "cargo")]
    use deps_engine::classify::fetch::{FailureSummary, FetchResult};
    // Only the cargo-gated tests below sleep or time out on a bare `Duration`
    // (go_tests imports its own `tokio::time::Duration` locally instead).
    #[cfg(feature = "cargo")]
    use std::collections::HashSet;
    #[cfg(feature = "cargo")]
    use std::time::Duration;

    /// Issue #1831: the empty->non-empty license-policy catch-up must target only open
    /// documents of tier-3 (dedicated-fetch) ecosystems, never e.g. Cargo.
    #[cfg(all(feature = "cargo", feature = "dart"))]
    #[test]
    fn open_tier3_license_documents_selects_only_dedicated_fetch_ecosystems() {
        deps_core::test_util::block_on_guarded(async {
            let state = Arc::new(ServerState::new());
            for (path, content, id) in [
                (
                    "/test/pubspec.yaml",
                    "dependencies:\n  http: ^1.0.0\n",
                    EcosystemId::Dart,
                ),
                (
                    "/test/Cargo.toml",
                    "[dependencies]\nserde = \"1\"\n",
                    EcosystemId::Cargo,
                ),
            ] {
                let url = deps_core::test_util::test_uri(path);
                let ecosystem = state.ecosystem_registry.for_uri(&url).expect("ecosystem");
                let parse_result = Arc::clone(&ecosystem)
                    .parse_manifest(content, &url)
                    .await
                    .expect("parse");
                state.update_document(
                    crate::lsp_types_interop::to_lsp_uri(&url),
                    DocumentState::new_from_parse_result(id, content.to_string(), parse_result),
                );
            }

            let selected = open_tier3_license_documents(&state);

            assert_eq!(selected.len(), 1);
            assert_eq!(selected[0].1.ecosystem_id(), EcosystemId::Dart);
        });
    }

    fn both_osv_checks() -> [OsvChecks; 2] {
        [
            OsvChecks::resolve(false, deps_core::NetworkMode::Online),
            OsvChecks::resolve(true, deps_core::NetworkMode::Online),
        ]
    }

    /// Issue #1407 R1: exhaustive truth table over `change_task_triggers`'s inputs, so a future edit can't silently reintroduce the regression
    /// this fix closed (a trigger nested inside the "lock file resolved something"
    /// guard, which is always false for Gradle/Deno and for Dart/Swift before their
    /// first resolve). No feature gate needed — pure function, no ecosystem I/O.
    ///
    /// No `license_policy_non_empty` input any more (code-review should-fix): that
    /// precondition moved inside `run_license_prefetch` itself, so it is no longer
    /// part of this function's own formula.
    #[test]
    fn change_task_triggers_truth_table() {
        for diff_needs_rescan in [false, true] {
            for resolved_changed in [false, true] {
                for osv_checks in both_osv_checks() {
                    for (requires_dedicated_fetch, license_refresh) in [
                        (false, LicenseRefresh::Settled),
                        (false, LicenseRefresh::Pending),
                        (true, LicenseRefresh::Settled),
                        (true, LicenseRefresh::Pending),
                    ] {
                        let (osv, license) = change_task_triggers(
                            ResolvedVersionMove {
                                diff_needs_rescan,
                                resolved_changed,
                            },
                            ChangeTaskTriggerGates {
                                osv_checks,
                                requires_dedicated_fetch,
                                license_refresh,
                            },
                        );
                        let any_resolved_move = diff_needs_rescan || resolved_changed;
                        assert_eq!(
                            osv,
                            osv_checks.is_active() && any_resolved_move,
                            "osv mismatch for diff={diff_needs_rescan} resolved={resolved_changed} \
                             osv_checks={osv_checks:?} tier3={requires_dedicated_fetch}"
                        );
                        assert_eq!(
                            license,
                            (license_refresh == LicenseRefresh::Pending || resolved_changed)
                                && requires_dedicated_fetch,
                            "license mismatch for diff={diff_needs_rescan} resolved={resolved_changed} \
                             osv_checks={osv_checks:?} tier3={requires_dedicated_fetch}"
                        );
                    }
                }
            }
        }
    }

    /// Issue #1517 critique S5: exhaustive truth table over `osv_phase_a_should_run`'s three
    /// boolean inputs — phase A must run whenever either `needs_osv_rescan` fires, or
    /// vulnerabilities checking is enabled and a registry refetch is actually about to happen
    /// (`deps_to_fetch` non-empty), independent of `needs_osv_rescan`'s own manifest-diff/
    /// lock-file-derived value.
    #[test]
    fn osv_phase_a_should_run_truth_table() {
        for needs_osv_rescan in [false, true] {
            for osv_checks in both_osv_checks() {
                for deps_to_fetch_is_empty in [false, true] {
                    let actual = osv_phase_a_should_run(
                        needs_osv_rescan,
                        osv_checks,
                        deps_to_fetch_is_empty,
                    );
                    let expected =
                        needs_osv_rescan || (osv_checks.is_active() && !deps_to_fetch_is_empty);
                    assert_eq!(
                        actual, expected,
                        "mismatch for needs_osv_rescan={needs_osv_rescan} \
                         osv_checks={osv_checks:?} \
                         deps_to_fetch_is_empty={deps_to_fetch_is_empty}"
                    );
                }
            }
        }
    }

    /// Issue #1517 critique S5 (negative control): `RefetchPolicy::AllDependencies` refetches
    /// every dependency's cached "latest" (composer `minimum-stability` #1433, routing-only
    /// config changes #592) without touching the manifest text — `needs_osv_rescan` alone stays
    /// `false` here, but phase A must still run because a non-empty `deps_to_fetch` means a
    /// fresh "latest" is coming.
    #[test]
    fn osv_phase_a_should_run_true_for_all_dependencies_refetch_with_no_manifest_diff() {
        assert!(osv_phase_a_should_run(
            false, // needs_osv_rescan: no dependency add/version-change/lock-file move
            OsvChecks::resolve(true, deps_core::NetworkMode::Online),
            false, // deps_to_fetch is non-empty (AllDependencies refetch)
        ));
    }

    /// impl-critic S1 (#1433): a `minimum-stability`-only edit changes no dependency
    /// name/version, so `DependencyDiff` alone reports nothing to fetch — proves
    /// `parse_manifest_for_change`'s own `selection_context_changed` signal catches this case
    /// regardless, which `commit_document_change` escalates to
    /// `RefetchPolicy::AllDependencies` on (see that function's own comment at the call site).
    #[cfg(feature = "composer")]
    #[test]
    fn test_parse_and_commit_detects_minimum_stability_only_change() {
        deps_core::test_util::block_on_guarded(async {
            let state = Arc::new(ServerState::new());
            let url = deps_core::test_util::test_uri("/test/composer.json");
            let uri = crate::lsp_types_interop::to_lsp_uri(&url);
            let ecosystem = state
                .ecosystem_registry
                .get(EcosystemId::Composer)
                .expect("composer ecosystem registered under the composer feature");

            let content1 = r#"{"require": {"symfony/console": "^6.0"}}"#;
            let parse_result1 = Arc::clone(&ecosystem)
                .parse_manifest(content1, &url)
                .await
                .unwrap();
            let doc_state1 = DocumentState::new_from_parse_result(
                EcosystemId::Composer,
                content1.to_string(),
                parse_result1,
            );
            state.update_document(uri.clone(), doc_state1);

            // Same single dependency, same requirement — only `minimum-stability` is new.
            let content2 =
                r#"{"minimum-stability": "alpha", "require": {"symfony/console": "^6.0"}}"#;
            let (diff, selection_context_changed) =
                parse_and_commit(&state, &uri, &ecosystem, content2).await;

            assert!(diff.added.is_empty());
            assert!(diff.removed.is_empty());
            assert!(diff.version_changed.is_empty());
            assert!(
                selection_context_changed,
                "a minimum-stability-only edit must be detected as a selection-context change \
             even though the dependency diff itself is empty"
            );
        });
    }

    /// impl-critic S1 (#1433) mirror case: an edit that touches neither `minimum-stability`
    /// nor any dependency must not spuriously report a selection-context change (which would
    /// force an unnecessary `RefetchPolicy::AllDependencies` on every keystroke).
    #[cfg(feature = "composer")]
    #[test]
    fn test_parse_and_commit_no_selection_context_change_for_unrelated_edit() {
        deps_core::test_util::block_on_guarded(async {
            let state = Arc::new(ServerState::new());
            let url = deps_core::test_util::test_uri("/test/composer.json");
            let uri = crate::lsp_types_interop::to_lsp_uri(&url);
            let ecosystem = state
                .ecosystem_registry
                .get(EcosystemId::Composer)
                .expect("composer ecosystem registered under the composer feature");

            let content1 = r#"{"name": "acme/app", "require": {"symfony/console": "^6.0"}}"#;
            let parse_result1 = Arc::clone(&ecosystem)
                .parse_manifest(content1, &url)
                .await
                .unwrap();
            let doc_state1 = DocumentState::new_from_parse_result(
                EcosystemId::Composer,
                content1.to_string(),
                parse_result1,
            );
            state.update_document(uri.clone(), doc_state1);

            // `name` changes, `minimum-stability` stays absent, the dependency is untouched.
            let content2 = r#"{"name": "acme/renamed", "require": {"symfony/console": "^6.0"}}"#;
            let (diff, selection_context_changed) =
                parse_and_commit(&state, &uri, &ecosystem, content2).await;

            assert!(diff.added.is_empty());
            assert!(diff.removed.is_empty());
            assert!(diff.version_changed.is_empty());
            assert!(
                !selection_context_changed,
                "an edit unrelated to minimum-stability must not report a selection-context change"
            );
        });
    }

    /// Issue #1407 R1 regression case (a)/(c): a pure manifest edit
    /// (`diff_needs_rescan == true`) with no lock file resolved at all (an ecosystem without a
    /// provider, or any ecosystem before its first resolve) must still trigger
    /// the license refresh — before this fix, the trigger was computed only inside
    /// the `!resolved_versions.is_empty()` guard, so it silently stayed `false`
    /// forever for these ecosystems.
    #[test]
    fn change_task_triggers_manifest_edit_alone_triggers_license_with_no_lock_file() {
        let (osv, license) = change_task_triggers(
            ResolvedVersionMove {
                diff_needs_rescan: true, // manifest edit added/changed a dependency
                resolved_changed: false, // no lock file was resolved at all
            },
            ChangeTaskTriggerGates {
                osv_checks: OsvChecks::resolve(false, deps_core::NetworkMode::Online),
                requires_dedicated_fetch: true, // a tier-3 ecosystem
                license_refresh: LicenseRefresh::Pending, // set by the commit of the edit
            },
        );
        assert!(
            !osv,
            "vulnerabilities disabled must suppress the OSV rescan"
        );
        assert!(
            license,
            "a manifest-only edit must still trigger the license refresh even with no \
             lock file resolved and vulnerabilities disabled"
        );
    }

    /// Issue #1407 R1, critic M1: call-site regression guard, exercised through the real
    /// `handle_document_open`/`handle_document_change` pipeline rather than
    /// `change_task_triggers` in isolation — protects the *placement* of the trigger
    /// computation inside `run_document_change_task`, not just its formula. A Gradle document
    /// without a `gradle.lockfile` resolves nothing (`load_resolved_versions` returns empty
    /// maps), so before this fix the trigger — nested inside the
    /// `!resolved_versions.is_empty()` guard — could never fire for a Gradle manifest
    /// edit; a future refactor that reintroduced that nesting would keep
    /// `change_task_triggers`'s own unit tests green while silently regressing this.
    ///
    /// Network-free: the added dependency uses Gradle's `4.+` dynamic-version syntax,
    /// which `resolve_in_use_version`'s `concrete_pin_version` fallback rejects (it
    /// contains `+`, which is dynamic for Gradle),
    /// so `tier3_license_targets` produces zero targets and `run_license_prefetch`
    /// returns before any network call — this test only needs the generation bump that
    /// precedes that call, not the fetch itself.
    #[cfg(feature = "gradle")]
    #[test]
    fn test_gradle_manifest_edit_bumps_generation_with_vulnerabilities_disabled() {
        deps_core::test_util::block_on_guarded(async {
            use crate::test_utils::test_helpers::create_test_client_and_config;
            use std::time::Duration;

            let state = Arc::new(ServerState::new());
            state.set_license_policy(deps_core::LicensePolicy::new(
                vec!["MIT".to_string()],
                vec![],
            ));

            let url = deps_core::test_util::test_uri("/test/build.gradle.kts");
            let uri = crate::lsp_types_interop::to_lsp_uri(&url);
            let original_content = "dependencies {\n}\n".to_string();

            let (client, config) = create_test_client_and_config();
            config
                .write()
                .await
                .policy
                .diagnostics
                .vulnerabilities_enabled = false;
            open_document_task(
                uri.clone(),
                original_content,
                Some(1),
                state.clone(),
                client,
                config,
            )
            .await
            .expect("initial open should succeed")
            .await
            .expect("initial open's background task must not panic");

            let generation_before = state
                .get_document(&uri)
                .unwrap()
                .signals
                .resolved_versions_generation;

            let edited_content =
                "dependencies {\n    implementation(\"com.squareup.okhttp3:okhttp:4.+\")\n}\n"
                    .to_string();
            let (client, config) = create_test_client_and_config();
            config
                .write()
                .await
                .policy
                .diagnostics
                .vulnerabilities_enabled = false;
            let task = handle_document_change(
                uri.clone(),
                edited_content,
                Some(2),
                state.clone(),
                client,
                config,
            )
            .await
            .expect("manifest edit adding a dependency should be accepted")
            .expect("document is open");

            tokio::time::timeout(Duration::from_secs(10), task)
                .await
                .expect(
                    "background task must complete promptly (network-free: the dynamic \
                 version resolves no license target)",
                )
                .expect("background task must not panic");

            let generation_after = state
                .get_document(&uri)
                .unwrap()
                .signals
                .resolved_versions_generation;
            assert_ne!(
                generation_before, generation_after,
                "a manifest edit adding a dependency to a lockless Gradle document, with \
             vulnerabilities disabled, must still bump resolved_versions_generation for \
             its license refresh (issue #1407 R1) — even though the OSV rescan itself \
             stays off and the Gradle document has no lock file to resolve from"
            );
        });
    }

    /// #796: the dependency-count ceiling applies through the full `deps-lsp`
    /// document-open pipeline for a real ecosystem parser (Cargo), not just the
    /// `deps-core` wrapper in isolation (`deps_core::dependency_cap`'s own tests) —
    /// `DocumentState` only ever tracks the capped subset, and the informational ceiling
    /// diagnostic is published alongside it.
    #[cfg(feature = "cargo")]
    #[test]
    fn test_document_over_dependency_ceiling_is_capped_and_reports_a_diagnostic() {
        deps_core::test_util::block_on_guarded(async {
            let state = Arc::new(ServerState::new());
            let url = deps_core::test_util::test_uri("/test/over-ceiling/Cargo.toml");
            let uri = crate::lsp_types_interop::to_lsp_uri(&url);

            let cap = deps_core::MAX_DEPENDENCIES_PER_DOCUMENT;
            let mut content = String::from("[dependencies]\n");
            for i in 0..=cap {
                content.push_str(&format!("dep-{i} = \"1.0.0\"\n"));
            }

            let ecosystem = state
                .ecosystem_registry
                .get(deps_core::EcosystemId::Cargo)
                .unwrap();
            let parse_result = deps_core::parse_manifest_blocking(&ecosystem, &content, &url)
                .await
                .unwrap();
            assert_eq!(
                parse_result.dependencies().len(),
                cap,
                "a manifest declaring cap + 1 dependencies must be truncated to the cap"
            );

            let doc_state =
                DocumentState::new_from_parse_result(EcosystemId::Cargo, content, parse_result);
            state.update_document(uri.clone(), doc_state);

            let diags = diagnostics::generate_diagnostics_internal(
                Arc::clone(&state),
                &uri,
                &diagnostics::DiagnosticsSnapshot::for_test(
                    deps_core::FreshnessSettings::default(),
                    deps_core::DiagnosticSeverities::default(),
                    deps_core::NetworkMode::Online,
                ),
                diagnostics::loading_ceiling(
                    crate::config::CacheConfig::default().fetch_timeout,
                    cap,
                    crate::config::CacheConfig::default().max_concurrent_fetches,
                ),
            )
            .await;

            assert!(
                diags.iter().any(|d| d
                    .message
                    .contains("exceeding deps-lsp's per-document limit")),
                "expected the dependency-ceiling informational diagnostic, got: {diags:?}"
            );
        });
    }

    /// #796 (impl-critic M3): a manifest declaring exactly the ceiling — not `cap + 1` —
    /// through a real ecosystem parser (Cargo) must be parsed in full, untruncated, with no
    /// ceiling diagnostic. Companion to the over-ceiling test above; the `== cap` boundary
    /// was previously covered only by `deps_core::dependency_cap`'s stub-based unit test,
    /// never through a real parser's own dependency-collecting loop.
    #[cfg(feature = "cargo")]
    #[test]
    fn test_document_at_exactly_the_dependency_ceiling_is_not_truncated() {
        deps_core::test_util::block_on_guarded(async {
            let state = Arc::new(ServerState::new());
            let url = deps_core::test_util::test_uri("/test/at-ceiling/Cargo.toml");
            let uri = crate::lsp_types_interop::to_lsp_uri(&url);

            let cap = deps_core::MAX_DEPENDENCIES_PER_DOCUMENT;
            let mut content = String::from("[dependencies]\n");
            for i in 0..cap {
                content.push_str(&format!("dep-{i} = \"1.0.0\"\n"));
            }

            let ecosystem = state
                .ecosystem_registry
                .get(deps_core::EcosystemId::Cargo)
                .unwrap();
            let parse_result = deps_core::parse_manifest_blocking(&ecosystem, &content, &url)
                .await
                .unwrap();
            assert_eq!(
                parse_result.dependencies().len(),
                cap,
                "a manifest declaring exactly the cap must not lose any dependency"
            );
            assert_eq!(
                parse_result.dependency_truncation(),
                None,
                "a manifest declaring exactly the cap must not be reported as truncated"
            );

            let doc_state =
                DocumentState::new_from_parse_result(EcosystemId::Cargo, content, parse_result);
            state.update_document(uri.clone(), doc_state);

            let diags = diagnostics::generate_diagnostics_internal(
                Arc::clone(&state),
                &uri,
                &diagnostics::DiagnosticsSnapshot::for_test(
                    deps_core::FreshnessSettings::default(),
                    deps_core::DiagnosticSeverities::default(),
                    deps_core::NetworkMode::Online,
                ),
                diagnostics::loading_ceiling(
                    crate::config::CacheConfig::default().fetch_timeout,
                    cap,
                    crate::config::CacheConfig::default().max_concurrent_fetches,
                ),
            )
            .await;

            assert!(
                !diags.iter().any(|d| d
                    .message
                    .contains("exceeding deps-lsp's per-document limit")),
                "a manifest at exactly the ceiling must get no ceiling diagnostic, got: {diags:?}"
            );
        });
    }

    /// #2034 S4: a project with only `buildscript-gradle.lockfile` has an empty collapsed
    /// map (it holds Project entries only) but non-empty candidates; the cold open must still
    /// store the candidates so a `classpath(...)` dependency resolves before any edit.
    #[cfg(feature = "gradle")]
    #[test]
    fn test_cold_open_stores_candidates_of_a_buildscript_only_lock() {
        deps_core::test_util::block_on_guarded(async {
            use crate::test_utils::test_helpers::create_test_client_and_config;
            use deps_core::NormalizedName;

            let temp_dir = tempfile::tempdir().unwrap();
            std::fs::write(
                temp_dir.path().join("buildscript-gradle.lockfile"),
                "com.example:plugin:1.2.3=classpath\n",
            )
            .unwrap();
            let manifest_path = temp_dir.path().join("build.gradle.kts");
            let content =
            "buildscript {\n    dependencies {\n        classpath(\"com.example:plugin:1.2.3\")\n    }\n}\n"
                .to_string();
            std::fs::write(&manifest_path, &content).unwrap();
            let uri = Uri::from_file_path(&manifest_path).unwrap();

            let state = Arc::new(ServerState::new());
            let (client, config) = create_test_client_and_config();
            config
                .write()
                .await
                .policy
                .diagnostics
                .vulnerabilities_enabled = false;
            let task =
                open_document_task(uri.clone(), content, Some(1), state.clone(), client, config)
                    .await
                    .expect("open should succeed");

            let key = NormalizedName::for_test("com.example:plugin");
            let mut stored = false;
            for _ in 0..100 {
                stored = state
                    .with_document(&uri, |doc| {
                        doc.signals.resolved_version_candidates.contains_key(&key)
                    })
                    .unwrap_or(false);
                if stored {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            task.abort();

            assert!(
                stored,
                "the buildscript-only candidates must be stored on a cold open"
            );
            assert!(
                state
                    .with_document(&uri, |doc| doc.signals.resolved_versions.is_empty())
                    .unwrap(),
                "the collapsed map holds Project entries only"
            );
        });
    }

    /// Issue #592: `RefetchPolicy::AllDependencies`'s cache-drop mechanism, and the
    /// residual risk it accepts (forced-refetch-then-total-failure must render "Registry
    /// lookup failed", never "Unknown package").
    mod refetch_policy_tests {
        use super::*;
        use deps_core::PackageVersions;

        /// Critic S1 fix: a dependency about to be refetched is marked
        /// `FetchFailure::NotAttempted` (a placeholder, not left absent) — see
        /// `drop_cache_for_forced_refetch`'s doc for why an absent entry is unsafe.
        #[test]
        fn test_drop_cache_for_forced_refetch_marks_pending_deps_not_attempted() {
            let mut doc =
                DocumentState::new_without_parse_result(EcosystemId::Cargo, String::new());
            doc.update_cached_versions(HashMap::from([(
                NormalizedName::for_test("serde"),
                PackageVersions::latest_only("1.0.0"),
            )]));
            doc.set_resolved_versions_without_bump(
                HashMap::from([(
                    NormalizedName::for_test("serde"),
                    ConcreteVersion::new("1.0.0"),
                )]),
                HashMap::new(),
            );
            doc.replace_outcomes(
                DependencyOutcomes::new()
                    .with_fetch_failure(
                        deps_core::NormalizedName::for_test("serde"),
                        FetchFailure::Transient,
                    )
                    .with_yanked(
                        deps_core::NormalizedName::for_test("other"),
                        (ConcreteVersion::new("2.0.0"), RemovalStatus::Yanked),
                    ),
            );

            drop_cache_for_forced_refetch(&mut doc, &[NormalizedName::for_test("serde")]);

            assert!(
                doc.signals.cached_versions.is_empty(),
                "cached_versions must be dropped"
            );
            assert_eq!(
                doc.signals
                    .outcomes
                    .fetch_failure(&deps_core::NormalizedName::for_test("serde")),
                Some(&FetchFailure::NotAttempted),
                "the stale fetch-failure finding must be replaced with a NotAttempted \
                 placeholder, not left absent (S1: an absent entry surviving into a \
                 concurrent empty-diff commit renders as the misleading 'Unknown package')"
            );
            assert!(
                doc.signals
                    .outcomes
                    .yanked(&deps_core::NormalizedName::for_test("other"))
                    .is_some(),
                "a yanked finding on a different package must survive untouched"
            );
            assert_eq!(
                doc.signals.resolved_versions.len(),
                1,
                "resolved_versions (lockfile-derived, registry-independent) must survive"
            );
        }

        /// A dependency NOT in `deps_to_fetch` (e.g. one the diff-based path wouldn't have
        /// touched) must not gain a placeholder it was never asked to carry.
        #[test]
        fn test_drop_cache_for_forced_refetch_does_not_mark_deps_outside_the_fetch_list() {
            let mut doc =
                DocumentState::new_without_parse_result(EcosystemId::Cargo, String::new());
            doc.update_cached_versions(HashMap::from([(
                NormalizedName::for_test("serde"),
                PackageVersions::latest_only("1.0.0"),
            )]));

            drop_cache_for_forced_refetch(&mut doc, &[]);

            assert!(doc.signals.cached_versions.is_empty());
            assert!(
                doc.signals
                    .outcomes
                    .fetch_failure(&deps_core::NormalizedName::for_test("serde"))
                    .is_none(),
                "a dependency outside deps_to_fetch must not be given a placeholder"
            );
        }

        /// Residual risk 4 (accepted, per the #592 design review): after a forced
        /// refetch drops the document's cache, a *total* fetch failure must render
        /// "Registry lookup failed" for the affected dependency, never "Unknown
        /// package" — an empty cache must not be conflated with "genuinely not found".
        #[cfg(feature = "cargo")]
        #[test]
        fn test_forced_refetch_total_failure_renders_lookup_failed_not_unknown_package() {
            deps_core::test_util::block_on_guarded(async {
                let state = Arc::new(ServerState::new());
                let url = deps_core::test_util::test_uri("/test/Cargo.toml");
                let uri = crate::lsp_types_interop::to_lsp_uri(&url);
                let content = "[dependencies]\nserde = \"1.0\"\n".to_string();

                let ecosystem = state
                    .ecosystem_registry
                    .get(deps_core::EcosystemId::Cargo)
                    .unwrap();
                let parse_result = Arc::clone(&ecosystem)
                    .parse_manifest(&content, &url)
                    .await
                    .unwrap();
                let mut doc_state =
                    DocumentState::new_from_parse_result(EcosystemId::Cargo, content, parse_result);
                doc_state.set_version(Some(1));
                // Stale cache from before the forced refetch — must not survive to be
                // conflated with fresh data, and must not leak into the "not found" path
                // either once dropped.
                doc_state.update_cached_versions(HashMap::from([(
                    NormalizedName::for_test("serde"),
                    PackageVersions::latest_only("1.0.999"),
                )]));
                state.update_document(uri.clone(), doc_state);

                // Simulate `fetch_registry_versions_for_change`'s `AllDependencies` drop.
                if let Some(mut doc) = state.documents.get_mut(&uri) {
                    drop_cache_for_forced_refetch(&mut doc, &[NormalizedName::for_test("serde")]);
                }

                // Simulate a total registry outage: the one dependency in the manifest failed,
                // nothing was fetched — exactly what `ErrorRegistry` produces in
                // `fetch_latest_versions_parallel`'s own tests.
                let fetch_result = FetchResult::new(
                    HashMap::new(),
                    HashMap::new(),
                    HashMap::new(),
                    HashMap::from([(NormalizedName::for_test("serde"), FetchFailure::Transient)]),
                    HashMap::new(),
                    Some(FailureSummary::new(
                        std::num::NonZeroUsize::new(1).unwrap(),
                        "network down".to_string(),
                    )),
                    HashMap::new(),
                );

                let failure_summary = merge_registry_fetch_result(
                    &state,
                    &uri,
                    ChangeFetch {
                        fetch_result,
                        attempted_names: vec![NormalizedName::for_test("serde")],
                        collided_names: HashSet::new(),
                        requested: HashMap::new(),
                    },
                    false,
                );
                assert_eq!(failure_summary.map(|f| f.count()), Some(1));

                let diags = diagnostics::generate_diagnostics_internal(
                    Arc::clone(&state),
                    &uri,
                    &diagnostics::DiagnosticsSnapshot::for_test(
                        deps_core::FreshnessSettings::default(),
                        deps_core::DiagnosticSeverities::default(),
                        deps_core::NetworkMode::Online,
                    ),
                    diagnostics::loading_ceiling(
                        crate::config::CacheConfig::default().fetch_timeout,
                        1,
                        crate::config::CacheConfig::default().max_concurrent_fetches,
                    ),
                )
                .await;

                assert!(
                    diags
                        .iter()
                        .any(|d| d.message.contains("Registry lookup failed")),
                    "expected a 'Registry lookup failed' diagnostic, got: {diags:?}"
                );
                assert!(
                    diags.iter().all(|d| !d.message.contains("Unknown package")),
                    "must never render 'Unknown package' when the cache was dropped by a \
                 forced refetch, got: {diags:?}"
                );
            });
        }

        /// Critic S1 (blocking): the gap this fix actually closes, not just the drop
        /// mechanism in isolation. After `RefetchPolicy::AllDependencies` drops the cache
        /// (real fetch not yet complete — it's behind a debounce plus network latency), a
        /// concurrent or subsequent plain edit with *unchanged* content
        /// (`RefetchPolicy::Diff`) can commit before that fetch ever merges real results.
        /// Its diff is empty (nothing textually changed), so `deps_to_fetch` stays empty and
        /// `run_document_change_task`'s early-return path never touches the outcome map —
        /// `preserve_cache` alone decides what survives into the new `DocumentState`. Without
        /// the S1 placeholder, that would carry forward an outcomes map with no entry for the
        /// dropped dependency, indistinguishable from "checked, nothing found", and render
        /// the misleading "Unknown package" indefinitely (until the *original* forced
        /// refetch's own task eventually completes and overwrites it — an unbounded window
        /// for a document with no lockfile, since the `in_lockfile` guard doesn't apply).
        #[cfg(feature = "cargo")]
        #[test]
        fn test_concurrent_diff_edit_after_forced_refetch_drop_does_not_render_unknown_package() {
            deps_core::test_util::block_on_guarded(async {
                let state = Arc::new(ServerState::new());
                // No lock file for this manifest path — the `in_lockfile` guard in
                // `handlers::diagnostics` must not be what's saving this test; it's specifically
                // exercising the case that guard cannot help with (NuGet `.csproj`, a fresh
                // Cargo checkout without `Cargo.lock`, a lock-less `package.json`/`pyproject.toml`).
                let url = deps_core::test_util::test_uri("/test/no-lockfile/Cargo.toml");
                let uri = crate::lsp_types_interop::to_lsp_uri(&url);
                let content = "[dependencies]\nserde = \"1.0\"\n".to_string();

                let ecosystem = state
                    .ecosystem_registry
                    .get(deps_core::EcosystemId::Cargo)
                    .unwrap();
                let parse_result = Arc::clone(&ecosystem)
                    .parse_manifest(&content, &url)
                    .await
                    .unwrap();
                let mut doc_state = DocumentState::new_from_parse_result(
                    EcosystemId::Cargo,
                    content.clone(),
                    parse_result,
                );
                doc_state.set_version(Some(1));
                doc_state.update_cached_versions(HashMap::from([(
                    NormalizedName::for_test("serde"),
                    PackageVersions::latest_only("1.0.999"),
                )]));
                state.update_document(uri.clone(), doc_state);

                // Step 1: the forced refetch's drop has run, but (in this test) its own fetch
                // never gets a chance to complete before step 2 lands — the exact race S1
                // describes.
                if let Some(mut doc) = state.documents.get_mut(&uri) {
                    drop_cache_for_forced_refetch(&mut doc, &[NormalizedName::for_test("serde")]);
                }

                // Step 2: a plain edit with unchanged content commits — empty diff, so
                // `RefetchPolicy::Diff`'s `deps_to_fetch` stays empty and the early-return path
                // runs, never touching `outcomes` itself; only `preserve_cache` decides what
                // carries forward.
                let (client, config) =
                    crate::test_utils::test_helpers::create_test_client_and_config();
                let task = handle_document_change_guarded(
                    uri.clone(),
                    content,
                    Some(2),
                    CommitGuard::IfTracked,
                    ParseTrigger::Config,
                    RefetchPolicy::Diff,
                    Arc::clone(&state),
                    client,
                    config,
                )
                .await
                .unwrap()
                .expect("document is open");
                task.await.unwrap();

                let diags = diagnostics::generate_diagnostics_internal(
                    Arc::clone(&state),
                    &uri,
                    &diagnostics::DiagnosticsSnapshot::for_test(
                        deps_core::FreshnessSettings::default(),
                        deps_core::DiagnosticSeverities::default(),
                        deps_core::NetworkMode::Online,
                    ),
                    diagnostics::loading_ceiling(
                        crate::config::CacheConfig::default().fetch_timeout,
                        1,
                        crate::config::CacheConfig::default().max_concurrent_fetches,
                    ),
                )
                .await;

                assert!(
                    diags.iter().all(|d| !d.message.contains("Unknown package")),
                    "S1 regression: a dropped-cache entry surviving preserve_cache into an \
                 empty-diff commit must never render as 'Unknown package', got: {diags:?}"
                );
            });
        }
    }

    /// #1994: a forced `AllDependencies` refetch must outlive a debounced task that a newer
    /// edit aborts, and be served (and cleared) by the first task that commits its fetch.
    #[cfg(feature = "cargo")]
    mod sticky_escalation_tests {
        use super::*;

        async fn change(
            state: &Arc<ServerState>,
            uri: &Uri,
            version: i32,
            refetch: RefetchPolicy,
        ) -> JoinHandle<()> {
            let (client, config) = crate::test_utils::test_helpers::create_test_client_and_config();
            handle_document_change_guarded(
                uri.clone(),
                "[package]\nname = \"t\"\nversion = \"0.1.0\"\n".to_string(),
                Some(version),
                CommitGuard::IfTracked,
                ParseTrigger::Config,
                refetch,
                Arc::clone(state),
                client,
                config,
            )
            .await
            .unwrap()
            .expect("document is open")
        }

        fn open_empty_cargo_document(state: &ServerState, uri: &Uri) {
            state.update_document(
                uri.clone(),
                DocumentState::new_without_parse_result(
                    deps_core::EcosystemId::Cargo,
                    String::new(),
                ),
            );
        }

        /// #2009: a `did_change` whose document was closed before its commit must not
        /// resurrect the document or leave an escalation behind.
        #[test]
        fn guarded_change_to_a_closed_document_commits_nothing() {
            deps_core::test_util::block_on_guarded(async {
                let state = Arc::new(ServerState::new());
                let uri: Uri = "file:///tmp/sticky-escalation/Cargo.toml".parse().unwrap();
                let (client, config) =
                    crate::test_utils::test_helpers::create_test_client_and_config();

                let skipped = handle_document_change_guarded(
                    uri.clone(),
                    "[package]\nname = \"t\"\nversion = \"0.1.0\"\n".to_string(),
                    Some(2),
                    CommitGuard::IfTracked,
                    ParseTrigger::Content,
                    RefetchPolicy::AllDependencies,
                    Arc::clone(&state),
                    client,
                    config,
                )
                .await
                .unwrap();

                assert!(skipped.is_none());
                assert!(state.get_document(&uri).is_none());
                assert_eq!(state.pending_refetch_escalation(&uri), None);
            });
        }

        #[test]
        fn change_to_a_closed_document_returns_no_task() {
            deps_core::test_util::block_on_guarded(async {
                let state = Arc::new(ServerState::new());
                let uri: Uri = "file:///tmp/sticky-escalation/Cargo.toml".parse().unwrap();
                let (client, config) =
                    crate::test_utils::test_helpers::create_test_client_and_config();

                let task = handle_document_change(
                    uri.clone(),
                    "[package]\nname = \"t\"\nversion = \"0.1.0\"\n".to_string(),
                    Some(2),
                    Arc::clone(&state),
                    client,
                    config,
                )
                .await
                .unwrap();

                assert!(task.is_none());
                assert!(state.get_document(&uri).is_none());
                assert_eq!(state.pending_refetch_escalation(&uri), None);
            });
        }

        #[test]
        fn aborted_escalation_is_served_by_the_next_change() {
            deps_core::test_util::block_on_guarded(async {
                let state = Arc::new(ServerState::new());
                let uri: Uri = "file:///tmp/sticky-escalation/Cargo.toml".parse().unwrap();
                open_empty_cargo_document(&state, &uri);

                let first = change(&state, &uri, 1, RefetchPolicy::AllDependencies).await;
                first.abort();
                let raised = state
                    .pending_refetch_escalation(&uri)
                    .expect("an escalating change records its request");

                let second = change(&state, &uri, 2, RefetchPolicy::Diff).await;
                assert_eq!(
                    state.pending_refetch_escalation(&uri),
                    Some(raised),
                    "a non-escalating change must inherit, not replace or drop, the request"
                );

                second.await.unwrap();
                assert_eq!(
                    state.pending_refetch_escalation(&uri),
                    None,
                    "the task that served the escalation clears it"
                );
            });
        }

        #[test]
        fn newer_escalation_survives_an_older_tasks_clear() {
            deps_core::test_util::block_on_guarded(async {
                let state = ServerState::new();
                let uri: Uri = "file:///tmp/sticky-escalation/Cargo.toml".parse().unwrap();

                let older = state.escalate_refetch(&uri);
                let newer = state.escalate_refetch(&uri);
                state.clear_refetch_escalation(&uri, older);

                assert_eq!(state.pending_refetch_escalation(&uri), Some(newer));
                state.clear_refetch_escalation(&uri, newer);
                assert_eq!(state.pending_refetch_escalation(&uri), None);
            });
        }

        /// M5: an escalation recorded for a document that closed meanwhile (here: never
        /// tracked, so the guarded commit is skipped) must not leave an entry behind.
        #[test]
        fn escalation_racing_a_close_leaves_no_entry() {
            deps_core::test_util::block_on_guarded(async {
                let state = Arc::new(ServerState::new());
                let uri: Uri = "file:///tmp/sticky-escalation/Cargo.toml".parse().unwrap();
                let (client, config) =
                    crate::test_utils::test_helpers::create_test_client_and_config();

                let skipped = handle_document_change_guarded(
                    uri.clone(),
                    "[package]\nname = \"t\"\nversion = \"0.1.0\"\n".to_string(),
                    Some(2),
                    CommitGuard::ExpectVersion(Some(1)),
                    ParseTrigger::Config,
                    RefetchPolicy::AllDependencies,
                    Arc::clone(&state),
                    client,
                    config,
                )
                .await
                .unwrap();

                assert!(
                    skipped.is_none(),
                    "the commit guard skips an untracked document"
                );
                assert_eq!(state.pending_refetch_escalation(&uri), None);
            });
        }

        #[test]
        fn closing_a_document_drops_its_pending_escalation() {
            deps_core::test_util::block_on_guarded(async {
                let state = ServerState::new();
                let uri: Uri = "file:///tmp/sticky-escalation/Cargo.toml".parse().unwrap();

                state.escalate_refetch(&uri);
                state.remove_document(&uri);

                assert_eq!(state.pending_refetch_escalation(&uri), None);
            });
        }
    }

    /// Issue #592 critic S2/M1: proves `fetch_permits` actually bounds concurrency when
    /// driven through the real `handle_document_open` entry point (not just the isolated
    /// semaphore primitive tested in `document::state`), and that a cold-start burst past
    /// the permit limit never flips a queued document to `Loading` before its permit
    /// arrives (the exact defect M1 fixed by moving the permit acquisition ahead of
    /// `set_loading()`/`RegistryProgress::start`).
    ///
    /// The whole module is gated on `feature = "cargo"`: its sole test overrides the real
    /// "cargo" ecosystem registration with a fake slow one, so it needs that registration to
    /// exist to override in the first place.
    #[cfg(feature = "cargo")]
    mod open_path_semaphore_e2e_tests {
        use super::*;
        use deps_core::PackageName;
        use deps_core::ecosystem::BoxFuture;
        use deps_core::ecosystem::private::Sealed;
        use deps_core::{
            Dependency, EcosystemConfig, FreshnessSettings, Metadata, Version, VersionData,
            completion::Completions,
        };
        use std::path::Path;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use tokio::sync::Barrier;
        use tower_lsp_server::ls_types::{InlayHint, Position};

        struct FakeDependency {
            name: PackageName,
            version_requirement: VersionReq,
        }
        deps_core::impl_unprobed_dependency!(FakeDependency);
        impl Dependency for FakeDependency {
            fn name(&self) -> &PackageName {
                &self.name
            }
            fn name_range(&self) -> deps_core::position::Range {
                deps_core::position::Range::new(
                    deps_core::position::Position::new(0, 0),
                    deps_core::position::Position::new(0, 1),
                )
            }
            fn version_requirement(&self) -> Option<&VersionReq> {
                Some(&self.version_requirement)
            }
            fn version_range(&self) -> Option<deps_core::position::Range> {
                None
            }
            fn source(&self) -> deps_core::parser::DependencySource {
                deps_core::parser::DependencySource::Registry
            }
        }

        struct FakeParseResult {
            uri: url::Url,
            dep: FakeDependency,
        }
        impl deps_core::ParseResult for FakeParseResult {
            fn dependencies(&self) -> Vec<&dyn Dependency> {
                vec![&self.dep]
            }
            fn workspace_root(&self) -> Option<&Path> {
                None
            }
            fn uri(&self) -> &url::Url {
                &self.uri
            }
        }
        impl deps_core::TypedParseResult for FakeParseResult {
            type Dep = FakeDependency;
            fn own_dependencies(&self) -> &[FakeDependency] {
                std::slice::from_ref(&self.dep)
            }
        }

        const FAKE_FORMATTER: deps_core::test_util::StubFormatter<FakeDependency> =
            deps_core::test_util::StubFormatter::new().for_dependency();

        /// Tracks concurrent holders and sleeps `delay` per call, standing in for a slow
        /// (but never-failing) registry — mirrors `ConcurrencyTrackingRegistry` above, but
        /// wired through a full `Ecosystem` so the real `run_document_open_background_task`
        /// entry point (permit acquisition included) is what's under test, not just
        /// `fetch_latest_versions_parallel` in isolation.
        struct SlowRegistry {
            current: Arc<AtomicUsize>,
            max_seen: Arc<AtomicUsize>,
            delay: Duration,
        }
        impl Registry for SlowRegistry {
            fn get_versions<'a>(
                &'a self,
                _name: &'a PackageName,
            ) -> BoxFuture<'a, deps_core::Result<Vec<Box<dyn Version>>>> {
                Box::pin(async move {
                    let now = self.current.fetch_add(1, Ordering::SeqCst) + 1;
                    self.max_seen.fetch_max(now, Ordering::SeqCst);
                    tokio::time::sleep(self.delay).await;
                    self.current.fetch_sub(1, Ordering::SeqCst);
                    Ok(vec![])
                })
            }
            fn get_latest_matching<'a>(
                &'a self,
                _name: &'a PackageName,
                _req: &'a VersionReq,
                _selection_context: &'a deps_core::SelectionContext,
            ) -> BoxFuture<'a, deps_core::Result<Option<Box<dyn Version>>>> {
                Box::pin(async move {
                    let now = self.current.fetch_add(1, Ordering::SeqCst) + 1;
                    self.max_seen.fetch_max(now, Ordering::SeqCst);
                    tokio::time::sleep(self.delay).await;
                    self.current.fetch_sub(1, Ordering::SeqCst);
                    Ok(None)
                })
            }
            fn search_raw<'a>(
                &'a self,
                _query: &'a str,
                _limit: usize,
            ) -> BoxFuture<'a, deps_core::Result<Vec<Box<dyn Metadata>>>> {
                Box::pin(async move { Ok(vec![]) })
            }
        }

        struct SlowFetchEcosystem {
            registry: Arc<dyn Registry>,
        }
        impl Sealed for SlowFetchEcosystem {}
        impl deps_core::EcosystemBase for SlowFetchEcosystem {
            fn ecosystem_id(&self) -> deps_core::EcosystemId {
                deps_core::EcosystemId::Cargo
            }
            fn display_name(&self) -> &'static str {
                "cargo"
            }
            fn manifest_filenames(&self) -> &[&'static str] {
                &["Cargo.toml"]
            }
            fn registry(&self) -> Arc<dyn Registry> {
                Arc::clone(&self.registry) as Arc<dyn Registry>
            }
            fn completion_insert_text(
                &self,
                _metadata: &dyn deps_core::Metadata,
            ) -> Option<String> {
                unimplemented!()
            }
        }

        impl deps_core::TypedEcosystem for SlowFetchEcosystem {
            type Parsed = FakeParseResult;
            type Formatter = deps_core::test_util::StubFormatter<FakeDependency>;

            fn own_formatter(&self) -> &Self::Formatter {
                &FAKE_FORMATTER
            }

            fn parse<'a>(
                &'a self,
                _content: &'a str,
                uri: &'a url::Url,
            ) -> BoxFuture<'a, deps_core::Result<FakeParseResult>> {
                let uri = uri.clone();
                Box::pin(async move {
                    Ok(FakeParseResult {
                        uri,
                        dep: FakeDependency {
                            name: PackageName::new("pkg"),
                            version_requirement: VersionReq::new("*"),
                        },
                    })
                })
            }

            fn inlay_hints<'a>(
                &'a self,
                _parsed: deps_core::ParsedView<'a, FakeParseResult>,
                _versions: VersionData<'a>,
                _freshness: deps_core::FreshnessSettings,
                _loading_state: deps_core::LoadingState,
                _config: &'a EcosystemConfig,
            ) -> BoxFuture<'a, Vec<InlayHint>> {
                Box::pin(async move { vec![] })
            }
            fn completions<'a>(
                &'a self,
                _parsed: deps_core::ParsedView<'a, FakeParseResult>,
                _position: Position,
                _content: &'a str,
                _freshness: FreshnessSettings,
            ) -> BoxFuture<'a, Completions> {
                Box::pin(async move { Completions::default() })
            }
        }

        #[test]
        #[allow(
            clippy::async_yields_async,
            reason = "each spawned task deliberately returns handle_document_open's own \
                      JoinHandle so the test can await the outer spawn (proving the burst was \
                      actually launched) and the inner background task (its real fetch) \
                      separately, in two passes below"
        )]
        fn test_fetch_permits_bound_holds_through_open_entry_point_with_no_premature_loading() {
            deps_core::test_util::block_on_guarded_with(
                tokio::runtime::Builder::new_multi_thread().worker_threads(8),
                async {
                    const N: usize = 8;
                    const FETCH_PERMITS: usize = 4; // mirrors document::state's private FETCH_PERMITS

                    let state = Arc::new(ServerState::new());
                    let current = Arc::new(AtomicUsize::new(0));
                    let max_seen = Arc::new(AtomicUsize::new(0));
                    let registry = Arc::new(SlowRegistry {
                        current: Arc::clone(&current),
                        max_seen: Arc::clone(&max_seen),
                        delay: Duration::from_millis(80),
                    });
                    // Overrides the real "cargo" registration (same id) with one whose registry is
                    // slow-but-observable, so the burst below actually contends on `fetch_permits`
                    // instead of resolving before any two calls could overlap.
                    state
                        .ecosystem_registry
                        .register(Arc::new(SlowFetchEcosystem { registry }));

                    let (client, config) =
                        crate::test_utils::test_helpers::create_test_client_and_config();

                    let uris: Vec<Uri> = (0..N)
                        .map(|i| {
                            crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri(
                                &format!("/test/pkg{i}/Cargo.toml"),
                            ))
                        })
                        .collect();

                    // Polls `state.documents` for as long as fetches are in flight, tracking the
                    // peak number simultaneously `Loading`. A violation of M1 (permit acquired only
                    // around the fetch, not before `set_loading`) would flip every one of the N
                    // documents to `Loading` immediately, well before any permit is granted.
                    let max_loading = Arc::new(AtomicUsize::new(0));
                    let stop = Arc::new(AtomicBool::new(false));
                    let poller = tokio::spawn({
                        let state = Arc::clone(&state);
                        let uris = uris.clone();
                        let max_loading = Arc::clone(&max_loading);
                        let stop = Arc::clone(&stop);
                        async move {
                            while !stop.load(Ordering::SeqCst) {
                                let loading_now = uris
                                    .iter()
                                    .filter(|uri| {
                                        state.get_document(uri).is_some_and(|d| {
                                            d.loading_state() == deps_core::LoadingState::Loading
                                        })
                                    })
                                    .count();
                                max_loading.fetch_max(loading_now, Ordering::SeqCst);
                                tokio::time::sleep(Duration::from_millis(2)).await;
                            }
                        }
                    });

                    let barrier = Arc::new(Barrier::new(N));
                    let mut handles = Vec::new();
                    for uri in &uris {
                        let uri = uri.clone();
                        let state = Arc::clone(&state);
                        let client = client.clone();
                        let config = Arc::clone(&config);
                        let barrier = Arc::clone(&barrier);
                        handles.push(tokio::spawn(async move {
                            barrier.wait().await;
                            open_document_task(
                                uri,
                                "irrelevant-content".to_string(),
                                Some(1),
                                state,
                                client,
                                config,
                            )
                            .await
                            .unwrap()
                        }));
                    }

                    let mut bg_tasks = Vec::new();
                    for handle in handles {
                        bg_tasks.push(handle.await.unwrap());
                    }
                    for task in bg_tasks {
                        task.await.unwrap();
                    }

                    stop.store(true, Ordering::SeqCst);
                    poller.await.unwrap();

                    assert_eq!(
                        max_seen.load(Ordering::SeqCst),
                        FETCH_PERMITS,
                        "fetch_permits must bound real concurrent registry calls through \
                 run_document_open_background_task to exactly P=4, neither more (unbounded) \
                 nor less (under-contended, meaning this test isn't exercising the bound)"
                    );
                    assert!(
                        max_loading.load(Ordering::SeqCst) <= FETCH_PERMITS,
                        "M1 regression: at most FETCH_PERMITS documents may be Loading at once — a \
                 cold-start burst must not flip every queued document to Loading before its \
                 permit arrives (observed peak: {})",
                        max_loading.load(Ordering::SeqCst)
                    );
                    for uri in &uris {
                        let doc = state.get_document(uri).unwrap();
                        assert_ne!(
                            doc.loading_state(),
                            deps_core::LoadingState::Loading,
                            "no document may be left stuck in Loading once every fetch has completed"
                        );
                    }
                },
            );
        }

        /// #1863: the open path's background fetch must feed the endpoint breaker, so hovers
        /// that only wait on its request count it. Drives the real `handle_document_open`.
        #[test]
        fn the_open_path_background_fetch_feeds_the_endpoint_breaker() {
            deps_core::test_util::block_on_guarded_with(
                tokio::runtime::Builder::new_current_thread().start_paused(true),
                async {
                    let state = Arc::new(ServerState::new());
                    let stalled = Arc::new(deps_core::test_util::StalledCoalescingRegistry::new());
                    state
                        .ecosystem_registry
                        .register(Arc::new(SlowFetchEcosystem {
                            registry: Arc::clone(&stalled) as Arc<dyn Registry>,
                        }));
                    let (client, config) =
                        crate::test_utils::test_helpers::create_test_client_and_config();
                    let uri = crate::lsp_types_interop::to_lsp_uri(
                        &deps_core::test_util::test_uri("/test/stalled-open/Cargo.toml"),
                    );

                    let background = async {
                        open_document_task(uri, "x".to_string(), Some(1), state, client, config)
                            .await
                            .unwrap()
                            .await
                            .unwrap();
                    };

                    assert!(
                        stalled
                            .waiters_open_the_breaker_while(
                                deps_core::EcosystemId::Cargo,
                                background
                            )
                            .await
                    );
                },
            );
        }

        /// #1863: the change path's background fetch feeds the endpoint breaker too. Drives the
        /// real `fetch_registry_versions_for_change`.
        #[test]
        fn the_change_path_background_fetch_feeds_the_endpoint_breaker() {
            deps_core::test_util::block_on_guarded_with(
                tokio::runtime::Builder::new_current_thread().start_paused(true),
                async {
                    let state = ServerState::new();
                    let stalled = Arc::new(deps_core::test_util::StalledCoalescingRegistry::new());
                    let ecosystem = SlowFetchEcosystem {
                        registry: Arc::clone(&stalled) as Arc<dyn Registry>,
                    };
                    let (client, _config) =
                        crate::test_utils::test_helpers::create_test_client_and_config();
                    let url = deps_core::test_util::test_uri("/test/stalled-change/Cargo.toml");
                    let uri = crate::lsp_types_interop::to_lsp_uri(&url);
                    let manifest = deps_core::test_util::stub_document_with(
                        FakeParseResult {
                            uri: url,
                            dep: FakeDependency {
                                name: PackageName::new("pkg"),
                                version_requirement: VersionReq::new("*"),
                            },
                        },
                        FAKE_FORMATTER,
                        deps_core::EcosystemId::Cargo,
                    );
                    state.update_document(
                        uri.clone(),
                        DocumentState::new_from_parse_result(
                            deps_core::EcosystemId::Cargo,
                            "x".to_string(),
                            manifest,
                        ),
                    );

                    let background = async {
                        let _ = fetch_registry_versions_for_change(
                            &uri,
                            &state,
                            &client,
                            &ecosystem,
                            &HashMap::new(),
                            &HashMap::new(),
                            vec![NormalizedName::for_test("pkg")],
                            FreshnessSettings::Disabled,
                            FetchTimeout::constant::<60>(),
                            deps_core::policy_config::FetchConcurrency::constant::<4>(),
                            RefetchPolicy::Diff,
                        )
                        .await;
                    };

                    assert!(
                        stalled
                            .waiters_open_the_breaker_while(
                                deps_core::EcosystemId::Cargo,
                                background
                            )
                            .await
                    );
                },
            );
        }
    }

    // Generic tests (no feature flag required)

    #[test]
    fn test_ecosystem_registry_unknown_file() {
        let state = ServerState::new();
        let unknown_uri = deps_core::test_util::test_uri("/test/unknown.txt");
        assert!(state.ecosystem_registry.for_uri(&unknown_uri).is_none());
    }

    #[test]
    fn test_check_content_size_accepts_content_within_limit() {
        let url = deps_core::test_util::test_uri("/test/Cargo.toml");
        let uri = crate::lsp_types_interop::to_lsp_uri(&url);
        let content = "a".repeat(MAX_FILE_SIZE as usize);
        assert!(check_content_size(&content, &uri).is_ok());
    }

    #[test]
    fn test_check_content_size_rejects_content_over_limit() {
        let url = deps_core::test_util::test_uri("/test/Cargo.toml");
        let uri = crate::lsp_types_interop::to_lsp_uri(&url);
        let content = "a".repeat(MAX_FILE_SIZE as usize + 1);
        let result = check_content_size(&content, &uri);
        match result {
            Err(deps_core::error::DepsError::Io(error)) => {
                assert_eq!(error.kind(), std::io::ErrorKind::FileTooLarge);
            }
            other => panic!("Expected an Io error, got {other:?}"),
        }
    }

    /// Round 3 code-review finding #5: `licenses` (normalized-name-keyed, same as
    /// `resolved_version_candidates`) was missing from `commit_parsed_document`'s
    /// removed-dependency pruning loop entirely — a document with dependencies
    /// repeatedly added and removed while staying open would accumulate an
    /// ever-growing set of orphaned license entries never reclaimed until the
    /// document closed. Calls the real `commit_parsed_document` (not a hand-copied
    /// pruning loop, unlike the sibling tests above) so this actually exercises the
    /// fixed function, not a re-implementation of it.
    #[cfg(feature = "cargo")]
    #[test]
    fn test_licenses_pruned_on_dependency_removal() {
        deps_core::test_util::block_on_guarded(async {
            let state = Arc::new(ServerState::new());
            let url = deps_core::test_util::test_uri("/test/Cargo.toml");
            let uri = crate::lsp_types_interop::to_lsp_uri(&url);

            let content1 = r#"[dependencies]
serde = "1.0"
anyhow = "1.0"
"#;
            let ecosystem = state
                .ecosystem_registry
                .get(deps_core::EcosystemId::Cargo)
                .unwrap();
            let parse_result1 = Arc::clone(&ecosystem)
                .parse_manifest(content1, &url)
                .await
                .unwrap();
            let doc_state1 = DocumentState::new_from_parse_result(
                EcosystemId::Cargo,
                content1.to_string(),
                parse_result1,
            );
            state.update_document(uri.clone(), doc_state1);

            {
                let mut doc = state.documents.get_mut(&uri).unwrap();
                doc.signals
                    .licenses
                    .insert(NormalizedName::for_test("serde"), vec!["MIT".to_string()]);
                doc.signals.licenses.insert(
                    NormalizedName::for_test("anyhow"),
                    vec!["Apache-2.0".to_string()],
                );
            }

            // `anyhow` removed from the manifest — its license entry must be pruned
            // along with it, not left behind as an orphaned entry.
            let content2 = "[dependencies]\nserde = \"1.0\"\n";
            let parse_result2 = Arc::clone(&ecosystem)
                .parse_manifest(content2, &url)
                .await
                .unwrap();
            let committed = commit_parsed_document(
                &uri,
                ecosystem.as_ref(),
                content2.to_string(),
                Ok(parse_result2),
                None,
                &state,
                CommitOptions {
                    guard: CommitGuard::IfTracked,
                    position: CommitPosition::Advance,
                },
            );
            assert!(committed.is_ok());

            let doc = state.get_document(&uri).unwrap();
            assert!(
                !doc.signals
                    .licenses
                    .contains_key(&NormalizedName::for_test("anyhow")),
                "removed dependency's license entry must be pruned, got: {:?}",
                doc.signals.licenses
            );
            assert_eq!(
                doc.signals.licenses.get(&NormalizedName::for_test("serde")),
                Some(&vec!["MIT".to_string()]),
                "surviving dependency's license entry must be preserved"
            );
        });
    }

    #[test]
    fn test_ensure_document_loaded_unsupported_file_check() {
        deps_core::test_util::block_on_guarded(async {
            let state = Arc::new(ServerState::new());
            let url = deps_core::test_util::test_uri("/test/README.md");

            assert!(
                state.ecosystem_registry.for_uri(&url).is_none(),
                "README.md should not have an ecosystem handler"
            );

            // ensure_document_loaded itself needs a Client, so this only exercises the
            // underlying condition it would check.
        });
    }

    #[test]
    fn test_ensure_document_loaded_file_not_found_check() {
        use super::load_document_from_disk;

        deps_core::test_util::block_on_guarded(async {
            let url = deps_core::test_util::test_uri("/nonexistent/Cargo.toml");
            let result = load_document_from_disk(&url).await;

            assert!(result.is_err(), "Should fail for missing files");
        });
    }

    #[cfg(feature = "cargo")]
    mod cargo_tests {
        use super::*;
        use std::assert_matches;

        #[test]
        fn test_ecosystem_registry_lookup() {
            let state = ServerState::new();
            let cargo_uri = deps_core::test_util::test_uri("/test/Cargo.toml");
            assert!(state.ecosystem_registry.for_uri(&cargo_uri).is_some());
        }

        #[test]
        fn test_document_parsing() {
            deps_core::test_util::block_on_guarded(async {
                let state = Arc::new(ServerState::new());
                let url = deps_core::test_util::test_uri("/test/Cargo.toml");
                let uri = crate::lsp_types_interop::to_lsp_uri(&url);
                let content = r#"[dependencies]
serde = "1.0"
"#;

                let ecosystem = state
                    .ecosystem_registry
                    .for_uri(&url)
                    .expect("Cargo ecosystem not found");

                let parse_result = Arc::clone(&ecosystem).parse_manifest(content, &url).await;
                assert!(parse_result.is_ok());

                let doc_state = DocumentState::new_from_parse_result(
                    EcosystemId::Cargo,
                    content.to_string(),
                    parse_result.unwrap(),
                );
                state.update_document(uri.clone(), doc_state);

                assert_eq!(state.document_count(), 1);
                let doc = state.get_document(&uri).unwrap();
                assert_eq!(doc.ecosystem, EcosystemId::Cargo);
            });
        }

        #[test]
        fn test_document_stored_even_when_parsing_fails() {
            deps_core::test_util::block_on_guarded(async {
                let state = Arc::new(ServerState::new());
                let url = deps_core::test_util::test_uri("/test/Cargo.toml");
                let uri = crate::lsp_types_interop::to_lsp_uri(&url);
                let content = r#"[dependencies
serde = "1.0"
"#;

                let ecosystem = state
                    .ecosystem_registry
                    .for_uri(&url)
                    .expect("Cargo ecosystem not found");

                let parse_result = Arc::clone(&ecosystem)
                    .parse_manifest(content, &url)
                    .await
                    .ok();
                assert!(
                    parse_result.is_none(),
                    "Parsing should fail for invalid TOML"
                );

                let doc_state = if let Some(pr) = parse_result {
                    DocumentState::new_from_parse_result(
                        EcosystemId::Cargo,
                        content.to_string(),
                        pr,
                    )
                } else {
                    DocumentState::new_without_parse_result(EcosystemId::Cargo, content.to_string())
                };

                state.update_document(uri.clone(), doc_state);

                let doc = state.get_document(&uri);
                assert!(
                    doc.is_some(),
                    "Document should be stored even when parsing fails"
                );

                let doc = doc.unwrap();
                assert_eq!(doc.ecosystem, EcosystemId::Cargo);
                assert_eq!(doc.content, content);
                assert!(
                    doc.parse_result().is_none(),
                    "Parse result should be None for failed parse"
                );
            });
        }

        #[test]
        fn test_ensure_document_loaded_fast_path() {
            deps_core::test_util::block_on_guarded(async {
                let state = Arc::new(ServerState::new());
                let url = deps_core::test_util::test_uri("/test/Cargo.toml");
                let uri = crate::lsp_types_interop::to_lsp_uri(&url);
                let content = r#"[dependencies]
serde = "1.0""#;

                let ecosystem = state
                    .ecosystem_registry
                    .for_uri(&url)
                    .expect("Cargo ecosystem");
                let parse_result = Arc::clone(&ecosystem)
                    .parse_manifest(content, &url)
                    .await
                    .unwrap();
                let doc_state = DocumentState::new_from_parse_result(
                    EcosystemId::Cargo,
                    content.to_string(),
                    parse_result,
                );
                state.update_document(uri.clone(), doc_state);

                assert!(
                    state.get_document(&uri).is_some(),
                    "Document should exist in state"
                );
                assert_eq!(state.document_count(), 1, "Document count should be 1");

                // ensure_document_loaded's fast path would return true here; tested directly
                // since a test Client needs complex tower-lsp-server internals.
            });
        }

        #[test]
        fn test_ensure_document_loaded_successful_disk_load() {
            use super::super::load_document_from_disk;
            use std::fs;
            use tempfile::TempDir;

            deps_core::test_util::block_on_guarded(async {
                let temp_dir = TempDir::new().unwrap();
                let cargo_toml_path = temp_dir.path().join("Cargo.toml");
                let content = r#"[package]
name = "test"
version = "0.1.0"

[dependencies]
serde = "1.0"
"#;
                fs::write(&cargo_toml_path, content).unwrap();

                let uri = Uri::from_file_path(&cargo_toml_path).unwrap();
                let url = crate::lsp_types_interop::from_lsp_uri(&uri).unwrap();

                let loaded_content = load_document_from_disk(&url).await.unwrap();
                assert_eq!(loaded_content, content);

                let state = Arc::new(ServerState::new());
                let ecosystem = state
                    .ecosystem_registry
                    .for_uri(&url)
                    .expect("Cargo ecosystem");
                let parse_result = Arc::clone(&ecosystem)
                    .parse_manifest(&loaded_content, &url)
                    .await;
                assert!(parse_result.is_ok(), "Should parse successfully");

                // These are the same building blocks ensure_document_loaded's disk path uses.
            });
        }

        #[test]
        fn test_ensure_document_loaded_idempotent_check() {
            deps_core::test_util::block_on_guarded(async {
                let state = Arc::new(ServerState::new());
                let url = deps_core::test_util::test_uri("/test/Cargo.toml");
                let uri = crate::lsp_types_interop::to_lsp_uri(&url);
                let content = r#"[dependencies]
serde = "1.0""#;

                let ecosystem = state
                    .ecosystem_registry
                    .for_uri(&url)
                    .expect("Cargo ecosystem");

                let parse_result1 = Arc::clone(&ecosystem)
                    .parse_manifest(content, &url)
                    .await
                    .unwrap();
                let parse_result2 = Arc::clone(&ecosystem)
                    .parse_manifest(content, &url)
                    .await
                    .unwrap();

                let doc_state1 = DocumentState::new_from_parse_result(
                    EcosystemId::Cargo,
                    content.to_string(),
                    parse_result1,
                );
                state.update_document(uri.clone(), doc_state1);
                assert_eq!(state.document_count(), 1);

                let doc_state2 = DocumentState::new_from_parse_result(
                    EcosystemId::Cargo,
                    content.to_string(),
                    parse_result2,
                );
                state.update_document(uri.clone(), doc_state2);
                assert_eq!(
                    state.document_count(),
                    1,
                    "Should still have only 1 document"
                );
            });
        }

        #[test]
        fn test_handle_document_open_rejects_oversized_content() {
            deps_core::test_util::block_on_guarded(async {
                use crate::test_utils::test_helpers::create_test_client_and_config;

                let state = Arc::new(ServerState::new());
                let url = deps_core::test_util::test_uri("/test/Cargo.toml");
                let uri = crate::lsp_types_interop::to_lsp_uri(&url);
                let oversized_content = "a".repeat(MAX_FILE_SIZE as usize + 1);
                let (client, config) = create_test_client_and_config();

                let result = handle_document_open(
                    uri.clone(),
                    oversized_content,
                    Some(1),
                    state.clone(),
                    client,
                    config,
                )
                .await;

                assert!(result.is_err(), "Oversized content should be rejected");
                match result {
                    Err(deps_core::error::DepsError::Io(error)) => {
                        assert_eq!(error.kind(), std::io::ErrorKind::FileTooLarge);
                    }
                    other => panic!("Expected an Io error for oversized content, got {other:?}"),
                }
                assert_eq!(
                    state.document_count(),
                    0,
                    "Oversized content must not be stored/parsed"
                );
            });
        }

        #[test]
        fn test_handle_document_open_accepts_normal_sized_content() {
            deps_core::test_util::block_on_guarded(async {
                use crate::test_utils::test_helpers::create_test_client_and_config;

                let state = Arc::new(ServerState::new());
                let url = deps_core::test_util::test_uri("/test/Cargo.toml");
                let uri = crate::lsp_types_interop::to_lsp_uri(&url);
                let content = r#"[dependencies]
serde = "1.0"
"#
                .to_string();
                let (client, config) = create_test_client_and_config();

                let result = handle_document_open(
                    uri.clone(),
                    content,
                    Some(1),
                    state.clone(),
                    client,
                    config,
                )
                .await;

                assert!(result.is_ok(), "Normal-sized content should be accepted");
                assert_eq!(state.document_count(), 1);
            });
        }

        #[test]
        fn test_handle_document_change_rejects_oversized_content() {
            deps_core::test_util::block_on_guarded(async {
                use crate::test_utils::test_helpers::create_test_client_and_config;

                let state = Arc::new(ServerState::new());
                let url = deps_core::test_util::test_uri("/test/Cargo.toml");
                let uri = crate::lsp_types_interop::to_lsp_uri(&url);
                let oversized_content = "a".repeat(MAX_FILE_SIZE as usize + 1);
                let (client, config) = create_test_client_and_config();

                let result = handle_document_change(
                    uri.clone(),
                    oversized_content,
                    Some(2),
                    state.clone(),
                    client,
                    config,
                )
                .await;

                assert!(result.is_err(), "Oversized content should be rejected");
                match result {
                    Err(deps_core::error::DepsError::Io(error)) => {
                        assert_eq!(error.kind(), std::io::ErrorKind::FileTooLarge);
                    }
                    other => panic!("Expected an Io error for oversized content, got {other:?}"),
                }
                assert_eq!(
                    state.document_count(),
                    0,
                    "Oversized content must not be stored/parsed"
                );
            });
        }

        #[test]
        fn test_handle_document_change_rejects_oversized_content_preserves_existing_document() {
            deps_core::test_util::block_on_guarded(async {
                use crate::test_utils::test_helpers::create_test_client_and_config;

                let state = Arc::new(ServerState::new());
                let url = deps_core::test_util::test_uri("/test/Cargo.toml");
                let uri = crate::lsp_types_interop::to_lsp_uri(&url);
                let original_content = r#"[dependencies]
serde = "1.0"
"#
                .to_string();

                // Open a valid document first (mirrors an already-open editor buffer).
                let (client, config) = create_test_client_and_config();
                handle_document_open(
                    uri.clone(),
                    original_content.clone(),
                    Some(1),
                    state.clone(),
                    client,
                    config,
                )
                .await
                .expect("initial open should succeed");
                assert_eq!(state.document_count(), 1);

                // An oversized didChange must be rejected without touching the stored document.
                let oversized_content = "a".repeat(MAX_FILE_SIZE as usize + 1);
                let (client, config) = create_test_client_and_config();
                let result = handle_document_change(
                    uri.clone(),
                    oversized_content,
                    Some(2),
                    state.clone(),
                    client,
                    config,
                )
                .await;

                assert!(result.is_err(), "Oversized change should be rejected");
                assert_eq!(
                    state.document_count(),
                    1,
                    "The previously stored document must survive a rejected change"
                );
                let doc = state
                    .get_document(&uri)
                    .expect("original document should still be present");
                assert_eq!(
                    doc.content, original_content,
                    "Document content must be unchanged by the rejected change"
                );
            });
        }

        /// Issue #493 regression: before the fix, `inlay_hint_refresh`/`code_lens_refresh`
        /// were awaited inline in the spawned background task, ahead of the OSV
        /// vulnerability commit and diagnostics publish. A client that declares refresh
        /// support (`ServerState`'s cached flag is `true`) but whose request never
        /// resolves must not be able to stall that commit — the calls are fire-and-forget
        /// now, so the background task must still reach a terminal loading state and
        /// return within a bounded time regardless of what the refresh call does.
        #[test]
        fn test_handle_document_open_completes_promptly_with_refresh_support_enabled() {
            deps_core::test_util::block_on_guarded(async {
                use crate::test_utils::test_helpers::create_test_client_and_config;

                let state = Arc::new(ServerState::new());
                state.set_inlay_hint_refresh_supported(true);
                state.set_code_lens_refresh_supported(true);

                let url = deps_core::test_util::test_uri("/test/Cargo.toml");
                let uri = crate::lsp_types_interop::to_lsp_uri(&url);
                let content = r#"[dependencies]
serde = "1.0"
"#
                .to_string();
                let (client, config) = create_test_client_and_config();

                let task = open_document_task(
                    uri.clone(),
                    content,
                    Some(1),
                    state.clone(),
                    client,
                    config,
                )
                .await
                .expect("normal-sized content should be accepted");

                tokio::time::timeout(Duration::from_secs(10), task)
                    .await
                    .expect(
                        "background task must complete promptly even with refresh support \
                     enabled (issue #493 regression: an inline refresh await could hang here)",
                    )
                    .expect("background task must not panic");

                let doc = state.get_document(&uri).expect("document should be stored");
                assert_matches!(
                    doc.loading_state(),
                    deps_core::LoadingState::Loaded | deps_core::LoadingState::Failed,
                    "document loading must reach a terminal state, proving the pipeline ran \
                 past the refresh call sites to commit OSV results and diagnostics: {:?}",
                    doc.loading_state()
                );
            });
        }

        #[test]
        fn test_handle_document_change_completes_promptly_with_refresh_support_enabled() {
            deps_core::test_util::block_on_guarded(async {
                use crate::test_utils::test_helpers::create_test_client_and_config;

                let state = Arc::new(ServerState::new());
                state.set_inlay_hint_refresh_supported(true);
                state.set_code_lens_refresh_supported(true);

                let url = deps_core::test_util::test_uri("/test/Cargo.toml");
                let uri = crate::lsp_types_interop::to_lsp_uri(&url);
                let original_content = r#"[dependencies]
serde = "1.0"
"#
                .to_string();
                let (client, config) = create_test_client_and_config();
                open_document_task(
                    uri.clone(),
                    original_content,
                    Some(1),
                    state.clone(),
                    client,
                    config,
                )
                .await
                .expect("initial open should succeed")
                .await
                .expect("initial open's background task must not panic");

                let changed_content = r#"[dependencies]
serde = "1.0"
tokio = "1.0"
"#
                .to_string();
                let (client, config) = create_test_client_and_config();
                let task = handle_document_change(
                    uri.clone(),
                    changed_content,
                    Some(2),
                    state.clone(),
                    client,
                    config,
                )
                .await
                .expect("normal-sized change should be accepted")
                .expect("document is open");

                tokio::time::timeout(Duration::from_secs(10), task)
                    .await
                    .expect(
                        "background task must complete promptly even with refresh support \
                     enabled (issue #493 regression: an inline refresh await could hang here)",
                    )
                    .expect("background task must not panic");

                let doc = state.get_document(&uri).expect("document should be stored");
                assert_matches!(
                    doc.loading_state(),
                    deps_core::LoadingState::Loaded | deps_core::LoadingState::Failed,
                    "document loading must reach a terminal state, proving the pipeline ran \
                 past the refresh call sites to commit OSV results and diagnostics: {:?}",
                    doc.loading_state()
                );
            });
        }

        /// Issue #1455 batch item 1: a version-only edit must not re-spawn the typosquat
        /// pre-fetch (`typosquat_names_changed` stays `false`), but an edit that adds a
        /// dependency name must.
        #[test]
        fn test_handle_document_change_gates_typosquat_prefetch_on_name_change() {
            deps_core::test_util::block_on_guarded(async {
                use crate::test_utils::test_helpers::create_test_client_and_config;

                let state = Arc::new(ServerState::new());
                let url = deps_core::test_util::test_uri("/test/Cargo.toml");
                let uri = crate::lsp_types_interop::to_lsp_uri(&url);
                let original_content = r#"[dependencies]
serde = "1.0"
"#
                .to_string();
                let (client, config) = create_test_client_and_config();
                open_document_task(
                    uri.clone(),
                    original_content,
                    Some(1),
                    state.clone(),
                    client,
                    config,
                )
                .await
                .expect("initial open should succeed")
                .await
                .expect("initial open's background task must not panic");

                let after_open = state
                    .typosquat_task_id(&uri)
                    .await
                    .expect("open unconditionally spawns and tracks a typosquat pre-fetch");

                // Version-only edit: same dependency set, different version requirement.
                let version_only_content = r#"[dependencies]
serde = "1.1"
"#
                .to_string();
                let (client, config) = create_test_client_and_config();
                handle_document_change(
                    uri.clone(),
                    version_only_content,
                    Some(2),
                    state.clone(),
                    client,
                    config,
                )
                .await
                .expect("normal-sized change should be accepted")
                .expect("document is open")
                .await
                .expect("background task must not panic");

                assert_eq!(
                    state.typosquat_task_id(&uri).await,
                    Some(after_open),
                    "a version-only edit must not re-spawn the typosquat pre-fetch"
                );

                // Name-changed edit: adds a new dependency.
                let name_added_content = r#"[dependencies]
serde = "1.1"
tokio = "1.0"
"#
                .to_string();
                let (client, config) = create_test_client_and_config();
                handle_document_change(
                    uri.clone(),
                    name_added_content,
                    Some(3),
                    state.clone(),
                    client,
                    config,
                )
                .await
                .expect("normal-sized change should be accepted")
                .expect("document is open")
                .await
                .expect("background task must not panic");

                assert_ne!(
                    state.typosquat_task_id(&uri).await,
                    Some(after_open),
                    "an edit that adds a dependency name must re-spawn the typosquat pre-fetch"
                );
            });
        }

        /// Issue #1462: a source-type switch (git -> registry) with the declared name
        /// unchanged must still re-spawn the typosquat pre-fetch — the name-only gate
        /// this closes would otherwise never check a dependency that becomes newly
        /// eligible for the deps.dev typosquat signal.
        #[test]
        fn test_handle_document_change_gates_typosquat_prefetch_on_source_eligibility_change() {
            deps_core::test_util::block_on_guarded(async {
                use crate::test_utils::test_helpers::create_test_client_and_config;

                let state = Arc::new(ServerState::new());
                let url = deps_core::test_util::test_uri("/test/Cargo.toml");
                let uri = crate::lsp_types_interop::to_lsp_uri(&url);
                let original_content = r#"[dependencies]
serde = { git = "https://github.com/serde-rs/serde" }
"#
                .to_string();
                let (client, config) = create_test_client_and_config();
                open_document_task(
                    uri.clone(),
                    original_content,
                    Some(1),
                    state.clone(),
                    client,
                    config,
                )
                .await
                .expect("initial open should succeed")
                .await
                .expect("initial open's background task must not panic");

                let after_open = state
                    .typosquat_task_id(&uri)
                    .await
                    .expect("open unconditionally spawns and tracks a typosquat pre-fetch");

                // Source-changed edit: same declared name ("serde"), git -> registry source.
                let source_changed_content = r#"[dependencies]
serde = "1.0"
"#
                .to_string();
                let (client, config) = create_test_client_and_config();
                handle_document_change(
                    uri.clone(),
                    source_changed_content,
                    Some(2),
                    state.clone(),
                    client,
                    config,
                )
                .await
                .expect("normal-sized change should be accepted")
                .expect("document is open")
                .await
                .expect("background task must not panic");

                assert_ne!(
                    state.typosquat_task_id(&uri).await,
                    Some(after_open),
                    "a git -> registry source switch with an unchanged name must re-spawn the \
                 typosquat pre-fetch"
                );
            });
        }

        /// Issue #1455 critic S1(b): a name added by an edit whose own change task is
        /// superseded/aborted (by the very next debounced edit, before it ever reaches the
        /// typosquat pre-fetch spawn) must still get checked once names actually settle — the
        /// ordinary "type a new dependency line, then edit its version" flow. The superseding
        /// edit's own `DependencyDiff` shows no name change (only the earlier edit's diff
        /// did), so this only passes if the gate compares against the persisted
        /// `PackageSignals::typosquat_checked_names`, not the superseding edit's local diff.
        #[test]
        fn test_name_added_by_aborted_predecessor_edit_is_still_checked_by_successor() {
            deps_core::test_util::block_on_guarded(async {
                use crate::test_utils::test_helpers::create_test_client_and_config;

                let state = Arc::new(ServerState::new());
                let url = deps_core::test_util::test_uri("/test/Cargo.toml");
                let uri = crate::lsp_types_interop::to_lsp_uri(&url);
                let original_content = r#"[dependencies]
serde = "1.0"
"#
                .to_string();
                let (client, config) = create_test_client_and_config();
                open_document_task(
                    uri.clone(),
                    original_content,
                    Some(1),
                    state.clone(),
                    client,
                    config,
                )
                .await
                .expect("initial open should succeed")
                .await
                .expect("initial open's background task must not panic");

                let after_open = state
                    .typosquat_task_id(&uri)
                    .await
                    .expect("open unconditionally spawns and tracks a typosquat pre-fetch");

                // Edit N: adds `tokio`. Installed via `spawn_background_task` (mirroring
                // `server.rs`'s real `did_change` orchestration) so the next edit can actually
                // abort it mid-debounce, exactly like a real editor keystroke burst.
                let name_added_content = r#"[dependencies]
serde = "1.0"
tokio = "1.0"
"#
                .to_string();
                let (client, config) = create_test_client_and_config();
                let task_n = handle_document_change(
                    uri.clone(),
                    name_added_content,
                    Some(2),
                    state.clone(),
                    client,
                    config,
                )
                .await
                .expect("normal-sized change should be accepted")
                .expect("document is open");
                state.spawn_background_task(uri.clone(), task_n).await;

                // Edit N+1 arrives before N's `DID_CHANGE_DEBOUNCE` (100ms) elapses: version-only
                // relative to N's already-committed (serde+tokio) state. Installing it aborts N
                // before N ever reaches its own typosquat pre-fetch spawn.
                let version_only_content = r#"[dependencies]
serde = "1.1"
tokio = "1.0"
"#
                .to_string();
                let (client, config) = create_test_client_and_config();
                let task_n_plus_1 = handle_document_change(
                    uri.clone(),
                    version_only_content,
                    Some(3),
                    state.clone(),
                    client,
                    config,
                )
                .await
                .expect("normal-sized change should be accepted")
                .expect("document is open");
                state
                    .spawn_background_task(uri.clone(), task_n_plus_1)
                    .await;

                // Poll for N+1's own background task to finish and (per the fix) still spawn a
                // typosquat pre-fetch, since `tokio` was never actually checked yet.
                let deadline = std::time::Instant::now() + Duration::from_secs(5);
                loop {
                    if state.typosquat_task_id(&uri).await != Some(after_open) {
                        break;
                    }
                    assert!(
                        std::time::Instant::now() < deadline,
                        "timed out waiting for the successor edit to spawn a typosquat pre-fetch \
                     for the name its aborted predecessor added"
                    );
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            });
        }

        /// Regression guard for issue #1395's bidirectional-generation-race finding
        /// (surfaced by code-review after N1/N2): a debounced edit that changes no
        /// dependency (`needs_osv_rescan == false`) must not bump
        /// `resolved_versions_generation`, even though the lock-file reload it also does
        /// is non-empty — an unconditional bump here would silently invalidate a
        /// concurrently in-flight OSV scan for this same document from an unrelated
        /// source (e.g. `server::handle_lockfile_change`'s own rescan) with nothing of
        /// this edit's own to produce a fresh replacement commit.
        #[test]
        fn test_dependency_unrelated_edit_does_not_bump_resolved_generation() {
            deps_core::test_util::block_on_guarded(async {
                use crate::test_utils::test_helpers::create_test_client_and_config;
                use tempfile::TempDir;

                let temp_dir = TempDir::new().unwrap();
                std::fs::write(
                    temp_dir.path().join("Cargo.lock"),
                    "# This file is automatically @generated by Cargo.\nversion = 3\n\n\
                 [[package]]\nname = \"alpha-dep\"\nversion = \"0.1.0\"\n\
                 source = \"git+https://github.com/example/alpha-dep\
                 #abcdef1234567890abcdef1234567890abcdef12\"\n",
                )
                .unwrap();
                let manifest_dir = temp_dir.path().join("crate");
                std::fs::create_dir(&manifest_dir).unwrap();
                let manifest_path = manifest_dir.join("Cargo.toml");
                let original_content =
                "[dependencies]\nalpha-dep = { git = \"https://github.com/example/alpha-dep\" }\n"
                    .to_string();
                std::fs::write(&manifest_path, &original_content).unwrap();
                let uri = Uri::from_file_path(&manifest_path).unwrap();

                let state = Arc::new(ServerState::new());
                let (client, config) = create_test_client_and_config();
                open_document_task(
                    uri.clone(),
                    original_content.clone(),
                    Some(1),
                    state.clone(),
                    client,
                    config,
                )
                .await
                .expect("initial open should succeed")
                .await
                .expect("initial open's background task must not panic");

                let generation_before = state
                    .get_document(&uri)
                    .unwrap()
                    .signals
                    .resolved_versions_generation;
                assert!(
                    !generation_before.is_initial(),
                    "the open path is expected to have resolved (and bumped once) from the real \
                 lock file on disk"
                );

                // Comment-only edit — touches no dependency, so `needs_osv_rescan` is false.
                let edited_content = format!("{original_content}# a comment\n");
                let (client, config) = create_test_client_and_config();
                let task = handle_document_change(
                    uri.clone(),
                    edited_content,
                    Some(2),
                    state.clone(),
                    client,
                    config,
                )
                .await
                .expect("comment-only edit should be accepted")
                .expect("document is open");

                tokio::time::timeout(Duration::from_secs(10), task)
                    .await
                    .expect("background task must complete promptly")
                    .expect("background task must not panic");

                let generation_after = state
                    .get_document(&uri)
                    .unwrap()
                    .signals
                    .resolved_versions_generation;
                assert_eq!(
                    generation_after, generation_before,
                    "a debounced edit that changes no dependency must not bump \
                 resolved_versions_generation, even though the lock-file reload it also \
                 performs is non-empty"
                );
            });
        }

        /// Regression guard for issue #1399 (`run_document_change_task`'s `lifecycle.rs:909`
        /// TODO): the inverse of the test above — a debounced edit that changes no
        /// dependency itself (`needs_osv_rescan == false`) must still bump
        /// `resolved_versions_generation` and trigger an OSV rescan when the lock file
        /// moved a resolved version underneath it in the meantime, mirroring
        /// `server::handle_lockfile_change`'s own `resolved_versions_changed` check.
        #[test]
        fn test_lock_file_change_under_unrelated_edit_bumps_resolved_generation() {
            deps_core::test_util::block_on_guarded(async {
                use crate::test_utils::test_helpers::create_test_client_and_config;
                use tempfile::TempDir;

                let temp_dir = TempDir::new().unwrap();
                let lock_path = temp_dir.path().join("Cargo.lock");
                std::fs::write(
                    &lock_path,
                    "# This file is automatically @generated by Cargo.\nversion = 3\n\n\
                 [[package]]\nname = \"alpha-dep\"\nversion = \"0.1.0\"\n\
                 source = \"git+https://github.com/example/alpha-dep\
                 #abcdef1234567890abcdef1234567890abcdef12\"\n",
                )
                .unwrap();
                let manifest_dir = temp_dir.path().join("crate");
                std::fs::create_dir(&manifest_dir).unwrap();
                let manifest_path = manifest_dir.join("Cargo.toml");
                let original_content =
                "[dependencies]\nalpha-dep = { git = \"https://github.com/example/alpha-dep\" }\n"
                    .to_string();
                std::fs::write(&manifest_path, &original_content).unwrap();
                let uri = Uri::from_file_path(&manifest_path).unwrap();

                let state = Arc::new(ServerState::new());
                let (client, config) = create_test_client_and_config();
                open_document_task(
                    uri.clone(),
                    original_content.clone(),
                    Some(1),
                    state.clone(),
                    client,
                    config,
                )
                .await
                .expect("initial open should succeed")
                .await
                .expect("initial open's background task must not panic");

                let generation_before = state
                    .get_document(&uri)
                    .unwrap()
                    .signals
                    .resolved_versions_generation;
                assert!(
                    !generation_before.is_initial(),
                    "the open path is expected to have resolved (and bumped once) from the real \
                 lock file on disk"
                );
                assert_eq!(
                    state
                        .get_document(&uri)
                        .unwrap()
                        .signals
                        .resolved_versions
                        .get(&NormalizedName::for_test("alpha-dep")),
                    Some(&ConcreteVersion::new("0.1.0")),
                    "sanity check: the open path must have resolved the original locked version"
                );

                // Rewrite the lock file to a different resolved version for the same
                // git-sourced dependency — critic M3: the lockfile cache is mtime-validated
                // with a `<=` comparison (`deps_core::lockfile::LockFileCache::get_or_parse`),
                // so the mtime must be forced strictly forward, or this rewrite can land as an
                // undetected cache hit on a coarse-mtime filesystem and make this test flaky.
                std::fs::write(
                    &lock_path,
                    "# This file is automatically @generated by Cargo.\nversion = 3\n\n\
                 [[package]]\nname = \"alpha-dep\"\nversion = \"0.2.0\"\n\
                 source = \"git+https://github.com/example/alpha-dep\
                 #abcdef1234567890abcdef1234567890abcdef12\"\n",
                )
                .unwrap();
                // `write(true)`, not a read-only `File::open`: on Windows, `set_modified` calls
                // `SetFileTime`, which needs `FILE_WRITE_ATTRIBUTES` access — a plain
                // `GENERIC_READ` handle is denied that with `ERROR_ACCESS_DENIED` (Unix's
                // `futimens` has no such requirement, so this only surfaces on Windows CI).
                let lock_file = std::fs::OpenOptions::new()
                    .write(true)
                    .open(&lock_path)
                    .unwrap();
                let new_mtime =
                    lock_file.metadata().unwrap().modified().unwrap() + Duration::from_secs(2);
                lock_file.set_modified(new_mtime).unwrap();
                drop(lock_file);

                // Comment-only edit — touches no dependency, so `needs_osv_rescan` (the
                // diff-level flag `run_document_change_task` receives) is false; any rescan
                // must instead come from the lock-file drift the fixed code now also detects.
                let edited_content = format!("{original_content}# a comment\n");
                let (client, config) = create_test_client_and_config();
                let task = handle_document_change(
                    uri.clone(),
                    edited_content,
                    Some(2),
                    state.clone(),
                    client,
                    config,
                )
                .await
                .expect("comment-only edit should be accepted")
                .expect("document is open");

                tokio::time::timeout(Duration::from_secs(10), task)
                    .await
                    .expect("background task must complete promptly")
                    .expect("background task must not panic");

                let doc = state.get_document(&uri).unwrap();
                assert_eq!(
                    doc.signals
                        .resolved_versions
                        .get(&NormalizedName::for_test("alpha-dep")),
                    Some(&ConcreteVersion::new("0.2.0")),
                    "the lock-file rewrite must have been picked up by the debounced edit's own \
                 reload — otherwise the generation assertion below would be vacuous"
                );
                assert_ne!(
                    doc.signals.resolved_versions_generation, generation_before,
                    "a debounced edit that changes no dependency itself must still bump \
                 resolved_versions_generation when the lock file moved a resolved version \
                 underneath it (issue #1399)"
                );
            });
        }

        /// Issue #1407 code-review must-fix: the opposite transition from the test
        /// above — a lock file that goes from resolved to empty (deleted, `cargo
        /// clean`, a VCS checkout mid-edit, a build tool regenerating it) must still be
        /// detected as a resolved-version move, even for a comment-only edit that adds
        /// or changes no dependency in the manifest text itself
        /// (`diff_needs_rescan == false`). Before this fix, the trigger computation
        /// (and the map overwrite it sits alongside) were skipped whenever the
        /// *reloaded* map was empty, so `doc.signals.resolved_versions` stayed stuck on the
        /// stale, now-invalid data forever and `resolved_versions_generation` never
        /// bumped.
        #[test]
        fn test_lockfile_becoming_empty_bumps_resolved_generation() {
            deps_core::test_util::block_on_guarded(async {
                use crate::test_utils::test_helpers::create_test_client_and_config;
                use tempfile::TempDir;

                let temp_dir = TempDir::new().unwrap();
                let lockfile_path = temp_dir.path().join("Cargo.lock");
                std::fs::write(
                    &lockfile_path,
                    "# This file is automatically @generated by Cargo.\nversion = 3\n\n\
                 [[package]]\nname = \"alpha-dep\"\nversion = \"0.1.0\"\n\
                 source = \"git+https://github.com/example/alpha-dep\
                 #abcdef1234567890abcdef1234567890abcdef12\"\n",
                )
                .unwrap();
                let manifest_dir = temp_dir.path().join("crate");
                std::fs::create_dir(&manifest_dir).unwrap();
                let manifest_path = manifest_dir.join("Cargo.toml");
                let original_content =
                "[dependencies]\nalpha-dep = { git = \"https://github.com/example/alpha-dep\" }\n"
                    .to_string();
                std::fs::write(&manifest_path, &original_content).unwrap();
                let uri = Uri::from_file_path(&manifest_path).unwrap();

                let state = Arc::new(ServerState::new());
                let (client, config) = create_test_client_and_config();
                open_document_task(
                    uri.clone(),
                    original_content.clone(),
                    Some(1),
                    state.clone(),
                    client,
                    config,
                )
                .await
                .expect("initial open should succeed")
                .await
                .expect("initial open's background task must not panic");

                // `with_document` (not `get_document`) so the `DashMap` shard-lock guard is
                // released immediately, before the `.await`s below (`clippy::await_holding_invalid_type`).
                let (generation_before, resolved_non_empty_after_open) = state
                    .with_document(&uri, |doc| {
                        (
                            doc.signals.resolved_versions_generation,
                            !doc.signals.resolved_versions.is_empty(),
                        )
                    })
                    .unwrap();
                assert!(
                    resolved_non_empty_after_open,
                    "the open path is expected to have resolved from the real lock file on disk"
                );

                // The lock file loses its only entry — same shape of change a `cargo clean`
                // or a VCS checkout mid-edit produces.
                std::fs::write(
                    &lockfile_path,
                    "# This file is automatically @generated by Cargo.\nversion = 3\n",
                )
                .unwrap();
                // Ensure a distinguishable mtime on filesystems with coarse timestamp
                // resolution (issue #1407 M3, matches `server.rs`'s
                // `test_watched_config_change_reparses_open_document_with_catalog_dependency`
                // and `mtime_cache::tests::forward_mtime_bump_invalidates`) — without this,
                // the lock-file cache can serve the stale, pre-rewrite entry on a coarse
                // filesystem, making this test flake instead of reliably re-reading.
                std::fs::OpenOptions::new()
                    .write(true)
                    .open(&lockfile_path)
                    .unwrap()
                    .set_modified(std::time::SystemTime::now() + std::time::Duration::from_secs(2))
                    .unwrap();

                // Comment-only edit — touches no dependency, so `diff_needs_rescan` is
                // false; only the lock-file-emptying transition itself can trigger a bump.
                let edited_content = format!("{original_content}# a comment\n");
                let (client, config) = create_test_client_and_config();
                let task = handle_document_change(
                    uri.clone(),
                    edited_content,
                    Some(2),
                    state.clone(),
                    client,
                    config,
                )
                .await
                .expect("comment-only edit should be accepted")
                .expect("document is open");

                tokio::time::timeout(Duration::from_secs(10), task)
                    .await
                    .expect("background task must complete promptly")
                    .expect("background task must not panic");

                let (resolved_empty_after_edit, generation_after_edit) = state
                    .with_document(&uri, |doc| {
                        (
                            doc.signals.resolved_versions.is_empty(),
                            doc.signals.resolved_versions_generation,
                        )
                    })
                    .unwrap();
                assert!(
                    resolved_empty_after_edit,
                    "resolved_versions must reflect the now-empty lock file, not stay stuck \
                 on the stale pre-deletion data"
                );
                assert_ne!(
                    generation_after_edit, generation_before,
                    "a lock file transitioning from resolved to empty must bump \
                 resolved_versions_generation, even for a comment-only edit with no \
                 manifest-text diff of its own (issue #1407 code-review must-fix)"
                );
            });
        }

        /// Issue #1407 E1 (regression caught in critic's fourth pass): the must-fix
        /// test above (`test_lockfile_becoming_empty_bumps_resolved_generation`) must
        /// NOT fire when the lock file's empty read-back is a *parse failure* rather
        /// than a genuine absence — a lock file caught mid-rewrite by the package
        /// manager while this same debounced edit is in flight is a very real race, not
        /// an edge case. Mirrors `server::handle_lockfile_change`'s own
        /// `test_handle_lockfile_change_skips_osv_rescan_on_lockfile_reload_error`
        /// (issue #1395 M1) for the edit path.
        #[test]
        fn test_lockfile_parse_error_does_not_bump_resolved_generation() {
            deps_core::test_util::block_on_guarded(async {
                use crate::test_utils::test_helpers::create_test_client_and_config;
                use tempfile::TempDir;

                let temp_dir = TempDir::new().unwrap();
                let lockfile_path = temp_dir.path().join("Cargo.lock");
                std::fs::write(
                    &lockfile_path,
                    "# This file is automatically @generated by Cargo.\nversion = 3\n\n\
                 [[package]]\nname = \"alpha-dep\"\nversion = \"0.1.0\"\n\
                 source = \"git+https://github.com/example/alpha-dep\
                 #abcdef1234567890abcdef1234567890abcdef12\"\n",
                )
                .unwrap();
                let manifest_dir = temp_dir.path().join("crate");
                std::fs::create_dir(&manifest_dir).unwrap();
                let manifest_path = manifest_dir.join("Cargo.toml");
                let original_content =
                "[dependencies]\nalpha-dep = { git = \"https://github.com/example/alpha-dep\" }\n"
                    .to_string();
                std::fs::write(&manifest_path, &original_content).unwrap();
                let uri = Uri::from_file_path(&manifest_path).unwrap();

                let state = Arc::new(ServerState::new());
                let (client, config) = create_test_client_and_config();
                open_document_task(
                    uri.clone(),
                    original_content.clone(),
                    Some(1),
                    state.clone(),
                    client,
                    config,
                )
                .await
                .expect("initial open should succeed")
                .await
                .expect("initial open's background task must not panic");

                let (generation_before, resolved_versions_before) = state
                    .with_document(&uri, |doc| {
                        (
                            doc.signals.resolved_versions_generation,
                            doc.signals.resolved_versions.clone(),
                        )
                    })
                    .unwrap();
                assert!(
                    !resolved_versions_before.is_empty(),
                    "the open path is expected to have resolved from the real lock file on disk"
                );

                // Present (so the reload finds it) but malformed, so the reload fails to
                // parse — not the same as the lock file being genuinely absent/empty.
                std::fs::write(&lockfile_path, "not valid toml [[[\n").unwrap();
                // Ensure a distinguishable mtime on filesystems with coarse timestamp
                // resolution (issue #1407 M3) — without this, the lock-file cache can
                // serve the stale, pre-rewrite entry on a coarse filesystem, making this
                // parse-error assertion pass vacuously (the reload never actually re-reads
                // the malformed content).
                std::fs::OpenOptions::new()
                    .write(true)
                    .open(&lockfile_path)
                    .unwrap()
                    .set_modified(std::time::SystemTime::now() + std::time::Duration::from_secs(2))
                    .unwrap();

                // Comment-only edit — touches no dependency, so `diff_needs_rescan` is
                // false; only the (incorrectly-treated-as-a-transition) parse failure could
                // trigger a bump if this guard were missing.
                let edited_content = format!("{original_content}# a comment\n");
                let (client, config) = create_test_client_and_config();
                let task = handle_document_change(
                    uri.clone(),
                    edited_content,
                    Some(2),
                    state.clone(),
                    client,
                    config,
                )
                .await
                .expect("comment-only edit should be accepted")
                .expect("document is open");

                tokio::time::timeout(Duration::from_secs(10), task)
                    .await
                    .expect("background task must complete promptly")
                    .expect("background task must not panic");

                let (resolved_versions_after, generation_after) = state
                    .with_document(&uri, |doc| {
                        (
                            doc.signals.resolved_versions.clone(),
                            doc.signals.resolved_versions_generation,
                        )
                    })
                    .unwrap();
                assert_eq!(
                    resolved_versions_after, resolved_versions_before,
                    "a lock-file parse error must not clobber the known-good resolved \
                 versions already in memory (issue #1407 E1)"
                );
                assert_eq!(
                    generation_after, generation_before,
                    "a lock-file parse error must not bump resolved_versions_generation — \
                 a bump here, paired with no rescan of this call's own, would invalidate \
                 an unrelated in-flight scan's staleness guard with nothing to \
                 re-trigger a fresh commit (issue #1407 E1, mirroring #1395 M1)"
                );
            });
        }
    }

    /// Two spellings of one PyPI package (`Django`/`django`, Poetry table keys keep the
    /// declared spelling) must behave as one package in the diff, the prune and the
    /// outcome clears (#1873).
    #[cfg(feature = "pypi")]
    mod normalized_rekey_tests {
        use super::*;
        use deps_core::FetchFailure;
        use deps_core::PackageVersions;
        use deps_core::osv::ScanOutcome;
        use deps_core::test_util::vuln_key;

        fn manifest(deps: &[(&str, &str)]) -> String {
            let mut out = String::from("[tool.poetry.dependencies]\n");
            for (name, req) in deps {
                out.push_str(&format!("\"{name}\" = \"{req}\"\n"));
            }
            out
        }

        fn django() -> NormalizedName {
            NormalizedName::for_test("django")
        }

        /// Opens `content` and seeds every per-package signal for `django`.
        async fn open_seeded(content: &str) -> (Arc<ServerState>, Uri, Arc<dyn Ecosystem>) {
            let state = Arc::new(ServerState::new());
            let url = deps_core::test_util::test_uri("/test/pyproject.toml");
            let uri = crate::lsp_types_interop::to_lsp_uri(&url);
            let ecosystem = state.ecosystem_registry.for_uri(&url).expect("pypi");
            let parse = Arc::clone(&ecosystem)
                .parse_manifest(content, &url)
                .await
                .unwrap();
            let mut doc =
                DocumentState::new_from_parse_result(EcosystemId::Pypi, content.to_string(), parse);
            doc.update_cached_versions(HashMap::from([(
                django(),
                PackageVersions::latest_only("5.0"),
            )]));
            doc.signals
                .resolved_versions
                .insert(django(), ConcreteVersion::new("4.1"));
            doc.signals
                .vulnerabilities
                .insert(vuln_key("django"), ScanOutcome::Clean);
            doc.signals
                .vulnerabilities
                .insert(vuln_key("django\u{0}v:4.0"), ScanOutcome::Clean);
            doc.replace_outcomes(
                DependencyOutcomes::new()
                    .with_yanked(
                        django(),
                        (ConcreteVersion::new("4.0"), RemovalStatus::Yanked),
                    )
                    .with_fetch_failure(django(), FetchFailure::Transient),
            );
            state.update_document(uri.clone(), doc);
            (state, uri, ecosystem)
        }

        async fn edit(
            state: &ServerState,
            uri: &Uri,
            ecosystem: &Arc<dyn Ecosystem>,
            content: &str,
        ) -> DependencyDiff {
            parse_and_commit(state, uri, ecosystem, content).await.0
        }

        #[test]
        fn deleting_one_spelling_keeps_the_survivor_and_refetches_it() {
            deps_core::test_util::block_on_guarded(async {
                let (state, uri, ecosystem) =
                    open_seeded(&manifest(&[("Django", "==4.0"), ("django", "==4.1")])).await;

                let diff = edit(&state, &uri, &ecosystem, &manifest(&[("django", "==4.1")])).await;

                assert!(diff.added.is_empty());
                assert!(diff.removed.is_empty(), "the package is still declared");
                assert_eq!(diff.version_changed, vec![django()]);
                assert!(diff.needs_osv_rescan());
                assert!(diff.needs_fetch());

                let doc = state.get_document(&uri).unwrap();
                assert!(doc.signals.cached_versions.contains_key(&django()));
                assert!(doc.signals.resolved_versions.contains_key(&django()));
                assert!(
                    doc.signals
                        .vulnerabilities
                        .contains_key(&vuln_key("django"))
                );
                assert!(doc.signals.outcomes.yanked(&django()).is_none());
                assert!(doc.signals.outcomes.fetch_failure(&django()).is_none());
            });
        }

        #[test]
        fn renaming_the_spelling_is_a_no_op() {
            deps_core::test_util::block_on_guarded(async {
                let (state, uri, ecosystem) = open_seeded(&manifest(&[("Django", "==4.1")])).await;

                let diff = edit(&state, &uri, &ecosystem, &manifest(&[("django", "==4.1")])).await;

                assert!(diff.added.is_empty());
                assert!(diff.removed.is_empty());
                assert!(diff.version_changed.is_empty());
                assert!(!diff.needs_osv_rescan());

                let doc = state.get_document(&uri).unwrap();
                assert!(doc.signals.cached_versions.contains_key(&django()));
                assert!(doc.signals.outcomes.yanked(&django()).is_some());
            });
        }

        #[test]
        fn removing_every_spelling_prunes_plain_and_version_qualified_keys() {
            deps_core::test_util::block_on_guarded(async {
                let (state, uri, ecosystem) =
                    open_seeded(&manifest(&[("Django", "==4.0"), ("django", "==4.1")])).await;

                let diff = edit(&state, &uri, &ecosystem, &manifest(&[])).await;

                assert_eq!(diff.removed.as_slice(), [django()]);
                let doc = state.get_document(&uri).unwrap();
                assert!(doc.signals.cached_versions.is_empty());
                assert!(doc.signals.resolved_versions.is_empty());
                assert!(doc.signals.vulnerabilities.is_empty());
                assert!(doc.signals.outcomes.yanked(&django()).is_none());
            });
        }

        #[test]
        fn renaming_with_a_version_change_clears_stale_outcomes() {
            deps_core::test_util::block_on_guarded(async {
                let (state, uri, ecosystem) = open_seeded(&manifest(&[("Django", "==4.0")])).await;

                let diff = edit(&state, &uri, &ecosystem, &manifest(&[("django", "==4.1")])).await;

                assert_eq!(diff.version_changed, vec![django()]);
                let doc = state.get_document(&uri).unwrap();
                assert!(doc.signals.outcomes.yanked(&django()).is_none());
                assert!(doc.signals.outcomes.fetch_failure(&django()).is_none());
            });
        }
    }

    #[cfg(feature = "npm")]
    mod npm_tests {
        use super::*;

        #[test]
        fn test_ecosystem_registry_lookup() {
            let state = ServerState::new();
            let npm_uri = deps_core::test_util::test_uri("/test/package.json");
            assert!(state.ecosystem_registry.for_uri(&npm_uri).is_some());
        }

        #[test]
        fn test_document_parsing() {
            deps_core::test_util::block_on_guarded(async {
                let state = Arc::new(ServerState::new());
                let url = deps_core::test_util::test_uri("/test/package.json");
                let uri = crate::lsp_types_interop::to_lsp_uri(&url);
                let content = r#"{"dependencies": {"express": "^4.18.0"}}"#;

                let ecosystem = state
                    .ecosystem_registry
                    .for_uri(&url)
                    .expect("npm ecosystem not found");

                let parse_result = Arc::clone(&ecosystem).parse_manifest(content, &url).await;
                assert!(parse_result.is_ok());

                let doc_state = DocumentState::new_from_parse_result(
                    EcosystemId::Npm,
                    content.to_string(),
                    parse_result.unwrap(),
                );
                state.update_document(uri.clone(), doc_state);

                let doc = state.get_document(&uri).unwrap();
                assert_eq!(doc.ecosystem, EcosystemId::Npm);
            });
        }

        /// Impl-critic S1 regression: a version-guarded reparse whose `expected_version` no
        /// longer matches the document's *current* version (a concurrent `did_change` already
        /// landed) must not commit — the older, guarded reparse would otherwise silently
        /// revert the newer edit.
        #[test]
        fn test_handle_document_change_guarded_skips_commit_when_version_changed() {
            deps_core::test_util::block_on_guarded(async {
                use crate::test_utils::test_helpers::create_test_client_and_config;

                let state = Arc::new(ServerState::new());
                let url = deps_core::test_util::test_uri("/test/package.json");
                let uri = crate::lsp_types_interop::to_lsp_uri(&url);
                let original_content = r#"{"dependencies": {"express": "^4.18.0"}}"#.to_string();
                let (client, config) = create_test_client_and_config();

                handle_document_open(
                    uri.clone(),
                    original_content,
                    Some(1),
                    Arc::clone(&state),
                    client.clone(),
                    Arc::clone(&config),
                )
                .await
                .unwrap();

                // A real, concurrent `did_change` lands and commits version 2 — simulating this
                // landing while a watched-config-triggered reparse (still snapshotted at version
                // 1) is in flight.
                let concurrent_content = r#"{"dependencies": {"express": "^4.19.0"}}"#.to_string();
                handle_document_change(
                    uri.clone(),
                    concurrent_content.clone(),
                    Some(2),
                    Arc::clone(&state),
                    client.clone(),
                    Arc::clone(&config),
                )
                .await
                .unwrap();

                // The watched-config-triggered reparse now runs, still expecting version 1 (its
                // stale pre-race snapshot) and carrying content from before the concurrent edit.
                let stale_content =
                    r#"{"dependencies": {"express": "^4.18.0", "lodash": "^4.0.0"}}"#.to_string();
                let task = handle_document_change_guarded(
                    uri.clone(),
                    stale_content,
                    Some(3),
                    CommitGuard::ExpectVersion(Some(1)),
                    ParseTrigger::Config,
                    RefetchPolicy::Diff,
                    Arc::clone(&state),
                    client,
                    config,
                )
                .await
                .unwrap();
                assert!(
                    task.is_none(),
                    "a version mismatch must skip the commit and return None, never a sentinel \
                 task (impl-critic S3)"
                );

                let doc = state.get_document(&uri).unwrap();
                assert_eq!(
                    doc.content, concurrent_content,
                    "a stale guarded reparse must not overwrite content committed after its snapshot"
                );
                assert_eq!(doc.version, Some(2));
            });
        }

        /// The mirror case: `expected_version` still matches the document's current version,
        /// so the guarded reparse must commit normally.
        #[test]
        fn test_handle_document_change_guarded_commits_when_version_matches() {
            deps_core::test_util::block_on_guarded(async {
                use crate::test_utils::test_helpers::create_test_client_and_config;

                let state = Arc::new(ServerState::new());
                let url = deps_core::test_util::test_uri("/test/package.json");
                let uri = crate::lsp_types_interop::to_lsp_uri(&url);
                let original_content = r#"{"dependencies": {"express": "^4.18.0"}}"#.to_string();
                let (client, config) = create_test_client_and_config();

                handle_document_open(
                    uri.clone(),
                    original_content,
                    Some(1),
                    Arc::clone(&state),
                    client.clone(),
                    Arc::clone(&config),
                )
                .await
                .unwrap();

                let new_content = r#"{"dependencies": {"express": "^4.19.0"}}"#.to_string();
                let task = handle_document_change_guarded(
                    uri.clone(),
                    new_content.clone(),
                    Some(1),
                    CommitGuard::ExpectVersion(Some(1)),
                    ParseTrigger::Config,
                    RefetchPolicy::Diff,
                    Arc::clone(&state),
                    client,
                    config,
                )
                .await
                .unwrap();
                task.expect("a matching version must commit and spawn a real task")
                    .await
                    .unwrap();

                let doc = state.get_document(&uri).unwrap();
                assert_eq!(doc.content, new_content);
            });
        }

        /// Impl-critic S3 regression: a skipped guarded reparse must never register a
        /// sentinel task via `spawn_background_task` — doing so would abort whatever real
        /// background task (e.g. a concurrent edit's own registry fetch + diagnostics
        /// publish) is already registered for that URI. Unlike the two tests above, this one
        /// exercises the actual task registry (`ServerState::spawn_background_task`), not
        /// just the returned handle directly.
        #[test]
        fn test_guarded_reparse_skip_does_not_abort_pre_existing_background_task() {
            deps_core::test_util::block_on_guarded(async {
                use crate::test_utils::test_helpers::create_test_client_and_config;
                use std::sync::atomic::{AtomicBool, Ordering};

                let state = Arc::new(ServerState::new());
                let url = deps_core::test_util::test_uri("/test/package.json");
                let uri = crate::lsp_types_interop::to_lsp_uri(&url);
                let original_content = r#"{"dependencies": {"express": "^4.18.0"}}"#.to_string();
                let (client, config) = create_test_client_and_config();

                handle_document_open(
                    uri.clone(),
                    original_content,
                    Some(1),
                    Arc::clone(&state),
                    client.clone(),
                    Arc::clone(&config),
                )
                .await
                .unwrap();

                // Stands in for the real background task a concurrent `did_change` would already
                // have installed by the time a stale, guarded reparse runs.
                let ran_to_completion = Arc::new(AtomicBool::new(false));
                let flag = Arc::clone(&ran_to_completion);
                let pre_existing_task = tokio::spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    flag.store(true, Ordering::SeqCst);
                });
                state
                    .spawn_background_task(uri.clone(), pre_existing_task)
                    .await;

                // A guarded reparse whose expected version no longer matches — must skip. Mirrors
                // `Backend::handle_watched_config_change`'s exact branching: `spawn_background_task`
                // is called only on `Some`, never on a skip.
                let stale_content = r#"{"dependencies": {"express": "^4.19.0"}}"#.to_string();
                let result = handle_document_change_guarded(
                    uri.clone(),
                    stale_content,
                    Some(2),
                    CommitGuard::ExpectVersion(Some(999)),
                    ParseTrigger::Config,
                    RefetchPolicy::Diff,
                    Arc::clone(&state),
                    client,
                    config,
                )
                .await
                .unwrap();
                assert!(result.is_none(), "a version mismatch must skip the commit");
                if let Some(task) = result {
                    state.spawn_background_task(uri.clone(), task).await;
                }

                // If the pre-existing task had instead been aborted, it would never reach the
                // `store(true, ...)` line above. Poll rather than a single fixed sleep: a flat
                // 200ms margin over the task's own 50ms sleep flaked under CI-runner scheduling
                // load (#1337) — polling exits as soon as the flag is set while still tolerating
                // a slow scheduler up to a generous ceiling.
                let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
                while !ran_to_completion.load(Ordering::SeqCst)
                    && tokio::time::Instant::now() < deadline
                {
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
                assert!(
                    ran_to_completion.load(Ordering::SeqCst),
                    "the pre-existing background task must not be aborted by a skipped guarded reparse"
                );
            });
        }
    }

    #[cfg(feature = "go")]
    mod go_tests {
        use super::*;

        #[test]
        fn test_ecosystem_registry_lookup() {
            let state = ServerState::new();
            let go_uri = deps_core::test_util::test_uri("/test/go.mod");
            assert!(state.ecosystem_registry.for_uri(&go_uri).is_some());
        }

        #[test]
        fn test_document_parsing() {
            deps_core::test_util::block_on_guarded(async {
                let state = Arc::new(ServerState::new());
                let url = deps_core::test_util::test_uri("/test/go.mod");
                let uri = crate::lsp_types_interop::to_lsp_uri(&url);
                let content = r"module example.com/mymodule

go 1.21

require github.com/gorilla/mux v1.8.0
";

                let ecosystem = state
                    .ecosystem_registry
                    .for_uri(&url)
                    .expect("go ecosystem not found");

                let parse_result = Arc::clone(&ecosystem).parse_manifest(content, &url).await;
                assert!(parse_result.is_ok());

                let doc_state = DocumentState::new_from_parse_result(
                    EcosystemId::Go,
                    content.to_string(),
                    parse_result.unwrap(),
                );
                state.update_document(uri.clone(), doc_state);

                let doc = state.get_document(&uri).unwrap();
                assert_eq!(doc.ecosystem, EcosystemId::Go);
            });
        }

        /// Regression test for critique S1 (`.local/handoff/2026-08-23T20-55-32-critic.md`):
        /// go.mod's `require` line is the exact MVS-selected version, but go.sum only ever
        /// gets appended to, so a stale higher version left over from a downgrade can still
        /// be recorded there and win last-occurrence-wins parsing (#235). The instant-cache
        /// seed in `handle_document_open` must not copy that stale value into
        /// `cached_versions` (the "latest" comparison operand) for such a dependency, or it
        /// would desync against the go.mod-accurate `resolved_versions` value during the
        /// cold-open window before the registry fetch completes.
        #[test]
        fn test_handle_document_open_go_instant_cache_excludes_stale_require_version() {
            deps_core::test_util::block_on_guarded(async {
                assert_stale_go_sum_version_is_not_seeded(
                    "require github.com/gorilla/mux v1.8.0\n",
                )
                .await;
            });
        }

        /// An overridden `require` is not in use, so its go.sum entry is no "latest" either.
        #[test]
        fn test_handle_document_open_go_instant_cache_excludes_overridden_require() {
            deps_core::test_util::block_on_guarded(async {
                assert_stale_go_sum_version_is_not_seeded(
                    "require github.com/gorilla/mux v1.8.0\n\n\
                 exclude github.com/gorilla/mux v1.8.0\n",
                )
                .await;
            });
        }

        /// Opens a go.mod declaring `directives` next to a go.sum whose last entry is a stale
        /// v1.8.1, and asserts that version reaches `resolved` but never `cached` versions.
        async fn assert_stale_go_sum_version_is_not_seeded(directives: &str) {
            use crate::test_utils::test_helpers::create_test_client_and_config;
            use std::fs;
            use tempfile::TempDir;
            use tokio::time::{Duration, sleep};

            let temp_dir = TempDir::new().unwrap();
            let go_mod_path = temp_dir.path().join("go.mod");
            let go_sum_path = temp_dir.path().join("go.sum");

            // go.mod was downgraded back to v1.8.0 after having briefly required v1.8.1.
            let go_mod_content = format!("module example.com/mymodule\n\ngo 1.21\n\n{directives}");
            fs::write(&go_mod_path, &go_mod_content).unwrap();

            // go.sum is a checksum ledger, not pruned on downgrade: it still carries the
            // higher v1.8.1 entry appended before the downgrade, which sorts last and wins
            // naive last-occurrence-wins parsing.
            let go_sum_content = r"github.com/gorilla/mux v1.8.0 h1:hash1=
github.com/gorilla/mux v1.8.1 h1:hash2=
";
            fs::write(&go_sum_path, go_sum_content).unwrap();

            let uri = Uri::from_file_path(&go_mod_path).unwrap();
            let state = Arc::new(ServerState::new());
            let (client, config) = create_test_client_and_config();

            handle_document_open(
                uri.clone(),
                go_mod_content,
                Some(1),
                state.clone(),
                client,
                config,
            )
            .await
            .expect("go.mod should open successfully");

            let dep_name = NormalizedName::for_test("github.com/gorilla/mux");

            // The instant-cache seed is disk-only (go.sum read) and runs before any
            // registry network call, but it happens in a spawned background task — poll
            // briefly instead of assuming a fixed delay.
            let mut resolved_seen = false;
            for _ in 0..200 {
                if state
                    .get_document(&uri)
                    .is_some_and(|doc| doc.signals.resolved_versions.contains_key(&dep_name))
                {
                    resolved_seen = true;
                    break;
                }
                sleep(Duration::from_millis(5)).await;
            }
            assert!(
                resolved_seen,
                "resolved_versions should be seeded from go.sum shortly after open"
            );

            let doc = state.get_document(&uri).unwrap();
            assert_eq!(
                doc.signals.resolved_versions.get(&dep_name),
                Some(&ConcreteVersion::new("v1.8.1")),
                "sanity check: go.sum's last-occurrence-wins parsing does surface the stale version"
            );
            assert!(
                !doc.signals.cached_versions.contains_key(&dep_name),
                "S1: a Go `require` dependency's stale go.sum version must not be seeded into \
                 cached_versions (the 'latest' comparison operand) during the cold-open window — \
                 doing so would desync it against the go.mod-accurate resolved value and produce \
                 a false 'outdated, update to the version you downgraded away from' signal"
            );
        }
    }
}

#[cfg(test)]
mod pre_fetch_tests {
    use super::*;
    use crate::test_utils::test_helpers::create_test_client_and_config;
    use deps_core::lsp_helpers::{ProbeEffect, ProbePhase};
    use deps_engine::test_util::{ProbeScript, TestTier3Ecosystem};

    const REPARSE: ProbeScript = ProbeScript {
        pre_fetch: ProbeEffect::Reparse,
        post_fetch: ProbeEffect::Unchanged,
    };

    async fn open_stub(
        state: &ServerState,
        ecosystem: &Arc<TestTier3Ecosystem>,
        version: Option<i32>,
    ) -> Uri {
        let url = deps_core::test_util::test_uri("/test/pubspec.yaml");
        let uri = crate::lsp_types_interop::to_lsp_uri(&url);
        let dynamic: Arc<dyn Ecosystem> = ecosystem.clone();
        let parsed = deps_core::parse_manifest_blocking(&dynamic, "x", &url)
            .await
            .unwrap();
        let mut doc =
            DocumentState::new_from_parse_result(deps_core::EcosystemId::Dart, "x".into(), parsed);
        doc.set_version(version);
        state.update_document(uri.clone(), doc);
        uri
    }

    #[test]
    fn a_reparse_effect_re_parses_and_commits_the_document_once() {
        deps_core::test_util::block_on_guarded(async {
            let state = ServerState::new();
            let ecosystem = Arc::new(TestTier3Ecosystem::returning(vec![]).with_probes(REPARSE));
            let uri = open_stub(&state, &ecosystem, Some(3)).await;
            let dynamic: Arc<dyn Ecosystem> = ecosystem.clone();
            let parses_before = ecosystem.parse_count();

            let reparsed = apply_pre_fetch_reparse(&uri, &state, &dynamic).await;

            assert!(reparsed.is_some());
            assert_eq!(ecosystem.probe_calls(), [ProbePhase::PreFetch]);
            assert_eq!(
                ecosystem.parse_count(),
                parses_before + 1,
                "exactly one re-parse"
            );
            assert_eq!(state.with_document(&uri, |doc| doc.version), Some(Some(3)));
            assert!(
                state.pre_fetch_stamps.contains_key(&uri),
                "the re-parse listener must be able to tell this document is current"
            );
        });
    }

    #[test]
    fn an_unchanged_effect_neither_re_parses_nor_commits() {
        deps_core::test_util::block_on_guarded(async {
            let state = ServerState::new();
            let ecosystem = Arc::new(TestTier3Ecosystem::returning(vec![]));
            let uri = open_stub(&state, &ecosystem, None).await;
            let dynamic: Arc<dyn Ecosystem> = ecosystem.clone();
            let parses_before = ecosystem.parse_count();

            assert!(
                apply_pre_fetch_reparse(&uri, &state, &dynamic)
                    .await
                    .is_none()
            );
            assert_eq!(ecosystem.probe_calls(), [ProbePhase::PreFetch]);
            assert_eq!(ecosystem.parse_count(), parses_before);
            assert!(state.pre_fetch_stamps.contains_key(&uri));
        });
    }

    #[test]
    fn offline_runs_no_probe() {
        deps_core::test_util::block_on_guarded(async {
            let state = ServerState::new();
            state.cache.set_offline(deps_core::NetworkMode::Offline);
            let ecosystem = Arc::new(TestTier3Ecosystem::returning(vec![]).with_probes(REPARSE));
            let uri = open_stub(&state, &ecosystem, None).await;
            let dynamic: Arc<dyn Ecosystem> = ecosystem.clone();

            assert!(
                apply_pre_fetch_reparse(&uri, &state, &dynamic)
                    .await
                    .is_none()
            );
            assert!(ecosystem.probe_calls().is_empty());
            assert!(!state.pre_fetch_stamps.contains_key(&uri));
        });
    }

    #[test]
    fn a_closed_document_is_not_probed() {
        deps_core::test_util::block_on_guarded(async {
            let state = ServerState::new();
            let ecosystem = Arc::new(TestTier3Ecosystem::returning(vec![]).with_probes(REPARSE));
            let uri = open_stub(&state, &ecosystem, None).await;
            state.documents.remove(&uri);
            let dynamic: Arc<dyn Ecosystem> = ecosystem.clone();

            assert!(
                apply_pre_fetch_reparse(&uri, &state, &dynamic)
                    .await
                    .is_none()
            );
            assert!(ecosystem.probe_calls().is_empty());
        });
    }

    /// FR-017: the pre-fetch probe runs for a content event and never for a reparse.
    #[test]
    fn the_change_task_probes_only_for_content_events() {
        deps_core::test_util::block_on_guarded(async {
            for (trigger, expected) in [
                (ParseTrigger::Content, vec![ProbePhase::PreFetch]),
                (ParseTrigger::Memo, vec![]),
                (ParseTrigger::Config, vec![ProbePhase::PreFetch]),
            ] {
                let state = Arc::new(ServerState::new());
                let ecosystem = Arc::new(TestTier3Ecosystem::returning(vec![]));
                let uri = open_stub(&state, &ecosystem, Some(1)).await;
                let dynamic: Arc<dyn Ecosystem> = ecosystem.clone();
                let (client, config) = create_test_client_and_config();
                let snapshot =
                    diagnostics::DiagnosticsSnapshot::capture(&state, &uri, &config).await;

                run_document_change_task(
                    uri,
                    Arc::clone(&state),
                    dynamic,
                    client,
                    ChangeTaskConfig {
                        diagnostics: snapshot,
                        refetch: RefetchPolicy::Diff,
                        escalation: None,
                        trigger,
                    },
                    config,
                    false,
                )
                .await;

                assert_eq!(ecosystem.probe_calls(), expected, "{trigger:?}");
            }
        });
    }
}

#[cfg(test)]
mod parse_failure_tests {
    use super::*;
    #[cfg(any(feature = "cargo", feature = "npm"))]
    use crate::test_utils::test_helpers::create_test_client_and_config;
    use deps_core::ParseFailureKind;

    #[cfg(any(feature = "cargo", feature = "npm"))]
    const TASK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

    #[cfg(feature = "cargo")]
    fn deeply_nested_cargo_toml() -> String {
        format!(
            "[dependencies]\na = {}1{}\n",
            "[".repeat(100),
            "]".repeat(100)
        )
    }

    #[cfg(any(feature = "cargo", feature = "npm"))]
    async fn open(state: &Arc<ServerState>, path: &str, content: &str) -> Uri {
        let uri = crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri(path));
        let (client, config) = create_test_client_and_config();
        let task = open_document_task(
            uri.clone(),
            content.to_owned(),
            Some(1),
            Arc::clone(state),
            client,
            config,
        )
        .await
        .expect("open must accept a manifest its parser rejects");
        tokio::time::timeout(TASK_TIMEOUT, task)
            .await
            .expect("open's background task must return without fetching")
            .expect("open's background task must not panic");
        uri
    }

    #[cfg(feature = "cargo")]
    async fn change(state: &Arc<ServerState>, uri: &Uri, content: &str, version: i32) {
        let (client, config) = create_test_client_and_config();
        let task = handle_document_change(
            uri.clone(),
            content.to_owned(),
            Some(version),
            Arc::clone(state),
            client,
            config,
        )
        .await
        .expect("change must accept a manifest its parser rejects")
        .expect("document is open");
        tokio::time::timeout(TASK_TIMEOUT, task)
            .await
            .expect("change's background task must finish promptly")
            .expect("change's background task must not panic");
    }

    #[cfg(any(feature = "cargo", feature = "npm"))]
    fn failure_of(state: &ServerState, uri: &Uri) -> Option<ParseFailure> {
        state
            .with_document(uri, |doc| {
                assert_eq!(doc.parse_result().is_none(), doc.parse_failure().is_some());
                doc.parse_failure().cloned()
            })
            .expect("the document must be stored even when parsing fails")
    }

    #[cfg(feature = "cargo")]
    #[test]
    fn open_stores_nesting_failure_for_over_nested_toml() {
        deps_core::test_util::block_on_guarded(async {
            let state = Arc::new(ServerState::new());
            let uri = open(&state, "/test/Cargo.toml", &deeply_nested_cargo_toml()).await;

            let failure = failure_of(&state, &uri).expect("parse failure must be recorded");
            assert_eq!(failure.kind, ParseFailureKind::NestingTooDeep);
        });
    }

    #[cfg(feature = "cargo")]
    #[test]
    fn open_stores_malformed_failure_for_toml_syntax_error() {
        deps_core::test_util::block_on_guarded(async {
            let state = Arc::new(ServerState::new());
            let uri = open(&state, "/test/Cargo.toml", "[dependencies\nserde = ").await;

            let failure = failure_of(&state, &uri).expect("parse failure must be recorded");
            assert_eq!(failure.kind, ParseFailureKind::Malformed);
        });
    }

    #[cfg(feature = "cargo")]
    #[test]
    fn change_records_failure_and_recovery_clears_it() {
        deps_core::test_util::block_on_guarded(async {
            let state = Arc::new(ServerState::new());
            let uri = open(&state, "/test/Cargo.toml", "[dependencies]\n").await;
            assert!(failure_of(&state, &uri).is_none());

            change(&state, &uri, &deeply_nested_cargo_toml(), 2).await;
            let failure = failure_of(&state, &uri).expect("the edit must record the failure");
            assert_eq!(failure.kind, ParseFailureKind::NestingTooDeep);

            change(&state, &uri, "[dependencies]\n", 3).await;
            assert!(
                failure_of(&state, &uri).is_none(),
                "a valid edit must clear the stored failure"
            );
        });
    }

    #[cfg(feature = "npm")]
    #[test]
    fn broken_package_json_is_malformed() {
        deps_core::test_util::block_on_guarded(async {
            let state = Arc::new(ServerState::new());
            let uri = open(
                &state,
                "/test/package.json",
                r#"{"dependencies": {"left-pad": "1.0.0",}}"#,
            )
            .await;

            let failure = failure_of(&state, &uri).expect("parse failure must be recorded");
            assert_eq!(failure.kind, ParseFailureKind::Malformed);
        });
    }

    #[test]
    fn from_error_falls_back_to_malformed_for_non_parse_errors() {
        let io = deps_core::DepsError::Io(std::io::Error::other("disk"));
        assert_eq!(
            ParseFailure::from_error(&io).kind,
            ParseFailureKind::Malformed
        );
        let deep = deps_core::DepsError::parse_error_of_kind(
            "Cargo.toml",
            ParseFailureKind::NestingTooDeep,
            &"too deep",
        );
        assert_eq!(
            ParseFailure::from_error(&deep).kind,
            ParseFailureKind::NestingTooDeep
        );
    }
}
