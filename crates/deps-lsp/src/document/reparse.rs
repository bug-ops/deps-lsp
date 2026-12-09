//! Shared reparse driver for issue #590 (watched config file changes) and issue #592
//! (live-reloadable `DepsConfig` settings): reparses every currently open document matching
//! a [`ReparseScope`], reusing the version-guarded, sequential-await machinery
//! [`commit_document_change`] already provides against a concurrent `did_change`.

use super::lifecycle::{
    ChangeOutcome, CommitGuard, CommittedChange, ParseTrigger, commit_document_change,
};
use super::resolved::RefetchPolicy;
use super::state::{OpenEpoch, RefreshKind, ServerState, refresh_with_timeout};
use crate::config::{DepsConfig, ReparseScope};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::RwLock;
use tower_lsp_server::Client;
use tower_lsp_server::ls_types::Uri;
use tracing::Instrument;

/// Debounce window for coalescing a burst of `workspace/didChangeConfiguration`
/// notifications (issue #592) into a single reparse — a settings-file save can emit
/// several notifications in quick succession. Independent of
/// [`super::lifecycle::DID_CHANGE_DEBOUNCE`] in `document::lifecycle::run_document_change_task`:
/// `Loading` is only ever set inside the fetch window itself (see
/// `fetch_registry_versions_for_change`), so this value only affects how many separate
/// reparse rounds a burst produces, never a diagnostics-suppression window.
pub(crate) const RECONFIGURE_DEBOUNCE: Duration = Duration::from_millis(250);

/// Upper bound on how long a coalesced config-change reparse may be deferred by a
/// continuous burst of `workspace/didChangeConfiguration` notifications arriving faster
/// than [`RECONFIGURE_DEBOUNCE`] (issue #592 security M3). Without this cap, a chatty
/// client (e.g. an editor watching a settings file that re-saves repeatedly) could starve
/// the reparse indefinitely while `set_registry_policy` has already taken effect —
/// hover/diagnostics would keep rendering `cached_versions` resolved under a revoked
/// policy for as long as the burst continues. See `ServerState::pending_reparse_overdue`.
pub(crate) const MAX_DEBOUNCE_WAIT: Duration = Duration::from_secs(2);

/// Reparses every open document matching `scope`, sharing the version-guarded,
/// sequential-await machinery [`commit_document_change`] provides.
///
/// A free function rather than a `Backend` method (issue #592 critic S6): `Backend` is a
/// plain struct, never `Arc`-shared, so a `did_change_configuration`-triggered reparse
/// (which must run detached, since a notification owes no response) cannot be a
/// `tokio::spawn`ed `&self` method. `crate::server::Backend::handle_watched_config_change`
/// (issue #590) awaits this directly instead of spawning it, since that path is triggered
/// by a `didChangeWatchedFiles` notification handler that already returns promptly.
///
/// Reparses are awaited one at a time, not concurrently: this preserves the version-guard
/// semantics `commit_parsed_document`'s `CommitGuard::SameOpenAndVersion` relies on (a
/// concurrent `did_change` for one document must never be reverted by a stale reparse for
/// another in this loop), and bounds peak memory to one document's content/AST at a time.
/// An `Ok(None)` skip must never touch the task registry — see
/// [`commit_document_change`]'s doc for why.
pub(crate) async fn reparse_open_documents(
    scope: ReparseScope,
    refetch: RefetchPolicy,
    reason: &'static str,
    state: Arc<ServerState>,
    client: Client,
    config: Arc<RwLock<DepsConfig>>,
) {
    let candidates: Vec<(Uri, deps_core::EcosystemId)> = state
        .documents
        .iter()
        .map(|entry| (entry.key().clone(), entry.value().ecosystem))
        .collect();
    let in_scope = crate::config::uris_in_scope(&scope, candidates).await;
    let affected = open_snapshots(&state, &in_scope);

    // #590's watched-config path previously sent only the inlay-hint/code-lens refresh
    // below, never `workspace/diagnostic/refresh` — an omission, not a design choice: a
    // reparse changes parse results exactly as a config-change reparse does, so a
    // pull-diagnostics client benefits identically (issue #592 critic M5). Made the same
    // for both callers deliberately. Spawned detached and timeout-bounded, rather than
    // awaited inline like `did_change_configuration`'s own no-reparse-needed fast path,
    // since an unresponsive client must not hang whichever caller is awaiting this
    // function — it would otherwise leak a detached task rather than hang a handler.
    //
    // Fired *before* the `affected.is_empty()` early return below (critic M3): pre-#592,
    // `did_change_configuration` sent this refresh unconditionally for any parse-affecting
    // change, regardless of whether the change currently affects any open document — a
    // pull-diagnostics client with no open documents in the changed scope must not lose
    // that invalidation signal just because nothing needed reparsing *this time*.
    if state.diagnostic_refresh_supported() {
        let client = client.clone();
        // Captured before `tokio::spawn` so this detached refresh's failure/timeout logs
        // stay correlated with whatever span triggered this reparse.
        let span = tracing::Span::current();
        tokio::spawn(
            async move { refresh_with_timeout(RefreshKind::Diagnostics, &client).await }
                .instrument(span),
        );
    }

    if affected.is_empty() {
        tracing::debug!("no open documents affected by {reason}");
        forget_routing_failures(&state, refetch);
        return;
    }

    tracing::info!(
        "reparsing {} document(s) affected by {reason}",
        affected.len()
    );

    commit_reparses(affected, refetch, reason, &state, &client, &config).await;

    forget_routing_failures(&state, refetch);

    // Detached, capability-gated, timeout-bounded (issue #493 precedent): see
    // `ServerState::spawn_refresh_requests` for rationale.
    state.spawn_refresh_requests(&client);
}

/// Reparses the documents in `uris` that are still open, as [`reparse_open_documents`] does for
/// a scope; the caller requests the client refreshes.
pub(crate) async fn reparse_documents(
    uris: &[Uri],
    refetch: RefetchPolicy,
    reason: &'static str,
    state: &Arc<ServerState>,
    client: &Client,
    config: &Arc<RwLock<DepsConfig>>,
) {
    let snapshots = open_snapshots(state, uris);
    commit_reparses(snapshots, refetch, reason, state, client, config).await;
}

/// What a reparse needs from an open document, copied out of the `documents` map.
type OpenSnapshot = (Uri, String, Option<i32>, OpenEpoch);

fn open_snapshots<'a>(
    state: &ServerState,
    uris: impl IntoIterator<Item = &'a Uri>,
) -> Vec<OpenSnapshot> {
    uris.into_iter()
        .filter_map(|uri| {
            state.documents.get(uri).map(|entry| {
                (
                    uri.clone(),
                    entry.content.clone(),
                    entry.version,
                    entry.open_epoch(),
                )
            })
        })
        .collect()
}

async fn commit_reparses(
    snapshots: Vec<OpenSnapshot>,
    refetch: RefetchPolicy,
    reason: &'static str,
    state: &Arc<ServerState>,
    client: &Client,
    config: &Arc<RwLock<DepsConfig>>,
) {
    for (uri, content, version, epoch) in snapshots {
        match commit_document_change(
            uri.clone(),
            content,
            version,
            CommitGuard::SameOpenAndVersion { epoch, version },
            ParseTrigger::Config,
            refetch,
            Arc::clone(state),
            client.clone(),
            Arc::clone(config),
        )
        .await
        {
            Ok(ChangeOutcome::Committed(CommittedChange { task, stamp })) => {
                state.register_change_task(uri, task, stamp).await;
            }
            // A skip (superseded by a concurrent `did_change`) must never touch the task
            // registry for this URI — `spawn_background_task` unconditionally aborts
            // whatever task is already registered there, which would cancel the
            // concurrent edit's own, already-installed background task.
            Ok(ChangeOutcome::Dropped(refusal)) => tracing::debug!(
                "skipped stale reparse for {:?}: dropped as {:?} (concurrent edit, close or reopen)",
                uri,
                refusal
            ),
            Err(e) => tracing::error!("failed to reparse {:?} after {reason}: {}", uri, e),
        }
    }
}

/// Empties the interactive-fetch failure memo once a routing change has been applied (#1830).
///
/// Only [`RefetchPolicy::AllDependencies`] means registry routing changed; a `Diff` reparse
/// (e.g. a requirements-only config rewrite) leaves recorded failures valid, and keeping them
/// avoids re-exposing the 10 s stall after every unrelated reparse.
fn forget_routing_failures(state: &ServerState, refetch: RefetchPolicy) {
    match refetch {
        RefetchPolicy::AllDependencies => state.interactive_fetch.invalidate_all(),
        RefetchPolicy::Diff => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "cargo")]
    use crate::document::DocumentState;
    use crate::test_utils::test_helpers::create_test_client_and_config;
    #[cfg(feature = "cargo")]
    use deps_core::EcosystemId;

    async fn seeded_gate_entries(state: &ServerState) -> usize {
        use deps_core::lsp_helpers::{FetchContext, InteractiveFetchRequest};
        use deps_core::{DependencySource, PackageName, VersionData};
        use std::collections::HashMap;

        let (cached, resolved) = (HashMap::new(), HashMap::new());
        let package = PackageName::new("serde");
        let source = DependencySource::Registry;
        let manifest = url::Url::parse("file:///project/Cargo.toml").unwrap();
        let request = InteractiveFetchRequest::from_parts(
            VersionData::new(&cached, &resolved)
                .with_ecosystem(deps_core::EcosystemId::Cargo)
                .with_interactive_fetch_gate(&state.interactive_fetch),
            &manifest,
            deps_core::test_util::package_key(package.as_str()),
            source,
            FetchContext::Hover,
        );
        deps_core::lsp_helpers::await_interactive_fetch(
            &deps_core::test_util::MockRegistry::new(),
            async { Err::<(), _>(deps_core::DepsError::Io(std::io::Error::other("down"))) },
            request,
            deps_core::lsp_helpers::AuxiliaryLookup::PinResolution,
        )
        .await;
        state.interactive_fetch.len()
    }

    /// #1830: a routing change empties the interactive failure memo; a requirements-only
    /// (`Diff`) reparse keeps it.
    #[tokio::test]
    async fn test_reparse_empties_failure_memo_only_for_routing_changes() {
        let state = Arc::new(ServerState::new());
        let (client, config) = create_test_client_and_config();
        assert_eq!(seeded_gate_entries(&state).await, 1);

        reparse_open_documents(
            ReparseScope::All,
            RefetchPolicy::Diff,
            "test",
            Arc::clone(&state),
            client.clone(),
            Arc::clone(&config),
        )
        .await;
        assert_eq!(state.interactive_fetch.len(), 1);

        reparse_open_documents(
            ReparseScope::All,
            RefetchPolicy::AllDependencies,
            "test",
            Arc::clone(&state),
            client,
            config,
        )
        .await;
        assert!(state.interactive_fetch.is_empty());
    }

    /// A `scope` that matches no open document must be a quiet no-op.
    #[tokio::test]
    async fn test_reparse_open_documents_with_no_matching_documents_is_noop() {
        let state = Arc::new(ServerState::new());
        let (client, config) = create_test_client_and_config();

        // Empty `state.documents` — nothing to match regardless of scope.
        reparse_open_documents(
            ReparseScope::All,
            RefetchPolicy::Diff,
            "test",
            state,
            client,
            config,
        )
        .await;
    }

    /// A scope that matches no open document's ecosystem is also a no-op, even when
    /// documents exist — proving `ReparseScope::matches` is actually consulted, not just
    /// the emptiness of `state.documents`.
    #[cfg(feature = "cargo")]
    #[tokio::test]
    async fn test_reparse_open_documents_scope_excluding_every_document_is_noop() {
        let state = Arc::new(ServerState::new());
        let (client, config) = create_test_client_and_config();
        let url = deps_core::test_util::test_uri("/test/Cargo.toml");
        let uri = crate::lsp_types_interop::to_lsp_uri(&url);
        let content = "[dependencies]\nserde = \"1.0\"\n".to_string();

        let ecosystem = state.ecosystem_registry.get(EcosystemId::Cargo).unwrap();
        let parse_result = Arc::clone(&ecosystem)
            .parse_manifest(&content, &url)
            .await
            .unwrap();
        let mut doc_state =
            DocumentState::new_from_parse_result(EcosystemId::Cargo, content, parse_result);
        doc_state.set_version(Some(1));
        state.update_document(uri.clone(), doc_state);

        // "npm" matches no document here — the cargo document must be left untouched
        // (still present, still version 1, no background task installed for it).
        reparse_open_documents(
            ReparseScope::Ecosystems(vec![EcosystemId::Npm]),
            RefetchPolicy::Diff,
            "test",
            Arc::clone(&state),
            client,
            config,
        )
        .await;

        let doc = state.get_document(&uri).unwrap();
        assert_eq!(doc.version, Some(1));
        assert_eq!(doc.ecosystem, EcosystemId::Cargo);
    }
}
