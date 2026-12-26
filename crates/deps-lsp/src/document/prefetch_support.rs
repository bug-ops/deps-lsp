//! Background-prefetch scaffolding for `document::typosquat` (issue #1476 finding #3):
//! snapshotting the open document and bounding the fetch.

use deps_core::policy_config::{FETCH_TIMEOUT_CEILING, FetchTimeout};
use std::future::Future;
use std::sync::Arc;

use tower_lsp_server::ls_types::Uri;

use super::state::{DocumentState, ServerState};

/// Whether a background prefetch merged a result the document did not already hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PrefetchOutcome {
    /// An early-out, or a fetch that found nothing new; nothing to republish.
    Unchanged,
    /// A result was merged into the document; the caller should republish diagnostics.
    Merged,
}

/// Snapshots a value derived from `uri`'s currently open document and its parse result via
/// `snapshot`, or returns `None` if the document is not open or has no parse result yet.
pub(super) fn document_prefetch_snapshot<S>(
    state: &ServerState,
    uri: &Uri,
    snapshot: impl FnOnce(&DocumentState, &Arc<dyn deps_core::ParsedManifest>) -> S,
) -> Option<(S, Arc<dyn deps_core::ParsedManifest>)> {
    state
        .with_document(uri, |doc| {
            let manifest = doc.manifest_arc()?;
            Some((snapshot(doc, &manifest), manifest))
        })
        .flatten()
}

/// Runs `fetch` bounded by `fetch_timeout`, capped at [`FETCH_TIMEOUT_CEILING`]. Returns
/// `None` after logging `"{label} pre-fetch timed out"` on timeout.
pub(super) async fn bounded_prefetch_fetch<T>(
    fetch_timeout: FetchTimeout,
    label: &str,
    fetch: impl Future<Output = T>,
) -> Option<T> {
    let timeout_duration = fetch_timeout.as_duration().min(FETCH_TIMEOUT_CEILING);
    match tokio::time::timeout(timeout_duration, fetch).await {
        Ok(value) => Some(value),
        Err(_) => {
            tracing::debug!("{label} pre-fetch timed out");
            None
        }
    }
}
