//! The URI-keyed side tables of [`ServerState`](super::ServerState) and the one place that
//! decides which of them end with a document (#2481).

use std::sync::Arc;
use std::time::Instant;

use dashmap::DashMap;
use tower_lsp_server::ls_types::Uri;

use super::{OpenEpoch, PublishTicket, ReceivedVersion, RefetchEscalation};
use crate::document::probes::ProbeSlots;

/// Per-document runtime state kept beside `ServerState::documents`.
///
/// A new table is added here, where [`Self::untrack`]'s exhaustive destructuring makes it
/// choose a lifetime at compile time.
#[derive(Default)]
pub(crate) struct UriTables {
    /// Epochs reserved by an in-flight `didOpen` before its parse, so a `didChange` dispatched
    /// concurrently with that open can capture the open it will land on (#2022).
    pub(super) opening: DashMap<Uri, OpenEpoch>,
    /// Newest version the client announced per open document, recorded before the text is
    /// parsed, so a command can tell that the committed document is about to be replaced (#2211).
    pub(super) received_versions: DashMap<Uri, ReceivedVersion>,
    /// Number of `didOpen`/`didChange` handlers currently running per URI.
    pub(super) in_flight_changes: DashMap<Uri, usize>,
    /// Newest ticket that published per document, so a generation that started earlier but
    /// finishes later (and so may have read older signals) never overwrites a newer publish.
    pub(super) published: DashMap<Uri, PublishTicket>,
    /// Per-document gate serializing a diagnostics publish's claim-to-send window against
    /// `did_close`'s clearing publish (#1938).
    pub(super) publish_gates: DashMap<Uri, Arc<tokio::sync::Mutex<()>>>,
    /// Full refetches requested for a document that no committed fetch has served yet, so an
    /// aborted debounced task cannot lose one (#1994). Not part of `DocumentState`, which every
    /// reparse commit replaces.
    pub(super) refetch_escalations: DashMap<Uri, RefetchEscalation>,
    /// When each document's pre-fetch probes last finished, so the re-parse listener skips a
    /// document that already parsed with every probe input announced before then.
    pub(crate) pre_fetch_stamps: DashMap<Uri, Instant>,
    /// Single-flight state of the per-document background probe tasks (specs 086, 087).
    pub(crate) probe_slots: ProbeSlots,
}

impl UriTables {
    /// Ends the tracking of `uri`, running `remove_document` at its required point in the order.
    ///
    /// `opening` goes before the document, so an open finishing concurrently either sees its
    /// reservation gone or has inserted a document `remove_document` then takes (#2036). The
    /// rest go after it, so a writer that re-checks the document after inserting cannot leave
    /// an entry behind.
    pub(super) fn untrack<T>(&self, uri: &Uri, remove_document: impl FnOnce() -> T) -> T {
        let Self {
            opening,
            // Lives as long as the client's buffer, which outlives a re-route that untracks
            // the document; `didClose` forgets it.
            received_versions: _,
            // These three are released by the guard of the task that holds them.
            in_flight_changes: _,
            publish_gates: _,
            probe_slots: _,
            published,
            refetch_escalations,
            pre_fetch_stamps,
        } = self;
        opening.remove(uri);
        let removed = remove_document();
        published.remove(uri);
        refetch_escalations.remove(uri);
        pre_fetch_stamps.remove(uri);
        removed
    }
}
