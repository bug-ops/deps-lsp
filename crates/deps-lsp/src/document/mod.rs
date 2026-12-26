//! Document management module.
//!
//! This module provides infrastructure for managing LSP documents:
//! - `state`: Document and server state management
//! - `lifecycle`: Document open/change event handling and stage sequencing
//! - `fetch`: Registry fetch fan-out and dependency-source routing
//! - `osv_scan`: OSV vulnerability scan orchestration
//! - `typosquat`: Typosquat pre-fetch orchestration and its declared-name staleness gate
//! - `diff`: Dependency diffing and cache reconciliation
//! - `resolved`: Lock-file and in-use dependency version resolution
//! - `loader`: Disk-based document loading for cold start support

mod commit_guard;
pub(crate) mod config_epoch;
mod diff;
mod fetch;
mod gossip_settle;
pub(crate) mod keychain_refresh;
mod lifecycle;
pub(crate) mod listener_lifecycle;
mod loader;
mod osv_fallback;
mod osv_scan;
mod prefetch_support;
pub(crate) mod probes;
mod typosquat;
// Every snapshot test inside is gated on one of these ecosystem features; with none
// enabled, the module's shared fixtures/helpers would otherwise be dead code.
#[cfg(all(
    test,
    any(
        feature = "cargo",
        feature = "npm",
        feature = "pypi",
        feature = "go",
        feature = "bundler",
        feature = "dart",
        feature = "maven",
        feature = "gradle",
        feature = "swift",
        feature = "composer",
        feature = "nuget",
        feature = "deno"
    )
))]
mod osv_snapshot_tests;
mod refresh_window;
pub(crate) mod reparse;
pub(crate) mod reparse_events;
pub(crate) mod republish;
mod resolved;
mod state;
pub(crate) mod tag_refresh;

pub(crate) use diff::reload_resolved_versions;
pub(crate) use gossip_settle::look_up_gossip_findings;
pub(crate) use lifecycle::{
    ChangeOutcome, ChangeTaskTriggerGates, CommitRefusal, DocumentUnavailable, ResolvedVersionMove,
    change_task_triggers, close_document, handle_document_change_for_open, load_document,
    reroute_claimed_documents, tracked_ecosystem, trigger_license_prefetch_for_open_documents,
    trigger_rescan_for_open_documents, trigger_typosquat_prefetch_for_open_documents,
};
pub use lifecycle::{ensure_document_loaded, handle_document_change, handle_document_open};
pub use loader::load_document_from_disk;
pub(crate) use osv_scan::{rescan_after_resolved_version_change, run_license_prefetch};
pub(crate) use resolved::RefetchPolicy;
pub(crate) use state::{
    CLIENT_REFRESH_TIMEOUT, ColdStartCleanupLifecycle, DocStamp, LicenseRefresh,
    PrefetchVisibility, PublishGate, PublishTicket, RefreshKind, SignalsSnapshot,
    refresh_with_timeout, spawn_cold_start_cleanup, spawn_supervised,
};
pub use state::{
    ColdStartLimiter, DocumentState, LSP_DISPATCH_CONCURRENCY, LoadingState, PackageSignals,
    ParseFailure, ServerState,
};
pub(crate) use state::{
    DocumentRevision, LastParsed, PendingChange, PlannedRevision, ReceivedVersion,
};
