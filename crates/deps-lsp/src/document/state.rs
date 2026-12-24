use super::config_epoch::{ConfigApplyGuard, ConfigEpoch, ConfigEpochCell};
use super::lifecycle::{DocumentUnavailable, OPEN_LANDING_POLL};
use dashmap::DashMap;
use dashmap::mapref::entry::Entry;
use deps_core::HttpCache;
use deps_core::NormalizeName;
use deps_core::cache::{CacheDir, PersistenceTarget};
use deps_core::ecosystem::ClaimBound;
use deps_core::lockfile::LockFileCache;
use deps_core::lsp_helpers::InteractiveFetchGate;
use deps_core::lsp_helpers::exemption::OperatorExemptions;
use deps_core::net_policy::RegistryAccessPolicy;
use deps_core::operator_routing::{OperatorNotice, OperatorRoutes};
use deps_core::osv::{OsvClient, VulnerabilityMap};
use deps_core::policy_config::{
    AtomicToggle, CachePersistence, GossipChecks, GradleRemoteScriptsSetting, NativeCooldownMode,
    OsvChecks, PolicyConfig, TyposquatChecks, UserProfileSources,
};
use deps_core::search_gate::SearchGate;
use deps_core::{
    CachedVersionsMap, DependencyOutcomes, DepsDevClient, EcosystemId, EcosystemRegistry,
    GossipFindings, LicensePolicy, NormalizedName, ParseResult, ParsedManifest,
    ResolvedCandidatesMap, ResolvedVersionsMap, TyposquatSignal,
};
use deps_engine::routing::{ManifestText, SearchSettings};
use std::collections::{HashMap, VecDeque};
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{Duration, Instant};
use tokio::task::JoinHandle;
use tower_lsp_server::Client;
use tower_lsp_server::ls_types::Uri;
use tracing::Instrument;
use uri_tables::UriTables;

mod signals;
mod uri_tables;

pub use signals::PackageSignals;
pub(crate) use signals::{PrefetchVisibility, SignalsSnapshot};

/// How many LSP messages `tower-lsp-server` dispatches at once.
///
/// The single source for both `Server::concurrency_level` (`main.rs`) and the interactive
/// registry-await cap ([`InteractiveFetchGate::new`]), so the "leave one dispatch slot free"
/// invariant cannot drift if the width is ever changed (#1830).
pub const LSP_DISPATCH_CONCURRENCY: NonZeroUsize = NonZeroUsize::new(4).unwrap();

/// Upper bound on how long a server-to-client request is allowed to wait for a
/// reply before being abandoned (issue #493). Used both for the detached
/// `workspace/*/refresh` requests below (S2: without it, a client that declares
/// refresh support but stops replying would let these detached tasks — and
/// `tower_lsp_server`'s internal pending-request bookkeeping — accumulate without
/// limit as the user keeps editing) and, via re-export, for the `initialized()`
/// registration requests and `workspace/diagnostic/refresh` in `server.rs` (S1: same
/// hang risk, an unresponsive client would otherwise stall those handlers forever).
/// Also reused (not itself a "refresh") for `workspace/applyEdit` in `server.rs`'s
/// `execute_command` handlers (issue #496): same directly-awaited hang risk, since a
/// client that never answers `applyEdit` would otherwise permanently occupy one of
/// `tower_lsp_server`'s limited `buffer_unordered` concurrency slots.
pub(crate) const CLIENT_REFRESH_TIMEOUT: Duration = Duration::from_secs(5);

/// Which `workspace/*/refresh` request [`refresh_with_timeout`] fires (issue #1468 item 3) —
/// an exhaustive enum, not a bare method-reference/closure parameter, so a future refresh kind
/// forces every call site that matches on it to be updated, mirroring this project's
/// `EcosystemId`-style exhaustive-match convention.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RefreshKind {
    /// `workspace/inlayHint/refresh`.
    InlayHints,
    /// `workspace/codeLens/refresh`.
    CodeLens,
    /// `workspace/diagnostic/refresh`.
    Diagnostics,
}

impl RefreshKind {
    /// The name used in this request's log messages — matches whichever convention the
    /// pre-existing per-site log lines this type replaces already used: the bare
    /// `tower_lsp_server::Client` method name for inlay hints/code lens, and the
    /// slash-delimited LSP method name for diagnostics.
    const fn label(self) -> &'static str {
        match self {
            Self::InlayHints => "inlay_hint_refresh",
            Self::CodeLens => "code_lens_refresh",
            Self::Diagnostics => "workspace/diagnostic/refresh",
        }
    }
}

/// Fires the client refresh request for `kind`, bounded by [`CLIENT_REFRESH_TIMEOUT`], logging
/// a failure or timeout at `debug` and never propagating either to the caller — the shared body
/// behind every `workspace/*/refresh` call site in this crate (issue #1468 item 3: previously
/// duplicated three ways across `document::state`/`document::reparse`/`server`, with the two
/// diagnostics-refresh copies omitting the timeout duration from their log message; this
/// unified version always includes it, matching the more complete inlay-hint/code-lens copies).
/// Callers that need the request detached (not directly awaited) still wrap this in their own
/// `tokio::spawn`, since whether to detach is a caller-specific concern (`ServerState::
/// spawn_refresh_requests`/`document::reparse::reparse_open_documents` both do; `server`'s
/// `did_change_configuration` no-reparse-needed fast path awaits it inline instead).
pub(crate) async fn refresh_with_timeout(kind: RefreshKind, client: &Client) {
    let result = match kind {
        RefreshKind::InlayHints => {
            tokio::time::timeout(CLIENT_REFRESH_TIMEOUT, client.inlay_hint_refresh()).await
        }
        RefreshKind::CodeLens => {
            tokio::time::timeout(CLIENT_REFRESH_TIMEOUT, client.code_lens_refresh()).await
        }
        RefreshKind::Diagnostics => {
            tokio::time::timeout(
                CLIENT_REFRESH_TIMEOUT,
                client.workspace_diagnostic_refresh(),
            )
            .await
        }
    };
    let label = kind.label();
    match result {
        Ok(Ok(())) => {}
        Ok(Err(e)) => tracing::debug!("{label} failed: {:?}", e),
        Err(_) => tracing::debug!("{label} timed out after {CLIENT_REFRESH_TIMEOUT:?}"),
    }
}

/// Server-wide cap on concurrent registry-fetch *documents* in flight (issue #592 critic
/// S2/S3) — an axis `cache.max_concurrent_fetches` does not cover, since that bounds
/// dependencies within one document's fetch, not how many documents fetch at once.
/// Deliberately an independent constant, not derived from `cache.max_concurrent_fetches`:
/// the two bound different axes, and coupling them would let one config knob square the
/// peak concurrent outbound request count. Shared by the open path
/// (`document::lifecycle::run_document_open_background_task`, including cold-start
/// documents `ensure_document_loaded` admits) and the change path
/// (`document::lifecycle::run_document_change_task`), so neither alone can fan out
/// unbounded registry traffic.
const FETCH_PERMITS: usize = 4;

pub use deps_core::LoadingState;

/// Opaque, server-global generation token for [`PackageSignals::resolved_versions_generation`]
/// (issue #1398). Its only constructor is [`ServerState::next_resolved_versions_generation`] —
/// unlike the `u64` it replaces, there is no public or `pub(crate)` way to mint an arbitrary
/// value, so a call site can no longer pass a literal stand-in (e.g. `1`) that silently defeats
/// the staleness guard [`super::osv_scan::run_osv_phase_b_and_commit`] relies on.
///
/// Every fresh or `did_close`-reopened [`DocumentState`] starts at [`Self::INITIAL`], since the
/// counter behind `next_resolved_versions_generation` starts at 1 and never produces it — so two
/// independent `DocumentState` instances can briefly share this one value. That is safe today only
/// because the one OSV rescan that deliberately survives a `did_close`
/// (`document::osv_scan::rescan_after_resolved_version_change`) always runs after a real bump; if
/// that invariant ever changes, `INITIAL` stops being a safe shared default. It is additionally
/// safe against a `did_close`+`did_open` racing in *after* that bump but before the rescan's
/// phase A actually reads the document: phase A snapshots whatever generation the (possibly
/// freshly reopened, possibly still-`INITIAL`) document holds at that moment, so its own commit
/// is always self-consistent with the snapshot it took, never with a stale, pre-reopen value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ResolvedGeneration(u64);

impl ResolvedGeneration {
    /// Shared starting value for every fresh/reopened [`DocumentState`] — see the type's own
    /// doc for why sharing this one value across instances is safe. Never produced by
    /// [`ServerState::next_resolved_versions_generation`]'s counter, which starts at 1.
    ///
    /// Private (issue #1398 impl-critic S1): a `pub(crate)` constant would itself be exactly
    /// the mintable literal/default stand-in this type exists to forbid — any in-crate code
    /// could pass `ResolvedGeneration::INITIAL` to `Self::bump_resolved_generation` the same
    /// way the old `u64` let a call site pass a bare `1`. A test that needs to assert on this
    /// value uses the test-only `is_initial` instead of naming the constant.
    const INITIAL: Self = Self(0);

    /// Test-only: whether `self` is the shared starting value every fresh/reopened
    /// [`DocumentState`] begins at (issue #1398 impl-critic S1) — lets a test assert on the
    /// invariant without gaining a way to construct `Self::INITIAL` itself.
    ///
    /// Gated on `feature = "cargo"` in addition to `test`: every current call site is a
    /// `cargo`-fixture test, so a `--no-default-features` test build (the CI feature-matrix
    /// `baseline` job) would otherwise see this as dead code under `-D warnings`.
    #[cfg(all(test, feature = "cargo"))]
    pub(crate) fn is_initial(self) -> bool {
        self == Self::INITIAL
    }
}

/// Identity of the document state a diagnostics generation read (#1799): changes whenever the
/// client version, the parse result (a reparse rebuilds the state) or the resolved versions do,
/// so a publish that raced such a change is detected and regenerated instead of landing last.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DocStamp {
    version: Option<i32>,
    resolved: ResolvedGeneration,
    parsed_at: Instant,
}

/// Orders diagnostics generation attempts by when they started (see
/// [`ServerState::claim_publish`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct PublishTicket(u64);

/// Identifies one escalation to a full registry refetch (#1994), so a debounced task clears
/// only the escalation it served and never one raised by a newer change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RefetchEscalation(u64);

/// Held while one diagnostics publish (or a close's clearing publish) runs for a document; see
/// [`ServerState::lock_publish`].
///
/// Dropping it releases the gate and prunes the document's map entry, including when the
/// task awaiting [`ServerState::lock_publish`] is cancelled before the gate was granted.
pub(crate) struct PublishGate<'a> {
    state: &'a ServerState,
    uri: Uri,
    guard: Option<tokio::sync::OwnedMutexGuard<()>>,
}

impl Drop for PublishGate<'_> {
    fn drop(&mut self) {
        self.guard.take();
        self.state.prune_publish_gate(&self.uri);
    }
}

/// Why a manifest's parser rejected it, kept on the [`DocumentState`] so diagnostics can
/// surface the cause instead of silently publishing nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseFailure {
    /// Typed cause, for choosing the diagnostic wording.
    pub kind: deps_core::ParseFailureKind,
    /// The parser's already-redacted error text.
    pub message: String,
}

impl ParseFailure {
    /// Summarizes `error`; a non-parse error (for example an I/O failure) counts as
    /// [`deps_core::ParseFailureKind::Malformed`].
    pub fn from_error(error: &deps_core::DepsError) -> Self {
        Self {
            kind: error
                .parse_failure_kind()
                .unwrap_or(deps_core::ParseFailureKind::Malformed),
            message: error.to_string(),
        }
    }
}

/// What parsing the document's manifest produced: a result, a rejection, or nothing yet.
///
/// One enum rather than two `Option`s so "has a result and a failure" cannot be represented.
#[derive(Clone)]
enum ManifestParse {
    Parsed(Arc<dyn ParsedManifest>),
    Failed(ParseFailure),
    Unparsed,
}

impl std::fmt::Debug for ManifestParse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Parsed(_) => f.write_str("Parsed"),
            Self::Failed(failure) => f.debug_tuple("Failed").field(failure).finish(),
            Self::Unparsed => f.write_str("Unparsed"),
        }
    }
}

/// Most unhandled open documents remembered for re-routing after a declaring file changes.
pub(crate) const MAX_UNROUTED_OPENS: usize = 256;

/// Most text those remembered documents hold together; a larger document is not remembered.
pub(crate) const MAX_UNROUTED_BYTES: usize = 16 * 1024 * 1024;

/// An open document no ecosystem handles, with what the editor last sent for it.
struct UnroutedOpen {
    uri: Uri,
    content: String,
    version: Option<i32>,
}

/// Identity of one open of a document, distinguishing a reopened URI from its predecessor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct OpenEpoch(u64);

/// The version the client last announced for a document, whether or not that text is committed
/// yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ReceivedVersion(i32);

impl ReceivedVersion {
    pub(crate) const fn new(version: i32) -> Self {
        Self(version)
    }
}

/// The committed document version a bulk edit was planned against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PlannedVersion(i32);

impl PlannedVersion {
    pub(crate) const fn get(self) -> i32 {
        self.0
    }

    const fn is_behind(self, received: ReceivedVersion) -> bool {
        received.0 > self.0
    }
}

/// The text of a document that a response was computed from: which open, and which committed
/// client version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DocumentRevision {
    epoch: OpenEpoch,
    planned: Option<PlannedVersion>,
}

impl DocumentRevision {
    /// The revision as a bulk-edit plan basis; `None` without a client version.
    pub(crate) fn planned(self) -> Option<PlannedRevision> {
        self.planned.map(|version| PlannedRevision {
            epoch: self.epoch,
            version,
        })
    }
}

/// The open and committed client version a bulk edit was planned against.
///
/// The version number alone cannot tell a plan from an earlier open of the same URI apart from
/// one for the current open, since clients commonly restart at version 1 after a reopen (#2235).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PlannedRevision {
    epoch: OpenEpoch,
    version: PlannedVersion,
}

impl PlannedRevision {
    /// The document version carried by the edit sent to the client.
    pub(crate) const fn version(self) -> PlannedVersion {
        self.version
    }
}

/// Outcome of [`ServerState::settle_pending_change`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PendingChange {
    /// The committed text is the newest the client announced.
    Settled,
    /// A received change was still uncommitted when the wait ran out.
    TimedOut,
}

/// Position of a commit among the commits of one open, advanced by every change or reparse
/// commit.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct CommitSeq(u64);

impl CommitSeq {
    pub(super) const fn next(self) -> Self {
        Self(self.0.wrapping_add(1))
    }
}

/// Identity of one commit: the open it belongs to and its position in that open (#2184).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CommitStamp {
    /// The open the commit belongs to.
    pub(crate) epoch: OpenEpoch,
    /// The commit's position within that open.
    pub(crate) seq: CommitSeq,
}

/// Whether a dedicated tier-3 license fetch is still owed for the document's dependencies.
///
/// Set by a commit that adds or changes a dependency and carried across commits, so a debounced
/// task that a newer edit aborts cannot lose the fetch; settled only by a fetch round that
/// ran to its end against unchanged content.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum LicenseRefresh {
    /// A fetch is owed.
    Pending,
    /// Nothing is owed.
    #[default]
    Settled,
}

/// An epoch reserved for an open still parsing; dropping it without
/// [`ServerState::insert_opened`] releases the reservation.
pub(crate) struct OpenReservation<'a> {
    state: &'a ServerState,
    uri: Uri,
    epoch: OpenEpoch,
}

impl std::fmt::Debug for OpenReservation<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenReservation")
            .field("uri", &self.uri)
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}

/// Marks a `didOpen` or `didChange` of one URI as being handled, from the moment its version is
/// recorded until the handler returns (committed or dropped); see
/// [`ServerState::begin_received_change`].
#[must_use = "dropping the guard ends the in-flight window at once"]
pub(crate) struct InFlightChange<'a> {
    state: &'a ServerState,
    uri: Uri,
}

impl std::fmt::Debug for InFlightChange<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InFlightChange")
            .field("uri", &self.uri)
            .finish_non_exhaustive()
    }
}

impl Drop for InFlightChange<'_> {
    fn drop(&mut self) {
        if let dashmap::mapref::entry::Entry::Occupied(mut slot) =
            self.state.tables.in_flight_changes.entry(self.uri.clone())
        {
            if *slot.get() <= 1 {
                slot.remove();
            } else {
                *slot.get_mut() -= 1;
            }
        }
    }
}

impl Drop for OpenReservation<'_> {
    fn drop(&mut self) {
        // Epoch-matched, so a newer open's reservation for the same URI is left alone.
        self.state
            .tables
            .opening
            .remove_if(&self.uri, |_, epoch| *epoch == self.epoch);
    }
}

impl OpenReservation<'_> {
    /// The epoch the reserved open will carry.
    pub(crate) const fn epoch(&self) -> OpenEpoch {
        self.epoch
    }
}

impl OpenEpoch {
    /// Placeholder of a state not yet inserted by [`ServerState::update_document`]; no real open
    /// ever carries it.
    const UNSTAMPED: Self = Self(0);
}

/// State for a single open document.
///
/// Stores the document content, parsed dependency information, and cached
/// version data for a single file. The state is updated when the document
/// changes or when version information is fetched from the registry.
///
/// Supports multiple package ecosystems via the trait-based `ParseResult`.
///
/// # Examples
///
/// ```no_run
/// use deps_core::EcosystemId;
/// use deps_lsp::document::DocumentState;
///
/// let state = DocumentState::new_without_parse_result(
///     EcosystemId::Cargo,
///     "[dependencies]\nserde = \"1.0\"".into(),
/// );
///
/// assert!(state.signals.cached_versions.is_empty());
/// ```
///
/// `#[non_exhaustive]` (issue #854): most fields here are `pub` (needed so handlers across
/// `deps-lsp` can read cache state directly), but the `parse_result` field is private — and a
/// private field alone already blocks external struct-literal construction (`E0451`) and
/// forces `..` on external exhaustive destructuring, with or without this attribute. So this
/// `#[non_exhaustive]` is a no-op today, not an added restriction; it is kept anyway as
/// forward-compatible intent in case every field is ever made `pub` (at which point silently
/// removing it would matter) and as an explicit signal that new cache fields keep getting
/// added here (`vulnerabilities`, `outcomes`, `licenses`, `resolved_version_candidates` all
/// postdate the struct's original shape) so a hypothetical future fully-public version should
/// not be exhaustively constructed either.
#[non_exhaustive]
#[derive(Clone)]
pub struct DocumentState {
    /// Package ecosystem identifier, exhaustively typed.
    pub ecosystem: EcosystemId,
    /// Original document content
    pub content: String,
    /// Parsed result as trait object, wrapped in `Arc` (rather than `Box`) so
    /// [`Self::manifest_arc`] can hand a caller a cheap owned clone — letting it
    /// release the DashMap shard `Ref` before an `.await` on a registry-bound
    /// `generate_*` call without deep-cloning ecosystem-specific parse data (#319). This is
    /// also why `#[derive(Clone)]` on `DocumentState` itself stays cheap for this field — a
    /// refcount bump, not a deep copy — despite `DocumentState` being rebuilt (and cloned via
    /// `preserve_cache`/`ServerState::get_document_clone`) on every document edit. A future
    /// field added to this struct should keep the same property in mind.
    manifest: ManifestParse,
    /// Per-package signal state — cached/resolved versions, vulnerabilities, outcomes,
    /// licenses, typosquat/GOSSIP findings, and the resolved-versions generation counter
    /// (issue #1477). See [`PackageSignals`] for the individual fields' own docs.
    pub signals: PackageSignals,
    /// Last successful parse time
    pub parsed_at: Instant,
    /// Load lifecycle phase, replacing separately-tracked `loading_state`/`loading_started_at`
    /// fields (#1514): those were kept in sync only by convention through
    /// `set_loading`/`set_loaded`/`set_failed`, with nothing stopping a call site from writing
    /// one without the other. Private — read through [`Self::loading_state`]/
    /// [`Self::loading_started_at`], which project onto the plain, `Copy`
    /// [`deps_core::LoadingState`] shape those callers already expect. That shared type must
    /// stay a plain `Copy` enum (every ecosystem crate's `generate_inlay_hints` takes it by
    /// value), so the `Instant` timestamp lives only in this crate-private [`LoadPhase`], never
    /// on it.
    load_phase: LoadPhase,
    /// LSP document version from the client's `didOpen`/`didChange`, `None` if this
    /// state was populated from disk (cold start) rather than an LSP notification.
    ///
    /// Threaded into `WorkspaceEdit.document_changes` so the client can reject a batch
    /// edit whose ranges were computed against a buffer state it has since moved past
    /// (see `handlers::code_lens`).
    pub version: Option<i32>,
    /// Which open of the URI this state belongs to; stamped by [`ServerState::update_document`]
    /// and carried across edits by the commit, so work started under a previous open can be told
    /// apart from the current one even when both sit at the same LSP version (#2022).
    open_epoch: OpenEpoch,
    /// Position of the commit that produced this state; see [`CommitSeq`].
    commit_seq: CommitSeq,
    /// The tier-3 license fetch still owed; see [`LicenseRefresh`].
    license_refresh: LicenseRefresh,
    /// The newest state that parsed, while the current text does not.
    last_parsed: Option<Arc<LastParsed>>,
}

/// The newest state of a document that parsed, kept while its current text does not: a search
/// typed into a half-written manifest is judged by it.
pub(crate) struct LastParsed {
    content: String,
    manifest: Arc<dyn ParsedManifest>,
}

/// `content` without line `line`, which is usually what keeps a manifest from parsing while it
/// is typed; and, for a format that rejects the separator this leaves behind, also without the
/// comma ending the line before it.
fn without_line(content: &str, line: u32) -> Vec<String> {
    let mut lines: Vec<&str> = content.split_inclusive('\n').collect();
    let Some(line) = usize::try_from(line)
        .ok()
        .filter(|line| *line < lines.len())
    else {
        return Vec::new();
    };
    lines.remove(line);
    let mut forms = vec![lines.concat()];
    let before = lines
        .iter()
        .take(line)
        .rposition(|text| !text.trim().is_empty());
    if let Some(before) = before
        && let Some(entry) = lines
            .get(before)
            .and_then(|text| text.trim_end().strip_suffix(','))
    {
        let rest = lines.iter().skip(before + 1).copied();
        let kept = lines.iter().take(before).copied();
        forms.push(kept.chain([entry, "\n"]).chain(rest).collect());
    }
    forms
}

/// [`DocumentState`]'s load lifecycle, carrying [`LoadingState::Loading`]'s start [`Instant`]
/// as part of the state itself instead of a separately-tracked, convention-only-paired field
/// (#1514).
#[derive(Debug, Clone, Copy)]
enum LoadPhase {
    /// No data loaded, not currently loading.
    Idle,
    /// Currently fetching registry data, running since `since`.
    Loading {
        /// When this loading operation started (for timeout/metrics).
        since: Instant,
    },
    /// Data fetched and cached.
    Loaded,
    /// Fetch failed (old cached data may still be available).
    Failed,
}

impl LoadPhase {
    /// Projects this phase onto the plain, `Copy` [`LoadingState`] shape shared across every
    /// ecosystem crate's `generate_inlay_hints`.
    const fn loading_state(self) -> LoadingState {
        match self {
            Self::Idle => LoadingState::Idle,
            Self::Loading { .. } => LoadingState::Loading,
            Self::Loaded => LoadingState::Loaded,
            Self::Failed => LoadingState::Failed,
        }
    }

    /// The loading start instant, when [`Self::Loading`].
    const fn loading_started_at(self) -> Option<Instant> {
        match self {
            Self::Loading { since } => Some(since),
            Self::Idle | Self::Loaded | Self::Failed => None,
        }
    }
}

/// Tracks recent cold start attempts per URI to prevent DOS.
///
/// Uses rate limiting with a configurable minimum interval between
/// cold start attempts for the same URI. This prevents malicious or
/// buggy clients from overwhelming the server with rapid file loading
/// requests.
///
/// # Examples
///
/// ```
/// use deps_lsp::document::ColdStartLimiter;
/// use std::time::Duration;
///
/// let limiter = ColdStartLimiter::new(Duration::from_secs(10));
/// let uri = deps_lsp::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri("/test.toml"));
///
/// assert!(limiter.allow_cold_start(&uri));
/// assert!(!limiter.allow_cold_start(&uri)); // Rate limited
/// ```
#[derive(Debug)]
pub struct ColdStartLimiter {
    /// Maps URI to last cold start attempt time.
    last_attempts: DashMap<Uri, Instant>,
    /// Minimum interval between cold start attempts for the same URI, in
    /// milliseconds. Atomic so `set_min_interval` can live-update it from
    /// `did_change_configuration` (issue #499) without disturbing in-flight
    /// `allow_cold_start` callers.
    min_interval_ms: AtomicU64,
}

impl ColdStartLimiter {
    /// Creates a new cold start limiter with the specified minimum interval.
    pub fn new(min_interval: Duration) -> Self {
        Self {
            last_attempts: DashMap::new(),
            min_interval_ms: AtomicU64::new(min_interval.as_millis() as u64),
        }
    }

    /// Updates the minimum interval between cold start attempts.
    ///
    /// Takes effect on the next `allow_cold_start` call. Used to apply a
    /// live-reloaded `cold_start.rate_limit_ms` (issue #499).
    pub fn set_min_interval(&self, min_interval: Duration) {
        self.min_interval_ms
            .store(min_interval.as_millis() as u64, Ordering::Relaxed);
    }

    /// Returns true if cold start is allowed, false if rate limited.
    ///
    /// Logs nothing: the caller knows whether the URI is routed and picks the level (#2172).
    ///
    /// Updates the last attempt time if the cold start is allowed.
    pub fn allow_cold_start(&self, uri: &Uri) -> bool {
        let min_interval = Duration::from_millis(self.min_interval_ms.load(Ordering::Relaxed));
        let now = Instant::now();

        // `entry` holds the shard lock, so two concurrent first attempts cannot both see a vacant slot.
        match self.last_attempts.entry(uri.clone()) {
            Entry::Occupied(entry) if now.duration_since(*entry.get()) < min_interval => false,
            Entry::Occupied(mut entry) => {
                entry.insert(now);
                true
            }
            Entry::Vacant(entry) => {
                entry.insert(now);
                true
            }
        }
    }

    /// Cleans up old entries periodically.
    ///
    /// Removes entries older than `max_age` to prevent unbounded memory growth.
    /// Should be called from a background task.
    pub fn cleanup_old_entries(&self, max_age: Duration) {
        let now = Instant::now();
        self.last_attempts
            .retain(|_, instant| now.duration_since(*instant) < max_age);
    }

    /// Returns the number of tracked URIs.
    #[cfg(test)]
    pub fn tracked_count(&self) -> usize {
        self.last_attempts.len()
    }
}

impl std::fmt::Debug for DocumentState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DocumentState")
            .field("ecosystem", &format_args!("{}", self.ecosystem))
            .field("content_len", &self.content.len())
            .field("manifest", &self.manifest)
            .field("signals", &self.signals)
            .field("parsed_at", &self.parsed_at)
            .field("load_phase", &self.load_phase)
            .field("loading_state", &self.loading_state())
            .field("loading_started_at", &self.loading_started_at())
            .field("version", &self.version)
            .field("open_epoch", &self.open_epoch)
            .field("commit_seq", &self.commit_seq)
            .field("license_refresh", &self.license_refresh)
            .field("has_last_parsed", &self.last_parsed.is_some())
            .finish()
    }
}

impl DocumentState {
    /// Carries `previous`'s open epoch over, for a state that replaces it within the same open
    /// (an edit, not a reopen). The only way besides [`ServerState::update_document`] to set it.
    pub(super) const fn inherit_open_epoch(&mut self, previous: &Self) {
        self.open_epoch = previous.open_epoch;
    }

    /// Keeps the newest parsed state of `previous` on a replacement that did not parse.
    pub(crate) fn inherit_last_parsed(&mut self, previous: &Self) {
        if self.manifest().is_some() {
            return;
        }
        self.last_parsed = previous
            .manifest_arc()
            .map(|manifest| {
                Arc::new(LastParsed {
                    content: previous.content.clone(),
                    manifest,
                })
            })
            .or_else(|| previous.last_parsed.clone());
    }

    /// The newest parsed state of a document whose current text does not parse.
    pub(crate) fn last_parsed(&self) -> Option<Arc<LastParsed>> {
        self.last_parsed.clone()
    }

    /// Carries the open's commit position and license obligation over from the state this one
    /// replaces, advancing the position when `advance` is set.
    pub(super) const fn inherit_commit_lineage(&mut self, previous: &Self, advance: bool) {
        self.inherit_open_epoch(previous);
        self.commit_seq = if advance {
            previous.commit_seq.next()
        } else {
            previous.commit_seq
        };
        self.license_refresh = previous.license_refresh;
    }

    /// The identity of the commit that produced this state.
    pub(crate) const fn commit_stamp(&self) -> CommitStamp {
        CommitStamp {
            epoch: self.open_epoch,
            seq: self.commit_seq,
        }
    }

    pub(crate) const fn license_refresh(&self) -> LicenseRefresh {
        self.license_refresh
    }

    pub(crate) const fn set_license_refresh(&mut self, license_refresh: LicenseRefresh) {
        self.license_refresh = license_refresh;
    }

    /// Returns the epoch of the open this state belongs to; see [`OpenEpoch`].
    pub(crate) const fn open_epoch(&self) -> OpenEpoch {
        self.open_epoch
    }

    /// Shared body for [`Self::new_from_parse_result`]/[`Self::new_without_parse_result`]
    /// (issue #1477): the two constructors differ only in whether they have a parse result
    /// to hand, so every other field's initial value lives here once.
    fn new_inner(ecosystem: EcosystemId, content: String, manifest: ManifestParse) -> Self {
        Self {
            ecosystem,
            content,
            manifest,
            signals: PackageSignals::default(),
            parsed_at: Instant::now(),
            load_phase: LoadPhase::Idle,
            version: None,
            open_epoch: OpenEpoch::UNSTAMPED,
            commit_seq: CommitSeq::default(),
            license_refresh: LicenseRefresh::Settled,
            last_parsed: None,
        }
    }

    /// Creates a new document state using trait objects (new architecture).
    ///
    /// This is the preferred constructor for Phase 3+ implementations.
    pub fn new_from_parse_result(
        ecosystem: EcosystemId,
        content: String,
        manifest: Box<dyn ParsedManifest>,
    ) -> Self {
        Self::new_inner(
            ecosystem,
            content,
            ManifestParse::Parsed(Arc::from(manifest)),
        )
    }

    /// Creates a new document state without a parse result.
    ///
    /// Used when parsing fails but the document should still be stored
    /// to enable fallback completion and other LSP features.
    pub fn new_without_parse_result(ecosystem: EcosystemId, content: String) -> Self {
        Self::new_inner(ecosystem, content, ManifestParse::Unparsed)
    }

    /// Creates a document state for a manifest its parser rejected, remembering `failure` so
    /// diagnostics can tell the user why the file produces no dependency findings.
    pub fn new_parse_failed(
        ecosystem: EcosystemId,
        content: String,
        failure: ParseFailure,
    ) -> Self {
        Self::new_inner(ecosystem, content, ManifestParse::Failed(failure))
    }

    /// Why the manifest has no parse result, if its parser rejected it.
    pub const fn parse_failure(&self) -> Option<&ParseFailure> {
        match &self.manifest {
            ManifestParse::Failed(failure) => Some(failure),
            ManifestParse::Parsed(_) | ManifestParse::Unparsed => None,
        }
    }

    /// Gets a reference to the parsed manifest (parse result paired with its ecosystem) if available.
    pub fn manifest(&self) -> Option<&dyn ParsedManifest> {
        match &self.manifest {
            ManifestParse::Parsed(result) => Some(result.as_ref()),
            ManifestParse::Failed(_) | ManifestParse::Unparsed => None,
        }
    }

    /// Gets a reference to the parse result if available.
    pub fn parse_result(&self) -> Option<&dyn ParseResult> {
        self.manifest().map(|manifest| manifest as &dyn ParseResult)
    }

    /// Returns a cheap `Arc` clone of the parsed manifest, if available.
    ///
    /// Lets a caller (e.g. a `handlers::{hover,completion,code_actions}` handler) own
    /// the manifest and release the DashMap shard `Ref` before awaiting a
    /// registry-bound `ParsedManifest::generate_*` call, without deep-cloning
    /// ecosystem-specific parse data on every request (#319).
    pub fn manifest_arc(&self) -> Option<Arc<dyn ParsedManifest>> {
        match &self.manifest {
            ManifestParse::Parsed(result) => Some(Arc::clone(result)),
            ManifestParse::Failed(_) | ManifestParse::Unparsed => None,
        }
    }

    /// Updates the cached registry version data (new architecture).
    pub fn update_cached_versions(&mut self, versions: CachedVersionsMap) {
        self.signals.cached_versions = versions;
    }

    /// Updates the resolved versions from lock file, together with the per-name candidates
    /// map (issue #649).
    ///
    /// Takes both in one call, rather than two separate setters, so the two can never drift
    /// out of sync — the same rationale [`PackageVersions::published_at`](deps_core::PackageVersions)
    /// documents for bundling `latest`/`published_at` together.
    ///
    /// `generation` must come from `ServerState::next_resolved_versions_generation` — see
    /// [`ResolvedGeneration`]'s doc for why an arbitrary value must never be minted instead.
    ///
    /// Always bumps `resolved_versions_generation` (issue #1395 S3) — correct only for a
    /// caller whose own OSV phase A spawn is *unconditional* on this call actually having
    /// changed anything (e.g. `document::lifecycle`'s open path, which always rescans
    /// when vulnerability scanning is enabled at all). A caller whose own rescan is
    /// itself conditional — `handle_lockfile_change`, and `document::lifecycle`'s
    /// debounced-change/reparse path (gated on `needs_osv_rescan`) — uses the
    /// crate-private `set_resolved_versions_without_bump` plus `bump_resolved_generation`
    /// instead, bumping only on the same condition that spawns its own phase A; see those
    /// methods' docs for why (critic N2 and its bidirectional-race follow-up).
    ///
    /// `pub(crate)` (issue #1398): forced by the `private_interfaces` lint once `generation`
    /// is the `pub(crate)` [`ResolvedGeneration`] type — every real caller already lives
    /// in-crate, and the two call sites that have no real generation to pass use
    /// [`Self::set_resolved_versions_without_bump`] instead.
    pub(crate) fn update_resolved_versions(
        &mut self,
        versions: ResolvedVersionsMap,
        candidates: ResolvedCandidatesMap,
        generation: ResolvedGeneration,
    ) {
        self.set_resolved_versions_without_bump(versions, candidates);
        self.bump_resolved_generation(generation);
    }

    /// Updates [`PackageSignals::resolved_versions`]/[`PackageSignals::resolved_version_candidates`] without
    /// bumping [`PackageSignals::resolved_versions_generation`] (issue #1395 critic N2 and its
    /// bidirectional-race follow-up).
    ///
    /// Used by `handle_lockfile_change` and `document::lifecycle`'s debounced-change/
    /// reparse path, each pairing it with a conditional [`Self::bump_resolved_generation`]
    /// call gated on the same condition that decides whether *that call* is about to
    /// spawn its own OSV phase A (this document's own in-use versions changed, for the
    /// lockfile path; `needs_osv_rescan`, for the change/reparse path). Both run on events
    /// that don't imply a scan is needed for *this* call (a lock-file reload for a
    /// document whose own dependencies are unaffected; a debounced edit that touches no
    /// dependency), so [`Self::update_resolved_versions`]' unconditional bump would
    /// silently invalidate a concurrently in-flight OSV scan from any *other* source —
    /// `run_osv_phase_b_and_commit`'s staleness guard is shared across every commit site
    /// — with no rescan of that call's own to pair with it and produce a fresh
    /// replacement.
    pub(crate) fn set_resolved_versions_without_bump(
        &mut self,
        versions: ResolvedVersionsMap,
        candidates: ResolvedCandidatesMap,
    ) {
        self.signals.resolved_versions = versions;
        self.signals.resolved_version_candidates = Arc::new(candidates);
    }

    /// Sets [`PackageSignals::resolved_versions_generation`] to `generation` (from
    /// `ServerState::next_resolved_versions_generation` — see [`ResolvedGeneration`]'s doc),
    /// without touching the resolved-version maps — see
    /// [`Self::set_resolved_versions_without_bump`]'s doc for why this is split out
    /// (issue #1395 critic N2).
    pub(crate) fn bump_resolved_generation(&mut self, generation: ResolvedGeneration) {
        self.signals.resolved_versions_generation = generation;
    }

    /// Updates the OSV.dev scan results.
    pub fn update_vulnerabilities(&mut self, vulnerabilities: VulnerabilityMap) {
        self.signals.vulnerabilities = vulnerabilities;
    }

    /// Updates phase B's per-key "latest" check result (issue #1517) — full-replace, the same
    /// "one background task (phase B) owns the whole map, recomputed fresh each run" contract
    /// [`Self::update_vulnerabilities`] has, since phase B always rebuilds
    /// [`deps_core::osv::LatestStatusMap`] from the document's *current* `cached_versions` on
    /// every run rather than incrementally patching a prior result.
    pub fn update_latest_status(&mut self, latest_status: deps_core::osv::LatestStatusMap) {
        self.signals.latest_status = latest_status;
    }

    /// Replaces the OSV verdicts of the newest eligible versions, written by phase B under the
    /// same guard as [`Self::update_latest_status`].
    pub(crate) fn update_fallback_status(
        &mut self,
        fallback_status: deps_core::osv::LatestStatusMap,
    ) {
        self.signals.fallback_status = fallback_status;
    }

    /// Updates phase B's per-(dependency, candidate-version) check result (#1524) — the same
    /// full-replace contract [`Self::update_latest_status`] has.
    pub fn update_candidate_status(
        &mut self,
        candidate_status: deps_core::osv::CandidateStatusMap,
    ) {
        self.signals.candidate_status = candidate_status;
    }

    /// Full-replace update of [`PackageSignals::licenses`] — every existing entry is discarded and
    /// replaced with exactly `licenses`, the same "one background task owns the whole
    /// map" contract [`Self::update_vulnerabilities`] has for `vulnerabilities`.
    ///
    /// `#[cfg(test)]` (issue #1455 batch item 5): round 3 finding #2 moved the tier-3
    /// pre-fetch's own commit to [`Self::merge_licenses`] instead, since a full-replace there
    /// would drop a dependency's previously-cached, still-valid license whenever any *other*
    /// dependency's fetch transiently failed this round — no production caller ever needed
    /// this full-replace primitive after that move, so it stays only for
    /// `license_race_safety_tests`, which exercises [`Self::merge_licenses`]'s
    /// non-clobbering contract against it.
    #[cfg(test)]
    pub fn update_licenses(&mut self, licenses: HashMap<NormalizedName, Vec<String>>) {
        self.signals.licenses = licenses;
    }

    /// Merges license findings into [`PackageSignals::licenses`] without disturbing existing
    /// entries — unlike `update_licenses` (test-only, see that method's doc), which replaces
    /// the map wholesale.
    ///
    /// Both of [`PackageSignals::licenses`]' populating sources use this: the tier-1 backfill
    /// (`document::fetch::merge_registry_fetch_result`, for every ecosystem) and the
    /// tier-3 pre-fetch (`document::osv_scan::run_license_prefetch`, Dart/Swift/
    /// Gradle/Deno only). A tier-3 document's tier-1 call always contributes an empty
    /// map (no ecosystem's `Version::license` is both non-empty *and* backed by the
    /// tier-3 pre-fetch path), so the two never actually race for the same key in
    /// practice — but merging rather than replacing means neither call can ever drop
    /// entries the *other* source (or an earlier call from the same source, for a
    /// dependency that failed to refresh this round) already put there. A genuinely
    /// removed dependency's stale entry is reclaimed by
    /// `PackageSignals::prune_removed` (called from
    /// `document::lifecycle::commit_parsed_document`), not by this merge.
    ///
    /// This merge is name-keyed, not (name, version)-keyed, so it alone cannot tell a
    /// still-valid cached license from one that belongs to a dependency's *previous*
    /// resolved version — for a tier-3 (dedicated-fetch) ecosystem, that distinction is
    /// instead enforced upstream, by [`Self::evict_licenses`] evicting a moved dependency's
    /// entry before any re-fetch this merge later lands runs (issue #1424). A tier-1
    /// (`RegistryDeclaredSpdx`) ecosystem's license isn't tied to the resolved version in
    /// the first place (it's the registry's latest-matching pick), so [`Self::evict_licenses`]
    /// deliberately never evicts for one — see its own doc.
    pub fn merge_licenses(&mut self, licenses: HashMap<NormalizedName, Vec<String>>) {
        self.signals.licenses.extend(licenses);
    }

    /// Merges typosquat findings into [`PackageSignals::typosquats`] without disturbing existing
    /// entries — mirrors [`Self::merge_licenses`]'s exact rationale: a dependency whose
    /// resolution transiently fails this round must not lose a previous round's
    /// still-valid signal for some *other* dependency. Unlike license data, a typosquat
    /// signal has no resolved-version dependency at all (it compares declared package
    /// *names*, never versions), so there is no eviction counterpart to
    /// [`Self::evict_licenses`] — a genuinely removed dependency's entry is reclaimed by
    /// `PackageSignals::prune_removed` (called from `document::lifecycle::commit_parsed_document`),
    /// same as [`PackageSignals::licenses`].
    ///
    /// **Known, accepted limitation (issue #1437 impl-critic D2):** a still-declared
    /// dependency's entry is *not* automatically cleared if a later pre-fetch resolves no
    /// signal for it (a candidate's popularity ratio can drift below the threshold between
    /// runs) — [`HashMap::extend`] only inserts/overwrites keys present in `typosquats`, it
    /// never removes a key merely absent from it. A `None` result is not itself
    /// representable in this map (only a `Some` ever gets inserted), so a stale positive
    /// persists until the dependency is edited/removed or the document closes, not
    /// "refreshed away" by the next successful pre-fetch as an earlier revision of this
    /// comment claimed. This is accepted for a `Severity::Hint`-level, opt-in signal — see
    /// spec 071's Agent Boundaries and `apply_typosquat_rule`'s own per-dependency-source
    /// re-check, which *does* actively clear the one staleness case that matters
    /// security-wise (a dependency whose source switched to private).
    pub fn merge_typosquats(&mut self, typosquats: HashMap<NormalizedName, TyposquatSignal>) {
        self.signals.typosquats.extend(typosquats);
    }

    /// Merges GOSSIP findings into [`PackageSignals::gossip_findings`] without disturbing existing
    /// entries — mirrors [`Self::merge_typosquats`]'s exact additive shape.
    ///
    /// `document::gossip_prefetch::run_gossip_prefetch`'s single call per prefetch cycle
    /// assembles `findings` from **two** sources before calling this — memo hits and this
    /// document's own `GetFindingsBatch` results for memo-misses (a name already claimed
    /// by another document's in-flight batch for the same package is skipped this round,
    /// not joined — that other prefetch's own commit, or this document's next trigger,
    /// picks it up instead). `findings` may also be a *filtered* subset of what was
    /// actually fetched, when the document's content changed mid-fetch (security/
    /// impl-critic review S1) — the caller drops only names no longer declared, not the
    /// whole result. A stale (superseded-version) entry for a still-declared dependency is
    /// naturally overwritten the next time that package is re-resolved, mirroring
    /// [`Self::merge_typosquats`]'s identical "no separate eviction needed" reasoning — a
    /// genuinely removed dependency's entry is reclaimed by
    /// `PackageSignals::prune_removed` (called from `document::lifecycle::commit_parsed_document`).
    pub fn merge_gossip_findings(&mut self, findings: HashMap<NormalizedName, GossipFindings>) {
        self.signals.gossip_findings.extend(findings);
    }

    /// Evicts every name in `names` from [`PackageSignals::licenses`] — called ahead of a resolved
    /// (in-use) version move, before any re-fetch that might repopulate it (issue #1424,
    /// resolving the prior `TODO(critic)` on [`Self::merge_licenses`]).
    ///
    /// Without this, [`Self::merge_licenses`]'s additive-only, name-keyed contract keeps a
    /// dependency's *previous* version's license visible under its (unversioned) name key
    /// whenever the version-triggered tier-3 re-fetch fails this round — silently
    /// misattributing a stale license to the new version instead of correctly showing it as
    /// unknown until the next successful fetch.
    ///
    /// Callers only evict for a tier-3, dedicated-fetch ecosystem (`Ecosystem::license_source
    /// ().requires_dedicated_fetch()`, e.g. `document::diff::reload_resolved_versions` and
    /// `document::lifecycle::commit_parsed_document`) — a tier-1 (`RegistryDeclaredSpdx`)
    /// ecosystem's license (PyPI/Composer's tier-1 backfill) is the registry's
    /// latest-matching pick, not tied to the resolved version, and is never re-fetched on a
    /// resolved-version-only change, so evicting it there would delete valid,
    /// still-displayable data with nothing to repopulate it (impl-critic round 2, S1).
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::{EcosystemId, NormalizedName};
    /// use deps_lsp::document::DocumentState;
    /// use std::collections::HashMap;
    ///
    /// let foo = NormalizedName::for_test("foo");
    /// let mut doc = DocumentState::new_without_parse_result(EcosystemId::Cargo, String::new());
    /// doc.merge_licenses(HashMap::from([(foo.clone(), vec!["MIT".to_string()])]));
    /// doc.evict_licenses(std::slice::from_ref(&foo));
    /// assert!(!doc.signals.licenses.contains_key(&foo));
    /// ```
    pub fn evict_licenses(&mut self, names: &[NormalizedName]) {
        for name in names {
            self.signals.licenses.remove(name);
        }
    }

    /// Replaces the yanked/deprecation/fetch-failure outcome map wholesale (normalized-keyed,
    /// see [`PackageSignals::outcomes`]).
    pub fn replace_outcomes(&mut self, outcomes: DependencyOutcomes) {
        self.signals.outcomes = outcomes;
    }

    /// Sets the LSP document version from the client's `didOpen`/`didChange`, or clears
    /// it (`None`) for a document populated from disk rather than an LSP notification.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::EcosystemId;
    /// use deps_lsp::document::DocumentState;
    ///
    /// let mut doc = DocumentState::new_without_parse_result(EcosystemId::Cargo, "".into());
    /// assert!(doc.version.is_none());
    /// doc.set_version(Some(3));
    /// assert_eq!(doc.version, Some(3));
    /// ```
    pub fn set_version(&mut self, version: Option<i32>) {
        self.version = version;
    }

    /// The version a bulk edit planned from this state applies to; `None` without a client
    /// version.
    pub(crate) fn planned_version(&self) -> Option<PlannedVersion> {
        self.version.map(PlannedVersion)
    }

    /// The identity of this text, to check later with [`ServerState::is_revision_current`].
    pub(crate) fn revision(&self) -> DocumentRevision {
        DocumentRevision {
            epoch: self.open_epoch(),
            planned: self.planned_version(),
        }
    }

    /// Whether this document has everything `deps-lsp.updateAllOutdated` (and the code
    /// lens that surfaces it) need to safely act: version data isn't currently
    /// `Loading`, and the document has a known LSP version.
    ///
    /// `version: None` means this state was populated from disk after a missed
    /// `didOpen` (server restart/crash) — the client's buffer may hold unsaved edits
    /// the disk copy does not reflect, so batch-editing it is unsafe even though the
    /// document is otherwise loaded.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::EcosystemId;
    /// use deps_lsp::document::DocumentState;
    ///
    /// let mut doc = DocumentState::new_without_parse_result(EcosystemId::Cargo, "".into());
    /// assert!(!doc.is_ready_for_batch_update(), "no version yet");
    ///
    /// doc.set_version(Some(1));
    /// assert!(doc.is_ready_for_batch_update());
    ///
    /// doc.set_loading();
    /// assert!(!doc.is_ready_for_batch_update(), "still loading");
    /// ```
    #[must_use]
    pub fn is_ready_for_batch_update(&self) -> bool {
        self.loading_state() != LoadingState::Loading && self.version.is_some()
    }

    /// Current loading state for registry data, derived from the internal load phase.
    #[must_use]
    pub const fn loading_state(&self) -> LoadingState {
        self.load_phase.loading_state()
    }

    /// When the current loading operation started (for timeout/metrics), derived from the
    /// internal load phase. `None` unless [`Self::loading_state`] is [`LoadingState::Loading`].
    #[must_use]
    pub const fn loading_started_at(&self) -> Option<Instant> {
        self.load_phase.loading_started_at()
    }

    /// Mark document as loading registry data.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::EcosystemId;
    /// use deps_lsp::document::DocumentState;
    ///
    /// let mut doc = DocumentState::new_without_parse_result(EcosystemId::Cargo, "".into());
    /// doc.set_loading();
    /// assert!(doc.loading_started_at().is_some());
    /// ```
    ///
    /// # Thread Safety
    ///
    /// This method requires exclusive access (`&mut self`). When used with
    /// `DashMap::get_mut()`, thread safety is guaranteed by the lock.
    /// Calling while already `Loading` resets the timer.
    pub fn set_loading(&mut self) {
        self.load_phase = LoadPhase::Loading {
            since: Instant::now(),
        };
    }

    /// Test-only variant of [`Self::set_loading`] that lets a test simulate elapsed loading
    /// time (e.g. exceeding a timeout ceiling) without a real sleep, by supplying `since`
    /// directly instead of always using `Instant::now()` — the only sanctioned way to set an
    /// arbitrary loading start instant; a test must not write [`Self::load_phase`] directly.
    ///
    /// `#[cfg(all(test, feature = "cargo"))]`, not just `#[cfg(test)]`: its sole caller
    /// (`server.rs`'s `test_handle_lockfile_change_computes_ceiling_per_uri`) is itself gated
    /// on the `cargo` feature, so a Feature Matrix build with `cargo` off would otherwise
    /// leave this with zero callers and fail `-D warnings` on `dead_code`.
    #[cfg(all(test, feature = "cargo"))]
    pub(crate) fn set_loading_since(&mut self, since: Instant) {
        self.load_phase = LoadPhase::Loading { since };
    }

    /// Mark document as loaded with fresh data.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::EcosystemId;
    /// use deps_lsp::document::{DocumentState, LoadingState};
    ///
    /// let mut doc = DocumentState::new_without_parse_result(EcosystemId::Cargo, "".into());
    /// doc.set_loading();
    /// doc.set_loaded();
    /// assert_eq!(doc.loading_state(), LoadingState::Loaded);
    /// assert!(doc.loading_started_at().is_none());
    /// ```
    pub fn set_loaded(&mut self) {
        self.load_phase = LoadPhase::Loaded;
    }

    /// Mark document as failed to load (keeps old cached data).
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::EcosystemId;
    /// use deps_lsp::document::{DocumentState, LoadingState};
    ///
    /// let mut doc = DocumentState::new_without_parse_result(EcosystemId::Cargo, "".into());
    /// doc.set_loading();
    /// doc.set_failed();
    /// assert_eq!(doc.loading_state(), LoadingState::Failed);
    /// assert!(doc.loading_started_at().is_none());
    /// ```
    pub fn set_failed(&mut self) {
        self.load_phase = LoadPhase::Failed;
    }

    /// Get current loading duration if loading.
    ///
    /// Returns `None` if not currently loading, or `Some(Duration)` representing
    /// how long the current loading operation has been running.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::EcosystemId;
    /// use deps_lsp::document::DocumentState;
    ///
    /// let mut doc = DocumentState::new_without_parse_result(EcosystemId::Cargo, "".into());
    /// assert!(doc.loading_duration().is_none());
    ///
    /// doc.set_loading();
    /// assert!(doc.loading_duration().is_some());
    /// ```
    #[must_use]
    pub fn loading_duration(&self) -> Option<Duration> {
        self.loading_started_at()
            .map(|start| Instant::now().duration_since(start))
    }
}

/// Lifecycle of the cold-start limiter cleanup worker owned by the backend; there is nothing to
/// subscribe at construction.
pub(crate) type ColdStartCleanupLifecycle =
    super::listener_lifecycle::ListenerLifecycle<(), tokio::task::AbortHandle>;

/// Period between cold-start limiter cleanup passes.
const COLD_START_CLEANUP_PERIOD: Duration = Duration::from_mins(1);
/// Age after which a cold-start attempt record is dropped.
const COLD_START_MAX_ENTRY_AGE: Duration = Duration::from_mins(5);

/// Spawns the supervised cold-start limiter cleanup worker; abort the returned handle to stop it.
pub(crate) fn spawn_cold_start_cleanup(state: &Arc<ServerState>) -> tokio::task::AbortHandle {
    spawn_cold_start_cleanup_with(state, COLD_START_CLEANUP_PERIOD, COLD_START_MAX_ENTRY_AGE)
}

fn spawn_cold_start_cleanup_with(
    state: &Arc<ServerState>,
    period: Duration,
    max_age: Duration,
) -> tokio::task::AbortHandle {
    let state = Arc::clone(state);
    spawn_supervised(
        async move {
            let mut interval = tokio::time::interval(period);
            loop {
                interval.tick().await;
                state.cold_start_limiter.cleanup_old_entries(max_age);
                tracing::trace!("Cleaned up old cold start rate limit entries");
            }
        },
        |e| tracing::error!("Cold start rate limiter cleanup task exited unexpectedly: {e}"),
    )
}

/// Spawns `fut` as a detached background task, then spawns a second task that awaits it and
/// calls `on_panic` if it panicked — the shared shape behind every "detached background work
/// whose panic must not vanish silently" spawn in this crate (issue #1399 code review:
/// previously duplicated between `server::handle_lockfile_change`'s rescan and
/// `did_change_configuration`'s reparse worker; issue #1455 batch item 1 moved it here, out of
/// `server.rs`, so `document::lifecycle`'s typosquat pre-fetch spawn could reuse it too). `fut`'s
/// success path is unaffected: this only ever observes a [`tokio::task::JoinError`] from a
/// genuine panic, never `fut`'s own return value.
///
/// Returns `fut`'s own [`tokio::task::AbortHandle`] (not the supervisor's), so a caller can
/// cancel a superseded run of `fut` directly — the supervisor task's own `on_panic` branch
/// checks [`tokio::task::JoinError::is_cancelled`] and treats a cancelled (not panicked) `fut`
/// as a no-op, mirroring [`ServerState::spawn_background_task`]'s identical "superseding a
/// task is not a panic" distinction.
pub(crate) fn spawn_supervised<F>(
    fut: F,
    on_panic: impl FnOnce(tokio::task::JoinError) + Send + 'static,
) -> tokio::task::AbortHandle
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let worker = tokio::spawn(fut);
    let abort_handle = worker.abort_handle();
    tokio::spawn(async move {
        if let Err(e) = worker.await
            && !e.is_cancelled()
        {
            on_panic(e);
        }
    });
    abort_handle
}

/// Whether [`SupersedingTaskRegistry::track`] actively cancels the task it supersedes/loses to,
/// or only stops tracking it (issue #1476 finding #4, critic S1).
///
/// [`Self::Cancel`] is safe only when the tracked future's own network dispatch is immune to
/// being killed mid-flight while holding some *other* claim an external system relies on —
/// typosquat's memos are [`deps_core::deps_dev`]-style `CoalescedMemo`s with follower takeover on a
/// dropped leader, so an abort there can never strand a claim. GOSSIP's
/// `DepsDevClient::gossip_findings_batch` instead uses skip-and-defer in-flight claims with no
/// takeover: aborting an in-flight batch call is asynchronous (the claim-releasing guards drop
/// only once the runtime actually schedules the cancellation), so a superseding prefetch's own
/// synchronous claim check can still see every name claimed by the task that is *about* to be
/// aborted, see `claimed.is_empty()`, and return with nothing — while the original task is then
/// killed before it ever writes the memo. The document loses its GOSSIP data until a later,
/// unrelated edit happens to retrigger a prefetch. [`Self::Replace`] avoids this entirely by
/// never aborting either side of a supersession — only [`SupersedingTaskRegistry::abort`]
/// (`did_close`) may still cancel whichever task is currently tracked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Supersession {
    /// Abort the loser — either the previously-registered task (this call wins) or `handle`
    /// itself (this call loses).
    Cancel,
    /// Never abort either side of a supersession; a superseded task keeps running to its own
    /// completion, untracked. Only [`SupersedingTaskRegistry::abort`] can still cancel whichever
    /// task ends up tracked.
    Replace,
}

/// Tracks, per document `Uri`, the currently-running background pre-fetch task of one kind
/// (typosquat, GOSSIP, ...) — either letting a newer spawn cancel an older one
/// ([`Supersession::Cancel`]), or merely replacing which one is considered "current" for
/// [`Self::abort`]'s purposes without ever cancelling either side ([`Supersession::Replace`]).
///
/// Generalizes what `ServerState::track_typosquat_task` used to implement as its own
/// hand-written map/counter pair (issue #1476 finding #4): [`ServerState`] now holds one
/// instance of this type per pre-fetch kind rather than duplicating the map, the generation
/// counter, and the track/abort logic for each new kind added.
struct SupersedingTaskRegistry {
    tasks: tokio::sync::RwLock<HashMap<Uri, (u64, tokio::task::AbortHandle)>>,
    generation: AtomicU64,
}

impl SupersedingTaskRegistry {
    fn new() -> Self {
        Self {
            tasks: tokio::sync::RwLock::new(HashMap::new()),
            generation: AtomicU64::new(0),
        }
    }

    /// Draws the next generation value — callers draw this *synchronously*, right before
    /// spawning a pre-fetch task (no `.await` in between), so it reflects true spawn-decision
    /// order regardless of whatever order the corresponding [`Self::track`] calls later happen
    /// to acquire [`Self::tasks`]'s write lock in.
    fn next_generation(&self) -> u64 {
        self.generation.fetch_add(1, Ordering::Relaxed)
    }

    /// Registers `handle` as `uri`'s current task if `generation` is at least as new as
    /// whatever is currently registered — the loser is either the previously-registered task
    /// (this call wins) or `handle` itself (this call loses), and `supersession` decides
    /// whether that loser is actively aborted ([`Supersession::Cancel`]) or simply left to run
    /// untracked to its own completion ([`Supersession::Replace`]).
    ///
    /// `generation` — not insertion order — decides the winner: two pre-fetches for the same
    /// `uri` can be decided concurrently, and nothing guarantees the *later*-decided one also
    /// wins the write-lock race first.
    async fn track(
        &self,
        uri: Uri,
        generation: u64,
        handle: tokio::task::AbortHandle,
        supersession: Supersession,
    ) {
        let mut tasks = self.tasks.write().await;
        if let Some((existing_generation, _)) = tasks.get(&uri)
            && *existing_generation > generation
        {
            drop(tasks);
            if supersession == Supersession::Cancel {
                handle.abort();
            }
            return;
        }
        let previous = tasks.insert(uri, (generation, handle));
        drop(tasks);
        if let Some((_, old)) = previous
            && supersession == Supersession::Cancel
        {
            old.abort();
        }
    }

    /// Aborts and forgets `uri`'s currently-registered task, if any — the only cancellation
    /// path a [`Supersession::Replace`] registry ever exercises.
    async fn abort(&self, uri: &Uri) {
        let removed = self.tasks.write().await.remove(uri);
        if let Some((_, handle)) = removed {
            handle.abort();
        }
    }

    /// Test-only observability for [`Self::track`]'s "did a new pre-fetch get spawned and
    /// registered" contract: a caller compares this across two events to tell whether the
    /// tracked task was replaced (a new spawn) or left alone (the gate correctly skipped a
    /// redundant spawn).
    #[cfg(test)]
    async fn task_id(&self, uri: &Uri) -> Option<tokio::task::Id> {
        self.tasks
            .read()
            .await
            .get(uri)
            .map(|(_, handle)| handle.id())
    }
}

/// Global LSP server state.
///
/// Manages all open documents, HTTP cache, lock file cache, and background
/// tasks for the server. This state is shared across all LSP handlers via
/// `Arc` and uses concurrent data structures (`DashMap`, `RwLock`) for
/// thread-safe access.
///
/// # Examples
///
/// ```
/// use deps_lsp::document::ServerState;
/// use tower_lsp_server::ls_types::Uri;
///
/// let state = ServerState::new();
/// assert_eq!(state.document_count(), 0);
/// ```
pub struct ServerState {
    /// The other URI-keyed tables; see [`UriTables`].
    pub(crate) tables: UriTables,
    /// Open documents keyed by canonical `Uri` (issue #1086): every `server.rs`
    /// `LanguageServer` trait method runs [`crate::lsp_types_interop::canonicalize_uri`]
    /// on a request's `textDocument.uri` before it ever reaches this map, so two requests
    /// spelling the same document differently (`file://localhost/x` vs `file:///x`) always
    /// resolve to the same entry.
    pub documents: DashMap<Uri, DocumentState>,
    /// HTTP cache for registry requests
    pub cache: Arc<HttpCache>,
    /// The disk cache directory resolved from the construction environment, `None` when there
    /// is none. A config change only switches between it and memory, never reads the
    /// environment again.
    persistence_dir: Option<CacheDir>,
    /// OSV.dev vulnerability scan client, shared server-lifetime so every
    /// open document's scan benefits from the same query/record cache.
    pub osv: Arc<OsvClient>,
    /// deps.dev supply-chain trust signal client (spec 037), shared
    /// server-lifetime so every hover benefits from the same TTL memo.
    /// `handlers/hover.rs` is the only caller that hands this to
    /// `VersionData::with_trust` — see that field's docs for why this is
    /// what makes the feature hover-only by construction (FR-010).
    pub deps_dev: Arc<DepsDevClient>,
    /// Failure memo and concurrency cap for hover's and code actions' interactive registry
    /// await (#1830), shared server-lifetime. Handed to `VersionData` by
    /// `handlers/hover.rs` and `handlers/code_actions.rs`; emptied by
    /// [`InteractiveFetchGate::invalidate_all`] on configuration changes and reparses.
    pub interactive_fetch: InteractiveFetchGate,
    /// Lock file cache for parsed lock files
    pub lockfile_cache: Arc<LockFileCache>,
    /// Ecosystem registry for trait-based architecture
    pub ecosystem_registry: Arc<EcosystemRegistry>,
    /// Live-updatable workspace-registry reachability policy (spec #443,
    /// `registries.workspace_registries`, widened from Cargo-only by
    /// `032-npm-npmrc-registry-support`) — the same handle `crate::register_ecosystems` hands
    /// to `CargoEcosystem::with_context` and `NpmEcosystem::with_context` alike, so
    /// `Backend::initialize`/`did_change_configuration` updating this value here takes effect
    /// on every parse from then on, with no need to reconstruct either ecosystem.
    pub registry_policy: Arc<RegistryAccessPolicy>,
    /// The operator's package manager settings the parsers judge the public registry by, and
    /// the notices of what they kept from it (#2614).
    operator_routes: OperatorRoutes,
    /// The process-wide private-registry allowlist, guarded-egress opt-in and system proxy read
    /// at construction; immutable, and the only way `registries.workspace_registries = "all"`
    /// reaches a private host.
    registry_environment: deps_core::net_policy::RegistryEnvironment,
    /// What the setting last resolved to, so the user is told once per transition into a
    /// setting that does not do what it says rather than on every config change.
    registries_effect: std::sync::Mutex<deps_core::policy_config::WorkspaceRegistriesEffect>,
    /// Live-updatable `registries.nuget_user_profile_sources` setting (issue #561, FR-006) —
    /// the same handle `crate::register_ecosystems` hands to `NuGetEcosystem`'s
    /// `NuGetParseContext`, bundled inside `EcosystemRuntime`. See that struct's docs.
    pub nuget_user_profile_sources: Arc<AtomicToggle<UserProfileSources>>,
    /// Live-updatable `freshness.honor_native_cooldown` setting — the same handle
    /// `crate::register_ecosystems` hands to `CargoParseContext`, bundled inside
    /// `EcosystemRuntime`.
    pub native_cooldown: Arc<AtomicToggle<NativeCooldownMode>>,
    /// Live-updatable `registries.swift_keychain_credentials` setting (#1771) — the same handle
    /// `crate::register_ecosystems` hands to `SwiftParseContext::with_keychain`, bundled inside
    /// `EcosystemRuntime`, and the source of the "credential resolved" event.
    pub keychain_credentials: Arc<deps_core::keychain_credentials::KeychainCredentialsHandle>,
    /// Live-updatable `registries.swift_scm_to_registry` setting (spec 088) — the same handle
    /// `crate::register_ecosystems` hands to `SwiftParseContext::with_scm_to_registry`, bundled
    /// inside `EcosystemRuntime`.
    #[cfg(feature = "swift")]
    pub scm_to_registry: Arc<crate::ScmToRegistryHandle>,
    /// Live-updatable `registries.gradle_remote_scripts` setting (#2550) — the same handle
    /// `crate::register_ecosystems` hands to `GradleEcosystem::with_remote_scripts`, bundled
    /// inside `EcosystemRuntime`.
    pub gradle_remote_scripts: Arc<AtomicToggle<GradleRemoteScriptsSetting>>,
    /// Live-updatable `registries.gitlab_instance_host` setting (issue #466, spec
    /// FR-005a/FR-011a) — the same raw-string handle `crate::register_ecosystems` hands to
    /// `GitlabCiEcosystem::with_context`, bundled inside `EcosystemRuntime`. See that
    /// struct's docs for why this is a feature-agnostic `Arc<RwLock<Option<String>>>`
    /// rather than a `deps-gitlab-ci` type.
    pub gitlab_instance_host: Arc<RwLock<Option<String>>>,
    /// Live-updatable `license_policy` setting (issue #660/#661 critic C1), the single
    /// resolved policy `handlers::diagnostics::generate_diagnostics_internal` reads on
    /// *every* diagnostics generation call — both the `textDocument/diagnostic` pull path
    /// and every background-refresh push path (`document::lifecycle`'s fetch-completion
    /// refreshes, `server.rs`'s lockfile-change refresh). Replaces an earlier design that
    /// threaded `Option<&LicensePolicy>` as a caller-supplied parameter only the pull path
    /// populated — false analogy to [`crate::document::DocumentState`]'s hover-only
    /// `trust` precedent, which is safe because hover has exactly one producer per
    /// request, whereas diagnostics has multiple producers all replacing the same
    /// client-visible diagnostic set (LSP `publish_diagnostics` replaces, it doesn't
    /// merge). `RwLock<Arc<..>>`, not `RwLock<LicensePolicy>` (mirrors
    /// `gitlab_instance_host`'s small-value-behind-a-lock shape above, but Arc-wrapped so
    /// a read on this hot path is a refcount bump, not a `Vec<String>` deep clone).
    /// Defaults to an empty policy (a no-op for `apply_license_policy_rule`) until
    /// `Backend::initialize`/`did_change_configuration` first parses
    /// `initializationOptions.license_policy`.
    license_policy: RwLock<Arc<LicensePolicy>>,
    /// Operator advisory exemptions (#1964, spec 101), loaded once in `initialize` from the
    /// user config directory and never reloaded: a change needs a server restart. Unset (and
    /// read as no exemptions) until then.
    advisory_exemptions: OnceLock<Arc<OperatorExemptions>>,
    /// The client's workspace folders, fixed by `initialize`; they bound the lookups of
    /// content-aware manifest claims. Folders added later are not tracked.
    workspace_folders: OnceLock<Vec<std::path::PathBuf>>,
    search_settings: SearchSettings,
    /// Open documents no ecosystem handled although a declaring file could make one claim them,
    /// oldest first (#2180), with the editor's latest text; at most [`MAX_UNROUTED_OPENS`]
    /// entries and [`MAX_UNROUTED_BYTES`] of text.
    unrouted_opens: std::sync::Mutex<VecDeque<UnroutedOpen>>,
    /// Live-updatable `policy.typosquat.enabled` setting (issue #1437), mirroring
    /// `license_policy`'s own rationale: read unconditionally by
    /// `handlers::diagnostics::generate_diagnostics_internal` on every diagnostics
    /// generation call — both the pull path and every push-path background refresh — rather
    /// than threaded as a caller-supplied parameter, since diagnostics has multiple
    /// producers all replacing the same client-visible diagnostic set. An `AtomicToggle`,
    /// not `RwLock<Arc<..>>` like `license_policy`: this is a single opt-in/opt-out gate,
    /// not a structured value. It holds the resolved gate (`enabled && online`), so an
    /// offline -> online transition is observable as an edge. Defaults to inactive until
    /// `Backend::initialize`/`did_change_configuration` first parses
    /// `initializationOptions.typosquat`.
    typosquat_checks: AtomicToggle<TyposquatChecks>,
    /// Live-updatable `policy.gossip.enabled` setting (issue #1456, spec 072), mirroring
    /// `typosquat_checks`'s exact rationale and shape. Defaults to inactive until
    /// `Backend::initialize`/`did_change_configuration` first parses
    /// `initializationOptions.gossip`.
    gossip_checks: AtomicToggle<GossipChecks>,
    /// Live copy of the freshness settings for background tasks that have no config handle.
    freshness: RwLock<deps_core::FreshnessSettings>,
    /// Whether the OSV latest-check (issue #1517) is currently *effectively* enabled —
    /// `policy.diagnostics.vulnerabilities_enabled && !policy.network.offline`, mirroring
    /// `typosquat_checks`'s rationale but tracking a derived, two-flag condition rather than
    /// a single config field. Used only to detect the disabled/offline -> enabled transition
    /// (critique S5): `Backend::did_change_configuration` compares this against the freshly
    /// resolved value and, on an `Inactive` -> `Active` edge, triggers an immediate rescan for every
    /// open document (`document::lifecycle::trigger_osv_rescan_for_open_documents`) — without
    /// it, `PackageSignals::latest_status` would stay permanently empty (`Unverified` for
    /// every outdated dependency) until each document's next edit or reopen, since toggling
    /// either flag is not a parse-affecting config change (`config::reparse_scope`) and
    /// schedules no reparse/refetch of its own. Defaults to `true`
    /// (`DepsConfig::default()`'s own `vulnerabilities_enabled: true`, `offline: false`) —
    /// unlike `typosquat_checks`/`gossip_checks`, which are opt-in features defaulting
    /// `false`, the OSV latest-check is opt-out, so starting this at `false` would spuriously
    /// read as a disabled->enabled transition on the very first `did_change_configuration` a
    /// client sends without ever having called `Backend::initialize` with
    /// `initializationOptions` first.
    osv_checks: AtomicToggle<OsvChecks>,
    /// Ecosystem ids `crate::register_ecosystems` actually threaded the live
    /// `registry_policy` handle into (issue #592 security M1) — the single source of truth
    /// `config::reparse_scope`'s caller uses to scope a `registries.workspace_registries`
    /// reparse, returned by that same function so the two facts can never independently
    /// drift. See [`crate::register_ecosystems`]'s doc.
    pub(crate) workspace_registry_ecosystems: Vec<EcosystemId>,
    /// Cold start rate limiter
    pub cold_start_limiter: ColdStartLimiter,
    /// Background task handles, keyed by URI.
    ///
    /// Stores each task's [`tokio::task::Id`] alongside its [`tokio::task::AbortHandle`]
    /// rather than its `JoinHandle`: the supervisor task [`Self::spawn_background_task`]
    /// spawns alongside it owns the actual `JoinHandle` for the task's whole lifetime (to
    /// detect a panic — issue #632), so the registry only needs enough to cancel, plus the
    /// id so a belated supervisor can tell whether it is still the current task for its URI
    /// before acting on a panic (issue #632 critic S3 — see
    /// [`Self::is_current_background_task`]).
    tasks: tokio::sync::RwLock<HashMap<Uri, (tokio::task::Id, tokio::task::AbortHandle)>>,
    /// Typosquat pre-fetch task handles, keyed by URI (issue #1455 batch item 1, critic M2 —
    /// see [`SupersedingTaskRegistry`] for the generation-ordered supersession this provides).
    ///
    /// A separate registry from [`Self::tasks`] rather than reusing it: `tasks` is a single
    /// slot per URI, owned by the open/change path's own registry-fetch task
    /// (`run_document_open_background_task`/`run_document_change_task`), and the typosquat
    /// pre-fetch is deliberately *not* installed there (see
    /// `document::lifecycle::spawn_typosquat_prefetch_and_republish`'s own doc) since it must
    /// outlive that outer task rather than being aborted alongside it. This registry instead
    /// lets a superseding pre-fetch spawn (a newer edit, or `did_close`) cancel the *previous*
    /// pre-fetch specifically, before it burns up to ~10s of deps.dev calls for a result
    /// `document::typosquat::run_typosquat_prefetch`'s own name-set staleness guard would
    /// discard at commit time anyway.
    typosquat_tasks: SupersedingTaskRegistry,
    /// GOSSIP pre-fetch task handles, keyed by URI (issue #1476 finding #4) — otherwise mirrors
    /// [`Self::typosquat_tasks`]'s rationale for
    /// `document::lifecycle::spawn_gossip_prefetch_and_republish`, but tracked with
    /// [`Supersession::Replace`] rather than [`Supersession::Cancel`] (critic S1): see
    /// [`Supersession`]'s own doc for why cancelling a superseded GOSSIP prefetch is unsafe.
    gossip_tasks: SupersedingTaskRegistry,
    /// Whether the client advertised `window.workDoneProgress` support during
    /// `initialize`. Set once, read from spawned lifecycle tasks that have no
    /// direct access to `ClientCapabilities` (see `RegistryProgress::start` call
    /// sites in `document::lifecycle`).
    progress_supported: AtomicBool,
    /// Whether the client advertised `workspace.inlayHint.refreshSupport` during
    /// `initialize`. Set once, read from spawned lifecycle tasks (issue #493: a
    /// client that never declared this and never replies would otherwise hang the
    /// unbounded `inlay_hint_refresh` await forever).
    inlay_hint_refresh_supported: AtomicBool,
    /// Whether the client advertised `workspace.codeLens.refreshSupport` during
    /// `initialize`. See `inlay_hint_refresh_supported` for rationale.
    code_lens_refresh_supported: AtomicBool,
    /// Whether the client advertised `workspace.diagnostics.refreshSupport` during
    /// `initialize`. Mirrors `inlay_hint_refresh_supported`'s rationale, but for
    /// `document::reparse::reparse_open_documents` (issue #592), which — unlike the
    /// lifecycle tasks the other three mirrors serve — is a free function with no access to
    /// `Backend::client_capabilities`.
    diagnostic_refresh_supported: AtomicBool,
    /// Whether the client advertised `workspace.didChangeWatchedFiles.dynamicRegistration`
    /// during `initialize` (#2551).
    dynamic_watch_supported: AtomicBool,
    /// Current per-parse dynamic file-watcher plan and registration state (#2551, #2552).
    /// Protected by a synchronous `std::sync::Mutex` (never held across `.await`).
    dynamic_watches: std::sync::Mutex<crate::file_watcher::DynamicWatchState>,
    /// Wakes the single coalesced dynamic-watch sync worker (#2551).
    dynamic_watch_notify: tokio::sync::Notify,
    /// Server-wide bound on concurrent registry-fetch documents in flight. See
    /// [`FETCH_PERMITS`].
    pub(crate) fetch_permits: Arc<tokio::sync::Semaphore>,
    /// Coalesced [`crate::config::ReparseScope`] pending a debounced reparse triggered by
    /// `workspace/didChangeConfiguration` (issue #592) — unioned (never replaced) by every
    /// parse-affecting config change in a burst, and drained by whichever debounce worker's
    /// generation is still current when it wakes, or whichever wakes once
    /// [`Self::pending_reparse_overdue`] trips. See [`Self::queue_reparse`].
    pending_reparse: std::sync::Mutex<Option<PendingReparse>>,
    /// Generation counter bumped by [`Self::queue_reparse`], letting a debounce worker
    /// detect it was superseded by a newer config change before draining `pending_reparse`.
    reparse_generation: AtomicU64,
    /// Source of [`OpenEpoch`] values, drawn by [`Self::update_document`].
    open_epochs: AtomicU64,
    /// Epoch bracketing every config apply, so a diagnostics generation that overlapped one is
    /// detected and redone (#1799). Bumped only through [`Self::begin_config_apply`].
    config_epoch: ConfigEpochCell,
    /// Wakes the single republish worker (#1799); the permit `notify_one` retains means a burst
    /// of requests coalesces into at most one extra pass and none is ever lost.
    republish: tokio::sync::Notify,
    /// Source of [`PublishTicket`]s, one per diagnostics generation attempt.
    publish_tickets: AtomicU64,
    /// Flags tasks aborted through [`Self::tasks`] so their progress indicator ends quietly (#2001).
    abort_registry: Arc<crate::progress::AbortRegistry>,
    /// Source of [`RefetchEscalation`]s.
    refetch_escalation_ids: AtomicU64,
    /// Server-global source for [`PackageSignals::resolved_versions_generation`] (issue
    /// #1395 critic M10), drawn via [`Self::next_resolved_versions_generation`]. A
    /// per-document-instance counter that restarts at 0 on every `DocumentState` rebuild
    /// can collide with a stale, `did_close`-surviving OSV rescan's earlier snapshot once
    /// the document is closed and reopened (the one rescan kind that deliberately isn't
    /// cancelled on close — see `document::osv_scan::rescan_after_resolved_version_change`'s
    /// doc, critic N1); drawing every bump from one shared, ever-increasing sequence
    /// instead means two different `DocumentState` instances can never coincidentally
    /// land on the same generation value.
    resolved_versions_generation_source: AtomicU64,
}

/// A coalesced, not-yet-drained reparse scope plus when it was first queued (issue #592
/// security M3): `first_queued_at` is set once, by the change that starts a new pending
/// entry, and survives every later union — a continuous burst of config changes arriving
/// faster than the debounce window must not starve the reparse forever, so a debounce
/// worker forces a drain once this timestamp is old enough, regardless of whether it was
/// itself superseded by a newer generation.
struct PendingReparse {
    scope: crate::config::ReparseScope,
    first_queued_at: Instant,
}

const fn merge_watch_effect(
    existing: Option<deps_core::WatchedConfigEffect>,
    incoming: deps_core::WatchedConfigEffect,
) -> deps_core::WatchedConfigEffect {
    match (existing, incoming) {
        (Some(deps_core::WatchedConfigEffect::ChangesRouting), _)
        | (_, deps_core::WatchedConfigEffect::ChangesRouting) => {
            deps_core::WatchedConfigEffect::ChangesRouting
        }
        (_, other) => other,
    }
}

fn matching_watch_effect<'a>(
    watches: impl Iterator<Item = &'a deps_core::ecosystem::DynamicWatch>,
    mut predicate: impl FnMut(&deps_core::ecosystem::DynamicWatch) -> bool,
) -> Option<deps_core::WatchedConfigEffect> {
    let mut combined = None;
    for watch in watches {
        if predicate(watch) {
            combined = Some(merge_watch_effect(combined, watch.effect));
        }
    }
    combined
}

/// The settings of the user running the server, which its parsers judge the public registry by.
#[cfg(not(test))]
fn process_operator_routes() -> OperatorRoutes {
    deps_engine::routing::process_operator_routes(Arc::new(deps_core::net_policy::ProcessEnv))
        .with_index_queries()
}

/// Unit tests must not be judged by the settings of the machine they run on.
#[cfg(test)]
fn process_operator_routes() -> OperatorRoutes {
    OperatorRoutes::default()
}

/// The settings completion searches are judged by.
#[cfg(not(test))]
fn process_search_settings() -> SearchSettings {
    SearchSettings::process(Arc::new(deps_core::net_policy::ProcessEnv))
}

#[cfg(test)]
fn process_search_settings() -> SearchSettings {
    SearchSettings::project_only()
}

impl ServerState {
    /// Creates a new server state with default configuration, reading the registry environment
    /// (private-registry allowlist, guarded-egress opt-in, system proxy) from the process once.
    ///
    /// In this crate's unit-test builds the registry cache is memory-only.
    pub fn new() -> Self {
        let source = deps_core::net_policy::ProcessEnv;
        Self::with_registry_environment(
            deps_core::net_policy::RegistryEnvironment::read(&source),
            PersistenceTarget::from_config(CachePersistence::default(), &source),
            process_operator_routes(),
            process_search_settings(),
        )
        .detach_user_cache_in_tests()
    }

    /// A state judged by `routes`, for tests of what the operator's settings report.
    #[cfg(test)]
    pub(crate) fn with_operator_routes(routes: OperatorRoutes) -> Self {
        let source = deps_core::net_policy::MapEnv::new();
        Self::with_registry_environment(
            deps_core::net_policy::RegistryEnvironment::read(&source),
            PersistenceTarget::Memory,
            routes,
            SearchSettings::project_only(),
        )
    }

    #[cfg(test)]
    fn detach_user_cache_in_tests(mut self) -> Self {
        self.persistence_dir = None;
        self.cache.set_persistence(PersistenceTarget::Memory);
        self
    }

    #[cfg(not(test))]
    const fn detach_user_cache_in_tests(self) -> Self {
        self
    }

    /// Creates a new server state whose registry environment and cache directory are read from
    /// `source`.
    ///
    /// Persistence of registry responses starts at its default (disk), without any
    /// configuration and without disk I/O here.
    ///
    /// The test seam for a state with a specific allowlist or egress, since tests must not
    /// mutate the process environment. The operator's package manager settings are not read.
    pub fn from_env_source(source: &impl deps_core::net_policy::EnvSource) -> Self {
        Self::with_registry_environment(
            deps_core::net_policy::RegistryEnvironment::read(source),
            PersistenceTarget::from_config(CachePersistence::default(), source),
            OperatorRoutes::default(),
            SearchSettings::project_only(),
        )
    }

    /// Creates a new server state whose private-registry reach and egress are bounded by
    /// `registry_environment`.
    ///
    /// The environment is fixed for the server's lifetime: no setting can widen it, which is
    /// what keeps a repository-supplied `registries.workspace_registries = "all"` from reaching
    /// private hosts.
    fn with_registry_environment(
        registry_environment: deps_core::net_policy::RegistryEnvironment,
        persistence: PersistenceTarget,
        operator_routes: OperatorRoutes,
        search_settings: SearchSettings,
    ) -> Self {
        // `EcosystemRuntime::from_policy` (issue #1058 T009) replaces this constructor's own
        // hand-built `EcosystemRuntime::new(...)` call; `PolicyConfig::default()` reproduces
        // the exact same defaults (`RegistryAccessPolicy`'s own `Default` resolves to the same
        // `WorkspaceRegistryAccess::PublicOnly` as `PolicyConfig::default()`'s
        // `registries.workspace_registries`).
        let default_policy = PolicyConfig::default();
        let runtime = crate::EcosystemRuntime::from_policy(&default_policy, &registry_environment);
        let registry_policy = Arc::clone(&runtime.policy);
        let nuget_user_profile_sources = Arc::clone(&runtime.nuget_user_profile_sources);
        let native_cooldown = Arc::clone(&runtime.native_cooldown);
        let keychain_credentials = Arc::clone(&runtime.keychain_credentials);
        #[cfg(feature = "swift")]
        let scm_to_registry = Arc::clone(&runtime.scm_to_registry);
        let gradle_remote_scripts = Arc::clone(&runtime.gradle_remote_scripts);
        let gitlab_instance_host = Arc::clone(&runtime.gitlab_instance_host);
        // `HttpCache::with_policy` (not `HttpCache::new`) so this server's one long-lived cache
        // shares the same policy handle `register_ecosystems` hands to `CargoEcosystem` below —
        // issue #455's workspace-tier connect-time guard needs the live policy, not a
        // default-initialized copy.
        let cache = Arc::new(HttpCache::with_policy(Arc::clone(&registry_policy)));
        let persistence_dir = match &persistence {
            PersistenceTarget::Disk(dir) => Some(dir.clone()),
            PersistenceTarget::Memory => None,
        };
        cache.set_persistence(persistence);
        let osv = Arc::new(OsvClient::new(Arc::clone(&cache)));
        let deps_dev = Arc::new(DepsDevClient::new(Arc::clone(&cache)));
        let lockfile_cache = Arc::new(LockFileCache::new());
        let ecosystem_registry = Arc::new(EcosystemRegistry::new());

        // Shares this server's one long-lived `lockfile_cache` with `ComposerEcosystem`'s own
        // classification-time `composer.lock` read (#1212 impl-critic follow-up), so it hits
        // the same mtime-keyed cache `load_resolved_versions` already reads instead of parsing
        // the file independently on every reparse.
        let runtime = runtime
            .with_lockfile_cache(Arc::clone(&lockfile_cache))
            .with_operator_routing(operator_routes.clone());
        let workspace_registry_ecosystems =
            crate::register_ecosystems(&ecosystem_registry, Arc::clone(&cache), &runtime);

        // Default interval, live-updated by `set_min_interval` once `initialize`/
        // `did_change_configuration` parses a real `cold_start.rate_limit_ms` (issue
        // #499). Sourced from `ColdStartConfig::default()` rather than a bare literal
        // so this can never drift from `default_rate_limit_ms()`.
        let cold_start_limiter = ColdStartLimiter::new(Duration::from_millis(
            crate::config::ColdStartConfig::default().rate_limit_ms,
        ));

        Self {
            tables: UriTables::default(),
            documents: DashMap::new(),
            cache,
            persistence_dir,
            osv,
            deps_dev,
            interactive_fetch: InteractiveFetchGate::new(LSP_DISPATCH_CONCURRENCY),
            lockfile_cache,
            ecosystem_registry,
            registry_policy,
            operator_routes,
            search_settings,
            registry_environment,
            registries_effect: std::sync::Mutex::new(
                deps_core::policy_config::WorkspaceRegistriesEffect::AsConfigured,
            ),
            nuget_user_profile_sources,
            native_cooldown,
            keychain_credentials,
            #[cfg(feature = "swift")]
            scm_to_registry,
            gradle_remote_scripts,
            gitlab_instance_host,
            license_policy: RwLock::new(Arc::new(LicensePolicy::default())),
            advisory_exemptions: OnceLock::new(),
            workspace_folders: OnceLock::new(),
            unrouted_opens: std::sync::Mutex::default(),
            typosquat_checks: AtomicToggle::new(default_policy.typosquat_checks()),
            gossip_checks: AtomicToggle::new(default_policy.gossip_checks()),
            freshness: RwLock::new(default_policy.freshness.to_freshness()),
            osv_checks: AtomicToggle::new(default_policy.osv_checks()),
            workspace_registry_ecosystems,
            cold_start_limiter,
            tasks: tokio::sync::RwLock::new(HashMap::new()),
            typosquat_tasks: SupersedingTaskRegistry::new(),
            gossip_tasks: SupersedingTaskRegistry::new(),
            progress_supported: AtomicBool::new(false),
            inlay_hint_refresh_supported: AtomicBool::new(false),
            code_lens_refresh_supported: AtomicBool::new(false),
            diagnostic_refresh_supported: AtomicBool::new(false),
            dynamic_watch_supported: AtomicBool::new(false),
            dynamic_watches: std::sync::Mutex::default(),
            dynamic_watch_notify: tokio::sync::Notify::new(),
            fetch_permits: Arc::new(tokio::sync::Semaphore::new(FETCH_PERMITS)),
            pending_reparse: std::sync::Mutex::new(None),
            reparse_generation: AtomicU64::new(0),
            open_epochs: AtomicU64::new(OpenEpoch::UNSTAMPED.0 + 1),
            config_epoch: ConfigEpochCell::default(),
            republish: tokio::sync::Notify::new(),
            publish_tickets: AtomicU64::new(0),
            abort_registry: Arc::default(),
            refetch_escalation_ids: AtomicU64::new(0),
            resolved_versions_generation_source: AtomicU64::new(0),
        }
    }

    /// Returns whether the client supports LSP work done progress notifications.
    pub fn supports_progress(&self) -> bool {
        self.progress_supported.load(Ordering::Relaxed)
    }

    /// Records whether the client supports LSP work done progress notifications.
    ///
    /// Called once from `initialize` with the result of negotiating
    /// `window.workDoneProgress` from `ClientCapabilities`.
    pub fn set_progress_supported(&self, supported: bool) {
        self.progress_supported.store(supported, Ordering::Relaxed);
    }

    /// Returns whether the client supports `workspace/inlayHint/refresh`.
    pub fn inlay_hint_refresh_supported(&self) -> bool {
        self.inlay_hint_refresh_supported.load(Ordering::Relaxed)
    }

    /// Records whether the client supports `workspace/inlayHint/refresh`.
    ///
    /// Called once from `initialize` with the result of negotiating
    /// `workspace.inlayHint.refreshSupport` from `ClientCapabilities`.
    pub fn set_inlay_hint_refresh_supported(&self, supported: bool) {
        self.inlay_hint_refresh_supported
            .store(supported, Ordering::Relaxed);
    }

    /// Returns whether the client supports `workspace/codeLens/refresh`.
    pub fn code_lens_refresh_supported(&self) -> bool {
        self.code_lens_refresh_supported.load(Ordering::Relaxed)
    }

    /// Records whether the client supports `workspace/codeLens/refresh`.
    ///
    /// Called once from `initialize` with the result of negotiating
    /// `workspace.codeLens.refreshSupport` from `ClientCapabilities`.
    pub fn set_code_lens_refresh_supported(&self, supported: bool) {
        self.code_lens_refresh_supported
            .store(supported, Ordering::Relaxed);
    }

    /// Returns whether the client supports `workspace/diagnostic/refresh`.
    pub fn diagnostic_refresh_supported(&self) -> bool {
        self.diagnostic_refresh_supported.load(Ordering::Relaxed)
    }

    /// Records whether the client supports `workspace/diagnostic/refresh`.
    ///
    /// Called once from `initialize` with the result of negotiating
    /// `workspace.diagnostics.refreshSupport` from `ClientCapabilities`.
    pub fn set_diagnostic_refresh_supported(&self, supported: bool) {
        self.diagnostic_refresh_supported
            .store(supported, Ordering::Relaxed);
    }

    /// Returns whether the client supports dynamic registration for
    /// `workspace/didChangeWatchedFiles` (#2551).
    pub fn dynamic_watch_supported(&self) -> bool {
        self.dynamic_watch_supported.load(Ordering::Relaxed)
    }

    /// Records whether the client supports dynamic registration for
    /// `workspace/didChangeWatchedFiles` (#2551).
    pub fn set_dynamic_watch_supported(&self, supported: bool) {
        self.dynamic_watch_supported
            .store(supported, Ordering::Relaxed);
    }

    /// Requests the coalesced background worker to sync dynamic file watchers (#2551).
    pub fn request_dynamic_watch_sync(&self) {
        self.dynamic_watch_notify.notify_one();
    }

    /// Resolves once a dynamic watch sync has been requested since the last wake (#2551).
    pub(crate) async fn dynamic_watch_sync_requested(&self) {
        self.dynamic_watch_notify.notified().await;
    }

    /// Collects and plans the prioritized, capped dynamic watches across all open documents
    /// (#2551, #2552).
    pub(crate) fn collect_dynamic_watch_plan(&self) -> crate::file_watcher::DynamicWatchPlan {
        let mut watches = Vec::new();
        for entry in self.documents.iter() {
            if let Some(parsed) = entry.value().parse_result() {
                watches.extend(parsed.dynamic_watched_paths());
            }
        }
        crate::file_watcher::DynamicWatchPlan::from_watches(watches)
    }

    /// Prepares a dynamic watch sync diff against the last committed state (#2551).
    pub(crate) fn prepare_dynamic_watch_sync(
        &self,
        next: &crate::file_watcher::DynamicWatchPlan,
    ) -> Option<crate::file_watcher::DynamicWatchSync> {
        self.dynamic_watches
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .prepare_sync(next)
    }

    /// Commits a successfully applied dynamic watch plan and registration state (#2551).
    pub(crate) fn commit_dynamic_watch_sync(
        &self,
        plan: crate::file_watcher::DynamicWatchPlan,
        registered: bool,
    ) {
        self.dynamic_watches
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .commit_sync(plan, registered);
    }

    /// Resets dynamic watch registration tracking after an error/timeout so the next sync
    /// retries (#2551).
    pub(crate) fn mark_dynamic_watch_sync_failed(&self) {
        self.dynamic_watches
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .mark_sync_failed();
    }

    /// Matches `path` against open documents' per-parse dynamic watches (#2551, #2552).
    ///
    /// `ExactFile` matches route directly by `watch.effect` (without `SourceKind::of` dropping
    /// `.toml`/`.properties`); `Subtree` matches verify relevance through
    /// `EcosystemBase::watched_config_changed` (which checks `SourceKind::of` + `has_read`).
    /// Blocking: calls `canonical_file_path` and `watched_config_changed`.
    pub(crate) fn match_dynamic_watches(
        &self,
        path: &std::path::Path,
    ) -> Option<(Vec<EcosystemId>, deps_core::WatchedConfigEffect)> {
        let canonical = crate::config::canonical_file_path(path);
        let mut ecosystems = Vec::new();
        let mut combined: Option<deps_core::WatchedConfigEffect> = None;

        for entry in self.documents.iter() {
            let doc = entry.value();
            let Some(parsed) = doc.parse_result() else {
                continue;
            };
            let ecosystem = doc.ecosystem;
            let watches = parsed.dynamic_watched_paths();
            let exact = matching_watch_effect(
                watches
                    .iter()
                    .filter(|w| w.scope == deps_core::ecosystem::DynamicWatchScope::ExactFile),
                |w| w.path == path || w.path == canonical,
            );
            let matched = exact.or_else(|| {
                let mut subtree = None;
                let mut matched_path = None;
                for watch in watches
                    .iter()
                    .filter(|w| w.scope == deps_core::ecosystem::DynamicWatchScope::Subtree)
                {
                    let candidate = if path.starts_with(&watch.path) {
                        Some(path)
                    } else if canonical.starts_with(&watch.path) {
                        Some(canonical.as_path())
                    } else {
                        None
                    };
                    if let Some(candidate) = candidate {
                        subtree = Some(merge_watch_effect(subtree, watch.effect));
                        matched_path.get_or_insert(candidate);
                    }
                }
                let effect = subtree?;
                let matched_path = matched_path?;
                self.ecosystem_registry
                    .get(ecosystem)
                    .is_some_and(|eco| eco.watched_config_changed(matched_path))
                    .then_some(effect)
            });
            if let Some(effect) = matched {
                if !ecosystems.contains(&ecosystem) {
                    ecosystems.push(ecosystem);
                }
                combined = Some(merge_watch_effect(combined, effect));
            }
        }

        combined.map(|effect| (ecosystems, effect))
    }

    /// Returns the currently active license policy (issue #660/#661 critic C1).
    ///
    /// Diagnostics generation reads the policy from its `DiagnosticsSnapshot` (#1815); this
    /// mirror serves the pre-fetch spawners and the empty-to-non-empty activation check.
    pub fn license_policy(&self) -> Arc<LicensePolicy> {
        Arc::clone(
            &self
                .license_policy
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }

    /// Replaces the active license policy (issue #660/#661 critic C1).
    ///
    /// Called from `Backend::initialize`/`did_change_configuration` once the new
    /// `DepsConfig` is parsed, so the pre-fetch spawners pick up the new policy without
    /// any call site needing a signature change.
    pub fn set_license_policy(&self, policy: LicensePolicy) {
        *self
            .license_policy
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::new(policy);
    }

    /// The freshness settings last applied from the configuration.
    pub(crate) fn freshness(&self) -> deps_core::FreshnessSettings {
        *self
            .freshness
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Replaces the freshness settings read by background tasks.
    pub(crate) fn set_freshness(&self, freshness: deps_core::FreshnessSettings) {
        *self
            .freshness
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = freshness;
    }

    /// The operator's advisory exemptions: none until [`Self::set_advisory_exemptions`] ran.
    pub fn advisory_exemptions(&self) -> Arc<OperatorExemptions> {
        self.advisory_exemptions
            .get()
            .map_or_else(|| Arc::new(OperatorExemptions::none()), Arc::clone)
    }

    /// Fixes the operator's advisory exemptions for the server's lifetime; only the first call
    /// takes effect (`initialize` runs once per process).
    pub fn set_advisory_exemptions(&self, exemptions: Arc<OperatorExemptions>) {
        let _ = self.advisory_exemptions.set(exemptions);
    }

    /// Fixes the client's workspace folders; only the first call takes effect.
    pub(crate) fn set_workspace_folders(&self, folders: Vec<std::path::PathBuf>) {
        let _ = self.workspace_folders.set(folders);
    }

    /// The gate a package name typed on a line of the document at `uri` passes before a public
    /// search. Only a file's routing can be judged, by its own project and the operator's
    /// settings.
    ///
    /// A text that does not parse is also judged by the one that last did, and by itself
    /// without the line being typed. With no state that parses, what the manifest takes from
    /// elsewhere is unknown, so nothing is searched.
    pub(crate) async fn search_gate(
        &self,
        uri: &Uri,
        ecosystem: EcosystemId,
        (content, line): (&str, u32),
        manifest: Option<&dyn ParsedManifest>,
        last_parsed: Option<Arc<LastParsed>>,
    ) -> SearchGate {
        let Some(path) = uri.to_file_path() else {
            return SearchGate::closed();
        };
        let root = self
            .workspace_folders
            .get()
            .into_iter()
            .flatten()
            .filter(|folder| path.starts_with(folder))
            .max_by_key(|folder| folder.components().count())
            .cloned()
            .or_else(|| path.parent().map(std::path::Path::to_path_buf))
            .unwrap_or_default();
        let repaired = without_line(content, line);
        let mut reparsed: Vec<Option<Box<dyn ParsedManifest>>> = Vec::new();
        if manifest.is_none()
            && let Some(parser) = self.ecosystem_registry.get(ecosystem)
            && let Some(domain_uri) = crate::lsp_types_interop::from_lsp_uri(uri)
        {
            for text in &repaired {
                let parsed =
                    deps_core::ecosystem::parse_manifest_blocking(&parser, text, &domain_uri).await;
                reparsed.push(parsed.ok());
            }
        }
        if manifest.is_none() && last_parsed.is_none() && reparsed.iter().all(Option::is_none) {
            return SearchGate::closed();
        }
        reparsed.resize_with(repaired.len(), || None);

        let dependencies = manifest.map(|manifest| manifest.dependencies());
        let reparsed: Vec<_> = reparsed
            .iter()
            .map(|parsed| parsed.as_ref().map(|parsed| parsed.dependencies()))
            .collect();
        let last = last_parsed
            .as_deref()
            .map(|last| (&last.content, last.manifest.dependencies()));
        let fallbacks: Vec<ManifestText<'_>> = repaired
            .iter()
            .zip(&reparsed)
            .map(|(content, dependencies)| ManifestText {
                content,
                dependencies: dependencies.as_deref().unwrap_or_default(),
            })
            .chain(last.iter().map(|(content, dependencies)| ManifestText {
                content,
                dependencies,
            }))
            .collect();
        self.search_settings.gate(
            root,
            ecosystem,
            path.into_owned(),
            ManifestText {
                content,
                dependencies: dependencies.as_deref().unwrap_or_default(),
            },
            &fallbacks,
        )
    }

    /// The bound for content-aware claims on `path`: the innermost workspace folder containing
    /// it, unless that folder is too broad to bound anything (a root or the home directory).
    ///
    /// Resolves the home directory, so call it from a blocking context.
    // ASSUMPTION: of nested workspace folders the innermost bounds the lookup (the narrower reach).
    pub(crate) fn claim_bound(&self, path: &std::path::Path) -> Option<ClaimBound> {
        self.workspace_folders
            .get()?
            .iter()
            .filter(|folder| path.starts_with(folder))
            .max_by_key(|folder| folder.components().count())
            .and_then(|folder| ClaimBound::new(folder))
    }

    /// Remembers an open document no ecosystem handles, so a change of a declaring file can
    /// re-check it. A document over [`MAX_UNROUTED_BYTES`] is not remembered; older entries make
    /// room otherwise.
    pub(crate) fn remember_unrouted_open(&self, uri: &Uri, content: &str, version: Option<i32>) {
        let mut unrouted = self.unrouted_opens();
        unrouted.retain(|known| known.uri != *uri);
        if content.len() > MAX_UNROUTED_BYTES {
            return;
        }
        let mut bytes: usize = unrouted.iter().map(|known| known.content.len()).sum();
        while unrouted.len() >= MAX_UNROUTED_OPENS || bytes + content.len() > MAX_UNROUTED_BYTES {
            let Some(oldest) = unrouted.pop_front() else {
                break;
            };
            bytes -= oldest.content.len();
        }
        unrouted.push_back(UnroutedOpen {
            uri: uri.clone(),
            content: content.to_owned(),
            version,
        });
    }

    /// Replaces the text of a remembered document with a newer `didChange`; does nothing for a
    /// document that is not remembered or for an older version.
    pub(crate) fn update_unrouted_open(&self, uri: &Uri, content: &str, version: Option<i32>) {
        let newer = self.unrouted_opens().iter().any(|known| {
            known.uri == *uri
                && !matches!((version, known.version), (Some(new), Some(old)) if new < old)
        });
        if newer {
            self.remember_unrouted_open(uri, content, version);
        }
    }

    /// The remembered text and version of `uri`.
    pub(crate) fn unrouted_open(&self, uri: &Uri) -> Option<(String, Option<i32>)> {
        self.unrouted_opens()
            .iter()
            .find(|known| known.uri == *uri)
            .map(|known| (known.content.clone(), known.version))
    }

    /// Forgets a document that was closed or is now handled.
    pub(crate) fn forget_unrouted_open(&self, uri: &Uri) {
        self.unrouted_opens().retain(|known| known.uri != *uri);
    }

    /// The open documents currently remembered as unhandled.
    pub(crate) fn remembered_unrouted_opens(&self) -> Vec<Uri> {
        self.unrouted_opens()
            .iter()
            .map(|known| known.uri.clone())
            .collect()
    }

    fn unrouted_opens(&self) -> std::sync::MutexGuard<'_, VecDeque<UnroutedOpen>> {
        self.unrouted_opens
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Returns the typosquat-similarity gate as of the last applied config (issue #1437).
    /// Diagnostics generation reads the gate from its `DiagnosticsSnapshot` (#1815); this
    /// mirror serves the typosquat pre-fetch spawners.
    pub fn typosquat_checks(&self) -> TyposquatChecks {
        self.typosquat_checks.get()
    }

    /// Replaces the active typosquat gate (issue #1437).
    ///
    /// Called from `Backend::initialize`/`did_change_configuration` once the new
    /// `DepsConfig` is parsed, so the pre-fetch spawners pick up the new setting without
    /// any call site needing a signature change (mirrors
    /// [`Self::set_license_policy`]).
    pub fn set_typosquat_checks(&self, checks: TyposquatChecks) {
        self.typosquat_checks.set(checks);
    }

    /// Returns the GOSSIP gate as of the last applied config (issue #1456, spec 072). Diagnostics
    /// generation reads the gate from its `DiagnosticsSnapshot` (#1815); this mirror serves
    /// the GOSSIP pre-fetch spawners.
    pub fn gossip_checks(&self) -> GossipChecks {
        self.gossip_checks.get()
    }

    /// Replaces the active GOSSIP gate (issue #1456, spec 072).
    ///
    /// Mirrors [`Self::set_typosquat_checks`]'s exact rationale.
    pub fn set_gossip_checks(&self, checks: GossipChecks) {
        self.gossip_checks.set(checks);
    }

    /// Test-only: opens or closes the typosquat gate on an otherwise default (online) policy.
    #[cfg(all(test, feature = "npm"))]
    pub(crate) fn set_typosquat_enabled(&self, enabled: bool) {
        let policy = PolicyConfig {
            typosquat: deps_core::policy_config::TyposquatConfig::new().with_enabled(enabled),
            ..PolicyConfig::default()
        };
        self.set_typosquat_checks(policy.typosquat_checks());
    }

    /// Test-only: opens or closes the GOSSIP gate on an otherwise default (online) policy.
    #[cfg(all(test, feature = "npm"))]
    pub(crate) fn set_gossip_enabled(&self, enabled: bool) {
        let policy = PolicyConfig {
            gossip: deps_core::policy_config::GossipConfig::new().with_enabled(enabled),
            ..PolicyConfig::default()
        };
        self.set_gossip_checks(policy.gossip_checks());
    }

    /// Whether outbound requests are currently allowed, as the typed mode the shared probe
    /// sequence in [`deps_engine::probe`] takes.
    #[must_use]
    pub fn network_mode(&self) -> deps_core::NetworkMode {
        deps_core::NetworkMode::from_offline_flag(self.cache.is_offline())
    }

    /// Returns the OSV gate as of the last applied config (issue #1517 critique S5). See
    /// [`Self::osv_checks`]'s field doc.
    pub fn osv_checks(&self) -> OsvChecks {
        self.osv_checks.get()
    }

    /// Replaces the tracked effective OSV latest-check state (issue #1517 critique S5).
    ///
    /// Mirrors [`Self::set_typosquat_checks`]'s exact rationale; called from
    /// `Backend::apply_resolved_config` with the gate resolved by the caller.
    pub fn set_osv_checks(&self, checks: OsvChecks) {
        self.osv_checks.set(checks);
    }

    /// Unions `scope` into the pending coalesced reparse and bumps the generation counter
    /// (issue #592), returning the new generation.
    ///
    /// Union happens first, and both operations happen while the same lock is held —
    /// bumping the generation first would let a debounce worker that wakes between the two
    /// steps drain a union still missing this call's own scope. `first_queued_at` is set
    /// only when this call starts a fresh pending entry (`None` -> `Some`); a union onto an
    /// already-pending entry keeps the original timestamp, so [`Self::pending_reparse_overdue`]
    /// measures from the *first* unhandled change in a burst, not the latest (security M3:
    /// otherwise a burst arriving faster than the debounce window could starve the reparse
    /// indefinitely).
    pub(crate) fn queue_reparse(&self, scope: crate::config::ReparseScope) -> u64 {
        {
            let mut pending = self
                .pending_reparse
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *pending = Some(match pending.take() {
                Some(existing) => PendingReparse {
                    scope: existing.scope.union(scope),
                    first_queued_at: existing.first_queued_at,
                },
                None => PendingReparse {
                    scope,
                    first_queued_at: Instant::now(),
                },
            });
        }
        self.reparse_generation.fetch_add(1, Ordering::SeqCst) + 1
    }

    /// Current reparse-coalescing generation (issue #592), read by a debounce worker to
    /// detect whether it was superseded by a newer config change before draining
    /// `pending_reparse`.
    pub(crate) fn reparse_generation(&self) -> u64 {
        self.reparse_generation.load(Ordering::SeqCst)
    }

    /// The private-registry allowlist outcome this server was started with.
    pub(crate) const fn private_registries(&self) -> &deps_core::net_policy::AllowlistOutcome {
        self.registry_environment.allowlist()
    }

    /// The startup notice for a system proxy that workspace-declared registries bypass.
    pub(crate) fn take_egress_notice(&self) -> Option<deps_core::net_policy::EgressNotice> {
        self.registry_policy.take_egress_notice()
    }

    /// The operator settings not yet reported as keeping packages from a public registry.
    pub(crate) fn take_operator_notices(&self) -> Vec<OperatorNotice> {
        self.operator_routes.take_notices()
    }

    /// Records the latest resolved effect and returns it only when it differs from the
    /// previous one and carries a user-facing message, so the warning fires on transition.
    pub(crate) fn note_registries_effect(
        &self,
        effect: deps_core::policy_config::WorkspaceRegistriesEffect,
    ) -> Option<deps_core::policy_config::WorkspaceRegistriesEffect> {
        let mut last = self
            .registries_effect
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let changed = *last != effect;
        *last = effect;
        (changed && effect.user_message().is_some()).then_some(effect)
    }

    /// The [`DocStamp`] of `uri`'s current state, or `None` when it is not open.
    pub(crate) fn document_stamp(&self, uri: &Uri) -> Option<DocStamp> {
        self.with_document(uri, |doc| DocStamp {
            version: doc.version,
            resolved: doc.signals.resolved_versions_generation,
            parsed_at: doc.parsed_at,
        })
    }

    /// The current config epoch, possibly mid-apply; see [`ConfigEpoch`].
    pub(crate) fn config_epoch(&self) -> ConfigEpoch {
        self.config_epoch.current()
    }

    /// Waits for any in-flight config apply to finish and returns the settled epoch (#1799).
    pub(crate) async fn settled_config_epoch(&self) -> ConfigEpoch {
        self.config_epoch.settled().await
    }

    /// Marks a config apply as in flight until the returned guard drops (#1799).
    ///
    /// Taking the config write guard as a witness ties the bump to the one place that already
    /// serializes appliers, so nothing else can move the epoch.
    pub(crate) fn begin_config_apply(
        &self,
        _config_write: &tokio::sync::RwLockWriteGuard<'_, crate::config::DepsConfig>,
    ) -> ConfigApplyGuard<'_> {
        self.config_epoch.begin_apply()
    }

    /// Asks the republish worker to republish every loaded document's diagnostics (#1799).
    pub(crate) fn request_republish(&self) {
        self.republish.notify_one();
    }

    /// Resolves once a republish was requested since the last wake.
    pub(crate) async fn republish_requested(&self) {
        self.republish.notified().await;
    }

    /// Draws the next server-global `PackageSignals::resolved_versions_generation` value
    /// (issue #1395 critic M10). Every writer of that field — `update_resolved_versions`
    /// and the `bump_resolved_generation`/`set_resolved_versions_without_bump` pair —
    /// must draw its value from here rather than incrementing the document's own prior
    /// value in place: a per-document-instance counter restarts at 0 on every
    /// `DocumentState` rebuild (including a `did_close` followed by a reopen), so it can
    /// collide with a stale, close-surviving scan's earlier snapshot. See
    /// `resolved_versions_generation_source`'s doc for the full scenario.
    pub(crate) fn next_resolved_versions_generation(&self) -> ResolvedGeneration {
        ResolvedGeneration(
            self.resolved_versions_generation_source
                .fetch_add(1, Ordering::SeqCst)
                + 1,
        )
    }

    /// Whether the pending coalesced reparse has been waiting at least `max_wait` since it
    /// was first queued (issue #592 security M3). A debounce worker that finds itself
    /// superseded by a newer config generation normally defers to that newer worker — but
    /// under a continuous burst arriving faster than the debounce window, every worker would
    /// see itself superseded forever. Once this returns `true`, the worker that observes it
    /// must drain and reparse regardless of its own generation being stale, capping the
    /// worst-case staleness a live-reloaded, security-relevant setting can be left
    /// unapplied to open documents' rendered data.
    pub(crate) fn pending_reparse_overdue(&self, max_wait: Duration) -> bool {
        self.pending_reparse
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .is_some_and(|pending| pending.first_queued_at.elapsed() >= max_wait)
    }

    /// Drains the pending coalesced reparse scope, if any (issue #592).
    ///
    /// Returns `None` if no config change is pending — reachable even for a worker that
    /// just passed its own generation check: one that wakes between a newer change's union
    /// and its generation bump can lose the race to drain first (see
    /// [`Self::queue_reparse`]'s ordering). Callers must treat `None` as "nothing to do",
    /// never `unwrap`/`expect` it.
    pub(crate) fn take_pending_reparse(&self) -> Option<crate::config::ReparseScope> {
        self.pending_reparse
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
            .map(|pending| pending.scope)
    }

    /// Fires `workspace/inlayHint/refresh` and `workspace/codeLens/refresh` as
    /// detached, capability-gated, timeout-bounded background requests (issue #493).
    ///
    /// Neither refresh feeds anything downstream (hover/inlay-hint/code-lens
    /// handlers recompute on demand from already-committed document state), so a
    /// failure or timeout is only logged and never blocks the caller's critical
    /// path — the OSV vulnerability commit and diagnostics publish this is called
    /// alongside. The capability gate skips clients that never declared support (and
    /// so may never reply); the timeout additionally bounds a client that declares
    /// support but stops replying, so detached tasks can't accumulate without limit.
    pub fn spawn_refresh_requests(&self, client: &Client) {
        if self.inlay_hint_refresh_supported() {
            let client = client.clone();
            // Captured before `tokio::spawn` so this detached refresh's failure/timeout
            // logs stay correlated with whichever document/ecosystem span triggered it.
            let span = tracing::Span::current();
            tokio::spawn(
                async move { refresh_with_timeout(RefreshKind::InlayHints, &client).await }
                    .instrument(span),
            );
        }
        if self.code_lens_refresh_supported() {
            let client = client.clone();
            let span = tracing::Span::current();
            tokio::spawn(
                async move { refresh_with_timeout(RefreshKind::CodeLens, &client).await }
                    .instrument(span),
            );
        }
    }

    /// Retrieves document state by URI.
    ///
    /// Returns a read-only reference to the document state if it exists.
    /// The reference holds a lock on the internal map, so it should be
    /// dropped as soon as possible. Prefer [`Self::with_document`] when the
    /// caller needs to `.await` anything afterward — it makes dropping the
    /// guard before the `.await` structural rather than a convention to remember.
    pub fn get_document(
        &self,
        uri: &Uri,
    ) -> Option<dashmap::mapref::one::Ref<'_, Uri, DocumentState>> {
        self.documents.get(uri)
    }

    /// Extracts owned data from a document without exposing the DashMap shard `Ref`
    /// to the caller.
    ///
    /// `extract` runs synchronously while the shard lock is held and must return only
    /// owned or `Arc`-cloned data (e.g. via [`DocumentState::manifest_arc`]); the
    /// `Ref` this method acquires is dropped before the call returns, so *that*
    /// particular guard can never leak across an `.await` through `T`. This does not by
    /// itself prevent `extract` from independently capturing and returning some other,
    /// unrelated `Ref` (e.g. from a second `get_document` call on `state`) — `extract`'s
    /// closure environment is not restricted to this method's own guard. The
    /// project-wide backstop against the DashMap Ref-across-await hazard (#333) in
    /// general is the `await-holding-invalid-types` lint configured in the workspace
    /// `clippy.toml` (#334), not this method's type signature alone.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use deps_lsp::document::ServerState;
    /// # use tower_lsp_server::ls_types::Uri;
    /// # async fn example(state: &ServerState, uri: &Uri) {
    /// let content_len = state.with_document(uri, |doc| doc.content.len());
    /// # }
    /// ```
    pub fn with_document<T>(
        &self,
        uri: &Uri,
        extract: impl FnOnce(&DocumentState) -> T,
    ) -> Option<T> {
        self.documents.get(uri).map(|doc| extract(&doc))
    }

    /// Retrieves a cloned copy of document state by URI.
    ///
    /// This method clones the document state immediately and releases
    /// the DashMap lock, allowing concurrent access to the map while
    /// the document is being processed. Use this in hot paths where
    /// async operations are performed with the document data.
    ///
    /// # Performance
    ///
    /// Cloning `DocumentState` is relatively cheap: `String`/`HashMap` metadata is
    /// deep-cloned, but the parse result is an `Arc` clone (a refcount bump), not a
    /// deep copy of the underlying ecosystem-specific parse data.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use deps_lsp::document::ServerState;
    /// # use tower_lsp_server::ls_types::Uri;
    /// # async fn example(state: &ServerState, uri: &Uri) {
    /// // Lock released immediately after clone
    /// let doc = state.get_document_clone(uri);
    ///
    /// if let Some(doc) = doc {
    ///     // Perform async operations without holding lock
    ///     let result = process_async(&doc).await;
    /// }
    /// # }
    /// # async fn process_async(doc: &deps_lsp::document::DocumentState) {}
    /// ```
    pub fn get_document_clone(&self, uri: &Uri) -> Option<DocumentState> {
        self.documents.get(uri).map(|doc| doc.clone())
    }

    /// Updates or inserts document state.
    ///
    /// If a document already exists at the given URI, it is replaced.
    /// Otherwise, a new entry is created. Either way the state is stamped with a fresh
    /// open epoch, so a repeated `didOpen` also invalidates work of the open it replaces.
    pub fn update_document(&self, uri: Uri, mut state: DocumentState) {
        state.open_epoch = self.next_open_epoch();
        self.documents.insert(uri, state);
        self.request_dynamic_watch_sync();
    }

    fn next_open_epoch(&self) -> OpenEpoch {
        OpenEpoch(self.open_epochs.fetch_add(1, Ordering::Relaxed))
    }

    /// Applies the `cache.persistence` setting to the cache.
    pub(crate) fn set_cache_persistence(&self, persistence: CachePersistence) {
        let target = match (persistence, &self.persistence_dir) {
            (CachePersistence::Disk, Some(dir)) => PersistenceTarget::Disk(dir.clone()),
            (CachePersistence::Disk, None) | (CachePersistence::Memory, _) => {
                PersistenceTarget::Memory
            }
        };
        self.cache.set_persistence(target);
    }

    /// Records a received version without registering a handler as in flight: simulates a
    /// received change whose handler is no longer in flight.
    #[cfg(test)]
    pub(crate) fn record_received_version(&self, uri: &Uri, version: ReceivedVersion) {
        self.tables.received_versions.insert(uri.clone(), version);
    }

    /// Records a version from `didOpen`/`didChange` and registers the calling handler as in
    /// flight until the returned guard drops, so [`Self::settle_pending_change`] can tell a
    /// change still being committed from one that was dropped (#2281).
    ///
    /// Must run before the handler's first await, so that any message dispatched afterwards
    /// observes the version.
    #[must_use = "dropping the guard ends the in-flight window at once"]
    pub(crate) fn begin_received_change(
        &self,
        uri: &Uri,
        version: ReceivedVersion,
    ) -> InFlightChange<'_> {
        *self
            .tables
            .in_flight_changes
            .entry(uri.clone())
            .or_insert(0) += 1;
        self.tables.received_versions.insert(uri.clone(), version);
        InFlightChange {
            state: self,
            uri: uri.clone(),
        }
    }

    /// Drops the received version of a document the client closed.
    pub(crate) fn forget_received_version(&self, uri: &Uri) {
        self.tables.received_versions.remove(uri);
    }

    /// Whether edits planned at `planned` still apply to the client's buffer: it is the same open,
    /// that version is still the committed one and the client has announced no newer one.
    pub(crate) fn is_plan_current(&self, uri: &Uri, planned: PlannedRevision) -> bool {
        let committed = self.with_document(uri, DocumentState::planned_version);
        self.capture_open_epoch(uri) == Some(planned.epoch)
            && committed.flatten() == Some(planned.version)
            && self
                .tables
                .received_versions
                .get(uri)
                .is_none_or(|received| !planned.version.is_behind(*received))
    }

    /// Whether edits computed from the text captured as `revision` still apply.
    ///
    /// A closed document never does.
    pub(crate) fn is_revision_current(&self, uri: &Uri, revision: DocumentRevision) -> bool {
        match revision.planned() {
            Some(planned) => self.is_plan_current(uri, planned),
            None => {
                self.capture_open_epoch(uri) == Some(revision.epoch)
                    && self.with_document(uri, DocumentState::planned_version) == Some(None)
                    && !self.tables.received_versions.contains_key(uri)
            }
        }
    }

    /// Waits, at most `timeout`, until the committed text of `uri` is the newest one received.
    ///
    /// Returns without suspending when it already is. Returns [`PendingChange::TimedOut`] as soon
    /// as no open or change of `uri` is in flight (see [`Self::begin_received_change`]): a
    /// received version that was recorded and then dropped never settles (#2281).
    pub(crate) async fn settle_pending_change(
        &self,
        uri: &Uri,
        timeout: Duration,
    ) -> PendingChange {
        let is_current = || {
            self.with_document(uri, DocumentState::revision)
                .is_some_and(|revision| self.is_revision_current(uri, revision))
        };
        let settled = async {
            while !is_current() {
                if !self.tables.in_flight_changes.contains_key(uri) {
                    // The commit lands before its guard drops, so a change that finished
                    // between the two checks above is seen only by this re-check.
                    return if is_current() {
                        PendingChange::Settled
                    } else {
                        PendingChange::TimedOut
                    };
                }
                tokio::time::sleep(OPEN_LANDING_POLL).await;
            }
            PendingChange::Settled
        };
        tokio::time::timeout(timeout, settled)
            .await
            .unwrap_or(PendingChange::TimedOut)
    }

    /// Reserves the epoch the open of `uri` now starting will carry, before its parse runs.
    ///
    /// The reservation is visible to [`Self::capture_open_epoch`] until
    /// [`Self::insert_opened`] consumes it or it is dropped (an open that failed or was
    /// rejected), so a `didChange` racing the open's parse is not mistaken for an edit of a
    /// closed document (#2022).
    pub(crate) fn reserve_open(&self, uri: &Uri) -> OpenReservation<'_> {
        let epoch = self.next_open_epoch();
        self.tables.opening.insert(uri.clone(), epoch);
        OpenReservation {
            state: self,
            uri: uri.clone(),
            epoch,
        }
    }

    /// Reserves an open for a cold start from disk, only if `uri` is neither tracked nor being
    /// opened; `None` otherwise (#2036).
    ///
    /// Taken before the disk read, so a `didOpen` that arrives meanwhile supersedes the cold
    /// start via [`Self::reserve_open`] and a `didClose` clears it, instead of either being
    /// overwritten by the disk content. The vacancy and `documents` checks run under the
    /// `opening` entry guard, so an open finishing concurrently is seen as one or the other.
    pub(crate) fn try_reserve_cold_start(&self, uri: &Uri) -> Option<OpenReservation<'_>> {
        let dashmap::mapref::entry::Entry::Vacant(slot) = self.tables.opening.entry(uri.clone())
        else {
            return None;
        };
        if self.documents.contains_key(uri) {
            return None;
        }
        let epoch = self.next_open_epoch();
        slot.insert(epoch);
        Some(OpenReservation {
            state: self,
            uri: uri.clone(),
            epoch,
        })
    }

    /// Logs that a request could not get its document: at debug for a file no ecosystem handles
    /// or a load skipped by configuration, and while an open of `uri` is still parsing (ordinary
    /// traffic); at warn only for a routed file that failed to load.
    pub(crate) fn log_document_unavailable(
        &self,
        uri: &Uri,
        request: &str,
        reason: DocumentUnavailable,
    ) {
        let document = deps_core::redact::url_for_tracing(uri.as_str());
        match reason {
            DocumentUnavailable::Unsupported => {
                tracing::debug!("No ecosystem handles the document for {request}: {document}");
            }
            DocumentUnavailable::ColdStartDisabled => {
                tracing::debug!(
                    "Cold start disabled, document not loaded for {request}: {document}"
                );
            }
            DocumentUnavailable::LoadInFlight => {
                tracing::debug!(
                    "Document not tracked yet (open or cold start in flight) for {request}: {document}"
                );
            }
            DocumentUnavailable::NotLoaded if self.capture_open_epoch(uri).is_some() => {
                tracing::debug!(
                    "Document not tracked yet (open in flight) for {request}: {document}"
                );
            }
            DocumentUnavailable::NotLoaded => {
                tracing::warn!("Could not load document for {request}: {document}");
            }
        }
    }

    /// Inserts the document an open produced, stamped with the epoch `reservation` holds, only
    /// if the reservation is still current; returns whether it was inserted (#2036).
    ///
    /// A `didClose` or a newer `didOpen` that landed during the parse cleared or replaced the
    /// reservation, so inserting would resurrect a closed document or let the older open
    /// overwrite the newer one. The check and the insert run under the `opening` entry guard,
    /// and [`Self::remove_document`] clears `opening` before `documents`, so a close either
    /// precedes the check (refused) or follows the insert (removes it).
    pub(crate) fn insert_opened(
        &self,
        reservation: OpenReservation<'_>,
        mut state: DocumentState,
    ) -> bool {
        state.open_epoch = reservation.epoch;
        let inserted = match self.tables.opening.entry(reservation.uri.clone()) {
            dashmap::mapref::entry::Entry::Occupied(entry) if *entry.get() == reservation.epoch => {
                self.documents.insert(reservation.uri.clone(), state);
                entry.remove();
                true
            }
            _ => false,
        };
        // Dropped only after the entry guard is released: its `Drop` locks the same shard.
        drop(reservation);
        if inserted {
            self.request_dynamic_watch_sync();
        }
        inserted
    }

    /// The open a change to `uri` would land on: the tracked document's, else the one a
    /// `didOpen` still parsing has reserved, else `None` (the document is not open).
    ///
    /// The documents map is read again last: an open finishing between the first two reads
    /// moves its epoch from `opening` to `documents`.
    pub(crate) fn capture_open_epoch(&self, uri: &Uri) -> Option<OpenEpoch> {
        self.documents
            .get(uri)
            .map(|doc| doc.open_epoch())
            .or_else(|| self.tables.opening.get(uri).map(|epoch| *epoch))
            .or_else(|| self.documents.get(uri).map(|doc| doc.open_epoch()))
    }

    /// Removes document state and returns the removed entry.
    ///
    /// Returns `None` if no document exists at the given URI.
    #[tracing::instrument(skip_all, fields(uri = ?uri))]
    pub fn remove_document(&self, uri: &Uri) -> Option<(Uri, DocumentState)> {
        // [`Self::claim_publish`] re-checks the document after inserting, so a generation racing
        // this close cannot leave an entry behind.
        let removed = self.tables.untrack(uri, || self.documents.remove(uri));
        if removed.is_some() {
            self.request_dynamic_watch_sync();
        }
        removed
    }

    /// Records that `uri`'s pre-fetch probes just finished, unless its document is gone.
    pub(crate) fn stamp_pre_fetch(&self, uri: &Uri) {
        self.tables
            .pre_fetch_stamps
            .insert(uri.clone(), Instant::now());
        // Checked after the insert, so a close racing the probe leaves no entry behind.
        if !self.documents.contains_key(uri) {
            self.tables.pre_fetch_stamps.remove(uri);
        }
    }

    /// Records a request for a full registry refetch of `uri`, replacing any earlier one.
    pub(crate) fn escalate_refetch(&self, uri: &Uri) -> RefetchEscalation {
        let escalation =
            RefetchEscalation(self.refetch_escalation_ids.fetch_add(1, Ordering::SeqCst) + 1);
        self.tables
            .refetch_escalations
            .insert(uri.clone(), escalation);
        escalation
    }

    /// The full refetch still owed to `uri`, if no committed fetch has served it yet.
    pub(crate) fn pending_refetch_escalation(&self, uri: &Uri) -> Option<RefetchEscalation> {
        self.tables.refetch_escalations.get(uri).map(|entry| *entry)
    }

    /// Drops `uri`'s pending escalation when its document is no longer tracked, so an
    /// escalation that raced `did_close` (which clears it with the document) leaves no entry
    /// behind. Call after the escalation was recorded.
    pub(crate) fn drop_refetch_escalation_if_untracked(&self, uri: &Uri) {
        if !self.documents.contains_key(uri) {
            self.tables.refetch_escalations.remove(uri);
        }
    }

    /// Marks `escalation` served; a no-op when a newer escalation replaced it meanwhile.
    pub(crate) fn clear_refetch_escalation(&self, uri: &Uri, escalation: RefetchEscalation) {
        self.tables
            .refetch_escalations
            .remove_if(uri, |_, pending| *pending == escalation);
    }

    /// Draws the ticket for a new diagnostics generation attempt; later tickets started later.
    pub(crate) fn next_publish_ticket(&self) -> PublishTicket {
        PublishTicket(self.publish_tickets.fetch_add(1, Ordering::SeqCst) + 1)
    }

    /// Whether any generation has published `uri`'s diagnostics since it was last removed.
    #[cfg(test)]
    pub(crate) fn has_published(&self, uri: &Uri) -> bool {
        self.tables.published.contains_key(uri)
    }

    /// The registry [`crate::progress::start_registry_progress`] enrolls progress-holding tasks in.
    pub(crate) fn abort_registry(&self) -> &Arc<crate::progress::AbortRegistry> {
        &self.abort_registry
    }

    /// Takes `uri`'s publish gate. A diagnostics publish holds it from its [`Self::claim_publish`]
    /// to the end of its send, and `did_close` holds it across the clearing publish, so no stale
    /// publish can be sent after the close's empty one (#1938). Dropping the returned
    /// [`PublishGate`] releases the gate and prunes the map entry once nobody holds or awaits it.
    pub(crate) async fn lock_publish(&self, uri: &Uri) -> PublishGate<'_> {
        let mut gate = PublishGate {
            state: self,
            uri: uri.clone(),
            guard: None,
        };
        let mutex = Arc::clone(&*self.tables.publish_gates.entry(uri.clone()).or_default());
        gate.guard = Some(mutex.lock_owned().await);
        gate
    }

    /// Drops `uri`'s gate entry once nobody holds or awaits it, so the map does not grow with
    /// every document ever opened.
    fn prune_publish_gate(&self, uri: &Uri) {
        self.tables
            .publish_gates
            .remove_if(uri, |_, gate| Arc::strong_count(gate) == 1);
    }

    /// Number of live gate entries.
    #[cfg(test)]
    pub(crate) fn publish_gate_entries(&self) -> usize {
        self.tables.publish_gates.len()
    }

    /// Strong count of `uri`'s gate entry (map + holder + each waiter), if present.
    #[cfg(test)]
    pub(crate) fn publish_gate_strong_count(&self, uri: &Uri) -> Option<usize> {
        self.tables
            .publish_gates
            .get(uri)
            .map(|gate| Arc::strong_count(&gate))
    }

    /// Claims the right to publish `uri`'s diagnostics for `ticket`; `false` when a generation
    /// that started later already published, or when `uri` is no longer tracked, so this one
    /// must stay silent.
    pub(crate) fn claim_publish(&self, uri: &Uri, ticket: PublishTicket) -> bool {
        if !self.documents.contains_key(uri) {
            return false;
        }
        let mut claimed = false;
        self.tables
            .published
            .entry(uri.clone())
            .and_modify(|newest| {
                if *newest < ticket {
                    *newest = ticket;
                    claimed = true;
                }
            })
            .or_insert_with(|| {
                claimed = true;
                ticket
            });
        if claimed && !self.documents.contains_key(uri) {
            // A document closed since the check keeps no claim, or the map would grow with
            // every closed URI.
            self.tables
                .published
                .remove_if(uri, |_, newest| *newest == ticket);
            return false;
        }
        claimed
    }

    /// Spawns a background task for a document, supervising it for panics.
    ///
    /// If a task already exists for the given URI, it is aborted before the new task is
    /// registered. This ensures only one background task runs per document.
    ///
    /// Typical use case: fetching version data asynchronously after document open or
    /// change.
    ///
    /// Takes `self: &Arc<Self>` (rather than `&self`) because this also spawns a
    /// supervisor task that awaits `task` for its whole lifetime (issue #632): if the
    /// background fetch task panics instead of reaching `DocumentState::set_loaded`/
    /// `set_failed`, the document's `loading_state` would otherwise stay `Loading`
    /// forever, permanently suppressing diagnostics for it. The supervisor forces
    /// `loading_state` to `Failed` only on a genuine panic — never when `task` is
    /// cancelled (a newer call to this method, or [`Self::cancel_background_task`]
    /// superseding it), since an intentionally aborted task's document state is already
    /// owned by whatever superseded it. It additionally re-checks whether it is still the
    /// current task for its URI right before writing (issue #632 critic S3): a task that
    /// already panicked (finished, not cancelled) before a newer task was registered for
    /// the same URI must not have its belated supervisor clobber that newer task's
    /// in-flight load.
    #[tracing::instrument(skip_all, fields(uri = ?uri))]
    pub async fn spawn_background_task(self: &Arc<Self>, uri: Uri, task: JoinHandle<()>) {
        let task_id = task.id();
        let abort_handle = task.abort_handle();

        {
            let mut tasks = self.tasks.write().await;
            if let Some((old_id, old_task)) = tasks.insert(uri.clone(), (task_id, abort_handle)) {
                self.abort_registry.mark_aborted(old_id);
                old_task.abort();
            }
        }

        self.supervise_background_task(uri, task, task_id);
    }

    /// Registers `task` as `uri`'s change task only if `stamp` is still the document's current
    /// commit, deciding under the `tasks` lock (#2022, #2184).
    ///
    /// The task of the current commit replaces (and aborts) the previously registered task,
    /// exactly as [`Self::spawn_background_task`] does. A task of a superseded commit, or of a
    /// closed or reopened document, is aborted itself and registered nowhere; the task a newer
    /// commit or reopen installed, and its typosquat and gossip tasks, are left alone. Returns
    /// whether `task` was registered.
    ///
    /// Sound because a commit (or an open) installs its document before registering any task and
    /// a close removes the document before cancelling the task, so a stamp seen here under the
    /// lock cannot be resurrected.
    #[tracing::instrument(skip_all, fields(uri = ?uri))]
    pub(crate) async fn register_change_task(
        self: &Arc<Self>,
        uri: Uri,
        task: JoinHandle<()>,
        stamp: CommitStamp,
    ) -> bool {
        let task_id = task.id();
        {
            let mut tasks = self.tasks.write().await;
            let current = self.documents.get(&uri).map(|doc| doc.commit_stamp());
            if current != Some(stamp) {
                self.abort_registry.mark_aborted(task_id);
                task.abort();
                return false;
            }
            if let Some((old_id, old_task)) =
                tasks.insert(uri.clone(), (task_id, task.abort_handle()))
            {
                self.abort_registry.mark_aborted(old_id);
                old_task.abort();
            }
        }
        self.supervise_background_task(uri, task, task_id);
        true
    }

    /// Spawns the supervisor that forces `uri`'s document to `Failed` if `task` panics while
    /// still the registered task; see [`Self::spawn_background_task`].
    fn supervise_background_task(
        self: &Arc<Self>,
        uri: Uri,
        task: JoinHandle<()>,
        task_id: tokio::task::Id,
    ) {
        let state = Arc::clone(self);
        // Captured before `tokio::spawn` (rather than relying on `#[instrument]` on a
        // supervisor fn) so this detached supervisor's panic/debug logs stay correlated
        // with the document/ecosystem context of the caller that installed this task.
        let supervisor_span = tracing::Span::current();
        tokio::spawn(
            async move {
                if let Err(join_error) = task.await
                    && !join_error.is_cancelled()
                {
                    if !state.is_current_background_task(&uri, task_id).await {
                        tracing::debug!(
                            "background task for {:?} panicked ({}) after being superseded; \
                             ignoring stale panic",
                            uri,
                            join_error
                        );
                        return;
                    }
                    tracing::error!(
                        "background task for {:?} panicked ({}); forcing loading_state to Failed",
                        uri,
                        join_error
                    );
                    state.force_document_failed_with_not_attempted(&uri);
                }
            }
            .instrument(supervisor_span),
        );
    }

    /// Whether `task_id` is still the background task currently registered for `uri`
    /// (issue #632 critic S3).
    ///
    /// A background task's own supervisor (see [`Self::spawn_background_task`]) checks
    /// this immediately before forcing a panicked task's document to `Failed`: by the
    /// time a supervisor observes a panic, a newer [`Self::spawn_background_task`] call
    /// may already have superseded it (aborting an already-finished — and thus
    /// unabortable — handle is a documented no-op), and that newer task now owns the
    /// document's `loading_state`.
    async fn is_current_background_task(&self, uri: &Uri, task_id: tokio::task::Id) -> bool {
        self.tasks
            .read()
            .await
            .get(uri)
            .is_some_and(|(current_id, _)| *current_id == task_id)
    }

    /// Whether a change/open task is registered for `uri`.
    #[cfg(test)]
    #[cfg_attr(
        not(feature = "npm"),
        expect(dead_code, reason = "its callers are feature-gated test modules")
    )]
    pub(crate) async fn has_background_task(&self, uri: &Uri) -> bool {
        self.tasks.read().await.contains_key(uri)
    }

    /// Forces `uri`'s document out of `Loading` into `Failed`, seeding a
    /// [`deps_core::FetchFailure::NotAttempted`] finding for every dependency that has
    /// neither a cached registry version nor a lockfile-resolved one (issue #632 critic
    /// S2).
    ///
    /// Without the seeding, `generate_diagnostics_from_cache`'s unknown-package rule would
    /// render every such dependency as "Unknown package" — a registry lookup that was
    /// never actually attempted looks identical to one that came back empty — instead of
    /// "lookup could not be determined", turning a silently suppressed diagnostic into a
    /// misleading one. `set_fetch_failure_if_absent` (already used for a similar
    /// never-queried case, source collisions — see `document::lifecycle`) never clobbers a
    /// genuine `Actionable`/`Transient` finding a partial fetch may have already recorded
    /// for the same dependency.
    ///
    /// A no-op if the document is missing, or (issue #632 critic M3) if it isn't currently
    /// `Loading` — this must never clobber a document that a newer background task has
    /// already taken past `Loading`, or one that panicked before ever reaching
    /// `DocumentState::set_loading`.
    pub(crate) fn force_document_failed_with_not_attempted(&self, uri: &Uri) {
        let Some(mut doc) = self.documents.get_mut(uri) else {
            return;
        };
        if doc.loading_state() != LoadingState::Loading {
            return;
        }

        let not_attempted: Vec<deps_core::NormalizedName> = self
            .ecosystem_registry
            .get(doc.ecosystem)
            .zip(doc.parse_result())
            .map_or_default(|(ecosystem, parse_result)| {
                let formatter = ecosystem.formatter();
                parse_result
                    .dependencies()
                    .into_iter()
                    .filter(|dep| formatter.can_resolve_source(&dep.source()))
                    .map(|dep| formatter.normalize_package_name(dep.name()))
                    .filter(|name| {
                        !doc.signals.cached_versions.contains_key(name)
                            && !doc.signals.resolved_versions.contains_key(name)
                    })
                    .collect()
            });

        if !not_attempted.is_empty() {
            let mut outcomes = doc.signals.outcomes.clone();
            for name in not_attempted {
                outcomes.set_fetch_failure_if_absent(name, deps_core::FetchFailure::NotAttempted);
            }
            doc.replace_outcomes(outcomes);
        }

        doc.set_failed();
    }

    /// Cancels the background task for a document.
    ///
    /// If no task exists, this is a no-op.
    #[tracing::instrument(skip_all, fields(uri = ?uri))]
    pub async fn cancel_background_task(&self, uri: &Uri) {
        let mut tasks = self.tasks.write().await;
        if let Some((id, task)) = tasks.remove(uri) {
            self.abort_registry.mark_aborted(id);
            task.abort();
        }
        drop(tasks);
        self.abort_typosquat_task(uri).await;
        self.abort_gossip_task(uri).await;
    }

    /// Draws the next generation value for a typosquat pre-fetch spawn decision (issue #1455
    /// critic M2) — see [`SupersedingTaskRegistry::next_generation`].
    pub(crate) fn next_typosquat_task_generation(&self) -> u64 {
        self.typosquat_tasks.next_generation()
    }

    /// Registers `handle` as `uri`'s current typosquat pre-fetch task, cancelling whichever
    /// task it supersedes/loses to (issue #1455 batch item 1, tightened for critic M2) — see
    /// [`SupersedingTaskRegistry::track`].
    pub(crate) async fn track_typosquat_task(
        &self,
        uri: Uri,
        generation: u64,
        handle: tokio::task::AbortHandle,
    ) {
        self.typosquat_tasks
            .track(uri, generation, handle, Supersession::Cancel)
            .await;
    }

    /// Test-only observability for [`Self::track_typosquat_task`] — see
    /// [`SupersedingTaskRegistry::task_id`].
    #[cfg(test)]
    pub(crate) async fn typosquat_task_id(&self, uri: &Uri) -> Option<tokio::task::Id> {
        self.typosquat_tasks.task_id(uri).await
    }

    /// Aborts and forgets `uri`'s currently-registered typosquat pre-fetch task, if any
    /// (issue #1455 batch item 1) — called on `did_close` so a closed document's pre-fetch
    /// doesn't keep running for a document no longer open in the editor.
    pub(crate) async fn abort_typosquat_task(&self, uri: &Uri) {
        self.typosquat_tasks.abort(uri).await;
    }

    /// Draws the next generation value for a GOSSIP pre-fetch spawn decision (issue #1476
    /// finding #4) — mirrors [`Self::next_typosquat_task_generation`].
    pub(crate) fn next_gossip_task_generation(&self) -> u64 {
        self.gossip_tasks.next_generation()
    }

    /// Registers `handle` as `uri`'s current GOSSIP pre-fetch task (issue #1476 finding #4) —
    /// unlike [`Self::track_typosquat_task`], never cancels the task it supersedes/loses to
    /// (critic S1): see [`Supersession`]'s own doc for why an in-flight GOSSIP prefetch must
    /// never be aborted by a mere supersession.
    pub(crate) async fn track_gossip_task(
        &self,
        uri: Uri,
        generation: u64,
        handle: tokio::task::AbortHandle,
    ) {
        self.gossip_tasks
            .track(uri, generation, handle, Supersession::Replace)
            .await;
    }

    /// Aborts and forgets `uri`'s currently-registered GOSSIP pre-fetch task, if any (issue
    /// #1476 finding #4) — mirrors [`Self::abort_typosquat_task`]; this remains the only way a
    /// GOSSIP prefetch task tracked here is ever cancelled.
    pub(crate) async fn abort_gossip_task(&self, uri: &Uri) {
        self.gossip_tasks.abort(uri).await;
    }

    /// Test-only observability for [`Self::track_gossip_task`] — mirrors
    /// [`Self::typosquat_task_id`].
    #[cfg(test)]
    pub(crate) async fn gossip_task_id(&self, uri: &Uri) -> Option<tokio::task::Id> {
        self.gossip_tasks.task_id(uri).await
    }

    /// Returns the number of open documents.
    pub fn document_count(&self) -> usize {
        self.documents.len()
    }
}

impl Default for ServerState {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
#[path = "state_open_epoch_tests.rs"]
mod open_epoch_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;

    /// #2481: removing a document ends exactly the tables whose lifetime is the document's.
    #[tokio::test]
    async fn removing_a_document_clears_every_table_it_owns() {
        let state = ServerState::new();
        let uri = crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri(
            "/test/Cargo.toml",
        ));
        let _reservation = state.reserve_open(&uri);
        state.update_document(
            uri.clone(),
            DocumentState::new_without_parse_result(EcosystemId::Cargo, String::new()),
        );
        let _change = state.begin_received_change(&uri, ReceivedVersion::new(1));
        assert!(state.claim_publish(&uri, state.next_publish_ticket()));
        state.escalate_refetch(&uri);
        state.stamp_pre_fetch(&uri);

        state.remove_document(&uri);

        assert!(!state.tables.opening.contains_key(&uri));
        assert!(!state.tables.published.contains_key(&uri));
        assert!(!state.tables.refetch_escalations.contains_key(&uri));
        assert!(!state.tables.pre_fetch_stamps.contains_key(&uri));
        assert!(state.tables.in_flight_changes.contains_key(&uri));
        assert!(state.tables.received_versions.contains_key(&uri));

        state.stamp_pre_fetch(&uri);
        assert!(
            !state.tables.pre_fetch_stamps.contains_key(&uri),
            "a probe outliving the close leaves no entry"
        );
    }

    // =========================================================================
    // Generic tests (no feature flag required)
    // =========================================================================

    mod paired_manifest_tests {
        use super::*;
        use deps_core::EcosystemBase;
        use deps_core::VersionData;
        use deps_core::ecosystem::BoxFuture;
        use deps_core::ecosystem::private::Sealed;
        use tower_lsp_server::ls_types::CodeAction;

        struct TaggedEcosystem {
            id: EcosystemId,
            tag: &'static str,
        }
        impl Sealed for TaggedEcosystem {}
        impl EcosystemBase for TaggedEcosystem {
            fn ecosystem_id(&self) -> EcosystemId {
                self.id
            }
            fn display_name(&self) -> &'static str {
                self.tag
            }
            fn manifest_filenames(&self) -> &[&'static str] {
                &[]
            }
            fn registry(&self) -> Arc<dyn deps_core::Registry> {
                Arc::new(crate::test_utils::blocking_ecosystem::NoopRegistry)
            }
            fn completion_insert_text(
                &self,
                _metadata: &dyn deps_core::Metadata,
            ) -> Option<String> {
                None
            }
        }
        deps_core::impl_stub_typed_ecosystem!(TaggedEcosystem, {
            fn decorate_code_actions<'a>(
                &'a self,
                _parsed: deps_core::ParsedView<'a, deps_core::test_util::StubParseResult>,
                _position: tower_lsp_server::ls_types::Position,
                _uri: &'a url::Url,
                _versions: VersionData<'a>,
                out: &'a mut Vec<CodeAction>,
            ) -> BoxFuture<'a, ()> {
                out.push(CodeAction {
                    title: format!("action from {}", self.tag),
                    ..CodeAction::default()
                });
                Box::pin(std::future::ready(()))
            }
        });

        /// A document's manifest answers through the ecosystem that parsed it, not through
        /// whichever ecosystem the registry holds for the same `EcosystemId`.
        #[tokio::test]
        async fn manifest_hooks_use_the_ecosystem_that_parsed_the_document() {
            let url = deps_core::test_util::test_uri("/test/manifest.toml");
            let first = Arc::new(TaggedEcosystem {
                id: EcosystemId::Cargo,
                tag: "first",
            });
            let second = Arc::new(TaggedEcosystem {
                id: EcosystemId::Npm,
                tag: "second",
            });
            let docs = [
                DocumentState::new_from_parse_result(
                    EcosystemId::Cargo,
                    String::new(),
                    crate::test_utils::manifest_of(&first, &url),
                ),
                DocumentState::new_from_parse_result(
                    EcosystemId::Npm,
                    String::new(),
                    crate::test_utils::manifest_of(&second, &url),
                ),
            ];

            let cached = HashMap::new();
            let resolved = HashMap::new();
            let mut titles = Vec::new();
            for doc in &docs {
                let actions = doc
                    .manifest()
                    .expect("document carries its manifest")
                    .generate_code_actions(
                        tower_lsp_server::ls_types::Position::new(0, 0),
                        &url,
                        VersionData::new(&cached, &resolved),
                        deps_core::FreshnessSettings::Disabled,
                        "",
                    )
                    .await;
                titles.extend(actions.into_iter().map(|action| action.title));
            }
            assert_eq!(titles, ["action from first", "action from second"]);
        }
    }

    // =========================================================================
    // License race-safety tests (issue #660/#661, critic S4/M2)
    //
    // `update_licenses` (tier-3 pre-fetch, full replace) and `merge_licenses`
    // (tier-1 backfill, additive merge) are two independent background-task writers
    // into `DocumentState.signals.licenses`. The doc comments on both claim they can never
    // clobber each other because at most one of the two ever contributes real
    // (non-empty) data for a given document's single ecosystem — this was previously
    // asserted only in prose, never exercised by a test in either call order.
    // =========================================================================

    mod license_race_safety_tests {
        use super::*;

        fn doc() -> DocumentState {
            DocumentState::new_without_parse_result(EcosystemId::Dart, String::new())
        }

        /// Tier-3 write (`update_licenses`) first, then a tier-1 backfill merge
        /// (`merge_licenses`) for the same document: the tier-3 entry must survive
        /// un-clobbered, and the merge's own entries must still land.
        #[test]
        fn update_then_merge_does_not_clobber_tier3_entry() {
            let mut doc = doc();
            let tier3_name = NormalizedName::for_test("http");
            doc.update_licenses(HashMap::from([(
                tier3_name.clone(),
                vec!["BSD-3-Clause".to_string()],
            )]));

            let tier1_name = NormalizedName::for_test("some/other-package");
            doc.merge_licenses(HashMap::from([(
                tier1_name.clone(),
                vec!["MIT".to_string()],
            )]));

            assert_eq!(
                doc.signals.licenses.get(&tier3_name),
                Some(&vec!["BSD-3-Clause".to_string()]),
                "merge_licenses must not clobber update_licenses' entry"
            );
            assert_eq!(
                doc.signals.licenses.get(&tier1_name),
                Some(&vec!["MIT".to_string()])
            );
        }

        /// Reverse call order: a tier-1 backfill merge first, then a tier-3
        /// `update_licenses` full replace — the replace must not silently drop the
        /// merge's entry for an *unrelated* package while still returning the
        /// tier-3 pre-fetch's own results.
        #[test]
        fn merge_then_update_replaces_wholesale_per_its_own_documented_contract() {
            let mut doc = doc();
            let tier1_name = NormalizedName::for_test("some/other-package");
            doc.merge_licenses(HashMap::from([(
                tier1_name.clone(),
                vec!["MIT".to_string()],
            )]));

            let tier3_name = NormalizedName::for_test("http");
            doc.update_licenses(HashMap::from([(
                tier3_name.clone(),
                vec!["BSD-3-Clause".to_string()],
            )]));

            // `update_licenses` is documented as a full replace (the tier-3 background
            // task always recomputes the complete set for its own ecosystem in one
            // pass) — so after it runs, only its own entries remain. This is the
            // documented contract, not a bug: for a genuinely tier-3 document, the
            // tier-1 merge above never actually contributes real data in production
            // (see `PackageSignals::licenses`' doc), so this asserts the replace
            // behaves exactly as documented rather than silently merging instead.
            assert_eq!(doc.signals.licenses.len(), 1);
            assert_eq!(
                doc.signals.licenses.get(&tier3_name),
                Some(&vec!["BSD-3-Clause".to_string()])
            );
            assert!(!doc.signals.licenses.contains_key(&tier1_name));
        }

        /// `merge_licenses` called twice for two different packages accumulates
        /// both, rather than the second call replacing the first — the additive
        /// contract [`DocumentState::merge_licenses`]'s doc promises.
        #[test]
        fn merge_licenses_accumulates_across_calls() {
            let mut doc = doc();
            doc.merge_licenses(HashMap::from([(
                NormalizedName::for_test("pkg-a"),
                vec!["MIT".to_string()],
            )]));
            doc.merge_licenses(HashMap::from([(
                NormalizedName::for_test("pkg-b"),
                vec!["Apache-2.0".to_string()],
            )]));

            assert_eq!(doc.signals.licenses.len(), 2);
            assert_eq!(
                doc.signals.licenses.get(&NormalizedName::for_test("pkg-a")),
                Some(&vec!["MIT".to_string()])
            );
            assert_eq!(
                doc.signals.licenses.get(&NormalizedName::for_test("pkg-b")),
                Some(&vec!["Apache-2.0".to_string()])
            );
        }
    }

    // =========================================================================
    // LoadingState tests
    // =========================================================================

    mod loading_state_tests {
        use super::*;

        #[test]
        fn test_loading_state_default() {
            let state = LoadingState::default();
            assert_eq!(state, LoadingState::Idle);
        }

        #[test]
        fn test_loading_state_transitions() {
            use std::time::Duration;

            let content = "[dependencies]\nserde = \"1.0\"".to_string();
            let mut doc = DocumentState::new_without_parse_result(EcosystemId::Cargo, content);

            assert_eq!(doc.loading_state(), LoadingState::Idle);
            assert!(doc.loading_started_at().is_none());

            doc.set_loading();
            assert_eq!(doc.loading_state(), LoadingState::Loading);
            assert!(doc.loading_started_at().is_some());

            // Sleep to ensure duration is non-zero.
            std::thread::sleep(Duration::from_millis(10));

            let duration = doc.loading_duration();
            assert!(duration.is_some());
            assert!(duration.unwrap() >= Duration::from_millis(10));

            doc.set_loaded();
            assert_eq!(doc.loading_state(), LoadingState::Loaded);
            assert!(doc.loading_started_at().is_none());
            assert!(doc.loading_duration().is_none());
        }

        #[test]
        fn test_loading_state_failed_transition() {
            let content = "[dependencies]\nserde = \"1.0\"".to_string();
            let mut doc = DocumentState::new_without_parse_result(EcosystemId::Cargo, content);

            doc.set_loading();
            assert_eq!(doc.loading_state(), LoadingState::Loading);

            doc.set_failed();
            assert_eq!(doc.loading_state(), LoadingState::Failed);
            assert!(doc.loading_started_at().is_none());
        }

        #[test]
        fn test_loading_duration_none_when_idle() {
            let content = "[dependencies]\nserde = \"1.0\"".to_string();
            let doc = DocumentState::new_without_parse_result(EcosystemId::Cargo, content);

            assert_eq!(doc.loading_state(), LoadingState::Idle);
            assert!(doc.loading_duration().is_none());
        }

        #[test]
        fn test_loading_duration_tracks_time_correctly() {
            use std::time::Duration;

            let content = "[dependencies]\nserde = \"1.0\"".to_string();
            let mut doc = DocumentState::new_without_parse_result(EcosystemId::Cargo, content);

            doc.set_loading();

            let duration1 = doc.loading_duration().unwrap();
            std::thread::sleep(Duration::from_millis(20));
            let duration2 = doc.loading_duration().unwrap();

            assert!(duration2 > duration1, "Duration should increase over time");
        }

        #[tokio::test]
        async fn test_concurrent_loading_state_mutations() {
            use std::sync::Arc;
            use tokio::sync::Barrier;

            let state = Arc::new(ServerState::new());
            let uri = crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri(
                "/concurrent-loading-test.toml",
            ));

            let doc = DocumentState::new_without_parse_result(EcosystemId::Cargo, String::new());
            state.update_document(uri.clone(), doc);

            let barrier = Arc::new(Barrier::new(10));
            let mut handles = vec![];

            for i in 0..10 {
                let state_clone = Arc::clone(&state);
                let uri_clone = uri.clone();
                let barrier_clone = Arc::clone(&barrier);

                handles.push(tokio::spawn(async move {
                    barrier_clone.wait().await;
                    if let Some(mut doc) = state_clone.documents.get_mut(&uri_clone) {
                        if i % 3 == 0 {
                            doc.set_loading();
                        } else if i % 3 == 1 {
                            doc.set_loaded();
                        } else {
                            doc.set_failed();
                        }
                    }
                }));
            }

            for handle in handles {
                handle.await.unwrap();
            }

            let doc = state.get_document(&uri).unwrap();
            assert_matches!(
                doc.loading_state(),
                LoadingState::Idle
                    | LoadingState::Loading
                    | LoadingState::Loaded
                    | LoadingState::Failed
            );
        }

        #[test]
        fn test_set_loaded_idempotent() {
            let mut doc =
                DocumentState::new_without_parse_result(EcosystemId::Cargo, String::new());

            doc.set_loading();
            doc.set_loaded();

            doc.set_loaded();

            assert_eq!(doc.loading_state(), LoadingState::Loaded);
            assert!(doc.loading_started_at().is_none());
        }

        #[test]
        fn test_set_loading_resets_timer() {
            let mut doc =
                DocumentState::new_without_parse_result(EcosystemId::Cargo, String::new());

            doc.set_loading();
            let first_start = doc.loading_started_at().unwrap();

            std::thread::sleep(std::time::Duration::from_millis(10));

            doc.set_loading();
            let second_start = doc.loading_started_at().unwrap();

            assert!(second_start > first_start, "Timer should be reset");
            assert_eq!(doc.loading_state(), LoadingState::Loading);
        }

        #[test]
        fn test_retry_after_failure() {
            let mut doc =
                DocumentState::new_without_parse_result(EcosystemId::Cargo, String::new());

            doc.set_loading();
            doc.set_failed();
            assert_eq!(doc.loading_state(), LoadingState::Failed);
            assert!(doc.loading_started_at().is_none());

            doc.set_loading();
            assert_eq!(doc.loading_state(), LoadingState::Loading);
            assert!(doc.loading_started_at().is_some());

            doc.set_loaded();
            assert_eq!(doc.loading_state(), LoadingState::Loaded);
        }

        #[test]
        fn test_refresh_after_loaded() {
            let mut doc =
                DocumentState::new_without_parse_result(EcosystemId::Cargo, String::new());

            doc.set_loading();
            doc.set_loaded();
            assert_eq!(doc.loading_state(), LoadingState::Loaded);

            doc.set_loading();
            assert_eq!(doc.loading_state(), LoadingState::Loading);
            assert!(doc.loading_started_at().is_some());

            doc.set_loaded();
            assert_eq!(doc.loading_state(), LoadingState::Loaded);
        }
    }

    // =========================================================================
    // `is_ready_for_batch_update` tests — the shared predicate `handlers::code_lens`
    // and `server::execute_update_all_outdated` both consult (M7/S1).
    // =========================================================================

    mod is_ready_for_batch_update_tests {
        use super::*;

        #[test]
        fn test_not_ready_without_a_version() {
            let mut doc =
                DocumentState::new_without_parse_result(EcosystemId::Cargo, String::new());
            doc.set_loaded();
            assert!(!doc.is_ready_for_batch_update());
        }

        #[test]
        fn test_not_ready_while_loading_even_with_a_version() {
            let mut doc =
                DocumentState::new_without_parse_result(EcosystemId::Cargo, String::new());
            doc.set_version(Some(1));
            doc.set_loading();
            assert!(!doc.is_ready_for_batch_update());
        }

        #[test]
        fn test_ready_when_loaded_with_a_version() {
            let mut doc =
                DocumentState::new_without_parse_result(EcosystemId::Cargo, String::new());
            doc.set_version(Some(1));
            doc.set_loaded();
            assert!(doc.is_ready_for_batch_update());
        }

        #[test]
        fn test_ready_when_failed_with_a_version() {
            // `Failed` is not `Loading` — a document whose registry fetch failed but
            // which still has a known LSP version is safe to batch-edit (the edit only
            // touches spans already present in `cached_versions`, which may simply be
            // sparse after a failure).
            let mut doc =
                DocumentState::new_without_parse_result(EcosystemId::Cargo, String::new());
            doc.set_version(Some(1));
            doc.set_failed();
            assert!(doc.is_ready_for_batch_update());
        }

        #[test]
        fn test_not_ready_without_version_or_loaded_state() {
            let doc = DocumentState::new_without_parse_result(EcosystemId::Cargo, String::new());
            assert!(!doc.is_ready_for_batch_update());
        }
    }

    #[test]
    fn test_server_state_creation() {
        let state = ServerState::new();
        assert_eq!(state.document_count(), 0);
        assert!(state.cache.is_empty(), "Cache should start empty");
    }

    #[test]
    fn test_server_state_default() {
        let state = ServerState::default();
        assert_eq!(state.document_count(), 0);
    }

    /// Issue #493: the fire-and-forget refresh call sites in `document::lifecycle`
    /// read these flags synchronously instead of awaiting `ClientCapabilities` — a
    /// wrong default (or a setter that doesn't round-trip) would either suppress a
    /// refresh a client wants or resurrect the original hang by letting an
    /// unsupported client's request be sent anyway.
    #[test]
    fn test_inlay_hint_refresh_supported_defaults_false_and_round_trips() {
        let state = ServerState::new();
        assert!(!state.inlay_hint_refresh_supported());

        state.set_inlay_hint_refresh_supported(true);
        assert!(state.inlay_hint_refresh_supported());

        state.set_inlay_hint_refresh_supported(false);
        assert!(!state.inlay_hint_refresh_supported());
    }

    #[test]
    fn test_code_lens_refresh_supported_defaults_false_and_round_trips() {
        let state = ServerState::new();
        assert!(!state.code_lens_refresh_supported());

        state.set_code_lens_refresh_supported(true);
        assert!(state.code_lens_refresh_supported());

        state.set_code_lens_refresh_supported(false);
        assert!(!state.code_lens_refresh_supported());
    }

    #[test]
    fn test_diagnostic_refresh_supported_defaults_false_and_round_trips() {
        let state = ServerState::new();
        assert!(!state.diagnostic_refresh_supported());

        state.set_diagnostic_refresh_supported(true);
        assert!(state.diagnostic_refresh_supported());

        state.set_diagnostic_refresh_supported(false);
        assert!(!state.diagnostic_refresh_supported());
    }

    // =========================================================================
    // Reparse coalescing tests (issue #592)
    // =========================================================================

    mod reparse_coalescing_tests {
        use super::*;
        use crate::config::ReparseScope;

        #[test]
        fn test_queue_reparse_bumps_generation() {
            let state = ServerState::new();
            assert_eq!(state.reparse_generation(), 0);

            let gen1 = state.queue_reparse(ReparseScope::Ecosystems(vec![EcosystemId::Cargo]));
            assert_eq!(gen1, 1);
            assert_eq!(state.reparse_generation(), 1);

            let gen2 = state.queue_reparse(ReparseScope::Ecosystems(vec![EcosystemId::Npm]));
            assert_eq!(gen2, 2);
        }

        #[test]
        fn test_queue_reparse_unions_pending_scope_across_calls() {
            let state = ServerState::new();
            state.queue_reparse(ReparseScope::Ecosystems(vec![EcosystemId::Cargo]));
            state.queue_reparse(ReparseScope::Ecosystems(vec![EcosystemId::Npm]));

            let scope = state
                .take_pending_reparse()
                .expect("a pending scope must exist after two queue_reparse calls");
            assert!(
                scope.matches(
                    EcosystemId::Cargo,
                    &crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri(
                        "/t/Cargo.toml"
                    ))
                ),
                "earlier change's scope must survive"
            );
            assert!(scope.matches(
                EcosystemId::Npm,
                &crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri(
                    "/t/Cargo.toml"
                ))
            ));
        }

        #[test]
        fn test_take_pending_reparse_drains_and_returns_none_on_empty() {
            let state = ServerState::new();
            assert!(state.take_pending_reparse().is_none(), "nothing queued yet");

            state.queue_reparse(ReparseScope::All);
            assert!(state.take_pending_reparse().is_some());
            assert!(
                state.take_pending_reparse().is_none(),
                "a second drain must see nothing left (M1: never unwrap this)"
            );
        }

        /// Issue #592 security M3: nothing pending must never read as overdue, regardless
        /// of `max_wait`.
        #[test]
        fn test_pending_reparse_overdue_false_when_nothing_queued() {
            let state = ServerState::new();
            assert!(!state.pending_reparse_overdue(Duration::ZERO));
        }

        /// Security M3: a freshly queued change is never immediately overdue, but becomes
        /// so once real time exceeds `max_wait` — proven with a tiny `max_wait` rather than
        /// waiting out the real multi-second constant, since the threshold is a parameter.
        #[tokio::test]
        async fn test_pending_reparse_overdue_becomes_true_after_max_wait_elapses() {
            let state = ServerState::new();
            state.queue_reparse(ReparseScope::Ecosystems(vec![EcosystemId::Cargo]));

            assert!(
                !state.pending_reparse_overdue(Duration::from_secs(10)),
                "must not be overdue against a generous max_wait"
            );

            tokio::time::sleep(Duration::from_millis(5)).await;
            assert!(
                state.pending_reparse_overdue(Duration::from_millis(1)),
                "must be overdue once real elapsed time exceeds max_wait"
            );
        }

        /// Security M3's actual safety property: a union onto an already-pending entry must
        /// NOT reset the queued-at clock to the union's own time — otherwise a burst of
        /// changes arriving faster than `max_wait` would keep pushing the deadline out
        /// forever, exactly the starvation this mechanism exists to cap.
        #[tokio::test]
        async fn test_queue_reparse_union_preserves_first_queued_at() {
            let state = ServerState::new();
            state.queue_reparse(ReparseScope::Ecosystems(vec![EcosystemId::Cargo]));

            tokio::time::sleep(Duration::from_millis(20)).await;
            // A second change arrives well after the first — if this union reset the
            // clock, `pending_reparse_overdue` below (checked against the first change's
            // age) would wrongly read `false`.
            state.queue_reparse(ReparseScope::Ecosystems(vec![EcosystemId::Npm]));

            assert!(
                state.pending_reparse_overdue(Duration::from_millis(15)),
                "overdue must be measured from the first queued change, not the latest union"
            );
        }

        #[tokio::test]
        async fn test_fetch_permits_bounds_concurrency() {
            let state = Arc::new(ServerState::new());
            assert_eq!(state.fetch_permits.available_permits(), 4);

            let permit = state.fetch_permits.acquire().await.unwrap();
            assert_eq!(state.fetch_permits.available_permits(), 3);
            drop(permit);
            assert_eq!(state.fetch_permits.available_permits(), 4);
        }

        /// Issue #592 critic S2/S3: `fetch_permits` must actually bound real concurrent
        /// contention, not just track a count in isolation. Ten tasks race for the four
        /// permits `run_document_open_background_task` and `run_document_change_task`
        /// share; the observed peak concurrency must never exceed `FETCH_PERMITS` (4),
        /// mirroring the `ConcurrencyTrackingRegistry` pattern `fetch_latest_versions_parallel`'s
        /// own tests use for the orthogonal per-document axis.
        #[tokio::test]
        async fn test_fetch_permits_bounds_real_concurrent_contention() {
            use std::sync::atomic::AtomicUsize;

            let state = Arc::new(ServerState::new());
            let current = Arc::new(AtomicUsize::new(0));
            let max_seen = Arc::new(AtomicUsize::new(0));

            let mut handles = Vec::new();
            for _ in 0..10 {
                let state = Arc::clone(&state);
                let current = Arc::clone(&current);
                let max_seen = Arc::clone(&max_seen);
                handles.push(tokio::spawn(async move {
                    let _permit = state.fetch_permits.acquire().await.unwrap();
                    let now = current.fetch_add(1, Ordering::SeqCst) + 1;
                    max_seen.fetch_max(now, Ordering::SeqCst);
                    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
                    current.fetch_sub(1, Ordering::SeqCst);
                }));
            }
            for handle in handles {
                handle.await.unwrap();
            }

            let peak = max_seen.load(Ordering::SeqCst);
            assert!(
                peak <= 4,
                "peak concurrent permit-holders ({peak}) must never exceed FETCH_PERMITS \
                 (4) — the semaphore failed to bound concurrency"
            );
            assert!(
                peak >= 2,
                "peak concurrent permit-holders ({peak}) is implausibly low for 10 tasks \
                 racing for 4 permits — this test isn't exercising real contention (a \
                 liveness check, not exact equality, since scheduler timing shouldn't pin \
                 the assertion to exactly 4)"
            );
        }
    }

    #[tokio::test]
    async fn test_server_state_background_tasks() {
        let state = Arc::new(ServerState::new());
        let uri =
            crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri("/test.toml"));

        let task = tokio::spawn(async {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        });

        state.spawn_background_task(uri.clone(), task).await;
        state.cancel_background_task(&uri).await;
    }

    #[tokio::test]
    async fn test_spawn_background_task_cancels_previous() {
        let state = Arc::new(ServerState::new());
        let uri =
            crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri("/test.toml"));

        let task1 = tokio::spawn(async {
            tokio::time::sleep(std::time::Duration::from_secs(10)).await;
        });
        state.spawn_background_task(uri.clone(), task1).await;

        let task2 = tokio::spawn(async {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        });
        state.spawn_background_task(uri.clone(), task2).await;
        state.cancel_background_task(&uri).await;
    }

    #[tokio::test]
    async fn test_cancel_background_task_nonexistent() {
        let state = Arc::new(ServerState::new());
        let uri =
            crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri("/test.toml"));
        state.cancel_background_task(&uri).await;
    }

    /// Issue #1455 batch item 1: `cancel_background_task` (the `did_close` path) must also
    /// abort a tracked typosquat pre-fetch, not just the main per-URI background task —
    /// otherwise a closed document's pre-fetch would keep running to completion for a
    /// document no longer open in the editor.
    #[tokio::test]
    async fn test_cancel_background_task_aborts_tracked_typosquat_task() {
        let state = Arc::new(ServerState::new());
        let uri =
            crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri("/test.toml"));

        let worker = tokio::spawn(async {
            tokio::time::sleep(Duration::from_secs(10)).await;
        });
        let handle = worker.abort_handle();
        let generation = state.next_typosquat_task_generation();
        state
            .track_typosquat_task(uri.clone(), generation, handle)
            .await;

        state.cancel_background_task(&uri).await;

        assert!(
            state.typosquat_task_id(&uri).await.is_none(),
            "the typosquat task entry must be removed on did_close"
        );
        assert!(
            poll_until(Duration::from_secs(1), || worker.is_finished()).await,
            "the underlying typosquat pre-fetch task must actually be aborted, not merely \
             forgotten"
        );
    }

    /// Issue #1476 finding #4 (tester-flagged coverage gap): mirrors
    /// `test_cancel_background_task_aborts_tracked_typosquat_task` for the GOSSIP registry —
    /// `did_close` must abort a tracked GOSSIP pre-fetch too, exactly like typosquat's, even
    /// though (unlike typosquat) a mere *supersession* must not (see
    /// `test_track_gossip_task_does_not_abort_superseded_predecessor` for that half).
    #[tokio::test]
    async fn test_cancel_background_task_aborts_tracked_gossip_task() {
        let state = Arc::new(ServerState::new());
        let uri =
            crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri("/test.toml"));

        let worker = tokio::spawn(async {
            tokio::time::sleep(Duration::from_secs(10)).await;
        });
        let handle = worker.abort_handle();
        let generation = state.next_gossip_task_generation();
        state
            .track_gossip_task(uri.clone(), generation, handle)
            .await;

        state.cancel_background_task(&uri).await;

        assert!(
            state.gossip_task_id(&uri).await.is_none(),
            "the GOSSIP task entry must be removed on did_close"
        );
        assert!(
            poll_until(Duration::from_secs(1), || worker.is_finished()).await,
            "the underlying GOSSIP pre-fetch task must actually be aborted on did_close, not \
             merely forgotten"
        );
    }

    /// Issue #1455 critic M2: a newer-generation task must win even if its
    /// `track_typosquat_task` call happens to acquire the write lock *before* an
    /// older-generation task's own call — mirroring `is_current_background_task`'s
    /// `tokio::task::Id`-based ordering rather than trusting call/registration order, since
    /// nothing guarantees the two calls' async scheduling matches their spawn-decision order.
    #[tokio::test]
    async fn test_track_typosquat_task_orders_by_generation_not_registration_order() {
        let state = Arc::new(ServerState::new());
        let uri =
            crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri("/test.toml"));

        // Two spawn decisions: `older` is decided first (lower generation), `newer` second
        // (higher generation) — but `newer` is *registered* first, simulating its
        // `track_typosquat_task` call winning the write-lock race despite being decided
        // later... no, despite `older` being decided first. The generation, not registration
        // order, must decide the winner.
        let older_generation = state.next_typosquat_task_generation();
        let newer_generation = state.next_typosquat_task_generation();
        assert!(newer_generation > older_generation);

        let newer_worker = tokio::spawn(async {
            tokio::time::sleep(Duration::from_secs(10)).await;
        });
        let newer_handle = newer_worker.abort_handle();
        state
            .track_typosquat_task(uri.clone(), newer_generation, newer_handle)
            .await;

        let older_worker = tokio::spawn(async {
            tokio::time::sleep(Duration::from_secs(10)).await;
        });
        let older_handle = older_worker.abort_handle();
        state
            .track_typosquat_task(uri.clone(), older_generation, older_handle)
            .await;

        assert_eq!(
            state.typosquat_task_id(&uri).await,
            Some(newer_worker.id()),
            "the newer-generation task must remain registered even though the \
             older-generation task's own track_typosquat_task call ran second"
        );
        assert!(
            poll_until(Duration::from_secs(1), || older_worker.is_finished()).await,
            "the older-generation task (a registration-order loser) must be aborted"
        );
        assert!(
            !newer_worker.is_finished(),
            "the newer-generation task (the rightful winner) must not be aborted"
        );
    }

    /// Issue #1476 critic S1 (blocking): unlike typosquat, a GOSSIP prefetch superseded by a
    /// newer one must NOT be aborted — `DepsDevClient::gossip_findings_batch`'s skip-and-defer
    /// in-flight claims have no follower takeover, so killing an in-flight batch call here can
    /// strand a superseding call's own claim check (it would see every name still claimed and
    /// return nothing) while the original call is cancelled before ever writing the memo,
    /// losing the document's GOSSIP data until an unrelated later edit. `track_gossip_task`
    /// must only ever cancel via `abort_gossip_task` (`did_close`), never via supersession.
    #[tokio::test]
    async fn test_track_gossip_task_does_not_abort_superseded_predecessor() {
        let state = Arc::new(ServerState::new());
        let uri =
            crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri("/test.toml"));

        let older_generation = state.next_gossip_task_generation();
        let newer_generation = state.next_gossip_task_generation();

        // `is_finished()` alone can't tell "ran to natural completion" apart from "was
        // aborted" (both make it true) — this flag is only ever set from *inside* the future,
        // after its `sleep` returns, so it stays `false` if the task is aborted mid-sleep.
        let older_completed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let older_completed_flag = Arc::clone(&older_completed);
        let older_worker = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            older_completed_flag.store(true, Ordering::Relaxed);
        });
        let older_handle = older_worker.abort_handle();
        state
            .track_gossip_task(uri.clone(), older_generation, older_handle)
            .await;

        let newer_worker = tokio::spawn(async {
            tokio::time::sleep(Duration::from_secs(10)).await;
        });
        let newer_handle = newer_worker.abort_handle();
        state
            .track_gossip_task(uri.clone(), newer_generation, newer_handle)
            .await;

        assert_eq!(
            state.gossip_task_id(&uri).await,
            Some(newer_worker.id()),
            "the newer-generation task becomes the tracked one for did_close purposes"
        );
        assert!(
            poll_until(Duration::from_secs(1), || older_worker.is_finished()).await,
            "the superseded task must still run to its own natural completion, not be aborted"
        );
        assert!(
            older_completed.load(Ordering::Relaxed),
            "the superseded task must have actually reached the end of its own future, proving \
             it was not aborted mid-flight"
        );
        assert!(
            !newer_worker.is_finished(),
            "the newly-tracked task must be unaffected"
        );

        state.cancel_background_task(&uri).await;
        assert!(
            poll_until(Duration::from_secs(1), || newer_worker.is_finished()).await,
            "did_close must still be able to cancel whichever task ends up tracked"
        );
    }

    /// Polls every 5ms until `condition` returns true or `timeout` elapses (issue #632
    /// critic M4): avoids racing a fixed `sleep` against the supervisor's real
    /// `JoinHandle::await`, which is slower and more variable under load than a plain
    /// timer, so a fixed-sleep assertion can flake on a busy CI runner.
    async fn poll_until(timeout: std::time::Duration, mut condition: impl FnMut() -> bool) -> bool {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            if condition() {
                return true;
            }
            if std::time::Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    }

    /// Issue #632: a background task that panics (rather than cleanly completing or
    /// being aborted) must not leave the document stuck in `LoadingState::Loading`
    /// forever — the supervisor spawned by `spawn_background_task` must force it to
    /// `Failed`.
    #[tokio::test]
    async fn test_spawn_background_task_panic_marks_document_failed() {
        let state = Arc::new(ServerState::new());
        let uri =
            crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri("/test.toml"));

        let mut doc = DocumentState::new_without_parse_result(EcosystemId::Cargo, String::new());
        doc.set_loading();
        state.update_document(uri.clone(), doc);

        let task = tokio::spawn(async {
            panic!("simulated background task panic");
        });
        state.spawn_background_task(uri.clone(), task).await;

        let reached_failed = poll_until(std::time::Duration::from_secs(1), || {
            state
                .get_document(&uri)
                .is_some_and(|d| d.loading_state() == LoadingState::Failed)
        })
        .await;
        assert!(
            reached_failed,
            "supervisor did not force loading_state to Failed within 1s"
        );
    }

    /// Issue #632 critic M3: a task that panics *before* the document ever reaches
    /// `Loading` (e.g. a panic during setup, prior to the first `set_loading` call) must
    /// not force it into `Failed` — there is no in-flight load to fail, and doing so
    /// would misrepresent an `Idle` document as a failed fetch attempt.
    #[tokio::test]
    async fn test_spawn_background_task_panic_does_not_mark_idle_document_failed() {
        let state = Arc::new(ServerState::new());
        let uri =
            crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri("/test.toml"));

        let doc = DocumentState::new_without_parse_result(EcosystemId::Cargo, String::new());
        assert_eq!(doc.loading_state(), LoadingState::Idle);
        state.update_document(uri.clone(), doc);

        let task = tokio::spawn(async {
            panic!("simulated pre-loading panic");
        });
        state.spawn_background_task(uri.clone(), task).await;

        // Give the supervisor ample time to (incorrectly, pre-fix) act.
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;

        let doc = state.get_document(&uri).unwrap();
        assert_eq!(
            doc.loading_state(),
            LoadingState::Idle,
            "a panic before the document ever reached Loading must not force it to Failed"
        );
    }

    /// Issue #632 companion: an intentionally aborted task (superseded by a newer
    /// `spawn_background_task` call) must NOT be treated as a failure — the new task
    /// owns the document state from this point on.
    #[tokio::test]
    async fn test_spawn_background_task_abort_does_not_mark_document_failed() {
        let state = Arc::new(ServerState::new());
        let uri =
            crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri("/test.toml"));

        let mut doc = DocumentState::new_without_parse_result(EcosystemId::Cargo, String::new());
        doc.set_loading();
        state.update_document(uri.clone(), doc);

        let task1 = tokio::spawn(async {
            tokio::time::sleep(std::time::Duration::from_secs(10)).await;
        });
        state.spawn_background_task(uri.clone(), task1).await;

        // Superseding the task aborts it — this must not be mistaken for a panic.
        let task2_done = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&task2_done);
        let task2 = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            flag.store(true, Ordering::SeqCst);
        });
        state.spawn_background_task(uri.clone(), task2).await;

        poll_until(std::time::Duration::from_secs(1), || {
            task2_done.load(Ordering::SeqCst)
        })
        .await;
        // Give task1's supervisor a further moment to (incorrectly, pre-fix) act on the
        // cancellation it observes.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        let doc = state.get_document(&uri).unwrap();
        assert_eq!(
            doc.loading_state(),
            LoadingState::Loading,
            "an aborted (superseded) task must not force the document to Failed"
        );
    }

    /// Issue #632 critic S3: a supervisor for a task that has already been superseded by
    /// a newer `spawn_background_task` call for the same URI must recognize it is no
    /// longer current. Tests `ServerState::is_current_background_task` directly rather
    /// than racing a real panic against a real re-registration — that race's winner
    /// depends on scheduler timing, but the identity check must be correct regardless of
    /// who wins it.
    #[tokio::test]
    async fn test_is_current_background_task_detects_supersession() {
        let state = Arc::new(ServerState::new());
        let uri =
            crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri("/test.toml"));

        let task_a = tokio::spawn(std::future::pending::<()>());
        let id_a = task_a.id();
        state.spawn_background_task(uri.clone(), task_a).await;
        assert!(
            state.is_current_background_task(&uri, id_a).await,
            "A must be current right after being registered"
        );

        let task_b = tokio::spawn(std::future::pending::<()>());
        let id_b = task_b.id();
        state.spawn_background_task(uri.clone(), task_b).await;

        assert!(
            !state.is_current_background_task(&uri, id_a).await,
            "A's id must no longer be current once B supersedes it — a belated \
             supervisor for A must not force-fail B's in-flight load"
        );
        assert!(
            state.is_current_background_task(&uri, id_b).await,
            "B must be the current task after superseding A"
        );

        state.cancel_background_task(&uri).await;
    }

    // =========================================================================
    // ColdStartLimiter tests
    // =========================================================================

    mod cold_start_limiter {
        use super::*;
        use std::time::Duration;

        #[test]
        fn concurrent_first_attempts_admit_exactly_one() {
            const CALLERS: usize = 16;
            let limiter = Arc::new(ColdStartLimiter::new(Duration::from_mins(10)));
            let uri =
                crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri("/test.toml"));
            let barrier = Arc::new(std::sync::Barrier::new(CALLERS));

            let handles: Vec<_> = (0..CALLERS)
                .map(|_| {
                    let (limiter, uri, barrier) =
                        (Arc::clone(&limiter), uri.clone(), Arc::clone(&barrier));
                    std::thread::spawn(move || {
                        barrier.wait();
                        limiter.allow_cold_start(&uri)
                    })
                })
                .collect();
            let admitted = handles
                .into_iter()
                .map(|h| h.join().expect("caller thread must not panic"))
                .filter(|allowed| *allowed)
                .count();

            assert_eq!(admitted, 1, "only one concurrent first attempt may pass");
        }

        #[tokio::test(start_paused = true)]
        async fn cleanup_worker_prunes_until_aborted() {
            let state = Arc::new(ServerState::new());
            let uri =
                crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri("/test.toml"));
            let handle =
                spawn_cold_start_cleanup_with(&state, Duration::from_secs(1), Duration::ZERO);

            assert!(state.cold_start_limiter.allow_cold_start(&uri));
            tokio::time::sleep(Duration::from_secs(2)).await;
            assert_eq!(
                state.cold_start_limiter.tracked_count(),
                0,
                "the running worker prunes aged entries"
            );

            handle.abort();
            tokio::task::yield_now().await;
            assert!(handle.is_finished(), "abort must stop the worker");
            assert!(state.cold_start_limiter.allow_cold_start(&uri));
            tokio::time::sleep(Duration::from_secs(5)).await;
            assert_eq!(
                state.cold_start_limiter.tracked_count(),
                1,
                "an aborted worker no longer prunes"
            );
        }

        #[test]
        fn test_allows_first_request() {
            let limiter = ColdStartLimiter::new(Duration::from_millis(100));
            let uri =
                crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri("/test.toml"));
            assert!(
                limiter.allow_cold_start(&uri),
                "First request should be allowed"
            );
        }

        #[test]
        fn test_blocks_rapid_requests() {
            let limiter = ColdStartLimiter::new(Duration::from_millis(100));
            let uri =
                crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri("/test.toml"));

            assert!(limiter.allow_cold_start(&uri), "First request allowed");
            assert!(
                !limiter.allow_cold_start(&uri),
                "Second immediate request should be blocked"
            );
        }

        #[tokio::test]
        async fn test_allows_after_interval() {
            let limiter = ColdStartLimiter::new(Duration::from_millis(50));
            let uri =
                crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri("/test.toml"));

            assert!(limiter.allow_cold_start(&uri), "First request allowed");
            tokio::time::sleep(Duration::from_millis(60)).await;
            assert!(
                limiter.allow_cold_start(&uri),
                "Request after interval should be allowed"
            );
        }

        /// Issue #499: `set_min_interval` must actually change rate-limiting
        /// behavior, not just be stored inertly.
        #[tokio::test]
        async fn test_set_min_interval_changes_behavior() {
            let limiter = ColdStartLimiter::new(Duration::from_millis(100));
            let uri =
                crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri("/test.toml"));

            assert!(limiter.allow_cold_start(&uri), "First request allowed");
            assert!(
                !limiter.allow_cold_start(&uri),
                "Second immediate request blocked under the original 100ms interval"
            );

            // `rate_limit_ms: 0` disables rate limiting entirely (`elapsed < ZERO` is
            // never true), so this is deterministic regardless of scheduling jitter —
            // no sleep needed, unlike a short nonzero interval would require.
            limiter.set_min_interval(Duration::ZERO);

            assert!(
                limiter.allow_cold_start(&uri),
                "Lowering the interval to 0 should allow every request immediately"
            );
            assert!(
                limiter.allow_cold_start(&uri),
                "A zero interval keeps allowing consecutive requests"
            );
        }

        #[test]
        fn test_different_uris_independent() {
            let limiter = ColdStartLimiter::new(Duration::from_millis(100));
            let uri1 = crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri(
                "/test1.toml",
            ));
            let uri2 = crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri(
                "/test2.toml",
            ));

            assert!(limiter.allow_cold_start(&uri1), "URI 1 first request");
            assert!(limiter.allow_cold_start(&uri2), "URI 2 first request");
            assert!(
                !limiter.allow_cold_start(&uri1),
                "URI 1 second request blocked"
            );
            assert!(
                !limiter.allow_cold_start(&uri2),
                "URI 2 second request blocked"
            );
        }

        #[test]
        fn test_cleanup() {
            let limiter = ColdStartLimiter::new(Duration::from_millis(100));
            let uri1 = crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri(
                "/test1.toml",
            ));
            let uri2 = crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri(
                "/test2.toml",
            ));

            limiter.allow_cold_start(&uri1);
            limiter.allow_cold_start(&uri2);
            assert_eq!(limiter.tracked_count(), 2, "Should track 2 URIs");

            limiter.cleanup_old_entries(Duration::from_millis(0));
            assert_eq!(
                limiter.tracked_count(),
                0,
                "All entries should be cleaned up"
            );
        }

        #[tokio::test]
        async fn test_concurrent_access() {
            use std::sync::Arc;

            let limiter = Arc::new(ColdStartLimiter::new(Duration::from_millis(100)));
            let uri = crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri(
                "/concurrent-test.toml",
            ));

            let mut handles = vec![];
            const CONCURRENT_TASKS: usize = 10;

            for _ in 0..CONCURRENT_TASKS {
                let limiter_clone = Arc::clone(&limiter);
                let uri_clone = uri.clone();
                let handle =
                    tokio::spawn(async move { limiter_clone.allow_cold_start(&uri_clone) });
                handles.push(handle);
            }

            let mut results = vec![];
            for handle in handles {
                results.push(handle.await.unwrap());
            }

            let allowed_count = results.iter().filter(|&&allowed| allowed).count();
            assert_eq!(allowed_count, 1, "Exactly one concurrent request allowed");

            let blocked_count = results.iter().filter(|&&allowed| !allowed).count();
            assert_eq!(
                blocked_count,
                CONCURRENT_TASKS - 1,
                "Rest should be blocked"
            );
        }
    }

    // =========================================================================
    // Issue #118 regression tests: ecosystem_id resolution
    // =========================================================================

    /// Regression test for issue #118: before the `EcosystemId` refactor, any
    /// `ecosystem_id` outside `{cargo, npm, pypi, go}` silently fell back to
    /// `Ecosystem::Cargo`. The constructors are now infallible (`DocumentState`
    /// takes `EcosystemId` directly, see the #144 follow-up), so the resolution
    /// risk now lives entirely in `str::parse::<EcosystemId>()` — exercised here
    /// for every registered ecosystem, alongside the constructor's derivation of
    /// `ecosystem_id` back from `EcosystemId::id()`.
    #[test]
    fn test_document_state_new_without_parse_result_resolves_all_ecosystems() {
        for (id, expected) in [
            ("cargo", EcosystemId::Cargo),
            ("npm", EcosystemId::Npm),
            ("pypi", EcosystemId::Pypi),
            ("go", EcosystemId::Go),
            ("bundler", EcosystemId::Bundler),
            ("dart", EcosystemId::Dart),
            ("maven", EcosystemId::Maven),
            ("composer", EcosystemId::Composer),
            ("gradle", EcosystemId::Gradle),
            ("swift", EcosystemId::Swift),
            ("nuget", EcosystemId::NuGet),
            ("deno", EcosystemId::Deno),
            ("github-actions", EcosystemId::GithubActions),
        ] {
            let parsed: EcosystemId = id
                .parse()
                .unwrap_or_else(|_| panic!("ecosystem_id {id:?} failed to parse"));
            assert_eq!(parsed, expected, "ecosystem_id {id:?} misresolved");

            let doc = DocumentState::new_without_parse_result(expected, String::new());
            assert_eq!(doc.ecosystem, expected);
        }
    }

    /// Same regression as above, but through `new_from_parse_result` with a real
    /// `ParseResult` for one of the previously-misclassified ecosystems (maven).
    /// Parses `"maven"` explicitly first, mirroring the string-based lookup
    /// `ServerState::ecosystem_registry` performs before `Ecosystem::ecosystem_id`
    /// resolves the typed identity in production.
    #[cfg(feature = "maven")]
    #[test]
    fn test_document_state_new_from_parse_result_maven_not_misclassified_as_cargo() {
        let state = ServerState::new();
        let uri = deps_core::test_util::test_uri("/test/pom.xml");
        let ecosystem = state
            .ecosystem_registry
            .get(deps_core::EcosystemId::Maven)
            .unwrap();
        let content = r"<project>
  <dependencies>
    <dependency>
      <groupId>org.apache.commons</groupId>
      <artifactId>commons-lang3</artifactId>
      <version>3.12.0</version>
    </dependency>
  </dependencies>
</project>
"
        .to_string();

        let parse_result = tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(Arc::clone(&ecosystem).parse_manifest(&content, &uri))
            .unwrap();

        let ecosystem_id: EcosystemId = "maven"
            .parse()
            .expect("maven must resolve to an EcosystemId");
        let doc_state = DocumentState::new_from_parse_result(ecosystem_id, content, parse_result);

        assert_eq!(doc_state.ecosystem, EcosystemId::Maven);
    }

    // =========================================================================
    // Cargo ecosystem tests
    // =========================================================================

    #[cfg(feature = "cargo")]
    mod cargo_tests {
        use super::*;
        use deps_core::PackageVersions;

        #[test]
        fn test_document_state_creation() {
            let state =
                DocumentState::new_without_parse_result(EcosystemId::Cargo, "test content".into());

            assert_eq!(state.ecosystem, EcosystemId::Cargo);
            assert_eq!(state.content, "test content");
            assert!(state.signals.cached_versions.is_empty());
        }

        #[test]
        fn test_server_state_document_operations() {
            let state = ServerState::new();
            let uri =
                crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri("/test.toml"));
            let doc_state =
                DocumentState::new_without_parse_result(EcosystemId::Cargo, "test".into());

            state.update_document(uri.clone(), doc_state);
            assert_eq!(state.document_count(), 1);

            let retrieved = state.get_document(&uri);
            assert!(retrieved.is_some());
            assert_eq!(retrieved.unwrap().content, "test");

            let removed = state.remove_document(&uri);
            assert!(removed.is_some());
            assert_eq!(state.document_count(), 0);
        }

        #[test]
        fn test_document_state_new_from_parse_result() {
            let state = ServerState::new();
            let uri = deps_core::test_util::test_uri("/test/Cargo.toml");
            let ecosystem = state
                .ecosystem_registry
                .get(deps_core::EcosystemId::Cargo)
                .unwrap();
            let content = "[dependencies]\nserde = \"1.0\"\n".to_string();

            let parse_result = tokio::runtime::Runtime::new()
                .unwrap()
                .block_on(Arc::clone(&ecosystem).parse_manifest(&content, &uri))
                .unwrap();

            let doc_state = DocumentState::new_from_parse_result(
                EcosystemId::Cargo,
                content.clone(),
                parse_result,
            );

            assert_eq!(doc_state.ecosystem, EcosystemId::Cargo);
            assert_eq!(doc_state.content, content);
            assert!(doc_state.parse_result().is_some());
        }

        #[test]
        fn test_document_state_new_without_parse_result() {
            let content = "[dependencies]\nserde = \"1.0\"\n".to_string();
            let doc_state = DocumentState::new_without_parse_result(EcosystemId::Cargo, content);

            assert_eq!(doc_state.ecosystem, EcosystemId::Cargo);
            assert!(doc_state.parse_result().is_none());
        }

        #[test]
        fn test_document_state_update_resolved_versions() {
            let mut state =
                DocumentState::new_without_parse_result(EcosystemId::Cargo, "test".into());

            let mut resolved = HashMap::new();
            resolved.insert(NormalizedName::for_test("serde"), "1.0.195".into());

            let generation = ServerState::new().next_resolved_versions_generation();
            state.update_resolved_versions(resolved, HashMap::new(), generation);
            assert_eq!(state.signals.resolved_versions.len(), 1);
            assert_eq!(
                state
                    .signals
                    .resolved_versions
                    .get(&NormalizedName::for_test("serde")),
                Some(&"1.0.195".into())
            );
        }

        #[test]
        fn test_document_state_update_cached_versions() {
            let mut state =
                DocumentState::new_without_parse_result(EcosystemId::Cargo, "test".into());

            let mut cached = HashMap::new();
            cached.insert(
                NormalizedName::for_test("serde"),
                PackageVersions::latest_only("1.0.210"),
            );

            state.update_cached_versions(cached);
            assert_eq!(state.signals.cached_versions.len(), 1);
        }

        #[test]
        fn test_document_state_parse_result_accessor() {
            let state = DocumentState::new_without_parse_result(EcosystemId::Cargo, "test".into());
            assert!(state.parse_result().is_none());
        }

        /// `parse_result` is stored as `Arc<dyn ParseResult>` (#319), so — unlike the
        /// old `Box`-backed field, which `Clone` had to silently drop — a clone now
        /// carries a cheap `Arc` clone of the *same* parse result rather than losing it.
        #[test]
        fn test_document_state_clone_preserves_parse_result() {
            let uri = deps_core::test_util::test_uri("/test/Cargo.toml");
            let ecosystem = ServerState::new()
                .ecosystem_registry
                .get(deps_core::EcosystemId::Cargo)
                .unwrap();
            let content = "[dependencies]\nserde = \"1.0\"\n".to_string();
            let parse_result = tokio::runtime::Runtime::new()
                .unwrap()
                .block_on(Arc::clone(&ecosystem).parse_manifest(&content, &uri))
                .unwrap();

            let state =
                DocumentState::new_from_parse_result(EcosystemId::Cargo, content, parse_result);
            let cloned = state.clone();

            assert!(
                cloned.manifest_arc().is_some(),
                "clone must still carry the parse result"
            );
            assert!(std::sync::Arc::ptr_eq(
                &state.manifest_arc().unwrap(),
                &cloned.manifest_arc().unwrap()
            ));
        }

        #[test]
        fn test_document_state_debug() {
            let state = DocumentState::new_without_parse_result(EcosystemId::Cargo, "test".into());
            let debug_str = format!("{state:?}");
            assert!(debug_str.contains("DocumentState"));
        }
    }

    // =========================================================================
    // npm ecosystem tests
    // =========================================================================

    #[cfg(feature = "npm")]
    mod npm_tests {
        use super::*;

        #[test]
        fn test_document_state_new_without_parse_result() {
            let content = r#"{"dependencies": {"express": "^4.18.0"}}"#.to_string();
            let doc_state = DocumentState::new_without_parse_result(EcosystemId::Npm, content);

            assert_eq!(doc_state.ecosystem, EcosystemId::Npm);
            assert!(doc_state.parse_result().is_none());
        }
    }

    // =========================================================================
    // Deno ecosystem tests
    // =========================================================================

    #[cfg(feature = "deno")]
    mod deno_tests {
        use super::*;

        #[test]
        fn test_document_state_new_without_parse_result() {
            let content = r#"{"imports": {"@std/fs": "jsr:@std/fs@^1.0"}}"#.to_string();
            let doc_state = DocumentState::new_without_parse_result(EcosystemId::Deno, content);

            assert_eq!(doc_state.ecosystem, EcosystemId::Deno);
            assert!(doc_state.parse_result().is_none());
        }
    }

    // =========================================================================
    // PyPI ecosystem tests
    // =========================================================================

    #[cfg(feature = "pypi")]
    mod pypi_tests {
        use super::*;

        #[test]
        fn test_document_state_new_without_parse_result() {
            let content = "[project]\ndependencies = [\"requests>=2.0.0\"]\n".to_string();
            let doc_state = DocumentState::new_without_parse_result(EcosystemId::Pypi, content);

            assert_eq!(doc_state.ecosystem, EcosystemId::Pypi);
            assert!(doc_state.parse_result().is_none());
        }
    }

    // =========================================================================
    // Go ecosystem tests
    // =========================================================================

    #[cfg(feature = "go")]
    mod go_tests {
        use super::*;

        #[test]
        fn test_document_state_new_without_parse_result() {
            let content =
                "module example.com/myapp\n\ngo 1.21\n\nrequire github.com/gin-gonic/gin v1.9.1\n"
                    .to_string();
            let doc_state = DocumentState::new_without_parse_result(EcosystemId::Go, content);

            assert_eq!(doc_state.ecosystem, EcosystemId::Go);
            assert!(doc_state.parse_result().is_none());
        }

        #[test]
        fn test_document_state_new_from_parse_result() {
            let state = ServerState::new();
            let uri = deps_core::test_util::test_uri("/test/go.mod");
            let ecosystem = state
                .ecosystem_registry
                .get(deps_core::EcosystemId::Go)
                .unwrap();
            let content =
                "module example.com/myapp\n\ngo 1.21\n\nrequire github.com/gin-gonic/gin v1.9.1\n"
                    .to_string();

            let parse_result = tokio::runtime::Runtime::new()
                .unwrap()
                .block_on(Arc::clone(&ecosystem).parse_manifest(&content, &uri))
                .unwrap();

            let doc_state = DocumentState::new_from_parse_result(
                EcosystemId::Go,
                content.clone(),
                parse_result,
            );

            assert_eq!(doc_state.ecosystem, EcosystemId::Go);
            assert!(doc_state.parse_result().is_some());
        }
    }

    mod revision_currency {
        use super::*;

        const WAIT: Duration = Duration::from_millis(200);

        fn state_at_version(version: Option<i32>) -> (ServerState, Uri) {
            let state = ServerState::new();
            let uri = crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri(
                "/test/Cargo.toml",
            ));
            let mut doc =
                DocumentState::new_without_parse_result(EcosystemId::Cargo, String::new());
            doc.set_version(version);
            state.update_document(uri.clone(), doc);
            (state, uri)
        }

        fn revision(state: &ServerState, uri: &Uri) -> DocumentRevision {
            state
                .with_document(uri, DocumentState::revision)
                .expect("document is tracked")
        }

        fn commit_version(state: &ServerState, uri: &Uri, version: i32) {
            state
                .documents
                .get_mut(uri)
                .expect("document is tracked")
                .set_version(Some(version));
        }

        /// #2229: without a client version, a committed change moves the document to a
        /// versioned one under the same open epoch.
        #[test]
        fn versionless_revision_is_superseded_by_a_commit_or_close() {
            let (state, uri) = state_at_version(None);
            let captured = revision(&state, &uri);
            assert!(state.is_revision_current(&uri, captured));

            commit_version(&state, &uri, 2);
            assert!(!state.is_revision_current(&uri, captured));

            state.remove_document(&uri);
            assert!(!state.is_revision_current(&uri, captured));
        }

        #[test]
        fn revision_is_superseded_by_a_received_version_or_a_reopen() {
            let (state, uri) = state_at_version(Some(1));
            let captured = revision(&state, &uri);

            state.record_received_version(&uri, ReceivedVersion::new(1));
            assert!(state.is_revision_current(&uri, captured));
            state.record_received_version(&uri, ReceivedVersion::new(2));
            assert!(!state.is_revision_current(&uri, captured));

            state.forget_received_version(&uri);
            let mut reopened =
                DocumentState::new_without_parse_result(EcosystemId::Cargo, String::new());
            reopened.set_version(Some(1));
            state.update_document(uri.clone(), reopened);
            assert!(!state.is_revision_current(&uri, captured));
        }

        /// #2235: a plan from an earlier open is refused although the new open restarted at the
        /// same version number.
        #[test]
        fn plan_from_an_earlier_open_is_refused_after_a_reopen_at_the_same_version() {
            let (state, uri) = state_at_version(Some(1));
            let planned = revision(&state, &uri).planned().expect("versioned");
            assert!(state.is_plan_current(&uri, planned));

            state.remove_document(&uri);
            state.forget_received_version(&uri);
            let mut reopened =
                DocumentState::new_without_parse_result(EcosystemId::Cargo, String::new());
            reopened.set_version(Some(1));
            state.update_document(uri.clone(), reopened);

            assert!(!state.is_plan_current(&uri, planned));
            let fresh = revision(&state, &uri).planned().expect("versioned");
            assert!(state.is_plan_current(&uri, fresh));
        }

        #[test]
        fn versionless_revision_has_no_plan_basis() {
            let (state, uri) = state_at_version(None);
            assert!(revision(&state, &uri).planned().is_none());
        }

        /// #2239: a disk-loaded document is not current while a `didOpen` version is recorded
        /// and not yet committed; a snapshot of the committed open is.
        #[test]
        fn versionless_revision_is_superseded_by_a_received_version() {
            let (state, uri) = state_at_version(None);
            let captured = revision(&state, &uri);
            assert!(state.is_revision_current(&uri, captured));

            state.record_received_version(&uri, ReceivedVersion::new(1));
            assert!(!state.is_revision_current(&uri, captured));

            let mut opened =
                DocumentState::new_without_parse_result(EcosystemId::Cargo, String::new());
            opened.set_version(Some(1));
            state.update_document(uri.clone(), opened);
            let committed = revision(&state, &uri);
            assert!(state.is_revision_current(&uri, committed));
            assert!(!state.is_revision_current(&uri, captured));
        }

        #[tokio::test(start_paused = true)]
        async fn a_current_document_settles_without_waiting() {
            let (state, uri) = state_at_version(Some(1));
            let started = tokio::time::Instant::now();

            let outcome = state.settle_pending_change(&uri, WAIT).await;

            assert_eq!(outcome, PendingChange::Settled);
            assert_eq!(started.elapsed(), Duration::ZERO);
        }

        #[tokio::test(start_paused = true)]
        async fn a_change_that_never_commits_times_out() {
            let (state, uri) = state_at_version(Some(1));
            let _in_flight = state.begin_received_change(&uri, ReceivedVersion::new(2));
            let started = tokio::time::Instant::now();

            let outcome = state.settle_pending_change(&uri, WAIT).await;

            assert_eq!(outcome, PendingChange::TimedOut);
            assert!(started.elapsed() >= WAIT);
        }

        /// #2281: a recorded version with no open or change in flight can never settle.
        #[tokio::test(start_paused = true)]
        async fn a_dropped_change_times_out_without_waiting() {
            let (state, uri) = state_at_version(None);
            drop(state.begin_received_change(&uri, ReceivedVersion::new(1)));
            let started = tokio::time::Instant::now();

            let outcome = state.settle_pending_change(&uri, WAIT).await;

            assert_eq!(outcome, PendingChange::TimedOut);
            assert_eq!(started.elapsed(), Duration::ZERO);
        }

        #[tokio::test(start_paused = true)]
        async fn a_change_dropped_during_the_wait_ends_it() {
            let (state, uri) = state_at_version(Some(1));
            let in_flight = state.begin_received_change(&uri, ReceivedVersion::new(2));
            let started = tokio::time::Instant::now();

            let (outcome, ()) = tokio::join!(state.settle_pending_change(&uri, WAIT), async {
                tokio::time::sleep(Duration::from_millis(50)).await;
                drop(in_flight);
            });

            assert_eq!(outcome, PendingChange::TimedOut);
            assert!(started.elapsed() < WAIT);
        }

        /// A change that commits and then releases its guard between two polls settles; the exact
        /// interleaving inside one poll cannot be forced from a test, so the re-check in
        /// `settle_pending_change` is not pinned by it.
        #[tokio::test(start_paused = true)]
        async fn a_change_committed_then_released_between_polls_settles() {
            let (state, uri) = state_at_version(Some(1));
            let in_flight = state.begin_received_change(&uri, ReceivedVersion::new(2));

            let (outcome, ()) = tokio::join!(state.settle_pending_change(&uri, WAIT), async {
                tokio::time::sleep(Duration::from_millis(50)).await;
                commit_version(&state, &uri, 2);
                drop(in_flight);
            });

            assert_eq!(outcome, PendingChange::Settled);
        }

        #[test]
        fn overlapping_changes_stay_in_flight_until_the_last_finishes() {
            let (state, uri) = state_at_version(Some(1));
            let first = state.begin_received_change(&uri, ReceivedVersion::new(2));
            let second = state.begin_received_change(&uri, ReceivedVersion::new(3));

            drop(first);
            assert!(state.tables.in_flight_changes.contains_key(&uri));
            drop(second);
            assert!(!state.tables.in_flight_changes.contains_key(&uri));
        }

        #[cfg(feature = "gradle")]
        #[tokio::test]
        async fn dynamic_watch_matching_routes_exact_files_and_filters_subtrees() {
            let dir = tempfile::tempdir().expect("tempdir");
            // `Url::from_file_path` strips Windows verbatim `\\?\`, matching `uri.to_file_path()`.
            let root = url::Url::from_file_path(dir.path().canonicalize().expect("canonical"))
                .expect("root url")
                .to_file_path()
                .expect("root path");
            std::fs::write(
                root.join("settings.gradle.kts"),
                "dependencyResolutionManagement {\n    versionCatalogs {\n        create(\"libs\") {\n            from(files(\"deps/custom.toml\"))\n        }\n    }\n}\n",
            )
            .expect("settings");
            let build = root.join("build.gradle.kts");
            let content = "dependencies {\n    implementation(libs.foo)\n}\n";
            std::fs::write(&build, content).expect("build");

            let state = ServerState::new();
            let eco = state
                .ecosystem_registry
                .get(EcosystemId::Gradle)
                .expect("gradle ecosystem");
            let domain_url = url::Url::from_file_path(&build).expect("url");
            let uri = crate::lsp_types_interop::to_lsp_uri(&domain_url);
            let parsed = eco
                .parse_manifest(content, &domain_url)
                .await
                .expect("parse");
            state.update_document(
                uri,
                DocumentState::new_from_parse_result(
                    EcosystemId::Gradle,
                    content.to_string(),
                    parsed,
                ),
            );

            let plan = state.collect_dynamic_watch_plan();
            assert!(
                plan.watches()
                    .iter()
                    .any(|w| w.path == root.join("deps/custom.toml"))
            );
            assert_eq!(
                state.match_dynamic_watches(&root.join("deps/custom.toml")),
                Some((
                    vec![EcosystemId::Gradle],
                    deps_core::WatchedConfigEffect::ChangesRouting
                ))
            );
            assert_eq!(
                state.match_dynamic_watches(&root.join("buildSrc/README.md")),
                None,
                "non-source file in subtree must be filtered by watched_config_changed"
            );

            let build_src_repos = root.join("buildSrc/src/main/kotlin/Repos.kt");
            std::fs::create_dir_all(build_src_repos.parent().expect("parent")).expect("mkdir");
            std::fs::write(
                &build_src_repos,
                "repositories {\n    maven {\n        url = \"https://p.example.invalid/m2\"\n        content { includeGroup(\"com.acme\") }\n    }\n}\n",
            )
            .expect("write Repos.kt");
            assert_eq!(
                state.match_dynamic_watches(&build_src_repos),
                Some((
                    vec![EcosystemId::Gradle],
                    deps_core::WatchedConfigEffect::ChangesRouting
                )),
                "newly created source in initially absent buildSrc must match Subtree watch"
            );
        }

        #[tokio::test(start_paused = true)]
        async fn a_document_closed_during_the_wait_times_out() {
            let (state, uri) = state_at_version(Some(1));
            let _in_flight = state.begin_received_change(&uri, ReceivedVersion::new(2));
            let started = tokio::time::Instant::now();

            let (outcome, ()) = tokio::join!(state.settle_pending_change(&uri, WAIT), async {
                tokio::time::sleep(Duration::from_millis(50)).await;
                state.remove_document(&uri);
                state.forget_received_version(&uri);
            });

            assert_eq!(outcome, PendingChange::TimedOut);
            assert!(started.elapsed() >= WAIT);
        }

        #[tokio::test(start_paused = true)]
        async fn a_change_committed_during_the_wait_settles() {
            let (state, uri) = state_at_version(Some(1));
            let _in_flight = state.begin_received_change(&uri, ReceivedVersion::new(2));

            let (outcome, ()) = tokio::join!(state.settle_pending_change(&uri, WAIT), async {
                tokio::time::sleep(Duration::from_millis(50)).await;
                commit_version(&state, &uri, 2);
            });

            assert_eq!(outcome, PendingChange::Settled);
        }
    }
}
