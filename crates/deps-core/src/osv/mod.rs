//! OSV.dev vulnerability scanning.
//!
//! [`OsvClient`] batches dependency versions against the [OSV.dev](https://osv.dev)
//! API (`POST /v1/querybatch`) and resolves matching advisories
//! (`GET /v1/vulns/{id}`), with a semantic cache of its own — not
//! [`crate::cache::HttpCache`]'s entry map, since OSV sends no ETag/Last-Modified
//! validators and the batch endpoint is a POST with a request-body-dependent
//! response. See `architecture.md` §5 for why this is a deliberate deviation
//! from reusing `HttpCache` wholesale, and §8 for the four correctness
//! invariants this module exists to uphold (positional batch results,
//! pagination truncation, scan observability, and bounded record fan-out).
//!
//! [`OsvClient::scan`] never fails: every dependency passed in gets exactly
//! one [`ScanOutcome`] back, so an OSV outage degrades to an empty-ish map
//! rather than propagating an error into the LSP response (FR-007).

mod advisory;
mod endpoint;
mod go_module_index;
mod go_unindexed_spellings;
mod local_match;
mod lock_fan_out;
mod severity;
mod types;

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use dashmap::DashMap;

pub use advisory::{AdvisoryLookup, AdvisoryRecord, AffectedPackage};
pub use endpoint::{OSV_BASE_URL_ENV, OperatorOrigin, OsvEndpoint, OsvEndpointError};
pub use go_module_index::{GoIndexNotice, observe_go_index_gap};
use go_module_index::{GoModuleIndexCache, NameCasing, PendingNotice};
use local_match::{LocalVersion, Verdict, match_affected};
pub use severity::to_diagnostic_severity as diagnostic_severity_for;
use types::worst_severity;
pub use types::{
    Advisory, AdvisoryCount, AffectedRanges, AffectsVersion, AlternativeCoverage,
    CandidateStatusMap, CandidateStatuses, Capped, CoverageGap, DependencyVulnerabilities,
    EmptyOsvPackageName, FixRecommendation, InvalidOsvId, LatestStatusMap, LockPresence,
    LockResolution, MatchOrigin, MatchedTags, NonPublicRoute, OsvEcosystem, OsvId, OsvPackageName,
    OsvQueryName, OsvVersion, PrimaryRole, ScanOutcome, ScanTarget, ScanVersion, SiblingCoverage,
    SiblingMatches, SkipReason, StructuralSkipReason, UnscannedClass, UpgradeStatus,
    VersionMatching, VulnKey, VulnKeys, VulnSeverity, VulnerabilityMap, vuln_key_for,
    vulnerability_keys,
};
use types::{
    BatchStubs, OsvBatchRequest, OsvBatchResponse, OsvQuery, OsvSingleQueryResponse, OsvVulnRecord,
    VulnStub,
};

use crate::ConcreteVersion;
use crate::cache::HttpCache;

/// Classifies why `dep`, whose source is not public registry content, produced no OSV query.
///
/// Returns [`StructuralSkipReason::UnverifiedRegistrySource`] only when the ecosystem marks the
/// route a [`NonPublicRoute::UnverifiedMirror`] *and* the package name maps to an OSV name, i.e.
/// a scan would have been possible on a public registry. A [`NonPublicRoute::Private`] route to
/// a custom or non-mirroring alternate registry is
/// [`StructuralSkipReason::PrivateRegistrySource`], unless `ecosystem` has no OSV ecosystem
/// (no registry would be scanned, private or not; #2423), which makes it
/// [`StructuralSkipReason::NonRegistrySource`]; every other case is the silent
/// [`StructuralSkipReason::NonRegistrySource`] (VCS and path forks, unmappable mirrors).
///
/// # Examples
///
/// ```
/// use deps_core::{EcosystemId, TypedParseResult};
/// use deps_core::osv::{StructuralSkipReason, non_public_skip_reason};
/// use deps_core::test_util::{StubFormatter, stub_parse_result};
///
/// let parse_result = stub_parse_result(1);
/// let dep = &parse_result.own_dependencies()[0];
/// // A formatter that does not opt in keeps the skip silent.
/// assert_eq!(
///     non_public_skip_reason(dep, &StubFormatter::DEFAULT, EcosystemId::Cargo),
///     StructuralSkipReason::NonRegistrySource
/// );
/// ```
#[must_use]
pub fn non_public_skip_reason<F: crate::lsp_helpers::DependencyFormatter>(
    dep: &F::Dep,
    formatter: &F,
    ecosystem: crate::EcosystemId,
) -> StructuralSkipReason {
    use crate::parser::DependencySource;

    let source = crate::Dependency::source(dep);
    if source == DependencySource::UnresolvedRepository {
        return StructuralSkipReason::UnresolvedRepositorySource;
    }
    match formatter.non_public_route(dep) {
        NonPublicRoute::UnverifiedMirror if formatter.osv_package_name(dep).is_some() => {
            StructuralSkipReason::UnverifiedRegistrySource
        }
        NonPublicRoute::UnverifiedMirror => StructuralSkipReason::NonRegistrySource,
        NonPublicRoute::Private => match source {
            DependencySource::CustomRegistry { .. }
            | DependencySource::AlternateRegistry {
                mirrors_public_registry: false,
                ..
            } if ecosystem.osv_ecosystem().is_some() => StructuralSkipReason::PrivateRegistrySource,
            DependencySource::CustomRegistry { .. }
            | DependencySource::AlternateRegistry {
                mirrors_public_registry: false,
                ..
            } => StructuralSkipReason::NonRegistrySource,
            DependencySource::AlternateRegistry {
                mirrors_public_registry: true,
                ..
            }
            | DependencySource::Registry
            | DependencySource::Git { .. }
            | DependencySource::Path { .. }
            | DependencySource::Url { .. }
            | DependencySource::Sdk { .. }
            | DependencySource::Workspace
            | DependencySource::UnresolvedRepository => StructuralSkipReason::NonRegistrySource,
        },
    }
}

/// Advisories rendered (§7) per dependency in hover/diagnostics/`deps-cli` output.
///
/// Paired with a trailing "+N more advisories" entry when [`Capped::total`] exceeds this.
/// Deliberately smaller than [`MAX_ADVISORY_RECORDS`] (#1422): the *fetch* bound and the
/// *render* bound used to be the same constant, which silently capped
/// [`DependencyVulnerabilities::recommended_fix`]'s input to whatever fit in the hover panel —
/// see [`DependencyVulnerabilities::advisories_for_display`] for the render-time truncation
/// this cap now governs on its own.
pub const ADVISORY_DISPLAY_CAP: usize = 5;

/// Bound on full advisory records fetched (invariant 3) per dependency.
///
/// The input budget for [`DependencyVulnerabilities::recommended_fix`]/`fix_target_is_verified`,
/// independent of [`ADVISORY_DISPLAY_CAP`] (#1422). Larger than the display cap because a
/// dependency's highest `fixed` version is not guaranteed to appear among the first
/// [`ADVISORY_DISPLAY_CAP`] advisories OSV returns — a fix recommendation computed from only
/// those would claim to resolve everything while leaving a later-indexed advisory's
/// vulnerability open. Still a cap, not "fetch everything": a dependency with more than this
/// many advisories is the accepted, documented under-report case
/// ([`DependencyVulnerabilities::recommended_fix`]'s "Limitations" section), traded off against
/// bounding this client's per-scan fan-out cost. Confirmed malware (`MAL-`) is ranked ahead of
/// the cap.
pub const MAX_ADVISORY_RECORDS: usize = 50;

/// Bound on lock-file alternatives scanned per dependency occurrence (#1981).
///
/// Each alternative is an extra OSV query. More satisfying lock entries than this is vanishingly
/// rare; beyond the cap the entries nearest the primary version are scanned and a clean answer
/// degrades to
/// [`SkipReason::LockAlternativesUnchecked`] rather than being reported as authoritative.
pub const MAX_LOCK_ALTERNATIVES: usize = 16;

/// Query cache TTL (approved Q6).
const QUERY_CACHE_TTL: Duration = Duration::from_hours(6);

/// `/v1/querybatch` chunk size (FR-009).
const BATCH_CHUNK_SIZE: usize = 1000;

/// Bound on individually-requeried truncated entries per [`OsvClient::scan`]/
/// [`OsvClient::check_candidates`] call (§8 invariant 2).
const MAX_TRUNCATED_REQUERY_BUDGET: usize = 20;

/// Bounded concurrency for the `/v1/vulns/{id}` and `/v1/query` (truncation recovery) fan-out
/// (§8 invariant 3), mirroring the registry fetch fan-out's `buffer_unordered` usage.
///
/// Enforced by [`OsvClient::record_fetch_semaphore`], shared across every call on the client —
/// not by `buffer_unordered` alone, which only bounds concurrency *within* a single call. Issue
/// #1535: `deps-lsp`'s round-based candidate check fires up to `MAX_CANDIDATE_CHECK_VERSIONS`
/// concurrent [`OsvClient::check_candidates`] calls, each of which used to get its own fresh
/// `buffer_unordered(RECORD_FETCH_CONCURRENCY)` window — multiplying the real fan-out to OSV.dev
/// well past this constant's intended bound.
const RECORD_FETCH_CONCURRENCY: usize = 10;

/// Entry-count bound shared by `query_cache`, `record_cache` and `raw_record_cache`.
const MAX_CACHE_ENTRIES: usize = 10_000;

const OSV_API_BASE: &str = "https://api.osv.dev";

/// Compares two version-like strings by their leading numeric-and-dot release prefix (the
/// longest leading run of `[0-9.]` after stripping a single leading `v`/`V` tag-prefix marker,
/// trailing dot trimmed — `"2.0.0-rc.1"` and `"2.2.0.dev0"` both yield the release prefix
/// `"2.0.0"`/`"2.2.0"`, and `"v1.20.3"` yields `"1.20.3"`), preferring a bare release over any
/// string carrying a non-numeric suffix past that prefix once the two release prefixes tie — a
/// pre-release marker in every scheme this workspace scans (SemVer's `-rc.1`, PEP 440's
/// `rc1`/`.dev0`, Go's pseudo-version `-0.20210101000000-abcdef123456`, Maven's `-SNAPSHOT`) —
/// then falling back to a lexicographic compare of any remaining tie.
///
/// Used only to order [`Advisory::fixed_versions`] ascending and to pick
/// [`DependencyVulnerabilities::recommended_fix`]'s target across advisories — not a general
/// semver/PEP 440/Maven comparator, and deliberately **not** applied to `GIT`-range `fixed`
/// events (40-hex commit SHAs), which [`OsvVulnRecord::into_advisory`] excludes from
/// `fixed_versions` entirely before this ever runs (issue #1482) — this comparator has no
/// meaningful way to rank a SHA against a real version, and a caller with an ecosystem-native
/// parser at hand (`semver`, `pep440_rs`, ...) should prefer that over this heuristic when one
/// is available.
///
/// The plain-release tie-break is a deliberate, documented over-simplification for a suffix
/// this comparator cannot classify further: it also ranks a *post*-release (PEP 440's
/// `1.0.0.post1`, Maven's `1.2.3-1` build number) below its own base release, which is
/// backwards for those two schemes specifically — a real regression only if an OSV record's
/// `fixed_versions` for one advisory ever mixes a bare release with that same release's
/// post-release/build-number spelling, which is rarer than the pre-release case this fixes
/// (PyPI/OSV normalize most post-releases to the `.postN` form regardless, and no live-verified
/// OSV record in this project's test fixtures has hit it).
pub(crate) fn compare_version_strings(a: &str, b: &str) -> std::cmp::Ordering {
    /// The longest leading run of `[0-9.]` in `s`, trailing dot trimmed — the "release" part of
    /// a version string, stopping before any pre-release/build/metadata suffix regardless of
    /// whether that suffix starts with a dot (`.dev0`), a hyphen (`-rc.1`), or no separator at
    /// all (`rc0`). Callers must strip a leading `v`/`V` tag-prefix marker before calling this —
    /// see [`compare_version_strings`]'s own `normalize_tag` call — otherwise the marker itself
    /// is the first non-digit-non-dot character and the whole release prefix collapses to
    /// empty.
    fn release_prefix(s: &str) -> &str {
        let end = s
            .char_indices()
            .find(|(_, c)| !(c.is_ascii_digit() || *c == '.'))
            .map_or(s.len(), |(i, _)| i);
        // `end` always lands on a char boundary (`char_indices` guarantees it), but
        // `clippy::string_slice` can't prove that statically — `get` sidesteps the lint
        // without changing behavior, since the slice can never actually fail.
        s.get(..end).unwrap_or(s).trim_end_matches('.')
    }

    fn segments(s: &str) -> Vec<u64> {
        release_prefix(s)
            .split('.')
            .map(|part| part.parse().unwrap_or(0))
            .collect()
    }

    /// Whether `s` is entirely its own release prefix (no pre-release/build/metadata suffix).
    fn is_plain_release(s: &str) -> bool {
        release_prefix(s).len() == s.len()
    }

    // Code-review regression (#1482): a leading `v`/`V` tag-prefix marker (a git release tag an
    // OSV record can echo verbatim) is itself the first non-digit-non-dot character, so without
    // stripping it first `release_prefix` collapsed to empty for both operands — "v1.20.3" and
    // "v1.3.10" then tied on `segments`/`is_plain_release` and fell all the way to the
    // lexicographic fallback, which compares character-by-character and ranks "v1.20.3" *below*
    // "v1.3.10" (wrong: 20 > 3). `normalize_tag` is the same single-`v`/`V`-prefix strip
    // [`crate::lsp_helpers::OsvNaming::osv_version`]/`osv_version_to_native` already apply to
    // this exact class of value, so the rest of the release-prefix logic runs on real numeric
    // content instead of stopping at the marker.
    let a = crate::github::normalize_tag(a);
    let b = crate::github::normalize_tag(b);

    let (sa, sb) = (segments(a), segments(b));
    sa.cmp(&sb)
        .then_with(|| is_plain_release(a).cmp(&is_plain_release(b)))
        .then_with(|| a.cmp(b))
}

/// Key of [`OsvClient::query_cache`]: only [`VersionMatching::ServerSide`] queries carry a
/// version, so an unversioned result set is shared by every version of the same package.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum QueryCacheKey {
    Versioned(OsvEcosystem, OsvPackageName, OsvVersion),
    Unversioned(OsvEcosystem, OsvPackageName),
}

impl QueryCacheKey {
    fn for_target(osv_eco: OsvEcosystem, target: &ScanTarget) -> Self {
        match osv_eco.version_matching() {
            VersionMatching::ServerSide => Self::Versioned(
                osv_eco,
                target.osv_name.name().clone(),
                target.version.clone(),
            ),
            VersionMatching::LocalUnversioned => {
                Self::Unversioned(osv_eco, target.osv_name.name().clone())
            }
        }
    }
}

struct QueryCacheEntry {
    stubs: BatchStubs,
    fetched_at: Instant,
}

/// Identity of a cached [`Advisory`]: the advisory plus the package it was derived for.
///
/// One OSV record can describe several packages, and [`OsvVulnRecord::into_advisory`] keeps only
/// the queried package's severity and fix target, so the advisory id alone cannot key the cache.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct RecordCacheKey {
    id: OsvId,
    osv_eco: OsvEcosystem,
    osv_name: OsvPackageName,
}

impl RecordCacheKey {
    fn new(id: &OsvId, osv_eco: OsvEcosystem, osv_name: &OsvPackageName) -> Self {
        Self {
            id: id.clone(),
            osv_eco,
            osv_name: osv_name.clone(),
        }
    }
}

struct RecordCacheEntry {
    advisory: Arc<Advisory>,
    modified: String,
    fetched_at: Instant,
}

struct RawRecordCacheEntry {
    record: Arc<OsvVulnRecord>,
    fetched_at: Instant,
}

/// The outcome of one `GET /v1/vulns/{id}`, shared by every caller of a single flight.
#[derive(Clone)]
enum RecordFetch {
    Found(Arc<OsvVulnRecord>),
    NotFound,
    Failed,
}

impl RecordFetch {
    fn found(self) -> Option<Arc<OsvVulnRecord>> {
        match self {
            Self::Found(record) => Some(record),
            Self::NotFound | Self::Failed => None,
        }
    }
}

/// A single-flight fetch slot for one advisory id, tracking how many concurrent callers are
/// currently waiting on it (issue #1539 review finding: solo-caller timeout leak).
///
/// [`OsvClient::fetch_record_single_flight`] evicts a completed entry from `record_in_flight`
/// unconditionally, but a caller that times out via its own per-caller deadline must only evict
/// when it was the *last* caller still waiting on this id — otherwise a caller whose timeout
/// fires while a different caller is still driving `cell` to completion would rip the shared
/// slot out from under it (the bug finding #1 fixed). `waiters` makes that "was I last"
/// determination race-free: incremented once per caller under the `DashMap` entry's own lock
/// before that caller starts waiting, decremented via `fetch_sub` (whose return value is the
/// pre-decrement count) when that caller stops waiting for any reason. Exactly one concurrent
/// decrementer ever observes the count reaching zero, even if multiple solo timeouts race.
///
/// Deliberately not built on `single_flight::claim_or_follow` (#1986): that primitive has one
/// leader whose channel followers await, so a caller's own deadline cannot abandon the work
/// without every follower losing the result; here every caller drives the shared `cell` and
/// may time out independently, which only the waiter count can arbitrate.
struct InFlightRecord {
    cell: tokio::sync::OnceCell<RecordFetch>,
    waiters: std::sync::atomic::AtomicUsize,
}

impl InFlightRecord {
    fn new() -> Self {
        Self {
            cell: tokio::sync::OnceCell::new(),
            waiters: std::sync::atomic::AtomicUsize::new(0),
        }
    }
}

/// Batches dependency versions against OSV.dev and resolves matching
/// advisories, with its own semantic cache layered on top of
/// [`HttpCache`]'s transport (`post_json`/`get_cached`).
///
/// One instance is shared server-lifetime on `ServerState` in `deps-lsp`, so
/// every open document's scan benefits from the same query/record cache.
pub struct OsvClient {
    cache: Arc<HttpCache>,
    query_cache: DashMap<QueryCacheKey, QueryCacheEntry>,
    /// Per-package advisories keyed by [`RecordCacheKey`], validated by `modified`.
    record_cache: DashMap<RecordCacheKey, RecordCacheEntry>,
    /// Raw records keyed by advisory id, validated by `modified`, bounded by
    /// [`MAX_CACHE_ENTRIES`]. Filled by every record fetch: it lets a
    /// [`VersionMatching::LocalUnversioned`] scan of another version of the same package match
    /// locally, and lets another package covered by the same advisory skip a second GET.
    raw_record_cache: DashMap<OsvId, RawRecordCacheEntry>,
    /// Client-wide bound (permits = [`RECORD_FETCH_CONCURRENCY`]) on concurrent
    /// `/v1/vulns/{id}`/`/v1/query` requests — see [`RECORD_FETCH_CONCURRENCY`]'s doc for why
    /// this must be a field shared via `Arc` rather than a per-call `buffer_unordered` bound
    /// (issue #1535).
    record_fetch_semaphore: Arc<tokio::sync::Semaphore>,
    /// Coalesces concurrent fetches of the *same advisory id* — across every call sharing this
    /// client, not just one [`Self::fetch_records`] invocation — into a single in-flight `GET
    /// /v1/vulns/{id}` (issue #1535). Keyed by advisory id alone, not `(id, osv_name, osv_eco)`:
    /// only the raw [`OsvVulnRecord`] fetch is shared; each caller still derives its own
    /// [`Advisory`] via `into_advisory` for the package it actually queried, since one record
    /// can describe several unrelated packages (see the `scan_filters_affected_entries_to_the_queried_package`
    /// test). See [`InFlightRecord`] for how eviction avoids both stranding a live waiter and
    /// leaking an entry no caller is left to clean up (issue #1539).
    record_in_flight: DashMap<OsvId, Arc<InFlightRecord>>,
    /// Selects the per-request scheme rule and redirect scope.
    endpoint: OsvEndpoint,
    /// API base without a trailing slash: [`OSV_API_BASE`] unless the endpoint is an operator
    /// one (or a `mockito` stand-in in test builds).
    base_url: String,
    /// The Go vulnerability database's modules list: the public one, or
    /// `{base_url}/index/modules.json` so that an operator endpoint keeps every request on its
    /// own host.
    go_modules_url: String,
    go_modules: GoModuleIndexCache,
    go_index_notice: PendingNotice,
}

impl OsvClient {
    /// Creates a client that reuses `cache`'s HTTP transport (`Client`,
    /// HTTPS enforcement, size cap, timeout) for both the batch POST and the
    /// per-advisory GET.
    #[must_use]
    pub fn new(cache: Arc<HttpCache>) -> Self {
        Self::with_endpoint(cache, &OsvEndpoint::Public)
    }

    /// Creates a client for `endpoint`: [`OsvEndpoint::Public`] is [`Self::new`]; an operator
    /// endpoint replaces the API base and confines redirects to its origin.
    #[must_use]
    pub fn with_endpoint(cache: Arc<HttpCache>, endpoint: &OsvEndpoint) -> Self {
        let (base_url, go_modules_url) = match endpoint {
            OsvEndpoint::Public => (
                OSV_API_BASE.to_string(),
                go_module_index::PUBLIC_URL.to_string(),
            ),
            OsvEndpoint::Operator(origin) => (
                origin.base().to_string(),
                go_module_index::url_under(origin.base()),
            ),
        };
        Self::assemble(cache, endpoint.clone(), base_url, go_modules_url)
    }

    /// Creates a client pointed at `base_url` instead of the real OSV.dev API, for
    /// `mockito`-backed tests — issue #1517 critique S6, so a downstream crate (e.g.
    /// `deps-lsp`, via its `test-util`-featured dev-dependency on this crate) can exercise
    /// [`Self::scan`]/[`Self::check_candidates`] against a mock server the same way
    /// [`crate::deps_dev::DepsDevClient::for_test`] already lets it do for deps.dev calls.
    #[cfg(any(test, feature = "test-util"))]
    #[must_use]
    pub fn for_test(cache: Arc<HttpCache>, base_url: impl Into<String>) -> Self {
        Self::with_base_url(cache, base_url.into())
    }

    #[cfg(any(test, feature = "test-util"))]
    fn with_base_url(cache: Arc<HttpCache>, base_url: String) -> Self {
        let go_modules_url = go_module_index::url_under(&base_url);
        Self::assemble(cache, OsvEndpoint::Public, base_url, go_modules_url)
    }

    fn assemble(
        cache: Arc<HttpCache>,
        endpoint: OsvEndpoint,
        base_url: String,
        go_modules_url: String,
    ) -> Self {
        Self {
            cache,
            query_cache: DashMap::new(),
            record_cache: DashMap::new(),
            raw_record_cache: DashMap::new(),
            record_fetch_semaphore: Arc::new(tokio::sync::Semaphore::new(RECORD_FETCH_CONCURRENCY)),
            record_in_flight: DashMap::new(),
            endpoint,
            base_url,
            go_modules_url,
            go_modules: GoModuleIndexCache::default(),
            go_index_notice: PendingNotice::default(),
        }
    }

    /// The notice that a scan needed the Go modules index and it could not be loaded from the
    /// operator endpoint (#2594); given once per client, so a caller prints it once.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::sync::Arc;
    ///
    /// use deps_core::HttpCache;
    /// use deps_core::osv::OsvClient;
    ///
    /// let client = OsvClient::new(Arc::new(HttpCache::new()));
    /// assert!(client.take_go_index_notice().is_none());
    /// ```
    pub fn take_go_index_notice(&self) -> Option<GoIndexNotice> {
        self.go_index_notice.take()
    }

    fn api_base(&self) -> &str {
        &self.base_url
    }

    async fn post_json<T: serde::Serialize + Sync + ?Sized>(
        &self,
        url: &str,
        body: &T,
    ) -> crate::error::Result<bytes::Bytes> {
        match &self.endpoint {
            OsvEndpoint::Public => self.cache.post_json(url, body).await,
            OsvEndpoint::Operator(origin) => self.cache.post_json_operator(url, body, origin).await,
        }
    }

    async fn get_bytes(&self, url: &str) -> crate::error::Result<bytes::Bytes> {
        match &self.endpoint {
            OsvEndpoint::Public => self.cache.get_transport_only(url).await,
            OsvEndpoint::Operator(origin) => {
                self.cache.get_transport_only_operator(url, origin).await
            }
        }
    }

    fn batch_url(&self) -> String {
        format!("{}/v1/querybatch", self.api_base())
    }

    fn single_query_url(&self) -> String {
        format!("{}/v1/query", self.api_base())
    }

    fn vuln_record_url(&self, id: &OsvId) -> String {
        format!("{}/v1/vulns/{id}", self.api_base())
    }

    /// Phase A: scans `deps` and returns the map consumed by the rendering
    /// helpers.
    ///
    /// `timeout` bounds the scan (all chunks and any truncation
    /// recovery), not any single request — the underlying `reqwest` client
    /// already caps each individual request at 30s. The deadline is checked
    /// between chunks/recovery items, not mid-request, so already-completed
    /// work is never discarded on timeout: only whatever had not yet started
    /// degrades to [`SkipReason::QueryFailed`] (critique S5); an exhausted
    /// deadline is never [`SkipReason::Truncated`], which is reserved for
    /// genuine pagination truncation.
    ///
    /// The call as a whole can outlast `timeout` for Go: it first waits up to
    /// half of it for the Go modules index, and a load that fails is not taken
    /// out of the time left for the queries.
    ///
    /// Never returns an error: every failure degrades to a
    /// [`ScanOutcome::Skipped`] entry, never an absent one. Logs a
    /// per-scan summary at `info` (§8 invariant 0).
    pub async fn scan(
        &self,
        ecosystem: crate::EcosystemId,
        deps: &[ScanTarget],
        timeout: Duration,
    ) -> VulnerabilityMap {
        if deps.is_empty() {
            return VulnerabilityMap::new();
        }
        let outcomes = self.resolve(ecosystem, deps, timeout).await;
        log_scan_summary(&outcomes);
        outcomes
    }

    /// Phase B: checks whether the versions about to be recommended (e.g.
    /// "latest" from the registry) are themselves affected.
    ///
    /// Callers may build `candidates` from any subset of dependencies with a registry-cached
    /// candidate to check — issue #1517 removed the earlier restriction to only dependencies
    /// phase A already flagged [`ScanOutcome::Vulnerable`], since a cleanly-pinned dependency's
    /// "latest" must be checked too (a phase-A-only gate silently let a malicious/vulnerable
    /// "latest" through for every dependency that was clean at its *pinned* version). `timeout`
    /// has the same meaning as in [`Self::scan`].
    ///
    /// Every `candidates` entry gets exactly one result back (never silently dropped): a
    /// [`ScanOutcome::Skipped`] outcome, or a target this call never resolved a result for at
    /// all, becomes [`UpgradeStatus::CandidateUnverified`] rather than an absent map entry — a
    /// caller must fail closed on that, never treat "absent" as "safe" (issue #1517 AC4).
    pub async fn check_candidates(
        &self,
        ecosystem: crate::EcosystemId,
        candidates: &[ScanTarget],
        timeout: Duration,
    ) -> LatestStatusMap {
        if candidates.is_empty() {
            return HashMap::new();
        }

        let outcomes = self.resolve(ecosystem, candidates, timeout).await;

        candidates
            .iter()
            .map(|candidate| {
                let key = candidate.key.clone();
                // `display_version`, not `version`: the latter is OSV's wire spelling (e.g.
                // Go's `v`-prefix stripped), but `UpgradeStatus` must surface the
                // ecosystem-native one.
                let version = candidate.display_version.clone();
                let status = match outcomes.get(&key) {
                    Some(ScanOutcome::Clean) => UpgradeStatus::CandidateClean { version },
                    Some(ScanOutcome::Vulnerable(dv)) => {
                        // Issue #1517 critique S2: `dv.advisories.items()` only holds the
                        // records that were actually fetched and passed validation — a record
                        // dropped by `fetch_records` (network failure, parse failure) or
                        // truncated by `MAX_ADVISORY_RECORDS` is silently absent from `items()`
                        // but still counted in `total()`. Computing `worst_severity` over an
                        // incomplete `items()` can under-report (an Informational record fetched
                        // alongside a higher-severity one that failed to fetch would otherwise
                        // read as `Some(Informational)` -> `Verified`, fail-open). `None` here
                        // is the same "could not be determined" signal `worst_severity` already
                        // returns for an empty slice, and `CandidateVulnerable::worst_severity`'s
                        // own contract already treats `None` as blocking.
                        let worst_severity = dv
                            .advisories
                            .is_complete()
                            .then(|| worst_severity(dv.advisories.items()))
                            .flatten();
                        UpgradeStatus::CandidateVulnerable {
                            version,
                            advisory_ids: Capped::new(
                                dv.advisories
                                    .items()
                                    .iter()
                                    .map(|a| a.id().clone())
                                    .collect(),
                                dv.advisories.total(),
                            )
                            .with_bound(dv.advisories.bound()),
                            worst_severity,
                            via_sibling_tags: dv.sibling_only_tags(),
                        }
                    }
                    Some(ScanOutcome::Skipped(reason)) => UpgradeStatus::CandidateUnverified {
                        version,
                        reason: *reason,
                    },
                    // `resolve` is documented to always produce one outcome per target, but a
                    // caller must still fail closed here rather than assume it, per this
                    // method's own contract above (issue #1517 AC4).
                    None => UpgradeStatus::CandidateUnverified {
                        version,
                        reason: SkipReason::QueryFailed,
                    },
                };
                (key, status)
            })
            .collect()
    }

    /// Shared resolution logic for [`Self::scan`] and [`Self::check_candidates`]:
    /// cache lookup, chunked batch query (invariant 1), truncation recovery
    /// (invariant 2), and bounded record fetch (invariant 3).
    ///
    /// `timeout` is enforced as a wall-clock deadline checked before each
    /// chunk and before truncation recovery begins — never by wrapping the
    /// whole future in `tokio::time::timeout`, which would drop
    /// already-accumulated `outcomes` along with whatever was still running
    /// (critique S5).
    ///
    /// Go names are also queried under every published spelling the Go vulnerability database
    /// lists for them (#2594). When that list cannot be loaded from an operator endpoint, no
    /// result changes and [`GoIndexNotice`] is raised, also for [`observe_go_index_gap`]. A
    /// failed load never takes time from the queries' budget.
    ///
    /// A clean answer for an [`OsvQueryName::Provisional`] target, or for a Go `+incompatible`
    /// version whose published spelling could not be looked up, is downgraded to
    /// [`SkipReason::CanonicalNameUnconfirmed`]: only a hit under an unconfirmed name is
    /// authoritative. Likewise a clean answer for a target whose sibling tags came from a
    /// incomplete list ([`SiblingCoverage::Truncated`] or a cold/failed
    /// [`SiblingCoverage::NotYetIndexed`] one) is downgraded to [`SkipReason::SiblingTagsUnknown`]: an
    /// advisory against an unlisted sibling would have been missed, while a hit stays
    /// authoritative.
    async fn resolve(
        &self,
        ecosystem: crate::EcosystemId,
        targets: &[ScanTarget],
        timeout: Duration,
    ) -> VulnerabilityMap {
        let started = Instant::now();
        let casing = match ecosystem {
            crate::EcosystemId::Go if !targets.is_empty() => {
                // Boxed: inline, the fetch would grow every future that awaits a scan.
                Box::pin(
                    self.go_modules
                        .get(timeout / 2, self.get_bytes(&self.go_modules_url)),
                )
                .await
            }
            _ => NameCasing::AsGiven,
        };
        let remaining = match casing {
            NameCasing::Indexed(_) => timeout.saturating_sub(started.elapsed()),
            NameCasing::AsGiven | NameCasing::Unavailable => timeout,
        };
        let casing = match (casing, &self.endpoint) {
            (NameCasing::Unavailable, OsvEndpoint::Operator(_)) => {
                if targets
                    .iter()
                    .any(|t| NameCasing::Unavailable.leaves_unconfirmed(t))
                {
                    self.go_index_notice.raise();
                    go_module_index::record_gap();
                }
                NameCasing::AsGiven
            }
            (casing, _) => casing,
        };
        let (mut expanded, fans) = lock_fan_out::expand(targets);
        let alias_fans =
            lock_fan_out::expand_case_aliases(&mut expanded, |name| casing.spellings_of(name));
        let mut outcomes = self.resolve_by_name(ecosystem, &expanded, remaining).await;
        lock_fan_out::merge_case_aliases(&mut outcomes, alias_fans);
        let mut seen: HashSet<&VulnKey> = HashSet::with_capacity(targets.len());
        for t in targets {
            if !seen.insert(&t.key) {
                continue;
            }
            let unconfirmed = match &t.osv_name {
                OsvQueryName::Confirmed(_) => casing.leaves_unconfirmed(t),
                OsvQueryName::Provisional(_) => true,
            };
            if unconfirmed && let Some(outcome @ ScanOutcome::Clean) = outcomes.get_mut(&t.key) {
                *outcome = ScanOutcome::Skipped(SkipReason::CanonicalNameUnconfirmed);
            }
            match t.sibling_coverage() {
                SiblingCoverage::Complete => {}
                SiblingCoverage::Truncated | SiblingCoverage::NotYetIndexed => {
                    if let Some(outcome @ ScanOutcome::Clean) = outcomes.get_mut(&t.key) {
                        *outcome = ScanOutcome::Skipped(SkipReason::SiblingTagsUnknown);
                    }
                }
            }
        }
        lock_fan_out::merge(&mut outcomes, fans);
        outcomes
    }

    async fn resolve_by_name(
        &self,
        ecosystem: crate::EcosystemId,
        targets: &[ScanTarget],
        timeout: Duration,
    ) -> VulnerabilityMap {
        let deadline = Instant::now() + timeout;
        let mut outcomes = HashMap::with_capacity(targets.len());

        let Some(osv_eco) = ecosystem.osv_ecosystem() else {
            for t in targets {
                outcomes.insert(
                    t.key.clone(),
                    ScanOutcome::Skipped(SkipReason::UnmappableEcosystem),
                );
            }
            return outcomes;
        };

        let mut to_query: Vec<ScanTarget> = Vec::new();
        let mut cached_stubs: Vec<(ScanTarget, BatchStubs)> = Vec::new();
        let mut seen: HashSet<&VulnKey> = HashSet::with_capacity(targets.len());
        for t in targets {
            // Duplicate keys share one result; querying them twice would only waste requests.
            if !seen.insert(&t.key) {
                continue;
            }
            if osv_eco.version_matching() == VersionMatching::ServerSide && !t.siblings().is_empty()
            {
                tracing::warn!(
                    dep = %t.key,
                    "sibling release tags cannot be matched server-side, skipping"
                );
                outcomes.insert(
                    t.key.clone(),
                    ScanOutcome::Skipped(SkipReason::UnmatchableVersion),
                );
                continue;
            }
            if osv_eco.version_matching() == VersionMatching::LocalUnversioned
                && LocalVersion::parse(&t.version).is_none()
            {
                outcomes.insert(
                    t.key.clone(),
                    ScanOutcome::Skipped(SkipReason::UnmatchableVersion),
                );
                continue;
            }
            let cached_ids = self
                .query_cache
                .get(&QueryCacheKey::for_target(osv_eco, t))
                .and_then(|entry| {
                    (entry.fetched_at.elapsed() < QUERY_CACHE_TTL).then(|| entry.stubs.clone())
                });
            match (cached_ids, osv_eco.version_matching()) {
                (Some(stubs), VersionMatching::ServerSide) => {
                    outcomes.insert(
                        t.key.clone(),
                        self.build_outcome(osv_eco, t.osv_name.name(), &stubs, deadline)
                            .await,
                    );
                }
                (Some(stubs), VersionMatching::LocalUnversioned) => {
                    cached_stubs.push((t.clone(), stubs));
                }
                (None, _) => to_query.push(t.clone()),
            }
        }

        self.resolve_local_stubs(osv_eco, cached_stubs, &mut outcomes, deadline)
            .await;

        if to_query.is_empty() {
            return outcomes;
        }

        let mut truncated: Vec<ScanTarget> = Vec::new();
        let mut chunks = to_query.chunks(BATCH_CHUNK_SIZE);

        while let Some(chunk) = chunks.next() {
            if Instant::now() >= deadline {
                tracing::warn!(
                    remaining = chunk.len(),
                    "OSV scan deadline exceeded, marking remaining chunks as query-failed"
                );
                mark_chunk_failed(chunk, &mut outcomes);
                for remaining in chunks {
                    mark_chunk_failed(remaining, &mut outcomes);
                }
                return outcomes;
            }
            self.resolve_chunk(osv_eco, chunk, &mut outcomes, &mut truncated, deadline)
                .await;
        }

        if Instant::now() >= deadline {
            tracing::warn!(
                count = truncated.len(),
                "OSV scan deadline exceeded before truncation recovery, marking as query-failed"
            );
            mark_chunk_failed(&truncated, &mut outcomes);
            return outcomes;
        }

        self.recover_truncated(osv_eco, &truncated, &mut outcomes, deadline)
            .await;

        outcomes
    }

    /// Queries one batch chunk and populates `outcomes`/`truncated`.
    ///
    /// Owns `chunk` end-to-end and zips results only against it (never the
    /// full document dependency list) — §8 invariant 1. On any failure
    /// (network error, non-2xx, malformed JSON, or a result-count mismatch)
    /// the *entire* chunk degrades to [`SkipReason::QueryFailed`] rather than
    /// risking misattributing an advisory to the wrong dependency.
    #[tracing::instrument(
        skip(self, osv_eco, chunk, outcomes, truncated),
        fields(url = tracing::field::Empty, osv_eco = osv_eco.as_str())
    )]
    async fn resolve_chunk(
        &self,
        osv_eco: OsvEcosystem,
        chunk: &[ScanTarget],
        outcomes: &mut VulnerabilityMap,
        truncated: &mut Vec<ScanTarget>,
        deadline: Instant,
    ) {
        let url = self.batch_url();
        tracing::Span::current().record(
            "url",
            tracing::field::display(crate::redact::RedactedUrl::new(&url)),
        );

        let queries: Vec<OsvQuery> = chunk.iter().map(|t| OsvQuery::new(t, osv_eco)).collect();

        let body = OsvBatchRequest { queries };
        let response_bytes = match self.post_json(&url, &body).await {
            Ok(b) => b,
            Err(e) => {
                // #756: never interpolate `e`'s `Display` — it can embed the raw request
                // URL (`DepsError::HttpStatus`/`RegistryError`; see
                // `DepsError::safe_tracing_summary`'s docs).
                let (status, cause) = e.safe_tracing_summary();
                tracing::warn!(status = ?status, cause, "OSV batch query failed");
                mark_chunk_failed(chunk, outcomes);
                return;
            }
        };

        let parsed: OsvBatchResponse = match crate::parser::parse_json_checked(&response_bytes) {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(error = %e, "failed to parse OSV batch response");
                mark_chunk_failed(chunk, outcomes);
                return;
            }
        };

        if parsed.results.len() != chunk.len() {
            tracing::warn!(
                expected = chunk.len(),
                got = parsed.results.len(),
                "OSV batch result count mismatch, dropping chunk"
            );
            mark_chunk_failed(chunk, outcomes);
            return;
        }

        let mut local_stubs: Vec<(ScanTarget, BatchStubs)> = Vec::new();
        for (target, result) in chunk.iter().zip(parsed.results) {
            if result.next_page_token.is_some() {
                truncated.push(target.clone());
                continue;
            }
            let stubs: BatchStubs = result.vulns.into_iter().collect();
            self.store_query_cache(osv_eco, target, &stubs);
            match osv_eco.version_matching() {
                VersionMatching::ServerSide => {
                    let outcome = self
                        .build_outcome(osv_eco, target.osv_name.name(), &stubs, deadline)
                        .await;
                    outcomes.insert(target.key.clone(), outcome);
                }
                VersionMatching::LocalUnversioned => local_stubs.push((target.clone(), stubs)),
            }
        }
        self.resolve_local_stubs(osv_eco, local_stubs, outcomes, deadline)
            .await;
    }

    /// Resolves every `(target, stubs)` pair of a [`VersionMatching::LocalUnversioned`]
    /// ecosystem concurrently, bounded by [`RECORD_FETCH_CONCURRENCY`].
    async fn resolve_local_stubs(
        &self,
        osv_eco: OsvEcosystem,
        pending: Vec<(ScanTarget, BatchStubs)>,
        outcomes: &mut VulnerabilityMap,
        deadline: Instant,
    ) {
        use futures::stream::{self, StreamExt};

        let resolved: Vec<(VulnKey, ScanOutcome)> = stream::iter(pending)
            .map(|(target, stubs)| async move {
                let outcome = self
                    .outcome_from_local_stubs(osv_eco, &target, &stubs, deadline)
                    .await;
                (target.key, outcome)
            })
            .buffer_unordered(RECORD_FETCH_CONCURRENCY)
            .collect()
            .await;
        outcomes.extend(resolved);
    }

    /// Resolves an unversioned result set for a [`VersionMatching::LocalUnversioned`] target:
    /// fetches every record and matches its ranges against the in-use version locally.
    ///
    /// Fails closed: more stubs than [`MAX_ADVISORY_RECORDS`] is [`SkipReason::Truncated`] (a
    /// cap applied before matching could drop the one record that applies), an invalid id is
    /// [`SkipReason::InvalidAdvisoryRecord`], and any record that fails to fetch is
    /// [`SkipReason::QueryFailed`].
    async fn outcome_from_local_stubs(
        &self,
        osv_eco: OsvEcosystem,
        target: &ScanTarget,
        stubs: &BatchStubs,
        deadline: Instant,
    ) -> ScanOutcome {
        use futures::stream::{self, StreamExt};

        if stubs.is_empty() {
            return ScanOutcome::Clean;
        }
        if stubs.total() > MAX_ADVISORY_RECORDS {
            return ScanOutcome::Skipped(SkipReason::Truncated);
        }
        // An unfetchable stub can never be matched, so the result cannot be called clean.
        if stubs.invalid > 0 {
            return ScanOutcome::Skipped(SkipReason::InvalidAdvisoryRecord);
        }

        let fetched: Vec<Option<Arc<OsvVulnRecord>>> = stream::iter(stubs.valid.iter().cloned())
            .map(|stub| async move {
                self.fetch_raw_record(&stub.id, &stub.modified, deadline)
                    .await
            })
            .buffer_unordered(RECORD_FETCH_CONCURRENCY)
            .collect()
            .await;
        let Some(records) = fetched
            .into_iter()
            .map(|r| r.map(|r| (*r).clone()))
            .collect::<Option<Vec<_>>>()
        else {
            return ScanOutcome::Skipped(SkipReason::QueryFailed);
        };
        self.outcome_from_local_records(osv_eco, target, records)
    }

    /// Filters full `records` to those whose ranges apply to `target`'s version, then resolves
    /// them like [`Self::outcome_from_full_records`]. A record whose ranges cannot be evaluated
    /// never counts as clean: with no confirmed match the outcome is
    /// [`SkipReason::UnevaluableAdvisoryRange`].
    fn outcome_from_local_records(
        &self,
        osv_eco: OsvEcosystem,
        target: &ScanTarget,
        records: Vec<OsvVulnRecord>,
    ) -> ScanOutcome {
        let Some(version) = LocalVersion::parse(&target.version) else {
            return ScanOutcome::Skipped(SkipReason::UnmatchableVersion);
        };
        let siblings: Vec<(Option<LocalVersion>, &ConcreteVersion)> = target
            .siblings()
            .iter()
            .map(|s| (LocalVersion::parse(s.version()), s.display_version()))
            .collect();
        let stand_in = target.primary_role() == PrimaryRole::StandIn;
        let mut affected = Vec::new();
        let mut sibling_only: HashMap<OsvId, MatchedTags> = HashMap::new();
        let mut undeterminable = 0usize;
        for record in records {
            let ranges = record.affected_for(target.osv_name.name(), osv_eco);
            let primary_verdict = match_affected(&ranges, &version);
            let mut matched_siblings = Vec::new();
            let mut sibling_undeterminable = false;
            for (sibling, display) in &siblings {
                match sibling
                    .as_ref()
                    .map_or(Verdict::Undeterminable, |v| match_affected(&ranges, v))
                {
                    Verdict::Affected => matched_siblings.push((*display).clone()),
                    Verdict::NotAffected => {}
                    Verdict::Undeterminable => sibling_undeterminable = true,
                }
            }
            let primary_affected = primary_verdict == Verdict::Affected;
            if stand_in && primary_affected {
                matched_siblings.push(target.display_version.clone());
            }
            let is_affected = primary_affected || !matched_siblings.is_empty();
            if is_affected {
                if (stand_in || !primary_affected)
                    && let Some(id) = OsvId::parse(&record.id)
                    && let Some(tags) = MatchedTags::from_tags(matched_siblings)
                {
                    sibling_only.insert(id, tags);
                }
                affected.push(record);
            } else if primary_verdict == Verdict::Undeterminable || sibling_undeterminable {
                tracing::warn!(id = %record.id, "OSV record ranges could not be matched locally");
                undeterminable += 1;
            }
        }
        // A confirmed match outranks unevaluable siblings: the dependency is already flagged.
        if affected.is_empty() && undeterminable > 0 {
            return ScanOutcome::Skipped(SkipReason::UnevaluableAdvisoryRange);
        }
        match self.outcome_from_full_records(osv_eco, target, affected) {
            ScanOutcome::Vulnerable(dv) => {
                let mut matches = SiblingMatches::new(target.version.clone());
                for advisory in dv.advisories.items() {
                    if let Some(tags) = sibling_only.remove(advisory.id()) {
                        matches.insert(advisory.id().clone(), tags);
                    }
                }
                ScanOutcome::Vulnerable(if matches.is_empty() {
                    dv
                } else {
                    dv.with_sibling_matches(matches)
                })
            }
            ScanOutcome::Clean => ScanOutcome::Clean,
            ScanOutcome::Skipped(reason) => ScanOutcome::Skipped(reason),
        }
    }

    /// Recovers batch-truncated entries via individual `POST /v1/query`
    /// calls (§8 invariant 2), bounded by [`MAX_TRUNCATED_REQUERY_BUDGET`]
    /// and run concurrently (mirroring the registry fan-out, critique M3).
    /// Entries beyond the budget become [`SkipReason::Truncated`] rather than
    /// ever rendering as zero advisories.
    async fn recover_truncated(
        &self,
        osv_eco: OsvEcosystem,
        truncated: &[ScanTarget],
        outcomes: &mut VulnerabilityMap,
        deadline: Instant,
    ) {
        use futures::stream::{self, StreamExt};

        let budget = MAX_TRUNCATED_REQUERY_BUDGET.min(truncated.len());
        let (to_recover, exhausted) = truncated.split_at(budget);

        // Cloned, not borrowed: a closure borrowing both `self` and a `truncated` slice
        // element triggers a higher-ranked-lifetime inference failure once nested inside an
        // outer `tokio::spawn` — `fetch_records` hit the same issue and fixed it with `.cloned()`.
        let recovered: Vec<(VulnKey, ScanOutcome)> = stream::iter(to_recover.iter().cloned())
            .map(|target| async move {
                // Same client-wide OSV request budget as `fetch_record_single_flight` (issue
                // #1535) — a `/v1/query` requery is as expensive as a `/v1/vulns/{id}` fetch,
                // so it draws from the same semaphore rather than its own separate window. The
                // wait itself is bounded by `deadline` (issue #1539): a scan must not overrun its
                // timeout window sitting in the semaphore queue, so an expired wait fails this
                // item closed exactly like an `Err` from `acquire_owned` already did.
                let _permit = match tokio::time::timeout_at(
                    tokio::time::Instant::from_std(deadline),
                    Arc::clone(&self.record_fetch_semaphore).acquire_owned(),
                )
                .await
                {
                    Ok(Ok(permit)) => permit,
                    Ok(Err(_)) => {
                        return (target.key.clone(), ScanOutcome::Skipped(SkipReason::QueryFailed));
                    }
                    Err(_) => {
                        tracing::warn!(
                            dep = %target.key,
                            "OSV truncation-requery permit wait exceeded scan deadline"
                        );
                        return (target.key.clone(), ScanOutcome::Skipped(SkipReason::QueryFailed));
                    }
                };
                let outcome = match self.query_single(osv_eco, &target).await {
                    // `/v1/query` can itself paginate — never trust its
                    // `vulns.len()` as complete when it says there is more
                    // (critique S4).
                    Some(resp) if resp.next_page_token.is_some() => {
                        tracing::warn!(
                            dep = %target.key,
                            "OSV single-package requery itself paginated; treating as still truncated"
                        );
                        ScanOutcome::Skipped(SkipReason::Truncated)
                    }
                    Some(resp) => match osv_eco.version_matching() {
                        VersionMatching::ServerSide => {
                            self.outcome_from_full_records(osv_eco, &target, resp.vulns)
                        }
                        VersionMatching::LocalUnversioned => {
                            self.outcome_from_local_records(osv_eco, &target, resp.vulns)
                        }
                    },
                    None => ScanOutcome::Skipped(SkipReason::QueryFailed),
                };
                (target.key.clone(), outcome)
            })
            .buffer_unordered(RECORD_FETCH_CONCURRENCY)
            .collect()
            .await;

        for (key, outcome) in recovered {
            outcomes.insert(key, outcome);
        }

        for target in exhausted {
            outcomes.insert(
                target.key.clone(),
                ScanOutcome::Skipped(SkipReason::Truncated),
            );
        }
    }

    /// Converts full advisory records recovered via `/v1/query` directly
    /// into a [`ScanOutcome`], populating the record cache along the way —
    /// no follow-up `GET /v1/vulns/{id}` is needed for these (§8 invariant 2).
    /// A record whose id fails [`types::OsvVulnRecord::into_advisory`]'s
    /// validation is dropped, not counted toward `advisories`/the cache, but
    /// [`Capped::total`] still reflects OSV's reported count (critique M1).
    fn outcome_from_full_records(
        &self,
        osv_eco: OsvEcosystem,
        target: &ScanTarget,
        mut records: Vec<OsvVulnRecord>,
    ) -> ScanOutcome {
        // Stable, so the cap below keeps the server's order behind confirmed malware.
        records.sort_by_key(|r| !severity::is_confirmed_malware(&r.id, &r.aliases));
        let total = records.len();
        let mut advisories = Vec::with_capacity(total.min(MAX_ADVISORY_RECORDS));
        let mut stubs = BatchStubs::default();

        for record in records {
            let Some(advisory) = record.into_advisory(target.osv_name.name(), osv_eco) else {
                stubs.invalid += 1;
                continue;
            };
            let advisory = Arc::new(advisory);
            stubs.valid.push(VulnStub {
                id: advisory.id().clone(),
                modified: advisory.modified.clone(),
            });
            self.store_record_cache(osv_eco, target.osv_name.name(), &advisory);
            if advisories.len() < MAX_ADVISORY_RECORDS {
                advisories.push(advisory);
            }
        }

        // Sorted only after the cap: local matches arrive in completion order (#2730).
        advisories.sort_unstable_by(|a, b| a.id().cmp(b.id()));

        // An affected-only subset must never stand in for an unversioned package's full stub list.
        match osv_eco.version_matching() {
            VersionMatching::ServerSide => self.store_query_cache(osv_eco, target, &stubs),
            VersionMatching::LocalUnversioned => {}
        }

        if total == 0 {
            ScanOutcome::Clean
        } else {
            ScanOutcome::Vulnerable(DependencyVulnerabilities {
                sibling_matches: None,
                advisories: Capped::new(advisories, total),
                fix_target_status: UpgradeStatus::NotChecked,
            })
        }
    }

    /// Builds a [`ScanOutcome`] from batch `stubs`, fetching up to [`MAX_ADVISORY_RECORDS`]
    /// full records. Stubs with an invalid id are never fetched but count toward
    /// [`Capped::total`] (#1805).
    async fn build_outcome(
        &self,
        osv_eco: OsvEcosystem,
        osv_name: &OsvPackageName,
        stubs: &BatchStubs,
        deadline: Instant,
    ) -> ScanOutcome {
        if stubs.is_empty() {
            return ScanOutcome::Clean;
        }

        #[expect(
            clippy::indexing_slicing,
            reason = "the slice upper bound is min(valid.len(), MAX_ADVISORY_RECORDS), \
                      always <= valid.len()"
        )]
        let to_fetch = &stubs.valid[..stubs.valid.len().min(MAX_ADVISORY_RECORDS)];
        let advisories = self
            .fetch_records(osv_eco, osv_name, to_fetch, deadline)
            .await;

        ScanOutcome::Vulnerable(DependencyVulnerabilities {
            sibling_matches: None,
            advisories: Capped::new(advisories, stubs.total()),
            fix_target_status: UpgradeStatus::NotChecked,
        })
    }

    /// Fetches full advisory records for `ids`, checking the record cache
    /// first and bounding fetch concurrency (§8 invariant 3). A record that
    /// fails to fetch, parse, or validate (malformed id, or no matching
    /// `affected[].package` — critique S3/M1) is dropped, not substituted
    /// with a half-populated placeholder. The result is ordered by advisory id, not by
    /// completion.
    async fn fetch_records(
        &self,
        osv_eco: OsvEcosystem,
        osv_name: &OsvPackageName,
        stubs: &[VulnStub],
        deadline: Instant,
    ) -> Vec<Arc<Advisory>> {
        use futures::stream::{self, StreamExt};

        let mut advisories: Vec<Arc<Advisory>> = stream::iter(stubs.iter().cloned())
            .map(|VulnStub { id, modified }| async move {
                let key = RecordCacheKey::new(&id, osv_eco, osv_name);
                let cached = self.record_cache.get(&key).and_then(|entry| {
                    (entry.modified == modified).then(|| Arc::clone(&entry.advisory))
                });
                if let Some(advisory) = cached {
                    return Some(advisory);
                }

                let record = self.fetch_raw_record(&id, &modified, deadline).await?;
                let advisory = Arc::new((*record).clone().into_advisory(osv_name, osv_eco)?);
                self.store_record_cache(osv_eco, osv_name, &advisory);
                Some(advisory)
            })
            .buffer_unordered(RECORD_FETCH_CONCURRENCY)
            .collect::<Vec<_>>()
            .await
            .into_iter()
            .flatten()
            .collect();
        advisories.sort_unstable_by(|a, b| a.id().cmp(b.id()));
        advisories
    }

    /// Returns the raw record for `id`, from `raw_record_cache` when its `modified` matches the
    /// stub's, else via [`Self::fetch_record_single_flight`]. Failed fetches are never cached.
    async fn fetch_raw_record(
        &self,
        id: &OsvId,
        modified: &str,
        deadline: Instant,
    ) -> Option<Arc<OsvVulnRecord>> {
        let cached = self.raw_record_cache.get(id).and_then(|entry| {
            (entry.record.modified == modified).then(|| Arc::clone(&entry.record))
        });
        if cached.is_some() {
            return cached;
        }
        let record = self.fetch_record_single_flight(id, deadline).await?;
        self.store_raw_record_cache(id, &record);
        Some(record)
    }

    /// Coalesces concurrent fetches of the same advisory id — across every call sharing this
    /// client, not just one [`Self::fetch_records`] invocation — into a single in-flight `GET
    /// /v1/vulns/{id}`, and gates the underlying HTTP fetch through `record_fetch_semaphore` so
    /// [`RECORD_FETCH_CONCURRENCY`] bounds fetch concurrency client-wide (issue #1535) rather
    /// than resetting to a fresh window on every call.
    ///
    /// The wait (permit acquire + HTTP fetch) is bounded by each *caller's own* `deadline`
    /// (issue #1539): wrapping the whole [`tokio::sync::OnceCell::get_or_init`] call in an outer
    /// `timeout_at`, rather than only the permit acquire inside the initializer closure, matters
    /// because `record_in_flight` is shared client-wide — a caller that joins a cell some other
    /// caller is already initializing must not be bound by *that* caller's deadline instead of
    /// its own (issue #1539 critique S1). Two failure modes that would otherwise follow:
    /// overrunning a short-lived caller's own deadline while piggybacking on a longer-lived
    /// initializer, or a near-expired initializer poisoning the cell with `None` for a
    /// long-lived caller that still had budget left. `OnceCell::get_or_init` is documented
    /// cancel-safe: dropping the initializing future on this caller's own timeout releases the
    /// cell's internal lock so a still-waiting caller starts its own initialization attempt with
    /// its own deadline, rather than inheriting a poisoned result.
    async fn fetch_record_single_flight(
        &self,
        id: &OsvId,
        deadline: Instant,
    ) -> Option<Arc<OsvVulnRecord>> {
        let outcome = self.fetch_record_outcome(id, deadline).await;
        if matches!(outcome, RecordFetch::NotFound) {
            // A scan only asks for ids OSV just listed.
            tracing::warn!(%id, "OSV has no record for an advisory it listed");
        }
        outcome.found()
    }

    /// [`Self::fetch_record_single_flight`], keeping a missing record apart from a failed fetch.
    async fn fetch_record_outcome(&self, id: &OsvId, deadline: Instant) -> RecordFetch {
        let entry = Arc::clone(
            self.record_in_flight
                .entry(id.clone())
                .or_insert_with(|| Arc::new(InFlightRecord::new()))
                .value(),
        );
        entry
            .waiters
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);

        match tokio::time::timeout_at(
            tokio::time::Instant::from_std(deadline),
            entry.cell.get_or_init(|| async {
                let permit = Arc::clone(&self.record_fetch_semaphore)
                    .acquire_owned()
                    .await;
                let Ok(permit) = permit else {
                    return RecordFetch::Failed;
                };
                let record = self.fetch_single_record(id).await;
                drop(permit);
                record
            }),
        )
        .await
        {
            Ok(value) => {
                let result = value.clone();

                // Only a dedup window for concurrently-overlapping requests, not a persistent
                // cache (`record_cache` already serves that role) — drop the entry once resolved
                // so a later, non-overlapping fetch of the same id re-queries rather than growing
                // this map forever over a server-lifetime client. Eviction is unconditional here:
                // this caller's own `get_or_init` actually completed, so `entry.cell` is
                // guaranteed fully initialized regardless of how many other callers are still
                // waiting on it (they'll each observe the same completed value via their own
                // `get_or_init` call, independent of the map entry).
                self.record_in_flight
                    .remove_if(id, |_, v| Arc::ptr_eq(v, &entry));

                result
            }
            Err(_) => {
                tracing::warn!(%id, "OSV record fetch wait exceeded scan deadline");

                // Evicting unconditionally on this caller's own timeout would remove the entry
                // out from under a *different* caller still legitimately driving the same cell to
                // completion (issue #1539 critique finding #1): a third caller joining in that
                // window would then create a brand-new cell and issue a redundant `GET
                // /v1/vulns/{id}`, defeating single-flight coalescing (#1535). But never evicting
                // on timeout leaks the entry forever when this caller was the *only* one waiting
                // — nobody else is left to ever drive `entry.cell` to completion and evict it
                // (issue #1539 review finding). `waiters.fetch_sub` returns the pre-decrement
                // count, so exactly one concurrent caller — whichever one's decrement observes
                // `1` — is guaranteed to be the last, even if multiple solo timeouts race.
                if entry
                    .waiters
                    .fetch_sub(1, std::sync::atomic::Ordering::AcqRel)
                    == 1
                {
                    self.record_in_flight
                        .remove_if(id, |_, v| Arc::ptr_eq(v, &entry));
                }

                RecordFetch::Failed
            }
        }
    }

    /// Fetches a single advisory record. Uses [`HttpCache::get_transport_only`]
    /// rather than [`HttpCache::get_cached`] deliberately: this client's own
    /// `record_cache` (validated by `modified`, not `ETag`) is the real
    /// cache for these bodies, so also caching them in `HttpCache`'s
    /// entry map would double-cache every fetched record there, competing
    /// with registry responses for its byte budget for no benefit (critique
    /// M2 — nothing ever reads that copy back).
    #[tracing::instrument(skip(self), fields(url = tracing::field::Empty))]
    async fn fetch_single_record(&self, id: &OsvId) -> RecordFetch {
        let url = self.vuln_record_url(id);
        tracing::Span::current().record(
            "url",
            tracing::field::display(crate::redact::RedactedUrl::new(&url)),
        );
        match self.get_bytes(&url).await {
            Ok(bytes) => match crate::parser::parse_json_checked::<OsvVulnRecord>(&bytes) {
                Ok(record) => RecordFetch::Found(Arc::new(record)),
                Err(e) => {
                    tracing::warn!(%id, error = %e, "failed to parse OSV vulnerability record");
                    RecordFetch::Failed
                }
            },
            // #756: never interpolate `e`'s `Display` — see `DepsError::safe_tracing_summary`.
            Err(e) => {
                let (status, cause) = e.safe_tracing_summary();
                if status == Some(404) {
                    // An expected answer for an id a client made up.
                    tracing::debug!(%id, "OSV has no vulnerability record with this id");
                    RecordFetch::NotFound
                } else {
                    tracing::warn!(
                        %id,
                        status = ?status,
                        cause,
                        "failed to fetch OSV vulnerability record"
                    );
                    RecordFetch::Failed
                }
            }
        }
    }

    #[tracing::instrument(
        skip(self, osv_eco, target),
        fields(url = tracing::field::Empty, osv_eco = osv_eco.as_str())
    )]
    async fn query_single(
        &self,
        osv_eco: OsvEcosystem,
        target: &ScanTarget,
    ) -> Option<OsvSingleQueryResponse> {
        let url = self.single_query_url();
        tracing::Span::current().record(
            "url",
            tracing::field::display(crate::redact::RedactedUrl::new(&url)),
        );

        let body = OsvQuery::new(target, osv_eco);

        let bytes = match self.post_json(&url, &body).await {
            Ok(b) => b,
            // #756: never interpolate `e`'s `Display` — see `DepsError::safe_tracing_summary`.
            Err(e) => {
                let (status, cause) = e.safe_tracing_summary();
                tracing::warn!(
                    dep = %target.key,
                    status = ?status,
                    cause,
                    "OSV single-package requery failed"
                );
                return None;
            }
        };

        match crate::parser::parse_json_checked::<OsvSingleQueryResponse>(&bytes) {
            Ok(resp) => Some(resp),
            Err(e) => {
                tracing::warn!(dep = %target.key, error = %e, "failed to parse OSV single-package response");
                None
            }
        }
    }

    /// Looks one advisory up by id.
    ///
    /// A record cached for less than six hours is served without a request; concurrent callers
    /// share one request. A 404 is [`AdvisoryLookup::NotFound`] and is not cached; every other
    /// failure, a timeout and offline mode are [`AdvisoryLookup::Unavailable`], as is a record
    /// that answers for neither the id nor one of its aliases.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use std::sync::Arc;
    /// use std::time::Duration;
    /// use deps_core::HttpCache;
    /// use deps_core::osv::{AdvisoryLookup, OsvClient, OsvId};
    ///
    /// # async fn run() {
    /// let client = OsvClient::new(Arc::new(HttpCache::new()));
    /// let id = OsvId::parse("RUSTSEC-2020-0071").unwrap();
    /// let lookup = client.advisory_record(&id, Duration::from_secs(10)).await;
    /// if let AdvisoryLookup::Found(record) = lookup {
    ///     println!("{}", record.url);
    /// }
    /// # }
    /// ```
    pub async fn advisory_record(&self, id: &OsvId, timeout: Duration) -> AdvisoryLookup {
        let cached = self.raw_record_cache.get(id).and_then(|entry| {
            advisory::is_fresh(entry.fetched_at.elapsed()).then(|| Arc::clone(&entry.record))
        });
        let record = match cached {
            Some(record) => record,
            None => match self
                .fetch_record_outcome(id, Instant::now() + timeout)
                .await
            {
                RecordFetch::Found(record) => {
                    self.store_raw_record_cache(id, &record);
                    record
                }
                RecordFetch::NotFound => return AdvisoryLookup::NotFound,
                RecordFetch::Failed => return AdvisoryLookup::Unavailable,
            },
        };
        AdvisoryRecord::from_record(id, &record).map_or(AdvisoryLookup::Unavailable, |record| {
            AdvisoryLookup::Found(Arc::new(record))
        })
    }

    fn store_raw_record_cache(&self, id: &OsvId, record: &Arc<OsvVulnRecord>) {
        if self.raw_record_cache.len() >= MAX_CACHE_ENTRIES {
            crate::cache_policy::evict_oldest_batch(
                &self.raw_record_cache,
                MAX_CACHE_ENTRIES,
                |e| e.fetched_at,
            );
        }
        self.raw_record_cache.insert(
            id.clone(),
            RawRecordCacheEntry {
                record: Arc::clone(record),
                fetched_at: Instant::now(),
            },
        );
    }

    fn store_query_cache(&self, osv_eco: OsvEcosystem, target: &ScanTarget, stubs: &BatchStubs) {
        if self.query_cache.len() >= MAX_CACHE_ENTRIES {
            crate::cache_policy::evict_oldest_batch(&self.query_cache, MAX_CACHE_ENTRIES, |e| {
                e.fetched_at
            });
        }
        self.query_cache.insert(
            QueryCacheKey::for_target(osv_eco, target),
            QueryCacheEntry {
                stubs: stubs.clone(),
                fetched_at: Instant::now(),
            },
        );
    }

    fn store_record_cache(
        &self,
        osv_eco: OsvEcosystem,
        osv_name: &OsvPackageName,
        advisory: &Arc<Advisory>,
    ) {
        if self.record_cache.len() >= MAX_CACHE_ENTRIES {
            crate::cache_policy::evict_oldest_batch(&self.record_cache, MAX_CACHE_ENTRIES, |e| {
                e.fetched_at
            });
        }
        self.record_cache.insert(
            RecordCacheKey::new(advisory.id(), osv_eco, osv_name),
            RecordCacheEntry {
                advisory: Arc::clone(advisory),
                modified: advisory.modified.clone(),
                fetched_at: Instant::now(),
            },
        );
    }
}

/// Marks every dependency in a failed chunk as [`SkipReason::QueryFailed`].
fn mark_chunk_failed(chunk: &[ScanTarget], outcomes: &mut VulnerabilityMap) {
    for t in chunk {
        outcomes.insert(t.key.clone(), ScanOutcome::Skipped(SkipReason::QueryFailed));
    }
}

/// Logs the `info`-level scan summary mandated by §8 invariant 0.
fn log_scan_summary(outcomes: &VulnerabilityMap) {
    let mut clean = 0usize;
    let mut vulnerable = 0usize;
    let mut skip_counts: HashMap<&'static str, usize> = HashMap::new();

    for outcome in outcomes.values() {
        match outcome {
            ScanOutcome::Clean => clean += 1,
            ScanOutcome::Vulnerable(_) => vulnerable += 1,
            ScanOutcome::Skipped(reason) => {
                *skip_counts.entry(reason.as_str()).or_insert(0) += 1;
            }
        }
    }

    let skipped: usize = skip_counts.values().sum();
    let reasons = skip_counts
        .iter()
        .map(|(reason, count)| format!("{count} {reason}"))
        .collect::<Vec<_>>()
        .join(", ");

    tracing::info!(
        "OSV: scanned {}, clean {clean}, vulnerable {vulnerable}, skipped {skipped}{}",
        outcomes.len(),
        if reasons.is_empty() {
            String::new()
        } else {
            format!(" ({reasons})")
        }
    );
}

#[cfg(test)]
mod record_cache_tests;

#[cfg(test)]
mod tests {
    mod advisory_record {
        use super::*;

        const ID: &str = "GHSA-aaaa-bbbb-cccc";

        async fn lookup(client: &OsvClient) -> AdvisoryLookup {
            client
                .advisory_record(&OsvId::parse(ID).unwrap(), Duration::from_secs(5))
                .await
        }

        async fn served(
            body: &str,
            status: usize,
            hits: usize,
        ) -> (mockito::ServerGuard, mockito::Mock, OsvClient) {
            let mut server = mockito::Server::new_async().await;
            let mock = server
                .mock("GET", format!("/v1/vulns/{ID}").as_str())
                .with_status(status)
                .with_body(body)
                .expect(hits)
                .create_async()
                .await;
            let client = OsvClient::with_base_url(Arc::new(HttpCache::new()), server.url());
            (server, mock, client)
        }

        fn found(lookup: AdvisoryLookup) -> Arc<AdvisoryRecord> {
            match lookup {
                AdvisoryLookup::Found(record) => record,
                other => panic!("{other:?}"),
            }
        }

        #[tokio::test]
        async fn a_fresh_record_is_fetched_once_and_a_stale_one_again() {
            let body = format!(r#"{{"id":"{ID}","modified":"2024-01-01T00:00:00Z"}}"#);
            let (_server, mock, client) = served(&body, 200, 2).await;

            found(lookup(&client).await);
            found(lookup(&client).await);
            client
                .raw_record_cache
                .get_mut(&OsvId::parse(ID).unwrap())
                .unwrap()
                .fetched_at = Instant::now().checked_sub(QUERY_CACHE_TTL).unwrap();
            found(lookup(&client).await);

            mock.assert_async().await;
        }

        #[tokio::test]
        async fn a_missing_record_is_not_cached() {
            let (_server, mock, client) = served("", 404, 2).await;

            for _ in 0..2 {
                std::assert_matches!(lookup(&client).await, AdvisoryLookup::NotFound);
            }

            mock.assert_async().await;
        }

        #[tokio::test]
        async fn a_record_about_another_id_is_unavailable() {
            let body = r#"{"id":"GHSA-zzzz-zzzz-zzzz","modified":"2024-01-01T00:00:00Z"}"#;
            let (_server, _mock, client) = served(body, 200, 1).await;

            std::assert_matches!(lookup(&client).await, AdvisoryLookup::Unavailable);
        }

        #[tokio::test]
        async fn an_alias_match_is_cleaned_and_counts_unsupported_packages() {
            let body = format!(
                r#"{{"id":"RUSTSEC-2024-0001","aliases":["{ID}"],
                    "modified":"2024-01-01T00:00:00Z","summary":"bad\u200bnews",
                    "affected":[
                        {{"package":{{"ecosystem":"Debian:11","name":"x"}}}},
                        {{"package":{{"ecosystem":"crates.io","name":"demo"}},
                          "ranges":[{{"type":"SEMVER","events":[
                              {{"introduced":"0"}},{{"fixed":"1.2.0"}}]}}]}}
                    ]}}"#
            );
            let (_server, _mock, client) = served(&body, 200, 1).await;

            let record = found(lookup(&client).await);

            assert_eq!(record.id.as_str(), "RUSTSEC-2024-0001");
            assert_eq!(record.summary.as_deref(), Some("bad news"));
            assert_eq!(record.unsupported_affected, 1);
            assert_eq!(record.affected[0].fixed, [OsvVersion::new("1.2.0")]);
        }
    }

    #[test]
    fn osv_query_wire_json_carries_plain_package_name() {
        let t = ScanTarget::new(
            crate::test_util::vuln_key("apple/swift-nio"),
            OsvQueryName::Confirmed(OsvPackageName::new("github.com/apple/swift-nio").unwrap()),
            OsvVersion::new("2.0.0"),
            ConcreteVersion::new("2.0.0"),
        );
        let json = serde_json::to_value(OsvQuery::new(&t, OsvEcosystem::SwiftURL)).unwrap();
        assert_eq!(json["package"]["name"], "github.com/apple/swift-nio");
        assert_eq!(json["version"], "2.0.0");
    }

    use super::*;
    use crate::{ConcreteVersion, EcosystemId};
    use std::assert_matches;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn client() -> OsvClient {
        OsvClient::new(Arc::new(HttpCache::new()))
    }

    async fn mock_client() -> (mockito::ServerGuard, OsvClient) {
        let server = mockito::Server::new_async().await;
        let client = OsvClient::with_base_url(Arc::new(HttpCache::new()), server.url());
        (server, client)
    }

    const TEST_TIMEOUT: Duration = Duration::from_secs(30);

    fn target(name: &str, version: &str) -> ScanTarget {
        ScanTarget::new(
            crate::test_util::vuln_key(name),
            OsvQueryName::Confirmed(OsvPackageName::new(name).unwrap()),
            OsvVersion::new(version),
            ConcreteVersion::new(version),
        )
    }

    async fn serve_go_index(
        server: &mut mockito::ServerGuard,
        status: usize,
        body: &str,
        hits: usize,
    ) -> mockito::Mock {
        server
            .mock("GET", "/index/modules.json")
            .with_status(status)
            .with_body(body)
            .expect(hits)
            .create_async()
            .await
    }

    #[tokio::test]
    async fn a_go_module_is_also_queried_under_every_published_spelling() {
        const ID: &str = "GHSA-xg2h-wx96-xgxr";
        let (mut server, client) = mock_client().await;
        let index = serve_go_index(
            &mut server,
            200,
            r#"[{"path":"github.com/Masterminds/goutils","vulns":[]},
                {"path":"github.com/masterminds/GoUtils","vulns":[]}]"#,
            1,
        )
        .await;
        let query = |name: &str| {
            format!(r#"{{"package":{{"name":"{name}","ecosystem":"Go"}},"version":"1.1.0"}}"#)
        };
        let batch = server
            .mock("POST", "/v1/querybatch")
            .match_body(mockito::Matcher::JsonString(format!(
                r#"{{"queries":[{},{},{}]}}"#,
                query("github.com/masterminds/goutils"),
                query("github.com/Masterminds/goutils"),
                query("github.com/masterminds/GoUtils"),
            )))
            .with_body(format!(
                r#"{{"results":[{{}},{{"vulns":[{{"id":"{ID}","modified":"2024-01-01T00:00:00Z"}}]}},{{}}]}}"#
            ))
            .create_async()
            .await;
        server
            .mock("GET", format!("/v1/vulns/{ID}").as_str())
            .with_body(format!(
                r#"{{"id":"{ID}","modified":"2024-01-01T00:00:00Z"}}"#
            ))
            .create_async()
            .await;
        let written = "github.com/masterminds/goutils";

        let outcomes = client
            .scan(EcosystemId::Go, &[target(written, "1.1.0")], TEST_TIMEOUT)
            .await;

        index.assert_async().await;
        batch.assert_async().await;
        assert_eq!(outcomes.len(), 1);
        assert_matches!(
            outcomes.get(&crate::test_util::vuln_key(written)),
            Some(ScanOutcome::Vulnerable(_))
        );
    }

    #[tokio::test]
    async fn without_the_go_index_only_an_incompatible_version_stays_unconfirmed() {
        let (mut server, client) = mock_client().await;
        serve_go_index(&mut server, 500, "", 1).await;
        server
            .mock("POST", "/v1/querybatch")
            .with_body(r#"{"results":[{},{}]}"#)
            .create_async()
            .await;
        let incompatible = "github.com/azure/go-autorest";
        let tagged = "golang.org/x/net";

        let outcomes = client
            .scan(
                EcosystemId::Go,
                &[
                    target(incompatible, "14.2.0+incompatible"),
                    target(tagged, "0.33.0"),
                ],
                TEST_TIMEOUT,
            )
            .await;

        assert_matches!(
            outcomes.get(&crate::test_util::vuln_key(incompatible)),
            Some(ScanOutcome::Skipped(SkipReason::CanonicalNameUnconfirmed))
        );
        assert_matches!(
            outcomes.get(&crate::test_util::vuln_key(tagged)),
            Some(ScanOutcome::Clean)
        );
    }

    /// An operator endpoint that does not serve the index changes no result.
    #[tokio::test]
    async fn an_operator_endpoint_without_the_go_index_keeps_incompatible_versions_clean() {
        let mut server = mockito::Server::new_async().await;
        let endpoint = operator_endpoint(&server.url());
        let client = OsvClient::with_endpoint(Arc::new(HttpCache::new()), &endpoint);
        serve_go_index(&mut server, 404, "", 1).await;
        server
            .mock("POST", "/v1/querybatch")
            .with_body(r#"{"results":[{}]}"#)
            .expect(2)
            .create_async()
            .await;
        let tagged = "golang.org/x/net";
        let incompatible = "github.com/docker/docker";

        client
            .scan(EcosystemId::Go, &[target(tagged, "0.33.0")], TEST_TIMEOUT)
            .await;
        assert!(
            client.take_go_index_notice().is_none(),
            "nothing relies on it"
        );

        let outcomes = client
            .scan(
                EcosystemId::Go,
                &[target(incompatible, "24.0.7+incompatible")],
                TEST_TIMEOUT,
            )
            .await;

        assert_matches!(
            outcomes.get(&crate::test_util::vuln_key(incompatible)),
            Some(ScanOutcome::Clean)
        );
        assert!(client.take_go_index_notice().is_some());
        assert!(client.take_go_index_notice().is_none(), "given once");
    }

    /// Unlike the one-shot notice, the per-call report repeats, and only for the call that has
    /// the gap.
    #[tokio::test]
    async fn the_go_index_gap_is_observed_per_call() {
        let mut server = mockito::Server::new_async().await;
        let endpoint = operator_endpoint(&server.url());
        let client = OsvClient::with_endpoint(Arc::new(HttpCache::new()), &endpoint);
        serve_go_index(&mut server, 404, "", 1).await;
        server
            .mock("POST", "/v1/querybatch")
            .with_body(r#"{"results":[{}]}"#)
            .create_async()
            .await;
        let incompatible = [target("github.com/docker/docker", "24.0.7+incompatible")];
        let tagged = [target("golang.org/x/net", "0.33.0")];

        for _ in 0..2 {
            let (_, gap) =
                observe_go_index_gap(client.scan(EcosystemId::Go, &incompatible, TEST_TIMEOUT))
                    .await;
            assert_eq!(gap, Some(GoIndexNotice));
        }
        let (_, gap) =
            observe_go_index_gap(client.scan(EcosystemId::Go, &tagged, TEST_TIMEOUT)).await;

        assert_eq!(gap, None);
        assert!(client.take_go_index_notice().is_some(), "still due");
    }

    #[tokio::test]
    async fn concurrent_calls_do_not_see_each_others_go_index_gap() {
        let mut server = mockito::Server::new_async().await;
        let endpoint = operator_endpoint(&server.url());
        let client = OsvClient::with_endpoint(Arc::new(HttpCache::new()), &endpoint);
        serve_go_index(&mut server, 404, "", 1).await;
        server
            .mock("POST", "/v1/querybatch")
            .with_body(r#"{"results":[{}]}"#)
            .expect(2)
            .create_async()
            .await;
        let incompatible = [target("github.com/docker/docker", "24.0.7+incompatible")];
        let tagged = [target("golang.org/x/net", "0.33.0")];

        let ((_, with_gap), (_, without_gap)) = tokio::join!(
            observe_go_index_gap(client.scan(EcosystemId::Go, &incompatible, TEST_TIMEOUT)),
            observe_go_index_gap(client.scan(EcosystemId::Go, &tagged, TEST_TIMEOUT)),
        );

        assert_eq!((with_gap, without_gap), (Some(GoIndexNotice), None));
    }

    #[tokio::test]
    async fn the_public_endpoint_has_no_go_index_gap_to_report() {
        let (mut server, client) = mock_client().await;
        serve_go_index(&mut server, 500, "", 1).await;
        server
            .mock("POST", "/v1/querybatch")
            .with_body(r#"{"results":[{}]}"#)
            .create_async()
            .await;
        let incompatible = [target("github.com/docker/docker", "24.0.7+incompatible")];

        let (_, gap) =
            observe_go_index_gap(client.scan(EcosystemId::Go, &incompatible, TEST_TIMEOUT)).await;

        assert_eq!(gap, None);
    }

    #[tokio::test]
    async fn a_module_absent_from_the_index_is_queried_under_its_published_spelling() {
        let (mut server, client) = mock_client().await;
        serve_go_index(&mut server, 200, "[]", 1).await;
        let batch = server
            .mock("POST", "/v1/querybatch")
            .match_body(mockito::Matcher::Regex(
                "github.com/KubeOperator/KubeOperator".to_string(),
            ))
            .with_body(r#"{"results":[{},{}]}"#)
            .create_async()
            .await;

        client
            .scan(
                EcosystemId::Go,
                &[target(
                    "github.com/kubeoperator/kubeoperator",
                    "3.0.0+incompatible",
                )],
                TEST_TIMEOUT,
            )
            .await;

        batch.assert_async().await;
    }

    #[tokio::test]
    async fn only_a_go_scan_loads_the_module_index() {
        let (mut server, client) = mock_client().await;
        let index = serve_go_index(&mut server, 200, "[]", 0).await;
        server
            .mock("POST", "/v1/querybatch")
            .with_body(r#"{"results":[{}]}"#)
            .create_async()
            .await;

        client
            .scan(
                EcosystemId::Npm,
                &[target("left-pad", "1.0.0")],
                TEST_TIMEOUT,
            )
            .await;

        index.assert_async().await;
    }

    #[test]
    fn compare_version_strings_orders_numerically() {
        let mut versions = vec![
            "0.2.10".to_string(),
            "0.2.2".to_string(),
            "0.2.23".to_string(),
            "0.2.0".to_string(),
        ];
        versions.sort_by(|a, b| compare_version_strings(a, b));
        assert_eq!(versions, vec!["0.2.0", "0.2.2", "0.2.10", "0.2.23"]);
    }

    /// A PEP 440 release candidate must never outrank its own release when the leading
    /// numeric dot-segments tie — a bare lexicographic fallback puts `2.2.0rc0` after
    /// `2.2.0` (longer string, same prefix), which would let a pre-release "win" as
    /// `recommended_fix`'s target.
    #[test]
    fn compare_version_strings_prefers_plain_release_over_same_prefix_prerelease() {
        assert_eq!(
            compare_version_strings("2.2.0", "2.2.0rc0"),
            std::cmp::Ordering::Greater
        );
        assert_eq!(
            compare_version_strings("2.2.0rc0", "2.2.0"),
            std::cmp::Ordering::Less
        );

        let mut versions = vec!["2.2.0rc0".to_string(), "2.2.0".to_string()];
        versions.sort_by(|a, b| compare_version_strings(a, b));
        assert_eq!(versions, vec!["2.2.0rc0", "2.2.0"]);
    }

    /// impl-critic S1: the undotted-suffix case above (`2.2.0rc0`) is not representative —
    /// SemVer's own spec (and Cargo/npm/NuGet, which follow it) always separates a pre-release
    /// identifier with a `-`, usually followed by further dot segments. A fix must not only
    /// tie-break on the exact leading digit segments matching; it must recognize that
    /// `"2.0.0-rc.1"`'s *release* is `2.0.0`, the same as bare `"2.0.0"`.
    #[test]
    fn compare_version_strings_prefers_plain_release_over_dotted_semver_prerelease() {
        assert_eq!(
            compare_version_strings("2.0.0", "2.0.0-rc.1"),
            std::cmp::Ordering::Greater
        );
        assert_eq!(
            compare_version_strings("1.0.0", "1.0.0-beta.2"),
            std::cmp::Ordering::Greater
        );

        let mut versions = vec!["2.0.0-rc.1".to_string(), "2.0.0".to_string()];
        versions.sort_by(|a, b| compare_version_strings(a, b));
        assert_eq!(versions, vec!["2.0.0-rc.1", "2.0.0"]);
    }

    /// impl-critic S1: PEP 440's `.dev0`/`rc1.dev0` and Go's pseudo-version suffixes are also
    /// dotted or hyphen-separated past the release segments — the same bug class as the SemVer
    /// case above, for different ecosystems.
    #[test]
    fn compare_version_strings_prefers_plain_release_over_pep440_and_go_pseudo_suffixes() {
        assert_eq!(
            compare_version_strings("2.2.0", "2.2.0.dev0"),
            std::cmp::Ordering::Greater
        );
        assert_eq!(
            compare_version_strings("2.2.0", "2.2.0rc1.dev0"),
            std::cmp::Ordering::Greater
        );
        assert_eq!(
            compare_version_strings("1.2.4", "1.2.4-0.20210101000000-abcdef123456"),
            std::cmp::Ordering::Greater
        );
    }

    /// Tester gap: an unrelated, lower pre-release must still lose to a higher plain release
    /// purely on the leading numeric segments — the plain-release tie-break must only kick in
    /// once the release segments already tie, never override a genuine version difference.
    #[test]
    fn compare_version_strings_numeric_ordering_still_wins_over_prerelease_tiebreak() {
        assert_eq!(
            compare_version_strings("2.2.0", "1.9.0rc1"),
            std::cmp::Ordering::Greater
        );
    }

    /// Code-review regression: without stripping a leading `v`/`V` tag-prefix marker first,
    /// the marker itself was the first non-digit-non-dot character in the whole string, so
    /// `release_prefix` collapsed to empty for both operands and the comparison fell through to
    /// a purely lexicographic (character-by-character) compare — wrongly ranking `v1.20.3`
    /// below `v1.3.10` (`'2' < '3'` at the second character) even though `20 > 3`.
    #[test]
    fn compare_version_strings_strips_leading_tag_prefix_before_ranking() {
        assert_eq!(
            compare_version_strings("v1.20.3", "v1.3.10"),
            std::cmp::Ordering::Greater
        );
        assert_eq!(
            compare_version_strings("V1.20.3", "v1.3.10"),
            std::cmp::Ordering::Greater
        );

        let mut versions = vec!["v1.3.10".to_string(), "v1.20.3".to_string()];
        versions.sort_by(|a, b| compare_version_strings(a, b));
        assert_eq!(versions, vec!["v1.3.10", "v1.20.3"]);
    }

    #[tokio::test]
    async fn scan_empty_input_returns_empty_map() {
        let client = client();
        let outcomes = client.scan(EcosystemId::Cargo, &[], TEST_TIMEOUT).await;
        assert!(outcomes.is_empty());
    }

    #[tokio::test]
    async fn check_candidates_empty_input_returns_empty_map() {
        let client = client();
        let statuses = client
            .check_candidates(EcosystemId::Cargo, &[], TEST_TIMEOUT)
            .await;
        assert!(statuses.is_empty());
    }

    #[tokio::test]
    async fn scan_via_operator_endpoint_uses_its_base_path() {
        let mut server = mockito::Server::new_async().await;
        let endpoint = operator_endpoint(&format!("{}/mirror/", server.url()));
        let client = OsvClient::with_endpoint(Arc::new(HttpCache::new()), &endpoint);
        let mock = server
            .mock("POST", "/mirror/v1/querybatch")
            .with_status(200)
            .with_body(r#"{"results":[{}]}"#)
            .create_async()
            .await;

        let outcomes = client
            .scan(
                EcosystemId::Npm,
                &[target("left-pad", "1.0.0")],
                TEST_TIMEOUT,
            )
            .await;

        mock.assert_async().await;
        assert_matches!(
            outcomes.get(&crate::test_util::vuln_key("left-pad")),
            Some(ScanOutcome::Clean)
        );
    }

    #[tokio::test]
    async fn scan_via_operator_endpoint_does_not_follow_redirects_off_origin() {
        let mut elsewhere = mockito::Server::new_async().await;
        let landed = elsewhere
            .mock("POST", "/v1/querybatch")
            .with_status(200)
            .with_body(r#"{"results":[{}]}"#)
            .expect(0)
            .create_async()
            .await;
        let mut server = mockito::Server::new_async().await;
        let endpoint = operator_endpoint(&server.url());
        let client = OsvClient::with_endpoint(Arc::new(HttpCache::new()), &endpoint);
        let _redirect = server
            .mock("POST", "/v1/querybatch")
            .with_status(307)
            .with_header("location", &format!("{}/v1/querybatch", elsewhere.url()))
            .create_async()
            .await;

        let outcomes = client
            .scan(
                EcosystemId::Npm,
                &[target("left-pad", "1.0.0")],
                TEST_TIMEOUT,
            )
            .await;

        landed.assert_async().await;
        assert!(!matches!(
            outcomes.get(&crate::test_util::vuln_key("left-pad")),
            Some(ScanOutcome::Clean)
        ));
    }

    fn operator_endpoint(url: &str) -> OsvEndpoint {
        OsvEndpoint::from_env(&crate::net_policy::MapEnv::new().with_var(OSV_BASE_URL_ENV, url))
            .unwrap()
    }

    #[tokio::test]
    async fn scan_all_clean_batch_result() {
        let (mut server, client) = mock_client().await;
        let _m = server
            .mock("POST", "/v1/querybatch")
            .with_status(200)
            .with_body(r#"{"results":[{}]}"#)
            .create_async()
            .await;

        let targets = vec![target("left-pad", "1.0.0")];
        let outcomes = client.scan(EcosystemId::Npm, &targets, TEST_TIMEOUT).await;

        assert_eq!(outcomes.len(), 1);
        assert_matches!(
            outcomes.get(&crate::test_util::vuln_key("left-pad")),
            Some(ScanOutcome::Clean)
        );
    }

    #[tokio::test]
    async fn scan_batch_http_400_skips_whole_chunk() {
        let (mut server, client) = mock_client().await;
        let _m = server
            .mock("POST", "/v1/querybatch")
            .with_status(400)
            .with_body(r#"{"code":3,"message":"error in query at index 0"}"#)
            .create_async()
            .await;

        let targets = vec![target("a", "1.0.0"), target("b", "1.0.0")];
        let outcomes = client.scan(EcosystemId::Npm, &targets, TEST_TIMEOUT).await;

        assert_eq!(outcomes.len(), 2);
        for key in ["a", "b"] {
            assert_matches!(
                outcomes.get(&crate::test_util::vuln_key(key)),
                Some(ScanOutcome::Skipped(SkipReason::QueryFailed))
            );
        }
    }

    #[tokio::test]
    async fn scan_malformed_batch_json_skips_whole_chunk() {
        let (mut server, client) = mock_client().await;
        let _m = server
            .mock("POST", "/v1/querybatch")
            .with_status(200)
            .with_body("not json")
            .create_async()
            .await;

        let targets = vec![target("a", "1.0.0")];
        let outcomes = client.scan(EcosystemId::Npm, &targets, TEST_TIMEOUT).await;

        assert_matches!(
            outcomes.get(&crate::test_util::vuln_key("a")),
            Some(ScanOutcome::Skipped(SkipReason::QueryFailed))
        );
    }

    #[tokio::test]
    async fn scan_deeply_nested_batch_json_skips_whole_chunk() {
        // #430: a deeply nested array must be rejected by the depth guard before
        // `serde_json::from_slice` sees it — cheaper than relying on serde_json's own limit.
        let (mut server, client) = mock_client().await;
        let deeply_nested = format!(
            "{}1{}",
            "[".repeat(crate::parser::MAX_JSON_NESTING_DEPTH + 1),
            "]".repeat(crate::parser::MAX_JSON_NESTING_DEPTH + 1)
        );
        let _m = server
            .mock("POST", "/v1/querybatch")
            .with_status(200)
            .with_body(format!(
                r#"{{"results":[{{"vulns":[{{"id":"ADV-1","modified":"2023-01-01T00:00:00Z","database_specific":{deeply_nested}}}]}}]}}"#
            ))
            .create_async()
            .await;

        let targets = vec![target("pkg", "1.0.0")];
        let outcomes = client.scan(EcosystemId::Npm, &targets, TEST_TIMEOUT).await;

        assert_matches!(
            outcomes.get(&crate::test_util::vuln_key("pkg")),
            Some(ScanOutcome::Skipped(SkipReason::QueryFailed))
        );
    }

    #[tokio::test]
    async fn scan_result_count_mismatch_drops_whole_chunk() {
        let (mut server, client) = mock_client().await;
        // Two queries sent, only one result returned.
        let _m = server
            .mock("POST", "/v1/querybatch")
            .with_status(200)
            .with_body(r#"{"results":[{}]}"#)
            .create_async()
            .await;

        let targets = vec![target("a", "1.0.0"), target("b", "1.0.0")];
        let outcomes = client.scan(EcosystemId::Npm, &targets, TEST_TIMEOUT).await;

        for key in ["a", "b"] {
            assert_matches!(
                outcomes.get(&crate::test_util::vuln_key(key)),
                Some(ScanOutcome::Skipped(SkipReason::QueryFailed))
            );
        }
    }

    #[tokio::test]
    async fn scan_over_chunk_size_input_issues_exactly_two_batch_requests() {
        let (mut server, client) = mock_client().await;

        let n = BATCH_CHUNK_SIZE + 1;
        let targets: Vec<ScanTarget> = (0..n)
            .map(|i| target(&format!("pkg-{i}"), "1.0.0"))
            .collect();

        let call_count = Arc::new(AtomicUsize::new(0));
        let call_count_clone = Arc::clone(&call_count);

        let batch = server
            .mock("POST", "/v1/querybatch")
            .with_status(200)
            .with_body_from_request(move |req| {
                call_count_clone.fetch_add(1, Ordering::SeqCst);
                let body = req.body().expect("request body");
                let parsed: serde_json::Value =
                    serde_json::from_slice(body).expect("valid JSON request body");
                let count = parsed["queries"].as_array().map_or(0, Vec::len);
                let results = vec!["{}"; count].join(",");
                format!(r#"{{"results":[{results}]}}"#).into_bytes()
            })
            .expect(2)
            .create_async()
            .await;

        let outcomes = client.scan(EcosystemId::Npm, &targets, TEST_TIMEOUT).await;

        assert_eq!(outcomes.len(), n);
        assert!(outcomes.values().all(|o| matches!(o, ScanOutcome::Clean)));
        batch.assert_async().await;
        assert_eq!(
            call_count.load(Ordering::SeqCst),
            2,
            "a >1000-entry scan must issue exactly two chunked batch requests"
        );
    }

    #[tokio::test]
    async fn scan_deadline_exceeded_before_first_chunk_marks_everything_query_failed() {
        let (_server, client) = mock_client().await;
        // No mock registered at all: `client` still points at a live mockito
        // server with no matching route, so a would-be request 404s — but
        // the zero-duration deadline must make `resolve` bail before ever
        // sending it, proving the deadline check runs before network I/O.
        let targets = vec![target("a", "1.0.0"), target("b", "1.0.0")];
        let outcomes = client
            .scan(EcosystemId::Npm, &targets, Duration::from_secs(0))
            .await;

        for key in ["a", "b"] {
            assert_matches!(
                outcomes.get(&crate::test_util::vuln_key(key)),
                Some(ScanOutcome::Skipped(SkipReason::QueryFailed))
            );
        }
    }

    #[tokio::test]
    async fn scan_filters_affected_entries_to_the_queried_package() {
        // Critique S3: a record can cover several unrelated packages sharing
        // one advisory id (e.g. log4j-core/log4j-api). Only the entry whose
        // `package` matches the queried package must contribute
        // fixed_versions/severity.
        let (mut server, client) = mock_client().await;
        let _batch = server
            .mock("POST", "/v1/querybatch")
            .with_status(200)
            .with_body(
                r#"{"results":[{"vulns":[{"id":"GHSA-cross-pkg","modified":"2023-01-01T00:00:00Z"}]}]}"#,
            )
            .create_async()
            .await;
        let _record = server
            .mock("GET", "/v1/vulns/GHSA-cross-pkg")
            .with_status(200)
            .with_body(
                r#"{"id":"GHSA-cross-pkg","modified":"2023-01-01T00:00:00Z",
                   "affected":[
                     {"package":{"name":"log4j-api","ecosystem":"Maven"},
                      "ecosystem_specific":{"severity":"LOW"},
                      "ranges":[{"type":"ECOSYSTEM","events":[{"fixed":"1.0.0"}]}]},
                     {"package":{"name":"log4j-core","ecosystem":"Maven"},
                      "ecosystem_specific":{"severity":"CRITICAL"},
                      "ranges":[{"type":"ECOSYSTEM","events":[{"fixed":"2.17.1"}]}]}
                   ]}"#,
            )
            .create_async()
            .await;

        let targets = vec![target("log4j-core", "2.14.1")];
        let outcomes = client
            .scan(EcosystemId::Maven, &targets, TEST_TIMEOUT)
            .await;

        let Some(ScanOutcome::Vulnerable(dv)) =
            outcomes.get(&crate::test_util::vuln_key("log4j-core"))
        else {
            panic!("expected Vulnerable outcome");
        };
        // Must pick up log4j-core's own severity/fix, not log4j-api's.
        assert_eq!(dv.advisories.items()[0].severity, VulnSeverity::Critical);
        assert_eq!(
            dv.advisories.items()[0].fixed_versions,
            vec![OsvVersion::new("2.17.1")]
        );
    }

    const GHA_UNVERSIONED_BODY: &str = r#"{"results":[{"vulns":[{"id":"GHSA-cxww-7g56-2vh6","modified":"2025-01-22T17:31:55Z"}]}]}"#;
    const GHA_RECORD_BODY: &str = r#"{"id":"GHSA-cxww-7g56-2vh6","modified":"2025-01-22T17:31:55Z",
        "affected":[{"package":{"name":"actions/download-artifact","ecosystem":"GitHub Actions"},
        "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"4.0.0"},{"fixed":"4.1.3"}]}]}]}"#;

    async fn scan_gha(version: &str) -> ScanOutcome {
        let (mut server, client) = mock_client().await;
        let _batch = server
            .mock("POST", "/v1/querybatch")
            .match_request(|req| {
                !req.utf8_lossy_body()
                    .is_ok_and(|b| b.contains("\"version\""))
            })
            .with_status(200)
            .with_body(GHA_UNVERSIONED_BODY)
            .create_async()
            .await;
        let _record = server
            .mock("GET", "/v1/vulns/GHSA-cxww-7g56-2vh6")
            .with_status(200)
            .with_body(GHA_RECORD_BODY)
            .create_async()
            .await;
        let targets = vec![target("actions/download-artifact", version)];
        let mut outcomes = client
            .scan(EcosystemId::GithubActions, &targets, TEST_TIMEOUT)
            .await;
        outcomes
            .remove(&crate::test_util::vuln_key("actions/download-artifact"))
            .expect("one outcome per target")
    }

    #[tokio::test]
    async fn gha_unversioned_query_matches_in_range_version_locally() {
        let ScanOutcome::Vulnerable(dv) = scan_gha("4.1.2").await else {
            panic!("expected Vulnerable");
        };
        assert_eq!(
            dv.advisories.items()[0].id().as_str(),
            "GHSA-cxww-7g56-2vh6"
        );
    }

    #[tokio::test]
    async fn gha_unversioned_query_is_clean_for_out_of_range_version() {
        assert_matches!(scan_gha("4.1.3").await, ScanOutcome::Clean);
    }

    const CODEQL_STUBS_BODY: &str = r#"{"results":[{"vulns":[{"id":"GHSA-vqf5-2xx6-9wfm","modified":"2025-02-03T00:00:00Z"}]}]}"#;
    const CODEQL_RECORD_BODY: &str = r#"{"id":"GHSA-vqf5-2xx6-9wfm","modified":"2025-02-03T00:00:00Z",
        "affected":[
        {"package":{"name":"github/codeql-action","ecosystem":"GitHub Actions"},
         "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"3.26.11"},{"fixed":"3.28.3"}]}],
         "database_specific":{"last_known_affected_version_range":"<= 3.28.2"}},
        {"package":{"name":"github/codeql-action","ecosystem":"GitHub Actions"},
         "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"2.26.11"}]}],
         "database_specific":{"last_known_affected_version_range":"< 3.0.0"}}]}"#;

    /// #1707: the open-ended `introduced: 2.26.11` entry is capped by its
    /// `last_known_affected_version_range`, so neither the fix nor v4 is flagged.
    #[tokio::test]
    async fn gha_open_ended_range_honors_last_known_affected_version_range() {
        for (version, vulnerable) in [
            ("3.28.2", true),
            ("2.30.0", true),
            ("3.28.3", false),
            ("4.38.2", false),
        ] {
            let (mut server, client) = mock_client().await;
            let _batch = server
                .mock("POST", "/v1/querybatch")
                .with_status(200)
                .with_body(CODEQL_STUBS_BODY)
                .create_async()
                .await;
            let _record = server
                .mock("GET", "/v1/vulns/GHSA-vqf5-2xx6-9wfm")
                .with_status(200)
                .with_body(CODEQL_RECORD_BODY)
                .create_async()
                .await;
            let targets = vec![target("github/codeql-action", version)];
            let mut outcomes = client
                .scan(EcosystemId::GithubActions, &targets, TEST_TIMEOUT)
                .await;
            let outcome = outcomes
                .remove(&crate::test_util::vuln_key("github/codeql-action"))
                .expect("one outcome per target");
            if vulnerable {
                assert_matches!(outcome, ScanOutcome::Vulnerable(_), "{version}");
            } else {
                assert_matches!(outcome, ScanOutcome::Clean, "{version}");
            }
        }
    }

    fn provisional_target(name: &str, version: &str) -> ScanTarget {
        ScanTarget::new(
            crate::test_util::vuln_key(name),
            OsvQueryName::Provisional(OsvPackageName::new(name).unwrap()),
            OsvVersion::new(version),
            ConcreteVersion::new(version),
        )
    }

    async fn scan_gha_provisional(version: &str, batch_body: &str) -> ScanOutcome {
        let (mut server, client) = mock_client().await;
        let _batch = server
            .mock("POST", "/v1/querybatch")
            .with_status(200)
            .with_body(batch_body)
            .create_async()
            .await;
        let _record = server
            .mock("GET", "/v1/vulns/GHSA-cxww-7g56-2vh6")
            .with_status(200)
            .with_body(GHA_RECORD_BODY)
            .create_async()
            .await;
        let targets = vec![provisional_target("actions/download-artifact", version)];
        let mut outcomes = client
            .scan(EcosystemId::GithubActions, &targets, TEST_TIMEOUT)
            .await;
        outcomes
            .remove(&crate::test_util::vuln_key("actions/download-artifact"))
            .expect("one outcome per target")
    }

    /// #1694: a hit under an unconfirmed name is authoritative.
    #[tokio::test]
    async fn provisional_name_positive_hit_stays_vulnerable() {
        assert_matches!(
            scan_gha_provisional("4.1.2", GHA_UNVERSIONED_BODY).await,
            ScanOutcome::Vulnerable(_)
        );
    }

    /// #1694: an empty answer, or one whose records do not affect the version, is never clean.
    #[tokio::test]
    async fn provisional_name_clean_result_is_downgraded_to_unconfirmed() {
        for body in [GHA_UNVERSIONED_BODY, r#"{"results":[{}]}"#] {
            let version = if body == GHA_UNVERSIONED_BODY {
                "4.1.3"
            } else {
                "4.1.2"
            };
            assert_matches!(
                scan_gha_provisional(version, body).await,
                ScanOutcome::Skipped(SkipReason::CanonicalNameUnconfirmed),
                "body={body}"
            );
        }
    }

    /// #1694: a failed query stays `QueryFailed`, and the cached second scan downgrades the
    /// same way as the first.
    #[tokio::test]
    async fn provisional_name_query_failure_and_cached_rescan() {
        let (mut server, client) = mock_client().await;
        let failing = server
            .mock("POST", "/v1/querybatch")
            .with_status(500)
            .expect_at_least(1)
            .create_async()
            .await;
        let targets = [provisional_target("actions/download-artifact", "4.1.2")];
        let key = crate::test_util::vuln_key("actions/download-artifact");
        let outcomes = client
            .scan(EcosystemId::GithubActions, &targets, TEST_TIMEOUT)
            .await;
        assert_matches!(
            outcomes.get(&key),
            Some(ScanOutcome::Skipped(SkipReason::QueryFailed))
        );
        failing.remove_async().await;

        let batch = server
            .mock("POST", "/v1/querybatch")
            .with_status(200)
            .with_body(r#"{"results":[{}]}"#)
            .expect(1)
            .create_async()
            .await;
        for _ in 0..2 {
            let outcomes = client
                .scan(EcosystemId::GithubActions, &targets, TEST_TIMEOUT)
                .await;
            assert_matches!(
                outcomes.get(&key),
                Some(ScanOutcome::Skipped(SkipReason::CanonicalNameUnconfirmed))
            );
        }
        batch.assert_async().await;
    }

    /// #1694: a record filed under a different casing than the provisional written name does
    /// not describe it, so the answer is unconfirmed, not vulnerable and not clean.
    #[tokio::test]
    async fn provisional_name_record_for_other_casing_is_skipped() {
        let (mut server, client) = mock_client().await;
        let _batch = server
            .mock("POST", "/v1/querybatch")
            .with_status(200)
            .with_body(GHA_UNVERSIONED_BODY)
            .create_async()
            .await;
        let _record = server
            .mock("GET", "/v1/vulns/GHSA-cxww-7g56-2vh6")
            .with_status(200)
            .with_body(
                GHA_RECORD_BODY.replace("actions/download-artifact", "Actions/Download-Artifact"),
            )
            .create_async()
            .await;
        let targets = [provisional_target("actions/download-artifact", "4.1.2")];
        let outcomes = client
            .scan(EcosystemId::GithubActions, &targets, TEST_TIMEOUT)
            .await;
        assert_matches!(
            outcomes.get(&crate::test_util::vuln_key("actions/download-artifact")),
            Some(ScanOutcome::Skipped(SkipReason::UnevaluableAdvisoryRange))
        );
    }

    /// #1694: `check_candidates` shares `resolve`, so a provisional candidate is never
    /// reported clean either.
    #[tokio::test]
    async fn provisional_name_candidate_check_is_unverified_not_clean() {
        let (mut server, client) = mock_client().await;
        let _batch = server
            .mock("POST", "/v1/querybatch")
            .with_status(200)
            .with_body(r#"{"results":[{}]}"#)
            .create_async()
            .await;
        let statuses = client
            .check_candidates(
                EcosystemId::GithubActions,
                &[provisional_target("actions/download-artifact", "4.1.2")],
                TEST_TIMEOUT,
            )
            .await;
        assert_matches!(
            statuses.get(&crate::test_util::vuln_key("actions/download-artifact")),
            Some(UpgradeStatus::CandidateUnverified {
                reason: SkipReason::CanonicalNameUnconfirmed,
                ..
            })
        );
    }

    /// #1694: with duplicate keys the first-seen target decides, matching which one is queried.
    #[tokio::test]
    async fn provisional_downgrade_follows_first_seen_duplicate_key() {
        for (first_provisional, expected_clean) in [(false, true), (true, false)] {
            let (mut server, client) = mock_client().await;
            let _batch = server
                .mock("POST", "/v1/querybatch")
                .with_status(200)
                .with_body(r#"{"results":[{}]}"#)
                .create_async()
                .await;
            let confirmed = target("actions/download-artifact", "4.1.2");
            let provisional = provisional_target("actions/download-artifact", "4.1.2");
            let targets = if first_provisional {
                [provisional, confirmed]
            } else {
                [confirmed, provisional]
            };
            let outcomes = client
                .scan(EcosystemId::GithubActions, &targets, TEST_TIMEOUT)
                .await;
            let outcome = outcomes.get(&crate::test_util::vuln_key("actions/download-artifact"));
            if expected_clean {
                assert_matches!(outcome, Some(ScanOutcome::Clean));
            } else {
                assert_matches!(
                    outcome,
                    Some(ScanOutcome::Skipped(SkipReason::CanonicalNameUnconfirmed))
                );
            }
        }
    }

    #[tokio::test]
    async fn gha_non_semver_version_is_skipped_without_querying() {
        let (_server, client) = mock_client().await;
        for version in ["4", "main", "1234567890abcdef1234567890abcdef12345678"] {
            let targets = vec![target("actions/download-artifact", version)];
            let outcomes = client
                .scan(EcosystemId::GithubActions, &targets, TEST_TIMEOUT)
                .await;
            assert_matches!(
                outcomes.get(&crate::test_util::vuln_key("actions/download-artifact")),
                Some(ScanOutcome::Skipped(SkipReason::UnmatchableVersion))
            );
        }
    }

    #[tokio::test]
    async fn gha_unevaluable_range_is_skipped_not_clean() {
        let (mut server, client) = mock_client().await;
        let _batch = server
            .mock("POST", "/v1/querybatch")
            .with_status(200)
            .with_body(GHA_UNVERSIONED_BODY)
            .create_async()
            .await;
        let _record = server
            .mock("GET", "/v1/vulns/GHSA-cxww-7g56-2vh6")
            .with_status(200)
            .with_body(
                r#"{"id":"GHSA-cxww-7g56-2vh6","modified":"2025-01-22T17:31:55Z",
                "affected":[{"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"not-a-version"}]}]}]}"#,
            )
            .create_async()
            .await;
        let targets = vec![target("actions/download-artifact", "4.1.2")];
        let outcomes = client
            .scan(EcosystemId::GithubActions, &targets, TEST_TIMEOUT)
            .await;
        assert_matches!(
            outcomes.get(&crate::test_util::vuln_key("actions/download-artifact")),
            Some(ScanOutcome::Skipped(SkipReason::UnevaluableAdvisoryRange))
        );
    }

    fn gha_record(id: &str, affected_events: &str) -> String {
        format!(
            r#"{{"id":"{id}","modified":"2025-01-01T00:00:00Z","affected":[{{"package":{{"name":"actions/download-artifact","ecosystem":"GitHub Actions"}},"ranges":[{{"type":"ECOSYSTEM","events":{affected_events}}}]}}]}}"#
        )
    }

    #[tokio::test]
    async fn gha_bare_major_fixed_bound_is_matched() {
        let (mut server, client) = mock_client().await;
        let _batch = server
            .mock("POST", "/v1/querybatch")
            .with_status(200)
            .with_body(GHA_UNVERSIONED_BODY)
            .create_async()
            .await;
        let _record = server
            .mock("GET", "/v1/vulns/GHSA-cxww-7g56-2vh6")
            .with_status(200)
            .with_body(gha_record(
                "GHSA-cxww-7g56-2vh6",
                r#"[{"introduced":"0"},{"fixed":"2"}]"#,
            ))
            .create_async()
            .await;
        let targets = vec![target("actions/download-artifact", "1.0.0")];
        let outcomes = client
            .scan(EcosystemId::GithubActions, &targets, TEST_TIMEOUT)
            .await;
        assert_matches!(
            outcomes.get(&crate::test_util::vuln_key("actions/download-artifact")),
            Some(ScanOutcome::Vulnerable(_))
        );
    }

    #[tokio::test]
    async fn gha_mixed_batch_queries_only_matchable_targets() {
        let (mut server, client) = mock_client().await;
        let batch = server
            .mock("POST", "/v1/querybatch")
            .match_request(|req| {
                req.utf8_lossy_body().is_ok_and(|b| {
                    b.contains("actions/download-artifact") && !b.contains("floating-pin")
                })
            })
            .with_status(200)
            .with_body(r#"{"results":[{}]}"#)
            .expect(1)
            .create_async()
            .await;
        let targets = vec![
            target("floating-pin", "v4"),
            target("actions/download-artifact", "4.1.2"),
        ];
        let outcomes = client
            .scan(EcosystemId::GithubActions, &targets, TEST_TIMEOUT)
            .await;
        batch.assert_async().await;
        assert_matches!(
            outcomes.get(&crate::test_util::vuln_key("floating-pin")),
            Some(ScanOutcome::Skipped(SkipReason::UnmatchableVersion))
        );
        assert_matches!(
            outcomes.get(&crate::test_util::vuln_key("actions/download-artifact")),
            Some(ScanOutcome::Clean)
        );
    }

    struct IdentityNaming;
    impl crate::lsp_helpers::SourcePolicy for IdentityNaming {}
    impl crate::lsp_helpers::OsvNaming for IdentityNaming {}

    fn with_sibling_tags(target: ScanTarget, primary: &str, siblings: &[&str]) -> ScanTarget {
        let versions = crate::lsp_helpers::InUseVersions::for_test(
            ConcreteVersion::new(primary),
            siblings.iter().map(|s| ConcreteVersion::new(*s)).collect(),
        );
        target.with_siblings(&versions, &IdentityNaming)
    }

    async fn gha_sibling_fixture(events: &str) -> (mockito::ServerGuard, OsvClient) {
        let (mut server, client) = mock_client().await;
        server
            .mock("POST", "/v1/querybatch")
            .with_status(200)
            .with_body(GHA_UNVERSIONED_BODY)
            .create_async()
            .await;
        server
            .mock("GET", "/v1/vulns/GHSA-cxww-7g56-2vh6")
            .with_status(200)
            .with_body(gha_record("GHSA-cxww-7g56-2vh6", events))
            .create_async()
            .await;
        (server, client)
    }

    async fn scan_gha_with_siblings(primary: &str, siblings: &[&str], events: &str) -> ScanOutcome {
        let (_server, client) = gha_sibling_fixture(events).await;
        let targets = vec![with_sibling_tags(
            target("actions/download-artifact", primary),
            primary,
            siblings,
        )];
        let mut outcomes = client
            .scan(EcosystemId::GithubActions, &targets, TEST_TIMEOUT)
            .await;
        outcomes
            .remove(&crate::test_util::vuln_key("actions/download-artifact"))
            .expect("one outcome per target")
    }

    /// #1727: a candidate affected only through a sibling tag is a vulnerable candidate, and the
    /// status keeps the candidate's own version.
    #[tokio::test]
    async fn check_candidates_sibling_only_hit_is_candidate_vulnerable() {
        let (_server, client) =
            gha_sibling_fixture(r#"[{"introduced":"4.9.0"},{"fixed":"4.9.1"}]"#).await;
        let candidate = target("actions/download-artifact", "4.8.0").with_siblings(
            &crate::lsp_helpers::CandidateSiblings::for_test(vec![ConcreteVersion::new("4.9.0")]),
            &IdentityNaming,
        );
        let statuses = client
            .check_candidates(EcosystemId::GithubActions, &[candidate], TEST_TIMEOUT)
            .await;
        let Some(UpgradeStatus::CandidateVulnerable {
            version,
            via_sibling_tags,
            ..
        }) = statuses.get(&crate::test_util::vuln_key("actions/download-artifact"))
        else {
            panic!("expected CandidateVulnerable: {statuses:?}");
        };
        assert_eq!(version.as_str(), "4.8.0");
        let tags: Vec<&str> = via_sibling_tags
            .as_ref()
            .expect("the only advisory matched through a sibling")
            .iter()
            .map(ConcreteVersion::as_str)
            .collect();
        assert_eq!(tags, ["4.9.0"]);
    }

    /// #1727: a candidate without sibling hits stays clean.
    #[tokio::test]
    async fn check_candidates_unrelated_sibling_is_candidate_clean() {
        let (_server, client) = gha_sibling_fixture(r#"[{"introduced":"5.0.0"}]"#).await;
        let candidate = target("actions/download-artifact", "4.8.0").with_siblings(
            &crate::lsp_helpers::CandidateSiblings::for_test(vec![ConcreteVersion::new("4.9.0")]),
            &IdentityNaming,
        );
        let statuses = client
            .check_candidates(EcosystemId::GithubActions, &[candidate], TEST_TIMEOUT)
            .await;
        assert_matches!(
            statuses.get(&crate::test_util::vuln_key("actions/download-artifact")),
            Some(UpgradeStatus::CandidateClean { .. })
        );
    }

    /// #1709: an advisory fixed in the sibling's release still affects the primary; nothing is
    /// attributed to the sibling.
    #[tokio::test]
    async fn gha_sibling_scan_fixed_in_sibling_release_matches_primary_only() {
        let ScanOutcome::Vulnerable(dv) = scan_gha_with_siblings(
            "4.8.0",
            &["4.9.0"],
            r#"[{"introduced":"0"},{"fixed":"4.9.0"}]"#,
        )
        .await
        else {
            panic!("expected Vulnerable");
        };
        assert!(!dv.has_sibling_matches());
    }

    /// #1709: an advisory introduced in the sibling's release used to be missed (Clean) and is
    /// now reported with the sibling named.
    #[tokio::test]
    async fn gha_sibling_scan_introduced_in_sibling_release_is_flagged_with_the_tag() {
        let ScanOutcome::Vulnerable(dv) = scan_gha_with_siblings(
            "4.8.0",
            &["4.9.0"],
            r#"[{"introduced":"4.9.0"},{"fixed":"4.9.1"}]"#,
        )
        .await
        else {
            panic!("expected Vulnerable");
        };
        let tags: Vec<&str> = dv
            .sibling_match(&crate::test_util::osv_id("GHSA-cxww-7g56-2vh6"))
            .expect("sibling-only advisory is attributed")
            .iter()
            .map(ConcreteVersion::as_str)
            .collect();
        assert_eq!(tags, ["4.9.0"]);
    }

    async fn scan_stand_in_primary(stand_in: PrimaryRole, events: &str) -> ScanOutcome {
        let (_server, client) = gha_sibling_fixture(events).await;
        let mut stand_in_target = with_sibling_tags(
            target("actions/download-artifact", "5.0.0"),
            "5.0.0",
            &["5.1.0"],
        );
        if stand_in == PrimaryRole::StandIn {
            stand_in_target = stand_in_target.with_stand_in_primary();
        }
        client
            .scan(EcosystemId::GithubActions, &[stand_in_target], TEST_TIMEOUT)
            .await
            .remove(&crate::test_util::vuln_key("actions/download-artifact"))
            .expect("one outcome per target")
    }

    /// #1719: a match on a stand-in primary is attributed to that release tag, like a
    /// sibling-only match.
    #[tokio::test]
    async fn stand_in_primary_match_is_attributed_to_its_release_tag() {
        let ScanOutcome::Vulnerable(dv) = scan_stand_in_primary(
            PrimaryRole::StandIn,
            r#"[{"introduced":"5.0.0"},{"fixed":"5.0.1"}]"#,
        )
        .await
        else {
            panic!("expected Vulnerable");
        };
        let tags: Vec<&str> = dv
            .sibling_match(&crate::test_util::osv_id("GHSA-cxww-7g56-2vh6"))
            .expect("stand-in match is attributed")
            .iter()
            .map(ConcreteVersion::as_str)
            .collect();
        assert_eq!(tags, ["5.0.0"]);
    }

    /// #1719: an own primary keeps today's attribution (none for a direct match).
    #[tokio::test]
    async fn own_primary_match_stays_unattributed() {
        let ScanOutcome::Vulnerable(dv) = scan_stand_in_primary(
            PrimaryRole::Own,
            r#"[{"introduced":"5.0.0"},{"fixed":"5.0.1"}]"#,
        )
        .await
        else {
            panic!("expected Vulnerable");
        };
        assert!(
            dv.sibling_match(&crate::test_util::osv_id("GHSA-cxww-7g56-2vh6"))
                .is_none()
        );
    }

    #[tokio::test]
    async fn gha_sibling_scan_unrelated_range_is_clean() {
        assert_matches!(
            scan_gha_with_siblings("4.8.0", &["4.9.0"], r#"[{"introduced":"5.0.0"}]"#).await,
            ScanOutcome::Clean
        );
    }

    async fn scan_gha_truncated_siblings(events: &str) -> ScanOutcome {
        scan_gha_with_coverage(events, SiblingCoverage::Truncated).await
    }

    async fn scan_gha_with_coverage(events: &str, coverage: SiblingCoverage) -> ScanOutcome {
        let (_server, client) = gha_sibling_fixture(events).await;
        let versions = crate::lsp_helpers::InUseVersions::for_test_with_coverage(
            ConcreteVersion::new("4.8.0"),
            vec![ConcreteVersion::new("4.9.0")],
            coverage,
        );
        let targets = vec![
            target("actions/download-artifact", "4.8.0").with_siblings(&versions, &IdentityNaming),
        ];
        let mut outcomes = client
            .scan(EcosystemId::GithubActions, &targets, TEST_TIMEOUT)
            .await;
        outcomes
            .remove(&crate::test_util::vuln_key("actions/download-artifact"))
            .expect("one outcome per target")
    }

    /// #1769: a clean answer over a possibly incomplete sibling list is not authoritative.
    #[tokio::test]
    async fn gha_truncated_sibling_scan_clean_is_downgraded_to_sibling_tags_unknown() {
        assert_matches!(
            scan_gha_truncated_siblings(r#"[{"introduced":"5.0.0"}]"#).await,
            ScanOutcome::Skipped(SkipReason::SiblingTagsUnknown)
        );
    }

    /// #1780: a cold (or failed) tag fetch has no sibling data at all, so a clean answer must
    /// not count as fully checked either.
    #[tokio::test]
    async fn gha_not_yet_indexed_sibling_scan_clean_is_downgraded_to_sibling_tags_unknown() {
        assert_matches!(
            scan_gha_with_coverage(
                r#"[{"introduced":"5.0.0"}]"#,
                SiblingCoverage::NotYetIndexed
            )
            .await,
            ScanOutcome::Skipped(SkipReason::SiblingTagsUnknown)
        );
    }

    /// #1780: a hit stays authoritative on a cold cache.
    #[tokio::test]
    async fn gha_not_yet_indexed_sibling_scan_hit_stays_vulnerable() {
        assert_matches!(
            scan_gha_with_coverage(
                r#"[{"introduced":"4.8.0"},{"fixed":"4.8.1"}]"#,
                SiblingCoverage::NotYetIndexed
            )
            .await,
            ScanOutcome::Vulnerable(_)
        );
    }

    /// #1769: a hit is authoritative whatever the list coverage.
    #[tokio::test]
    async fn gha_truncated_sibling_scan_hit_stays_vulnerable() {
        assert_matches!(
            scan_gha_truncated_siblings(r#"[{"introduced":"4.9.0"},{"fixed":"4.9.1"}]"#).await,
            ScanOutcome::Vulnerable(_)
        );
    }

    #[tokio::test]
    async fn check_candidates_truncated_siblings_clean_is_candidate_unverified() {
        let (_server, client) = gha_sibling_fixture(r#"[{"introduced":"5.0.0"}]"#).await;
        let candidate = target("actions/download-artifact", "4.8.0").with_siblings(
            &crate::lsp_helpers::CandidateSiblings::for_test_with_coverage(
                vec![ConcreteVersion::new("4.9.0")],
                crate::pagination::ListCoverage::Truncated,
            ),
            &IdentityNaming,
        );
        let statuses = client
            .check_candidates(EcosystemId::GithubActions, &[candidate], TEST_TIMEOUT)
            .await;
        assert_matches!(
            statuses.get(&crate::test_util::vuln_key("actions/download-artifact")),
            Some(UpgradeStatus::CandidateUnverified {
                reason: SkipReason::SiblingTagsUnknown,
                ..
            })
        );
    }

    /// #1709: a sibling that cannot be evaluated never counts as clean.
    #[tokio::test]
    async fn gha_sibling_scan_unparseable_sibling_is_skipped_not_clean() {
        assert_matches!(
            scan_gha_with_siblings("4.8.0", &["not-a-version"], r#"[{"introduced":"5.0.0"}]"#)
                .await,
            ScanOutcome::Skipped(SkipReason::UnevaluableAdvisoryRange)
        );
    }

    /// #1709: server-side matched ecosystems cannot evaluate siblings, so the target fails closed.
    #[tokio::test]
    async fn server_side_target_with_siblings_is_skipped_unmatchable() {
        let (_server, client) = mock_client().await;
        let targets = vec![with_sibling_tags(
            target("serde", "1.0.0"),
            "1.0.0",
            &["1.0.1"],
        )];
        let outcomes = client
            .scan(EcosystemId::Cargo, &targets, TEST_TIMEOUT)
            .await;
        assert_matches!(
            outcomes.get(&crate::test_util::vuln_key("serde")),
            Some(ScanOutcome::Skipped(SkipReason::UnmatchableVersion))
        );
    }

    /// #1709: GitLab CI has no OSV ecosystem, so siblings never change its outcome.
    #[tokio::test]
    async fn unmappable_ecosystem_target_with_siblings_stays_unmappable() {
        let (_server, client) = mock_client().await;
        let targets = vec![with_sibling_tags(
            target("group/project", "1.0.0"),
            "1.0.0",
            &["1.0.1"],
        )];
        let outcomes = client
            .scan(EcosystemId::GitlabCi, &targets, TEST_TIMEOUT)
            .await;
        assert_matches!(
            outcomes.get(&crate::test_util::vuln_key("group/project")),
            Some(ScanOutcome::Skipped(SkipReason::UnmappableEcosystem))
        );
    }

    /// #1709 (G1): an advisory that affects the primary is not attributed to a sibling that
    /// it also affects.
    #[tokio::test]
    async fn gha_sibling_scan_primary_and_sibling_both_affected_has_no_sibling_entry() {
        let ScanOutcome::Vulnerable(dv) =
            scan_gha_with_siblings("4.8.0", &["4.9.0"], r#"[{"introduced":"0"}]"#).await
        else {
            panic!("expected Vulnerable");
        };
        assert!(!dv.has_sibling_matches());
    }

    /// #1709 (G2): every matched sibling is named, lowest first, under a single advisory.
    #[tokio::test]
    async fn gha_sibling_scan_names_every_matched_sibling_in_order() {
        let ScanOutcome::Vulnerable(dv) = scan_gha_with_siblings(
            "4.8.0",
            &["4.9.0", "4.10.0", "5.0.0"],
            r#"[{"introduced":"4.9.0"},{"fixed":"4.11.0"}]"#,
        )
        .await
        else {
            panic!("expected Vulnerable");
        };
        assert_eq!(dv.advisories.total(), 1);
        let tags: Vec<&str> = dv
            .sibling_match(&crate::test_util::osv_id("GHSA-cxww-7g56-2vh6"))
            .expect("sibling-only advisory")
            .iter()
            .map(ConcreteVersion::as_str)
            .collect();
        assert_eq!(tags, ["4.9.0", "4.10.0"]);
    }

    /// #1709 (M2): a sibling-only advisory fixed at or below the primary is not an upgrade
    /// target; one fixed above the primary still is.
    #[tokio::test]
    async fn gha_sibling_scan_lower_sibling_fix_is_not_recommended_as_upgrade() {
        let ScanOutcome::Vulnerable(dv) = scan_gha_with_siblings(
            "4.9.0",
            &["4.8.0"],
            r#"[{"introduced":"0"},{"fixed":"4.8.1"}]"#,
        )
        .await
        else {
            panic!("expected Vulnerable");
        };
        assert!(
            dv.sibling_match(&crate::test_util::osv_id("GHSA-cxww-7g56-2vh6"))
                .is_some()
        );
        assert!(dv.recommended_fix(None).is_none());

        let ScanOutcome::Vulnerable(dv) = scan_gha_with_siblings(
            "4.9.0",
            &["4.8.0"],
            r#"[{"introduced":"0"},{"fixed":"5.0.0"}]"#,
        )
        .await
        else {
            panic!("expected Vulnerable");
        };
        assert_eq!(dv.recommended_fix(None).unwrap().version, "5.0.0");
    }

    #[tokio::test]
    async fn gha_confirmed_match_outranks_an_unevaluable_sibling() {
        let (mut server, client) = mock_client().await;
        let _batch = server
            .mock("POST", "/v1/querybatch")
            .with_status(200)
            .with_body(
                r#"{"results":[{"vulns":[{"id":"GHSA-good","modified":"2025-01-01T00:00:00Z"},{"id":"GHSA-bad","modified":"2025-01-01T00:00:00Z"}]}]}"#,
            )
            .create_async()
            .await;
        let _good = server
            .mock("GET", "/v1/vulns/GHSA-good")
            .with_status(200)
            .with_body(gha_record(
                "GHSA-good",
                r#"[{"introduced":"0"},{"fixed":"5.0.0"}]"#,
            ))
            .create_async()
            .await;
        let _bad = server
            .mock("GET", "/v1/vulns/GHSA-bad")
            .with_status(200)
            .with_body(gha_record(
                "GHSA-bad",
                r#"[{"introduced":"0"},{"fixed":"not-a-version"}]"#,
            ))
            .create_async()
            .await;
        let targets = vec![target("actions/download-artifact", "4.1.2")];
        let outcomes = client
            .scan(EcosystemId::GithubActions, &targets, TEST_TIMEOUT)
            .await;
        let Some(ScanOutcome::Vulnerable(dv)) =
            outcomes.get(&crate::test_util::vuln_key("actions/download-artifact"))
        else {
            panic!("expected Vulnerable");
        };
        assert_eq!(dv.advisories.total(), 1);
    }

    #[tokio::test]
    async fn gha_more_than_the_record_cap_is_truncated_not_clean() {
        let (mut server, client) = mock_client().await;
        let vulns: Vec<String> = (0..=MAX_ADVISORY_RECORDS)
            .map(|i| format!(r#"{{"id":"GHSA-{i}","modified":"2025-01-01T00:00:00Z"}}"#))
            .collect();
        let _batch = server
            .mock("POST", "/v1/querybatch")
            .with_status(200)
            .with_body(format!(
                r#"{{"results":[{{"vulns":[{}]}}]}}"#,
                vulns.join(",")
            ))
            .create_async()
            .await;
        let targets = vec![target("actions/download-artifact", "4.1.2")];
        let outcomes = client
            .scan(EcosystemId::GithubActions, &targets, TEST_TIMEOUT)
            .await;
        assert_matches!(
            outcomes.get(&crate::test_util::vuln_key("actions/download-artifact")),
            Some(ScanOutcome::Skipped(SkipReason::Truncated))
        );
    }

    #[tokio::test]
    async fn gha_record_fetch_failure_is_query_failed() {
        let (mut server, client) = mock_client().await;
        let _batch = server
            .mock("POST", "/v1/querybatch")
            .with_status(200)
            .with_body(GHA_UNVERSIONED_BODY)
            .create_async()
            .await;
        let _record = server
            .mock("GET", "/v1/vulns/GHSA-cxww-7g56-2vh6")
            .with_status(500)
            .create_async()
            .await;
        let targets = vec![target("actions/download-artifact", "4.1.2")];
        let outcomes = client
            .scan(EcosystemId::GithubActions, &targets, TEST_TIMEOUT)
            .await;
        assert_matches!(
            outcomes.get(&crate::test_util::vuln_key("actions/download-artifact")),
            Some(ScanOutcome::Skipped(SkipReason::QueryFailed))
        );
    }

    #[tokio::test]
    async fn gha_truncation_recovery_matches_locally() {
        let (mut server, client) = mock_client().await;
        let _batch = server
            .mock("POST", "/v1/querybatch")
            .with_status(200)
            .with_body(r#"{"results":[{"vulns":[],"next_page_token":"t"},{}]}"#)
            .create_async()
            .await;
        let _single = server
            .mock("POST", "/v1/query")
            .match_request(|req| {
                !req.utf8_lossy_body()
                    .is_ok_and(|b| b.contains("\"version\""))
            })
            .with_status(200)
            .with_body(format!(
                r#"{{"vulns":[{}]}}"#,
                gha_record(
                    "GHSA-cxww-7g56-2vh6",
                    r#"[{"introduced":"4.0.0"},{"fixed":"4.1.3"}]"#
                )
            ))
            .create_async()
            .await;
        let targets = vec![
            target("actions/download-artifact", "4.1.2"),
            target("actions/other", "9.9.9"),
        ];
        let outcomes = client
            .scan(EcosystemId::GithubActions, &targets, TEST_TIMEOUT)
            .await;
        assert_matches!(
            outcomes.get(&crate::test_util::vuln_key("actions/download-artifact")),
            Some(ScanOutcome::Vulnerable(_))
        );
    }

    #[test]
    fn version_matching_table_and_wire_json() {
        assert_eq!(
            OsvEcosystem::CratesIo.version_matching(),
            VersionMatching::ServerSide
        );
        assert_eq!(
            OsvEcosystem::GitHubActions.version_matching(),
            VersionMatching::LocalUnversioned
        );
        let t = target("actions/download-artifact", "4.1.2");
        let local = serde_json::to_value(OsvQuery::new(&t, OsvEcosystem::GitHubActions)).unwrap();
        assert!(local.get("version").is_none());
        let server_side = serde_json::to_value(OsvQuery::new(&t, OsvEcosystem::Npm)).unwrap();
        assert_eq!(server_side["version"], "4.1.2");
    }

    /// Live gate for GHA advisories with bare-major bounds (`fixed: "2"`).
    #[tokio::test]
    #[ignore = "requires network access"]
    async fn live_gha_bare_major_bound_is_vulnerable() {
        let targets = vec![target("embano1/wip", "1.0.0")];
        let outcomes = client()
            .scan(EcosystemId::GithubActions, &targets, TEST_TIMEOUT)
            .await;
        assert_matches!(
            outcomes.get(&crate::test_util::vuln_key("embano1/wip")),
            Some(ScanOutcome::Vulnerable(_))
        );
    }

    /// Live registry gate for issue #1675: run on demand, never in CI.
    #[tokio::test]
    #[ignore = "requires network access"]
    async fn live_gha_in_range_version_is_vulnerable() {
        let targets = vec![target("actions/download-artifact", "4.1.2")];
        let outcomes = client()
            .scan(EcosystemId::GithubActions, &targets, TEST_TIMEOUT)
            .await;
        assert_matches!(
            outcomes.get(&crate::test_util::vuln_key("actions/download-artifact")),
            Some(ScanOutcome::Vulnerable(_))
        );
    }

    #[tokio::test]
    async fn scan_malformed_advisory_id_is_dropped() {
        // Critique M1: `id` is echoed into a markdown link destination and a
        // Diagnostic.code; a malformed id must never survive into an
        // `Advisory`.
        let (mut server, client) = mock_client().await;
        let _batch = server
            .mock("POST", "/v1/querybatch")
            .with_status(200)
            .with_body(
                r#"{"results":[{"vulns":[{"id":"evil](javascript:alert(1))","modified":"2023-01-01T00:00:00Z"}]}]}"#,
            )
            .create_async()
            .await;

        let targets = vec![target("pkg", "1.0.0")];
        let outcomes = client.scan(EcosystemId::Npm, &targets, TEST_TIMEOUT).await;

        // total() still counts the batch stub; the malformed-id record
        // is dropped rather than rendered with an unsafe id.
        let Some(ScanOutcome::Vulnerable(dv)) = outcomes.get(&crate::test_util::vuln_key("pkg"))
        else {
            panic!(
                "expected Vulnerable outcome, got {:?}",
                outcomes.get(&crate::test_util::vuln_key("pkg"))
            );
        };
        assert_eq!(dv.advisories.total(), 1);
        assert!(dv.advisories.items().is_empty());
    }

    #[tokio::test]
    async fn recover_truncated_single_query_that_itself_paginates_is_skipped_truncated() {
        // Critique S4: `/v1/query` can itself paginate; a `next_page_token`
        // on that response must never be trusted as a complete `vulns` list.
        let (mut server, client) = mock_client().await;
        let _batch = server
            .mock("POST", "/v1/querybatch")
            .with_status(200)
            .with_body(r#"{"results":[{"next_page_token":"abc"}]}"#)
            .create_async()
            .await;
        let _requery = server
            .mock("POST", "/v1/query")
            .with_status(200)
            .with_body(
                r#"{"vulns":[{"id":"GHSA-1","modified":"2023-01-01T00:00:00Z"}],"next_page_token":"still-more"}"#,
            )
            .create_async()
            .await;

        let targets = vec![target("linux", "5.10.1")];
        let outcomes = client.scan(EcosystemId::Go, &targets, TEST_TIMEOUT).await;

        assert_matches!(
            outcomes.get(&crate::test_util::vuln_key("linux")),
            Some(ScanOutcome::Skipped(SkipReason::Truncated))
        );
    }

    /// #1963: a deadline that expires after the batch chunk, before truncation recovery, is
    /// `QueryFailed`, never `Truncated`, so the `vulnerable` gate cannot read it as tolerable.
    #[tokio::test]
    async fn deadline_expiring_before_truncation_recovery_is_query_failed() {
        let (mut server, client) = mock_client().await;
        let _batch = server
            .mock("POST", "/v1/querybatch")
            .with_status(200)
            .with_chunked_body(|writer| {
                std::thread::sleep(Duration::from_millis(600));
                writer.write_all(br#"{"results":[{"next_page_token":"abc"}]}"#)
            })
            .create_async()
            .await;

        let targets = vec![target("linux", "5.10.1")];
        let outcomes = client
            .scan(EcosystemId::Go, &targets, Duration::from_millis(300))
            .await;

        assert_matches!(
            outcomes.get(&crate::test_util::vuln_key("linux")),
            Some(ScanOutcome::Skipped(SkipReason::QueryFailed))
        );
    }

    /// Issue #1539: `recover_truncated`'s permit wait must also fail closed at the scan
    /// deadline — the same bound as `fetch_record_single_flight`, exercised end-to-end through
    /// `scan` with the client-wide semaphore held externally so the requery can never acquire a
    /// permit before the deadline elapses. Budget widened to 1s (critique M3) to comfortably
    /// cover the mock-server round trip on a slow CI runner; the pre-recovery deadline check
    /// (mod.rs `resolve`) also yields `QueryFailed`, so only this test proves the permit-wait
    /// bound itself. The whole call is wrapped in an outer test timeout
    /// (critique M2) so a regression fails this test rather than hanging CI.
    #[tokio::test]
    async fn recover_truncated_permit_wait_bounded_by_deadline_fails_query_failed() {
        let (mut server, client) = mock_client().await;
        let _batch = server
            .mock("POST", "/v1/querybatch")
            .with_status(200)
            .with_body(r#"{"results":[{"next_page_token":"abc"}]}"#)
            .create_async()
            .await;

        let _permits: Vec<_> = futures::future::join_all(
            (0..RECORD_FETCH_CONCURRENCY)
                .map(|_| Arc::clone(&client.record_fetch_semaphore).acquire_owned()),
        )
        .await
        .into_iter()
        .map(|permit| permit.expect("semaphore is not closed"))
        .collect();

        let targets = vec![target("linux", "5.10.1")];
        let outcomes = tokio::time::timeout(
            Duration::from_secs(10),
            client.scan(EcosystemId::Go, &targets, Duration::from_secs(1)),
        )
        .await
        .expect("the requery must fail at the deadline, not hang until a permit frees up");

        assert_matches!(
            outcomes.get(&crate::test_util::vuln_key("linux")),
            Some(ScanOutcome::Skipped(SkipReason::QueryFailed))
        );
    }

    #[tokio::test]
    async fn scan_vulnerable_fetches_advisory_record() {
        let (mut server, client) = mock_client().await;
        let _batch = server
            .mock("POST", "/v1/querybatch")
            .with_status(200)
            .with_body(r#"{"results":[{"vulns":[{"id":"RUSTSEC-2020-0071","modified":"2023-01-01T00:00:00Z"}]}]}"#)
            .create_async()
            .await;
        // Real shape of RUSTSEC-2020-0071's `affected[].ranges` (architecture.md §6): 8
        // `fixed` events across several ranges, deliberately out of order so a "take the
        // last event, no sort" bug wouldn't be caught by a trivially-ordered fixture. First
        // `fixed` in document order is `0.2.0`; the highest (real guidance) is `0.2.23`.
        let _record = server
            .mock("GET", "/v1/vulns/RUSTSEC-2020-0071")
            .with_status(200)
            .with_body(
                r#"{"id":"RUSTSEC-2020-0071","modified":"2023-01-01T00:00:00Z",
                   "summary":"Potential segfault","database_specific":{"severity":"HIGH"},
                   "affected":[
                     {"package":{"name":"time","ecosystem":"crates.io"},"ranges":[
                       {"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"0.2.0"},{"fixed":"0.1.44"}]},
                       {"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"0.2.4"},{"fixed":"0.1.43"}]},
                       {"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"0.2.2"},{"fixed":"0.2.23"}]},
                       {"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"0.2.1"},{"fixed":"0.2.3"}]}
                     ]}
                   ]}"#,
            )
            .create_async()
            .await;

        let targets = vec![target("time", "0.1.43")];
        let outcomes = client
            .scan(EcosystemId::Cargo, &targets, TEST_TIMEOUT)
            .await;

        let Some(ScanOutcome::Vulnerable(dv)) = outcomes.get(&crate::test_util::vuln_key("time"))
        else {
            panic!(
                "expected Vulnerable outcome, got {:?}",
                outcomes.get(&crate::test_util::vuln_key("time"))
            );
        };
        assert_eq!(dv.advisories.total(), 1);
        assert_eq!(dv.advisories.items().len(), 1);
        assert_eq!(dv.advisories.items()[0].id().as_str(), "RUSTSEC-2020-0071");
        assert_eq!(dv.advisories.items()[0].severity, VulnSeverity::High);
        assert_eq!(
            dv.advisories.items()[0].fixed_versions,
            vec![
                "0.1.43", "0.1.44", "0.2.0", "0.2.1", "0.2.2", "0.2.3", "0.2.4", "0.2.23"
            ]
            .into_iter()
            .map(OsvVersion::new)
            .collect::<Vec<_>>()
        );
        // The highest fixed version, not the first in document order.
        assert_eq!(
            dv.advisories.items()[0].fixed_versions.last(),
            Some(&OsvVersion::new("0.2.23"))
        );
    }

    #[tokio::test]
    async fn scan_dropped_advisory_record_still_yields_vulnerable_with_fewer_advisories() {
        let (mut server, client) = mock_client().await;
        let _batch = server
            .mock("POST", "/v1/querybatch")
            .with_status(200)
            .with_body(
                r#"{"results":[{"vulns":[{"id":"MISSING-1","modified":"2023-01-01T00:00:00Z"}]}]}"#,
            )
            .create_async()
            .await;
        let _record = server
            .mock("GET", "/v1/vulns/MISSING-1")
            .with_status(404)
            .create_async()
            .await;

        let targets = vec![target("pkg", "1.0.0")];
        let outcomes = client.scan(EcosystemId::Npm, &targets, TEST_TIMEOUT).await;

        // total() still reflects the batch stub count; the failed fetch
        // is dropped rather than rendered half-populated.
        let Some(ScanOutcome::Vulnerable(dv)) = outcomes.get(&crate::test_util::vuln_key("pkg"))
        else {
            panic!(
                "expected Vulnerable outcome, got {:?}",
                outcomes.get(&crate::test_util::vuln_key("pkg"))
            );
        };
        assert_eq!(dv.advisories.total(), 1);
        assert!(dv.advisories.items().is_empty());
    }

    #[tokio::test]
    async fn scan_next_page_token_is_never_rendered_as_clean() {
        let (mut server, client) = mock_client().await;
        // No `vulns` key at all — only `next_page_token` — per the live-verified
        // truncation shape in architecture.md §8 invariant 2.
        let _batch = server
            .mock("POST", "/v1/querybatch")
            .with_status(200)
            .with_body(r#"{"results":[{"next_page_token":"abc"}]}"#)
            .create_async()
            .await;
        let _requery = server
            .mock("POST", "/v1/query")
            .with_status(200)
            .with_body(
                r#"{"vulns":[{"id":"GHSA-1","modified":"2023-01-01T00:00:00Z","database_specific":{"severity":"CRITICAL"}}]}"#,
            )
            .create_async()
            .await;

        let targets = vec![target("linux", "5.10.1")];
        let outcomes = client.scan(EcosystemId::Go, &targets, TEST_TIMEOUT).await;

        let Some(outcome) = outcomes.get(&crate::test_util::vuln_key("linux")) else {
            panic!("dependency missing from outcome map");
        };
        assert!(
            !matches!(outcome, ScanOutcome::Clean),
            "a truncated batch result must never render as clean"
        );
        assert_matches!(outcome, ScanOutcome::Vulnerable(_));
    }

    #[tokio::test]
    async fn scan_advisory_fetch_is_capped_but_total_known_reflects_full_count() {
        let (mut server, client) = mock_client().await;

        let vuln_count = MAX_ADVISORY_RECORDS + 10;
        let vulns_json: String = (0..vuln_count)
            .map(|i| format!(r#"{{"id":"ADV-{i}","modified":"2023-01-01T00:00:00Z"}}"#))
            .collect::<Vec<_>>()
            .join(",");
        let _batch = server
            .mock("POST", "/v1/querybatch")
            .with_status(200)
            .with_body(format!(r#"{{"results":[{{"vulns":[{vulns_json}]}}]}}"#))
            .create_async()
            .await;

        // Only expect fetches for however many the cap allows.
        let record = server
            .mock(
                "GET",
                mockito::Matcher::Regex(r"^/v1/vulns/ADV-\d+$".into()),
            )
            .with_status(200)
            .with_body(r#"{"id":"ADV-x","modified":"2023-01-01T00:00:00Z"}"#)
            .expect(MAX_ADVISORY_RECORDS)
            .create_async()
            .await;

        let targets = vec![target("rack", "2.0.5")];
        let outcomes = client
            .scan(EcosystemId::Bundler, &targets, TEST_TIMEOUT)
            .await;

        let Some(ScanOutcome::Vulnerable(dv)) = outcomes.get(&crate::test_util::vuln_key("rack"))
        else {
            panic!("expected Vulnerable outcome");
        };
        assert_eq!(dv.advisories.total(), vuln_count);
        // The fix-computation set is capped at MAX_ADVISORY_RECORDS, well beyond what
        // ADVISORY_DISPLAY_CAP alone would allow (#1422) ...
        assert_eq!(dv.advisories.items().len(), MAX_ADVISORY_RECORDS);
        // ... but rendering still truncates to ADVISORY_DISPLAY_CAP.
        assert_eq!(
            dv.advisories_for_display().items().len(),
            ADVISORY_DISPLAY_CAP
        );
        assert_eq!(dv.advisories_for_display().total(), vuln_count);
        record.assert_async().await;
    }

    #[tokio::test]
    async fn scan_recommended_fix_considers_advisories_beyond_display_cap() {
        // #1422: reproduces the golang.org/x/net repro (18 advisories; the true highest
        // `fixed` version sits on an advisory OSV returns after the first ADVISORY_DISPLAY_CAP
        // records). `recommended_fix()` must not silently pick a lower version just because
        // the display cap used to also bound the fetch.
        let (mut server, client) = mock_client().await;

        let advisory_count = 18;
        let vulns_json: String = (0..advisory_count)
            .map(|i| format!(r#"{{"id":"ADV-{i}","modified":"2023-01-01T00:00:00Z"}}"#))
            .collect::<Vec<_>>()
            .join(",");
        let _batch = server
            .mock("POST", "/v1/querybatch")
            .with_status(200)
            .with_body(format!(r#"{{"results":[{{"vulns":[{vulns_json}]}}]}}"#))
            .create_async()
            .await;

        for i in 0..advisory_count {
            // Only the last advisory (well beyond ADVISORY_DISPLAY_CAP=5) carries the true
            // highest fix — every other one fixes at a lower version.
            let fixed = if i == advisory_count - 1 {
                "0.56.0"
            } else {
                "0.20.0"
            };
            let _record = server
                .mock("GET", format!("/v1/vulns/ADV-{i}").as_str())
                .with_status(200)
                .with_body(format!(
                    r#"{{"id":"ADV-{i}","modified":"2023-01-01T00:00:00Z",
                       "database_specific":{{"severity":"HIGH"}},
                       "affected":[{{"package":{{"name":"golang.org/x/net","ecosystem":"Go"}},
                         "ranges":[{{"type":"SEMVER","events":[{{"introduced":"0"}},{{"fixed":"{fixed}"}}]}}]}}]}}"#
                ))
                .create_async()
                .await;
        }

        let targets = vec![target("golang.org/x/net", "0.17.0")];
        let outcomes = client.scan(EcosystemId::Go, &targets, TEST_TIMEOUT).await;

        let Some(ScanOutcome::Vulnerable(dv)) =
            outcomes.get(&crate::test_util::vuln_key("golang.org/x/net"))
        else {
            panic!("expected Vulnerable outcome");
        };

        assert_eq!(dv.advisories.total(), advisory_count);
        assert_eq!(
            dv.advisories.items().len(),
            advisory_count,
            "every advisory must be fetched: advisory_count is well under MAX_ADVISORY_RECORDS"
        );

        let fix = dv.recommended_fix(None).expect("a fix must be recommended");
        assert_eq!(
            fix.version, "0.56.0",
            "recommended_fix must consider the advisory beyond ADVISORY_DISPLAY_CAP"
        );

        let display = dv.advisories_for_display();
        assert_eq!(
            display.items().len(),
            ADVISORY_DISPLAY_CAP,
            "rendering must still truncate to ADVISORY_DISPLAY_CAP"
        );
        assert_eq!(display.total(), advisory_count);
    }

    #[tokio::test]
    async fn scan_second_call_within_ttl_issues_zero_requests() {
        let (mut server, client) = mock_client().await;
        let batch = server
            .mock("POST", "/v1/querybatch")
            .with_status(200)
            .with_body(r#"{"results":[{}]}"#)
            .expect(1)
            .create_async()
            .await;

        let targets = vec![target("pkg", "1.0.0")];
        client.scan(EcosystemId::Npm, &targets, TEST_TIMEOUT).await;
        client.scan(EcosystemId::Npm, &targets, TEST_TIMEOUT).await;

        batch.assert_async().await;
    }

    #[tokio::test]
    async fn check_candidates_maps_clean_and_vulnerable() {
        let (mut server, client) = mock_client().await;
        let _batch = server
            .mock("POST", "/v1/querybatch")
            .with_status(200)
            .with_body(
                r#"{"results":[{},{"vulns":[{"id":"ADV-1","modified":"2023-01-01T00:00:00Z"}]}]}"#,
            )
            .create_async()
            .await;
        let _record = server
            .mock("GET", "/v1/vulns/ADV-1")
            .with_status(200)
            .with_body(r#"{"id":"ADV-1","modified":"2023-01-01T00:00:00Z"}"#)
            .create_async()
            .await;

        let candidates = vec![target("clean-pkg", "2.0.0"), target("bad-pkg", "2.0.0")];
        let statuses = client
            .check_candidates(EcosystemId::Npm, &candidates, TEST_TIMEOUT)
            .await;

        assert_matches!(
            statuses.get(&crate::test_util::vuln_key("clean-pkg")),
            Some(UpgradeStatus::CandidateClean { version }) if version == "2.0.0"
        );
        assert_matches!(
            statuses.get(&crate::test_util::vuln_key("bad-pkg")),
            Some(UpgradeStatus::CandidateVulnerable { version, advisory_ids, .. })
                if version == "2.0.0"
                    && advisory_ids.items() == [crate::test_util::osv_id("ADV-1")]
                    && advisory_ids.total() == 1
        );
    }

    /// #2730: advisory ids keep one order however the record fetches complete, for both the
    /// server-side and the locally matched ecosystems.
    #[tokio::test]
    async fn advisories_are_listed_by_id_whatever_order_the_records_arrive_in() {
        for ecosystem in [EcosystemId::Npm, EcosystemId::GithubActions] {
            let (mut server, client) = mock_client().await;
            let _batch = server
                .mock("POST", "/v1/querybatch")
                .with_status(200)
                .with_body(
                    r#"{"results":[{"vulns":[{"id":"ADV-2","modified":"2025-01-01T00:00:00Z"},{"id":"ADV-1","modified":"2025-01-01T00:00:00Z"}]}]}"#,
                )
                .create_async()
                .await;
            let record = |id: &str| match ecosystem {
                EcosystemId::GithubActions => gha_record(id, r#"[{"introduced":"0"}]"#),
                _ => format!(r#"{{"id":"{id}","modified":"2025-01-01T00:00:00Z"}}"#),
            };
            let slow_record = record("ADV-1");
            let _slow = server
                .mock("GET", "/v1/vulns/ADV-1")
                .with_status(200)
                .with_chunked_body(move |writer| {
                    std::thread::sleep(Duration::from_millis(200));
                    writer.write_all(slow_record.as_bytes())
                })
                .create_async()
                .await;
            let _fast = server
                .mock("GET", "/v1/vulns/ADV-2")
                .with_status(200)
                .with_body(record("ADV-2"))
                .create_async()
                .await;

            let candidates = vec![target("actions/download-artifact", "4.1.2")];
            let statuses = client
                .check_candidates(ecosystem, &candidates, TEST_TIMEOUT)
                .await;

            let Some(UpgradeStatus::CandidateVulnerable { advisory_ids, .. }) =
                statuses.get(&crate::test_util::vuln_key("actions/download-artifact"))
            else {
                panic!("{ecosystem:?}: expected a vulnerable candidate, got {statuses:?}");
            };
            assert_eq!(
                advisory_ids.items(),
                [
                    crate::test_util::osv_id("ADV-1"),
                    crate::test_util::osv_id("ADV-2")
                ],
                "{ecosystem:?}"
            );
        }
    }

    /// OSV lists ids alphabetically, so `MAL-` comes after `GHSA-`; the record cap must not
    /// cut confirmed malware for it, on either the batch or the `/v1/query` path.
    #[tokio::test]
    async fn the_record_cap_never_cuts_confirmed_malware() {
        let ids: Vec<String> = (0..MAX_ADVISORY_RECORDS)
            .map(|i| format!("ADV-{i:02}"))
            .chain(["MAL-1".to_string()])
            .collect();
        let entries = |ids: &[String]| {
            ids.iter()
                .map(|id| format!(r#"{{"id":"{id}","modified":"2025-01-01T00:00:00Z"}}"#))
                .collect::<Vec<_>>()
                .join(",")
        };
        let batched = format!(r#"{{"results":[{{"vulns":[{}]}}]}}"#, entries(&ids));
        for batch_body in [batched.as_str(), r#"{"results":[{"next_page_token":"t"}]}"#] {
            let (mut server, client) = mock_client().await;
            let _batch = server
                .mock("POST", "/v1/querybatch")
                .with_status(200)
                .with_body(batch_body)
                .create_async()
                .await;
            let _single = server
                .mock("POST", "/v1/query")
                .with_status(200)
                .with_body(format!(r#"{{"vulns":[{}]}}"#, entries(&ids)))
                .create_async()
                .await;
            let _records = server
                .mock("GET", mockito::Matcher::Regex("^/v1/vulns/".into()))
                .with_status(200)
                .with_body_from_request(|req| {
                    let id = req.path().rsplit('/').next().unwrap_or_default();
                    format!(r#"{{"id":"{id}","modified":"2025-01-01T00:00:00Z"}}"#).into_bytes()
                })
                .create_async()
                .await;

            let targets = vec![target("rack", "2.0.5")];
            let outcomes = client
                .scan(EcosystemId::Bundler, &targets, TEST_TIMEOUT)
                .await;

            let outcome = &outcomes[&crate::test_util::vuln_key("rack")];
            let mut expected: Vec<&str> = ids[..MAX_ADVISORY_RECORDS - 1]
                .iter()
                .map(String::as_str)
                .collect();
            expected.push("MAL-1");
            assert_eq!(advisory_ids(outcome), expected, "{batch_body}");
        }
    }

    // ---- #1981: lock-file alternatives ----

    fn lock_target(name: &str, version: &str, alternatives: &[&str]) -> ScanTarget {
        let in_use = crate::lsp_helpers::InUseVersions::for_test_with_lock_alternatives(
            ConcreteVersion::new(version),
            alternatives
                .iter()
                .map(|v| ConcreteVersion::new(*v))
                .collect(),
        );
        target(name, version)
            .with_lock_alternatives(&in_use, &crate::test_util::StubFormatter::DEFAULT)
    }

    fn truncated_lock_target(name: &str, version: &str, alternatives: &[&str]) -> ScanTarget {
        let in_use = crate::lsp_helpers::InUseVersions::for_test_with_alternative_coverage(
            ConcreteVersion::new(version),
            alternatives
                .iter()
                .map(|v| ConcreteVersion::new(*v))
                .collect(),
            AlternativeCoverage::Truncated,
        );
        target(name, version)
            .with_lock_alternatives(&in_use, &crate::test_util::StubFormatter::DEFAULT)
    }

    fn batch_results(results: &[&str]) -> String {
        format!(r#"{{"results":[{}]}}"#, results.join(","))
    }

    const NO_VULNS: &str = "{}";
    const TRUNCATED: &str = r#"{"next_page_token":"more"}"#;

    fn vulns(id: &str) -> String {
        format!(r#"{{"vulns":[{{"id":"{id}","modified":"2023-01-01T00:00:00Z"}}]}}"#)
    }

    async fn mock_lock_scan(
        server: &mut mockito::ServerGuard,
        results: &[&str],
        records: &[&str],
    ) -> Vec<mockito::Mock> {
        let mut mocks = vec![
            server
                .mock("POST", "/v1/querybatch")
                .with_status(200)
                .with_body(batch_results(results))
                .create_async()
                .await,
        ];
        for id in records {
            mocks.push(
                server
                    .mock("GET", format!("/v1/vulns/{id}").as_str())
                    .with_status(200)
                    .with_body(format!(
                        r#"{{"id":"{id}","modified":"2023-01-01T00:00:00Z"}}"#
                    ))
                    .create_async()
                    .await,
            );
        }
        mocks
    }

    /// Like [`mock_lock_scan`], but the batch mock only answers a request naming exactly the
    /// `queried` versions in order, and must be hit once, so a failing or partial body is
    /// matched against the request that produced it.
    async fn mock_lock_scan_for(
        server: &mut mockito::ServerGuard,
        queried: &[&str],
        results: &[&str],
        records: &[&str],
    ) -> (mockito::Mock, Vec<mockito::Mock>) {
        let expected: Vec<String> = queried
            .iter()
            .map(|v| format!(r#""version":"{v}""#))
            .collect();
        let batch = server
            .mock("POST", "/v1/querybatch")
            .match_request(move |req| {
                req.utf8_lossy_body().is_ok_and(|body| {
                    let mut rest: &str = &body;
                    expected.iter().all(|needle| {
                        rest.split_once(needle.as_str()).is_some_and(|(_, tail)| {
                            rest = tail;
                            true
                        })
                    }) && body.matches(r#""version":"#).count() == expected.len()
                })
            })
            .with_status(200)
            .with_body(batch_results(results))
            .expect(1)
            .create_async()
            .await;
        let mut record_mocks = Vec::new();
        for id in records {
            record_mocks.push(
                server
                    .mock("GET", format!("/v1/vulns/{id}").as_str())
                    .with_status(200)
                    .with_body(format!(
                        r#"{{"id":"{id}","modified":"2023-01-01T00:00:00Z"}}"#
                    ))
                    .create_async()
                    .await,
            );
        }
        (batch, record_mocks)
    }

    async fn scan_one(
        client: &OsvClient,
        ecosystem: EcosystemId,
        target: ScanTarget,
    ) -> ScanOutcome {
        let key = target.key.clone();
        let mut outcomes = client.scan(ecosystem, &[target], TEST_TIMEOUT).await;
        assert_eq!(outcomes.len(), 1, "no synthetic key may escape the scan");
        outcomes.remove(&key).expect("one outcome per target")
    }

    fn advisory_ids(outcome: &ScanOutcome) -> Vec<&str> {
        match outcome {
            ScanOutcome::Vulnerable(dv) => dv
                .advisories
                .items()
                .iter()
                .map(|a| a.id().as_str())
                .collect(),
            other => panic!("expected Vulnerable, got {other:?}"),
        }
    }

    /// A candidate's advisory count stays a floor when part of its scan did not answer.
    #[tokio::test]
    async fn check_candidates_keeps_the_lower_bound_of_a_partial_scan() {
        let (mut server, client) = mock_client().await;
        let truncated = r#"{"next_page_token":"more"}"#;
        let _mocks =
            mock_lock_scan(&mut server, &[&vulns("ADV-NEW"), truncated], &["ADV-NEW"]).await;
        let _requery = server
            .mock("POST", "/v1/query")
            .with_status(500)
            .create_async()
            .await;
        let candidate = lock_target("minimist", "1.2.8", &["1.2.5"]);
        let key = candidate.key.clone();

        let statuses = client
            .check_candidates(EcosystemId::Npm, &[candidate], TEST_TIMEOUT)
            .await;

        let Some(UpgradeStatus::CandidateVulnerable { advisory_ids, .. }) = statuses.get(&key)
        else {
            panic!("expected CandidateVulnerable: {statuses:?}");
        };
        assert_eq!(advisory_ids.unanswered(), Some(SkipReason::QueryFailed));
    }

    #[tokio::test]
    async fn lock_alternative_scan_finds_an_advisory_only_the_primary_has() {
        let (mut server, client) = mock_client().await;
        let _mocks =
            mock_lock_scan(&mut server, &[&vulns("ADV-NEW"), NO_VULNS], &["ADV-NEW"]).await;

        let outcome = scan_one(
            &client,
            EcosystemId::Npm,
            lock_target("ua-parser-js", "0.7.29", &["0.7.28"]),
        )
        .await;

        assert_eq!(advisory_ids(&outcome), ["ADV-NEW"]);
        let ScanOutcome::Vulnerable(dv) = &outcome else {
            unreachable!("asserted Vulnerable above")
        };
        assert!(
            dv.sibling_match(&crate::test_util::osv_id("ADV-NEW"))
                .is_none()
        );
    }

    #[tokio::test]
    async fn lock_alternative_scan_finds_an_advisory_only_an_alternative_has() {
        let (mut server, client) = mock_client().await;
        let _mocks =
            mock_lock_scan(&mut server, &[NO_VULNS, &vulns("ADV-OLD")], &["ADV-OLD"]).await;

        let outcome = scan_one(
            &client,
            EcosystemId::Npm,
            lock_target("minimist", "1.2.8", &["1.2.5"]),
        )
        .await;

        assert_eq!(advisory_ids(&outcome), ["ADV-OLD"]);
        let ScanOutcome::Vulnerable(dv) = &outcome else {
            unreachable!("asserted Vulnerable above")
        };
        let tags = dv
            .sibling_match(&crate::test_util::osv_id("ADV-OLD"))
            .expect("alternative-only match");
        assert_eq!(tags.origin(), MatchOrigin::LockEntry);
        assert_eq!(
            tags.iter().map(ConcreteVersion::as_str).collect::<Vec<_>>(),
            ["1.2.5"]
        );
    }

    /// The batch request names the primary version and every lock alternative, in that order.
    #[tokio::test]
    async fn lock_alternative_scan_queries_the_alternative_version() {
        let (mut server, client) = mock_client().await;
        let batch = server
            .mock("POST", "/v1/querybatch")
            .match_request(|req| {
                req.utf8_lossy_body().is_ok_and(|body| {
                    let primary = body.find(r#""version":"1.2.8""#);
                    let alternative = body.find(r#""version":"1.2.5""#);
                    matches!((primary, alternative), (Some(p), Some(a)) if p < a)
                })
            })
            .with_status(200)
            .with_body(batch_results(&[NO_VULNS, NO_VULNS]))
            .expect(1)
            .create_async()
            .await;

        let outcome = scan_one(
            &client,
            EcosystemId::Npm,
            lock_target("minimist", "1.2.8", &["1.2.5"]),
        )
        .await;

        assert_matches!(outcome, ScanOutcome::Clean);
        batch.assert_async().await;
    }

    async fn mock_failing_single_query(server: &mut mockito::ServerGuard) -> mockito::Mock {
        server
            .mock("POST", "/v1/query")
            .with_status(500)
            .expect(1)
            .create_async()
            .await
    }

    #[tokio::test]
    async fn clean_primary_with_a_failed_lock_alternative_is_query_failed() {
        let (mut server, client) = mock_client().await;
        let (batch, _records) = mock_lock_scan_for(
            &mut server,
            &["1.2.8", "1.2.5"],
            &[NO_VULNS, TRUNCATED],
            &[],
        )
        .await;
        let single = mock_failing_single_query(&mut server).await;

        let outcome = scan_one(
            &client,
            EcosystemId::Npm,
            lock_target("minimist", "1.2.8", &["1.2.5"]),
        )
        .await;

        assert_matches!(outcome, ScanOutcome::Skipped(SkipReason::QueryFailed));
        batch.assert_async().await;
        single.assert_async().await;
    }

    #[tokio::test]
    async fn vulnerable_primary_with_a_failed_lock_alternative_stays_vulnerable_but_incomplete() {
        let (mut server, client) = mock_client().await;
        let (batch, _records) = mock_lock_scan_for(
            &mut server,
            &["1.2.8", "1.2.5"],
            &[&vulns("ADV-NEW"), TRUNCATED],
            &["ADV-NEW"],
        )
        .await;
        let single = mock_failing_single_query(&mut server).await;

        let outcome = scan_one(
            &client,
            EcosystemId::Npm,
            lock_target("minimist", "1.2.8", &["1.2.5"]),
        )
        .await;

        assert_eq!(advisory_ids(&outcome), ["ADV-NEW"]);
        let ScanOutcome::Vulnerable(dv) = &outcome else {
            unreachable!("asserted Vulnerable above")
        };
        assert!(!dv.advisories.is_complete());
        assert_eq!(
            dv.advisories.overflow(),
            Some(AdvisoryCount::AtLeast(0)),
            "a failed alternative makes the count a lower bound, never an exact +1"
        );
        batch.assert_async().await;
        single.assert_async().await;
    }

    #[tokio::test]
    async fn clean_primary_with_a_structurally_skipped_lock_alternative_is_unchecked() {
        let (mut server, client) = mock_client().await;
        // The unparseable alternative is skipped before querying, so only the primary is sent.
        let _mocks = mock_lock_scan(&mut server, &[NO_VULNS], &[]).await;

        let outcome = scan_one(
            &client,
            EcosystemId::GithubActions,
            lock_target("actions/checkout", "1.2.8", &["not-a-version"]),
        )
        .await;

        assert_matches!(
            outcome,
            ScanOutcome::Skipped(SkipReason::LockAlternativesUnchecked)
        );
    }

    fn overflowing_alternatives() -> Vec<String> {
        (0..MAX_LOCK_ALTERNATIVES)
            .map(|n| format!("1.0.{n}"))
            .collect()
    }

    #[tokio::test]
    async fn lock_alternative_overflow_with_clean_results_is_unchecked() {
        let (mut server, client) = mock_client().await;
        let all_clean = vec![NO_VULNS; 1 + MAX_LOCK_ALTERNATIVES];
        let _mocks = mock_lock_scan(&mut server, &all_clean, &[]).await;
        let alternatives = overflowing_alternatives();
        let alternatives: Vec<&str> = alternatives.iter().map(String::as_str).collect();

        let outcome = scan_one(
            &client,
            EcosystemId::Npm,
            truncated_lock_target("minimist", "2.0.0", &alternatives),
        )
        .await;

        assert_matches!(
            outcome,
            ScanOutcome::Skipped(SkipReason::LockAlternativesUnchecked)
        );
    }

    #[tokio::test]
    async fn lock_alternative_overflow_never_masks_a_vulnerable_result() {
        let (mut server, client) = mock_client().await;
        let mut results = vec![NO_VULNS.to_string(); 1 + MAX_LOCK_ALTERNATIVES];
        results[0] = vulns("ADV-NEW");
        let results: Vec<&str> = results.iter().map(String::as_str).collect();
        let _mocks = mock_lock_scan(&mut server, &results, &["ADV-NEW"]).await;
        let alternatives = overflowing_alternatives();
        let alternatives: Vec<&str> = alternatives.iter().map(String::as_str).collect();

        let outcome = scan_one(
            &client,
            EcosystemId::Npm,
            truncated_lock_target("minimist", "2.0.0", &alternatives),
        )
        .await;

        assert_eq!(advisory_ids(&outcome), ["ADV-NEW"]);
    }

    /// Issue #1655: candidates sharing a `VulnKey` (one dependency declared in several
    /// sections) must all reflect the one real OSV outcome, not a spurious `QueryFailed`.
    #[tokio::test]
    async fn check_candidates_duplicate_keys_share_the_real_outcome() {
        let (mut server, client) = mock_client().await;
        let batch = server
            .mock("POST", "/v1/querybatch")
            .with_status(200)
            .with_body(r#"{"results":[{}]}"#)
            .expect(1)
            .create_async()
            .await;

        let candidates = vec![target("dup", "2.0.0"), target("dup", "2.0.0")];
        let statuses = client
            .check_candidates(EcosystemId::Npm, &candidates, TEST_TIMEOUT)
            .await;

        batch.assert_async().await;
        assert_eq!(statuses.len(), 1);
        assert_matches!(
            statuses.get(&crate::test_util::vuln_key("dup")),
            Some(UpgradeStatus::CandidateClean { version }) if version == "2.0.0"
        );
    }

    #[tokio::test]
    async fn check_candidates_three_duplicates_share_one_query_and_outcome() {
        let (mut server, client) = mock_client().await;
        let batch = server
            .mock("POST", "/v1/querybatch")
            .with_status(200)
            .with_body(r#"{"results":[{}]}"#)
            .expect(1)
            .create_async()
            .await;

        let candidates = vec![
            target("dup", "2.0.0"),
            target("dup", "2.0.0"),
            target("dup", "2.0.0"),
        ];
        let statuses = client
            .check_candidates(EcosystemId::Npm, &candidates, TEST_TIMEOUT)
            .await;

        batch.assert_async().await;
        assert_eq!(statuses.len(), 1);
        assert_matches!(
            statuses.get(&crate::test_util::vuln_key("dup")),
            Some(UpgradeStatus::CandidateClean { .. })
        );
    }

    #[tokio::test]
    async fn check_candidates_mixed_duplicate_and_unique_keys_keep_their_own_outcomes() {
        let (mut server, client) = mock_client().await;
        let _batch = server
            .mock("POST", "/v1/querybatch")
            .with_status(200)
            .with_body(
                r#"{"results":[{},{"vulns":[{"id":"ADV-1","modified":"2023-01-01T00:00:00Z"}]}]}"#,
            )
            .expect(1)
            .create_async()
            .await;
        let _record = server
            .mock("GET", "/v1/vulns/ADV-1")
            .with_status(200)
            .with_body(r#"{"id":"ADV-1","modified":"2023-01-01T00:00:00Z"}"#)
            .create_async()
            .await;

        let candidates = vec![
            target("dup", "2.0.0"),
            target("other", "3.0.0"),
            target("dup", "2.0.0"),
        ];
        let statuses = client
            .check_candidates(EcosystemId::Npm, &candidates, TEST_TIMEOUT)
            .await;

        assert_eq!(statuses.len(), 2);
        assert_matches!(
            statuses.get(&crate::test_util::vuln_key("dup")),
            Some(UpgradeStatus::CandidateClean { version }) if version == "2.0.0"
        );
        assert_matches!(
            statuses.get(&crate::test_util::vuln_key("other")),
            Some(UpgradeStatus::CandidateVulnerable { version, advisory_ids, .. })
                if version == "3.0.0" && advisory_ids.items() == [crate::test_util::osv_id("ADV-1")]
        );
    }

    #[tokio::test]
    async fn check_candidates_vulnerable_duplicates_carry_advisories() {
        let (mut server, client) = mock_client().await;
        let _batch = server
            .mock("POST", "/v1/querybatch")
            .with_status(200)
            .with_body(
                r#"{"results":[{"vulns":[{"id":"ADV-1","modified":"2023-01-01T00:00:00Z"}]}]}"#,
            )
            .expect(1)
            .create_async()
            .await;
        let _record = server
            .mock("GET", "/v1/vulns/ADV-1")
            .with_status(200)
            .with_body(r#"{"id":"ADV-1","modified":"2023-01-01T00:00:00Z"}"#)
            .create_async()
            .await;

        let candidates = vec![target("dup", "2.0.0"), target("dup", "2.0.0")];
        let statuses = client
            .check_candidates(EcosystemId::Npm, &candidates, TEST_TIMEOUT)
            .await;

        assert_matches!(
            statuses.get(&crate::test_util::vuln_key("dup")),
            Some(UpgradeStatus::CandidateVulnerable { advisory_ids, .. })
                if advisory_ids.items() == [crate::test_util::osv_id("ADV-1")] && advisory_ids.total() == 1
        );
    }

    #[tokio::test]
    async fn scan_duplicate_keys_are_queried_once_and_keep_their_own_outcomes() {
        let (mut server, client) = mock_client().await;
        let batch = server
            .mock("POST", "/v1/querybatch")
            .with_status(200)
            .with_body(
                r#"{"results":[{},{"vulns":[{"id":"ADV-1","modified":"2023-01-01T00:00:00Z"}]}]}"#,
            )
            .expect(1)
            .create_async()
            .await;
        let _record = server
            .mock("GET", "/v1/vulns/ADV-1")
            .with_status(200)
            .with_body(r#"{"id":"ADV-1","modified":"2023-01-01T00:00:00Z"}"#)
            .create_async()
            .await;

        let targets = vec![
            target("dup", "2.0.0"),
            target("other", "3.0.0"),
            target("dup", "2.0.0"),
        ];
        let outcomes = client.scan(EcosystemId::Npm, &targets, TEST_TIMEOUT).await;

        batch.assert_async().await;
        assert_eq!(outcomes.len(), 2);
        assert_matches!(
            outcomes.get(&crate::test_util::vuln_key("dup")),
            Some(ScanOutcome::Clean)
        );
        assert_matches!(
            outcomes.get(&crate::test_util::vuln_key("other")),
            Some(ScanOutcome::Vulnerable(_))
        );
    }

    /// Same key with a different version is unreachable from the builders (the key encodes the
    /// in-use signature); `resolve` pins first-wins should it ever happen.
    #[tokio::test]
    async fn resolve_same_key_different_version_queries_only_the_first() {
        let (mut server, client) = mock_client().await;
        let batch = server
            .mock("POST", "/v1/querybatch")
            .with_status(200)
            .with_body(r#"{"results":[{}]}"#)
            .expect(1)
            .create_async()
            .await;

        let targets = vec![target("dup", "1.0.0"), target("dup", "2.0.0")];
        let outcomes = client.scan(EcosystemId::Npm, &targets, TEST_TIMEOUT).await;

        batch.assert_async().await;
        assert_eq!(outcomes.len(), 1);
        assert_matches!(
            outcomes.get(&crate::test_util::vuln_key("dup")),
            Some(ScanOutcome::Clean)
        );
    }

    #[tokio::test]
    async fn check_candidates_duplicate_keys_all_unverified_when_query_fails() {
        let (mut server, client) = mock_client().await;
        let _batch = server
            .mock("POST", "/v1/querybatch")
            .with_status(500)
            .create_async()
            .await;

        let candidates = vec![target("dup", "2.0.0"), target("dup", "2.0.0")];
        let statuses = client
            .check_candidates(EcosystemId::Npm, &candidates, TEST_TIMEOUT)
            .await;

        assert_matches!(
            statuses.get(&crate::test_util::vuln_key("dup")),
            Some(UpgradeStatus::CandidateUnverified {
                reason: SkipReason::QueryFailed,
                ..
            })
        );
    }

    /// Issue #1517: `check_candidates` must never silently drop a target it queried —
    /// [`SkipReason::UnmappableEcosystem`] (a whole-batch skip, since GitLab CI has no
    /// `osv_ecosystem`) must surface as `CandidateUnverified`, not an absent map entry.
    #[tokio::test]
    async fn check_candidates_maps_unmappable_ecosystem_to_candidate_unverified() {
        let client = client();
        let candidates = vec![target("pkg", "2.0.0")];

        let statuses = client
            .check_candidates(EcosystemId::GitlabCi, &candidates, TEST_TIMEOUT)
            .await;

        assert_matches!(
            statuses.get(&crate::test_util::vuln_key("pkg")),
            Some(UpgradeStatus::CandidateUnverified {
                version,
                reason: SkipReason::UnmappableEcosystem
            }) if version == "2.0.0"
        );
    }

    /// Issue #1517 critique S2: a record that failed to fetch must never be silently excluded
    /// from `worst_severity`'s input — an `Informational`-only record that *did* fetch,
    /// alongside a second, unfetched record, must not read as `Some(Informational)` (which
    /// `latest_verdict` treats as `Verified`, the exact fail-open gap S2 found). `worst_severity`
    /// must come back `None` (blocking, per `CandidateVulnerable::worst_severity`'s own
    /// contract) whenever `advisories.items().len() < advisories.total()`.
    #[tokio::test]
    async fn check_candidates_forces_none_severity_when_a_record_failed_to_fetch() {
        let (mut server, client) = mock_client().await;
        let _batch = server
            .mock("POST", "/v1/querybatch")
            .with_status(200)
            .with_body(
                r#"{"results":[{"vulns":[
                    {"id":"ADV-OK","modified":"2023-01-01T00:00:00Z"},
                    {"id":"ADV-MISSING","modified":"2023-01-01T00:00:00Z"}
                ]}]}"#,
            )
            .create_async()
            .await;
        let _fetched = server
            .mock("GET", "/v1/vulns/ADV-OK")
            .with_status(200)
            .with_body(r#"{"id":"ADV-OK","modified":"2023-01-01T00:00:00Z"}"#)
            .create_async()
            .await;
        let _missing = server
            .mock("GET", "/v1/vulns/ADV-MISSING")
            .with_status(500)
            .create_async()
            .await;

        let candidates = vec![target("bad-pkg", "2.0.0")];
        let statuses = client
            .check_candidates(EcosystemId::Npm, &candidates, TEST_TIMEOUT)
            .await;

        let Some(UpgradeStatus::CandidateVulnerable {
            advisory_ids,
            worst_severity,
            ..
        }) = statuses.get(&crate::test_util::vuln_key("bad-pkg"))
        else {
            panic!(
                "expected CandidateVulnerable, got {:?}",
                statuses.get(&crate::test_util::vuln_key("bad-pkg"))
            );
        };
        assert_eq!(advisory_ids.items(), [crate::test_util::osv_id("ADV-OK")]);
        assert_eq!(
            advisory_ids.total(),
            2,
            "the unfetched record still counts toward total"
        );
        assert_eq!(
            *worst_severity, None,
            "an incomplete advisory set must never report a severity — the caller's \
             `latest_verdict` treats only `Some(Informational)` as non-blocking, and `None` \
             must stay blocking (Flagged), never silently pass as clean"
        );
    }

    /// Issue #1517 critique S6: `check_candidates` must never silently drop a target whose
    /// query never even got a chance to run because the deadline had already elapsed —
    /// [`resolve`](OsvClient::resolve)'s own deadline check (checked before each chunk) marks
    /// the whole remaining batch [`SkipReason::QueryFailed`], and `check_candidates` must map
    /// that to [`UpgradeStatus::CandidateUnverified`], the fail-closed outcome every caller's
    /// [`crate::lsp_helpers::latest_verdict`] treats as `Unverified`, never as an absent
    /// (implicitly "safe") entry.
    #[tokio::test]
    async fn check_candidates_deadline_exceeded_yields_candidate_unverified() {
        let client = client();
        let candidates = vec![target("pkg", "2.0.0")];

        // A zero-duration budget: `resolve`'s deadline (`Instant::now() + timeout`) has
        // already elapsed by the time the first chunk is checked, before any network call.
        let statuses = client
            .check_candidates(EcosystemId::Npm, &candidates, Duration::ZERO)
            .await;

        assert_matches!(
            statuses.get(&crate::test_util::vuln_key("pkg")),
            Some(UpgradeStatus::CandidateUnverified {
                version,
                reason: SkipReason::QueryFailed,
            }) if version == "2.0.0"
        );
    }

    #[tokio::test]
    async fn check_candidates_uses_display_version_not_wire_version() {
        // S1 regression guard: `ScanTarget.version` is the OSV wire spelling, but
        // `UpgradeStatus` is rendered to the user and must carry `display_version` instead.
        let (mut server, client) = mock_client().await;
        let _batch = server
            .mock("POST", "/v1/querybatch")
            .with_status(200)
            .with_body(r#"{"results":[{}]}"#)
            .create_async()
            .await;

        let candidate = ScanTarget::new(
            crate::test_util::vuln_key("golang.org/x/text"),
            OsvQueryName::Confirmed(OsvPackageName::new("golang.org/x/text").unwrap()),
            OsvVersion::new("0.4.0"),
            ConcreteVersion::new("v0.4.0"),
        );
        let statuses = client
            .check_candidates(EcosystemId::Go, &[candidate], TEST_TIMEOUT)
            .await;

        assert_matches!(
            statuses.get(&crate::test_util::vuln_key("golang.org/x/text")),
            Some(UpgradeStatus::CandidateClean { version }) if version == "v0.4.0"
        );
    }

    #[test]
    fn query_cache_evicts_oldest_when_max_entries_reached() {
        let client = client();
        for i in 0..MAX_CACHE_ENTRIES {
            client.store_query_cache(
                OsvEcosystem::Npm,
                &target(&format!("pkg-{i}"), "1.0.0"),
                &BatchStubs::default(),
            );
        }
        assert_eq!(client.query_cache.len(), MAX_CACHE_ENTRIES);

        client.store_query_cache(
            OsvEcosystem::Npm,
            &target("overflow", "1.0.0"),
            &BatchStubs::default(),
        );

        assert!(
            client.query_cache.len() <= MAX_CACHE_ENTRIES,
            "query_cache must stay bounded at MAX_CACHE_ENTRIES, got {}",
            client.query_cache.len()
        );
        assert!(client.query_cache.len() < MAX_CACHE_ENTRIES + 1);
    }

    #[test]
    fn record_cache_evicts_oldest_when_max_entries_reached() {
        let client = client();
        for i in 0..MAX_CACHE_ENTRIES {
            let advisory = Arc::new(
                Advisory::new(
                    format!("ADV-{i}"),
                    "2023-01-01T00:00:00Z".to_string(),
                    VulnSeverity::Unknown,
                )
                .expect("valid osv id"),
            );
            client.store_record_cache(
                OsvEcosystem::Npm,
                &OsvPackageName::new("pkg").unwrap(),
                &advisory,
            );
        }
        assert_eq!(client.record_cache.len(), MAX_CACHE_ENTRIES);

        let overflow = Arc::new(
            Advisory::new(
                "ADV-overflow".to_string(),
                "2023-01-01T00:00:00Z".to_string(),
                VulnSeverity::Unknown,
            )
            .expect("valid osv id"),
        );
        client.store_record_cache(
            OsvEcosystem::Npm,
            &OsvPackageName::new("pkg").unwrap(),
            &overflow,
        );

        assert!(
            client.record_cache.len() <= MAX_CACHE_ENTRIES,
            "record_cache must stay bounded at MAX_CACHE_ENTRIES, got {}",
            client.record_cache.len()
        );
    }

    #[tokio::test]
    async fn query_cache_ttl_expiry_forces_requery() {
        let (mut server, client) = mock_client().await;
        let t = target("pkg", "1.0.0");

        client.query_cache.insert(
            QueryCacheKey::for_target(OsvEcosystem::Npm, &t),
            QueryCacheEntry {
                stubs: BatchStubs::default(),
                fetched_at: Instant::now()
                    .checked_sub(QUERY_CACHE_TTL + Duration::from_secs(1))
                    .expect("test clock has more than QUERY_CACHE_TTL of headroom"),
            },
        );

        let batch = server
            .mock("POST", "/v1/querybatch")
            .with_status(200)
            .with_body(r#"{"results":[{}]}"#)
            .expect(1)
            .create_async()
            .await;

        client.scan(EcosystemId::Npm, &[t], TEST_TIMEOUT).await;

        batch.assert_async().await;
    }

    #[tokio::test]
    async fn record_cache_newer_modified_invalidates_and_refetches() {
        let (mut server, client) = mock_client().await;

        client.record_cache.insert(
            RecordCacheKey::new(
                &crate::test_util::osv_id("ADV-1"),
                OsvEcosystem::Npm,
                &OsvPackageName::new("pkg").unwrap(),
            ),
            RecordCacheEntry {
                advisory: Arc::new(
                    Advisory::new(
                        "ADV-1".to_string(),
                        "2020-01-01T00:00:00Z".to_string(),
                        VulnSeverity::Unknown,
                    )
                    .expect("valid osv id")
                    .with_summary("stale summary".to_string()),
                ),
                modified: "2020-01-01T00:00:00Z".to_string(),
                fetched_at: Instant::now(),
            },
        );

        let _batch = server
            .mock("POST", "/v1/querybatch")
            .with_status(200)
            .with_body(
                r#"{"results":[{"vulns":[{"id":"ADV-1","modified":"2023-01-01T00:00:00Z"}]}]}"#,
            )
            .create_async()
            .await;
        let record = server
            .mock("GET", "/v1/vulns/ADV-1")
            .with_status(200)
            .with_body(
                r#"{"id":"ADV-1","modified":"2023-01-01T00:00:00Z","summary":"updated summary"}"#,
            )
            .expect(1)
            .create_async()
            .await;

        let targets = vec![target("pkg", "1.0.0")];
        let outcomes = client.scan(EcosystemId::Npm, &targets, TEST_TIMEOUT).await;

        let Some(ScanOutcome::Vulnerable(dv)) = outcomes.get(&crate::test_util::vuln_key("pkg"))
        else {
            panic!("expected Vulnerable outcome");
        };
        assert_eq!(
            dv.advisories.items()[0].summary.as_deref(),
            Some("updated summary")
        );
        record.assert_async().await;
    }

    /// #1805: a stub id that fails `OsvId::parse` is never requested, but still counts toward
    /// `total`, so the dependency is never reported clean.
    #[tokio::test]
    async fn invalid_stub_id_is_not_fetched_but_counted() {
        let (mut server, client) = mock_client().await;
        let _batch = server
            .mock("POST", "/v1/querybatch")
            .with_status(200)
            .with_body(
                r#"{"results":[{"vulns":[{"id":"../x","modified":"2023-01-01T00:00:00Z"},{"id":"ADV-1","modified":"2023-01-01T00:00:00Z"}]}]}"#,
            )
            .create_async()
            .await;
        let invalid_fetch = server
            .mock(
                "GET",
                mockito::Matcher::Regex(r"^/v1/vulns/\.\.".to_owned()),
            )
            .expect(0)
            .create_async()
            .await;
        let _valid_fetch = server
            .mock("GET", "/v1/vulns/ADV-1")
            .with_status(200)
            .with_body(r#"{"id":"ADV-1","modified":"2023-01-01T00:00:00Z"}"#)
            .expect(1)
            .create_async()
            .await;

        let outcomes = client
            .scan(EcosystemId::Npm, &[target("pkg", "1.0.0")], TEST_TIMEOUT)
            .await;

        let Some(ScanOutcome::Vulnerable(dv)) = outcomes.get(&crate::test_util::vuln_key("pkg"))
        else {
            panic!("expected Vulnerable outcome, got {outcomes:?}");
        };
        assert_eq!(dv.advisories.total(), 2);
        assert_eq!(dv.advisories.items().len(), 1);
        invalid_fetch.assert_async().await;
    }

    /// #1805: a batch holding only an invalid stub id is never clean, and is served the same way
    /// from the query cache on the next scan.
    #[tokio::test]
    async fn only_invalid_stub_id_never_reads_as_clean() {
        let (mut server, client) = mock_client().await;
        let _batch = server
            .mock("POST", "/v1/querybatch")
            .with_status(200)
            .with_body(r#"{"results":[{"vulns":[{"id":"a/b","modified":""}]}]}"#)
            .expect(1)
            .create_async()
            .await;
        let any_fetch = server
            .mock("GET", mockito::Matcher::Any)
            .expect(0)
            .create_async()
            .await;
        let targets = [target("pkg", "1.0.0")];

        for _ in 0..2 {
            let outcomes = client.scan(EcosystemId::Npm, &targets, TEST_TIMEOUT).await;
            let Some(ScanOutcome::Vulnerable(dv)) =
                outcomes.get(&crate::test_util::vuln_key("pkg"))
            else {
                panic!("expected Vulnerable outcome, got {outcomes:?}");
            };
            assert_eq!(dv.advisories.total(), 1);
            assert!(dv.advisories.items().is_empty());
        }
        any_fetch.assert_async().await;
    }

    /// #1805: an unversioned (local-matching) result set with an invalid stub id cannot be
    /// matched in full, so it fails closed instead of reading as clean.
    #[tokio::test]
    async fn local_unversioned_invalid_stub_id_fails_closed() {
        let (mut server, client) = mock_client().await;
        let _batch = server
            .mock("POST", "/v1/querybatch")
            .with_status(200)
            .with_body(r#"{"results":[{"vulns":[{"id":"../x","modified":""}]}]}"#)
            .create_async()
            .await;
        let any_fetch = server
            .mock("GET", mockito::Matcher::Any)
            .expect(0)
            .create_async()
            .await;

        let outcomes = client
            .scan(
                EcosystemId::GithubActions,
                &[target("actions/checkout", "1.0.0")],
                TEST_TIMEOUT,
            )
            .await;

        assert_matches!(
            outcomes.get(&crate::test_util::vuln_key("actions/checkout")),
            Some(ScanOutcome::Skipped(SkipReason::InvalidAdvisoryRecord))
        );
        any_fetch.assert_async().await;
    }

    #[test]
    fn batch_stubs_split_valid_and_invalid_ids() {
        let stubs: types::BatchStubs = serde_json::from_str::<types::OsvBatchResult>(
            r#"{"vulns":[{"id":"ADV-1","modified":"m"},{"id":"..","modified":"m"},{"id":"x y"}]}"#,
        )
        .unwrap()
        .vulns
        .into_iter()
        .collect();

        assert_eq!(stubs.valid.len(), 1);
        assert_eq!(stubs.invalid, 2);
        assert_eq!(stubs.total(), 3);
    }

    /// #1682: an unversioned GHA result set is shared across versions of one action, and the
    /// raw record is cached by id, so neither another version nor a cleared query cache
    /// refetches `/v1/vulns/{id}`.
    #[tokio::test]
    async fn gha_unversioned_records_are_fetched_once_across_versions() {
        let (mut server, client) = mock_client().await;
        let batch = server
            .mock("POST", "/v1/querybatch")
            .with_status(200)
            .with_body(GHA_UNVERSIONED_BODY)
            .expect(2)
            .create_async()
            .await;
        let record = server
            .mock("GET", "/v1/vulns/GHSA-cxww-7g56-2vh6")
            .with_status(200)
            .with_body(GHA_RECORD_BODY)
            .expect(1)
            .create_async()
            .await;
        let key = crate::test_util::vuln_key("actions/download-artifact");
        let scan = |version: &'static str| {
            let client = &client;
            let key = key.clone();
            async move {
                client
                    .scan(
                        EcosystemId::GithubActions,
                        &[target("actions/download-artifact", version)],
                        TEST_TIMEOUT,
                    )
                    .await
                    .remove(&key)
                    .expect("one outcome per target")
            }
        };

        assert_matches!(scan("4.1.2").await, ScanOutcome::Vulnerable(_));
        assert_matches!(scan("4.1.3").await, ScanOutcome::Clean);
        client.query_cache.clear();
        assert_matches!(scan("4.0.5").await, ScanOutcome::Vulnerable(_));

        batch.assert_async().await;
        record.assert_async().await;
    }

    #[tokio::test]
    async fn gha_failed_record_fetch_is_not_cached() {
        let (mut server, client) = mock_client().await;
        let _batch = server
            .mock("POST", "/v1/querybatch")
            .with_status(200)
            .with_body(GHA_UNVERSIONED_BODY)
            .create_async()
            .await;
        let failing = server
            .mock("GET", "/v1/vulns/GHSA-cxww-7g56-2vh6")
            .with_status(500)
            .expect_at_least(1)
            .create_async()
            .await;
        let targets = [target("actions/download-artifact", "4.1.2")];
        let key = crate::test_util::vuln_key("actions/download-artifact");

        let outcomes = client
            .scan(EcosystemId::GithubActions, &targets, TEST_TIMEOUT)
            .await;
        assert_matches!(
            outcomes.get(&key),
            Some(ScanOutcome::Skipped(SkipReason::QueryFailed))
        );
        failing.remove_async().await;

        let _ok = server
            .mock("GET", "/v1/vulns/GHSA-cxww-7g56-2vh6")
            .with_status(200)
            .with_body(GHA_RECORD_BODY)
            .expect(1)
            .create_async()
            .await;
        let outcomes = client
            .scan(EcosystemId::GithubActions, &targets, TEST_TIMEOUT)
            .await;
        assert_matches!(outcomes.get(&key), Some(ScanOutcome::Vulnerable(_)));
    }

    /// #1682: records of different dependencies are fetched concurrently, not one dependency
    /// at a time.
    #[tokio::test]
    async fn resolve_local_stubs_fetches_records_across_dependencies_concurrently() {
        let (addr, _in_flight, watermark, total) =
            spawn_mock_vuln_server(Duration::from_millis(100)).await;
        let client = OsvClient::with_base_url(Arc::new(HttpCache::new()), format!("http://{addr}"));
        let pending: Vec<_> = (0..25)
            .map(|i| {
                (
                    target(&format!("actions/a{i}"), "1.0.0"),
                    BatchStubs {
                        valid: vec![VulnStub {
                            id: crate::test_util::osv_id(&format!("ADV-{i}")),
                            modified: "2023-01-01T00:00:00Z".to_string(),
                        }],
                        invalid: 0,
                    },
                )
            })
            .collect();
        let mut outcomes = VulnerabilityMap::new();

        client
            .resolve_local_stubs(
                OsvEcosystem::GitHubActions,
                pending,
                &mut outcomes,
                Instant::now() + TEST_TIMEOUT,
            )
            .await;

        assert_eq!(outcomes.len(), 25);
        assert_eq!(total.load(Ordering::SeqCst), 25);
        let peak = watermark.load(Ordering::SeqCst);
        assert!(
            peak > 1,
            "records of separate dependencies must be in flight together"
        );
        assert!(
            peak <= RECORD_FETCH_CONCURRENCY,
            "peak in-flight ({peak}) must stay within the client-wide bound"
        );
    }

    /// #1682: a stub whose `modified` differs from the cached record's invalidates it.
    #[tokio::test]
    async fn raw_record_cache_refetches_when_stub_modified_changes() {
        let (mut server, client) = mock_client().await;
        let record = server
            .mock("GET", "/v1/vulns/ADV-1")
            .with_status(200)
            .with_body(r#"{"id":"ADV-1","modified":"2023-01-01T00:00:00Z"}"#)
            .expect(2)
            .create_async()
            .await;
        let deadline = Instant::now() + TEST_TIMEOUT;

        for modified in [
            "2023-01-01T00:00:00Z",
            "2023-01-01T00:00:00Z",
            "2024-01-01T00:00:00Z",
        ] {
            assert!(
                client
                    .fetch_raw_record(&crate::test_util::osv_id("ADV-1"), modified, deadline)
                    .await
                    .is_some()
            );
        }

        record.assert_async().await;
    }

    #[test]
    fn raw_record_cache_evicts_oldest_when_max_entries_reached() {
        let client = OsvClient::new(Arc::new(HttpCache::new()));
        for i in 0..=MAX_CACHE_ENTRIES {
            let id = format!("ADV-{i}");
            client.store_raw_record_cache(
                &crate::test_util::osv_id(&id),
                &Arc::new(OsvVulnRecord {
                    id,
                    ..OsvVulnRecord::default()
                }),
            );
        }
        assert!(
            client.raw_record_cache.len() <= MAX_CACHE_ENTRIES,
            "raw_record_cache must stay bounded, got {}",
            client.raw_record_cache.len()
        );
    }

    /// A minimal raw-TCP `GET /v1/vulns/{id}` responder for the concurrency tests below.
    ///
    /// `mockito` 1.7.2 has no delay/hold-open API, so it can't force concurrent requests to
    /// overlap deterministically — a real accept loop with an artificial per-request delay is
    /// the only way to make "N requests were in flight at once" or "only one request landed"
    /// assertions reliable rather than racy. Returns the listener address, the current-in-flight
    /// counter, the peak-in-flight watermark, and the total-accepted-connections counter.
    async fn spawn_mock_vuln_server(
        delay: Duration,
    ) -> (
        std::net::SocketAddr,
        Arc<AtomicUsize>,
        Arc<AtomicUsize>,
        Arc<AtomicUsize>,
    ) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback listener");
        let addr = listener.local_addr().expect("listener has a local addr");

        let in_flight = Arc::new(AtomicUsize::new(0));
        let watermark = Arc::new(AtomicUsize::new(0));
        let total = Arc::new(AtomicUsize::new(0));

        let (in_flight2, watermark2, total2) = (
            Arc::clone(&in_flight),
            Arc::clone(&watermark),
            Arc::clone(&total),
        );
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let (in_flight, watermark, total) = (
                    Arc::clone(&in_flight2),
                    Arc::clone(&watermark2),
                    Arc::clone(&total2),
                );
                tokio::spawn(async move {
                    let mut buf = [0_u8; 4096];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let request = String::from_utf8_lossy(&buf[..n]);
                    let id = request
                        .lines()
                        .next()
                        .and_then(|line| line.split_whitespace().nth(1))
                        .and_then(|path| path.rsplit('/').next())
                        .unwrap_or("unknown")
                        .to_string();

                    let now = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                    watermark.fetch_max(now, Ordering::SeqCst);
                    total.fetch_add(1, Ordering::SeqCst);

                    tokio::time::sleep(delay).await;

                    let body = format!(r#"{{"id":"{id}","modified":"2023-01-01T00:00:00Z"}}"#);
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                    let _ = stream.shutdown().await;

                    in_flight.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });

        (addr, in_flight, watermark, total)
    }

    /// Issue #1535: `RECORD_FETCH_CONCURRENCY` must bound `fetch_record_single_flight`'s
    /// underlying HTTP fetches *client-wide*, not reset to a fresh window per call — a
    /// regression here (e.g. a semaphore constructed per-call instead of stored on `OsvClient`)
    /// would still pass every other test in this module, since none of them exercise
    /// cross-call concurrency.
    #[tokio::test]
    async fn record_fetch_semaphore_bounds_client_wide_concurrent_fetches() {
        let (addr, _in_flight, watermark, total) =
            spawn_mock_vuln_server(Duration::from_millis(50)).await;
        let client = Arc::new(OsvClient::with_base_url(
            Arc::new(HttpCache::new()),
            format!("http://{addr}"),
        ));

        let deadline = Instant::now() + Duration::from_secs(30);
        let handles: Vec<_> = (0..20)
            .map(|i| {
                let client = Arc::clone(&client);
                tokio::spawn(async move {
                    client
                        .fetch_record_single_flight(
                            &crate::test_util::osv_id(&format!("ADVISORY-{i}")),
                            deadline,
                        )
                        .await
                })
            })
            .collect();

        for handle in handles {
            assert!(handle.await.expect("task did not panic").is_some());
        }

        let peak = watermark.load(Ordering::SeqCst);
        assert!(
            peak <= RECORD_FETCH_CONCURRENCY,
            "peak concurrent in-flight fetches ({peak}) exceeded the client-wide bound \
             ({RECORD_FETCH_CONCURRENCY})"
        );
        assert_eq!(
            total.load(Ordering::SeqCst),
            20,
            "all 20 distinct-id fetches must still land, just not all at once"
        );
    }

    /// Issue #1535: concurrent fetches of the *same* advisory id must coalesce into one
    /// in-flight `GET /v1/vulns/{id}` via `record_in_flight`'s single-flight `OnceCell`, not
    /// fire one request per caller.
    #[tokio::test]
    async fn fetch_record_single_flight_coalesces_concurrent_same_id_requests() {
        let (addr, _in_flight, _watermark, total) =
            spawn_mock_vuln_server(Duration::from_millis(50)).await;
        let client = Arc::new(OsvClient::with_base_url(
            Arc::new(HttpCache::new()),
            format!("http://{addr}"),
        ));

        let deadline = Instant::now() + Duration::from_secs(30);
        let handles: Vec<_> = (0..20)
            .map(|_| {
                let client = Arc::clone(&client);
                tokio::spawn(async move {
                    client
                        .fetch_record_single_flight(&crate::test_util::osv_id("SAME-ID"), deadline)
                        .await
                })
            })
            .collect();

        for handle in handles {
            let record = handle.await.expect("task did not panic");
            assert_eq!(
                record.map(|r| r.id.clone()),
                Some("SAME-ID".to_string()),
                "every follower must observe the leader's real fetched value"
            );
        }

        assert_eq!(
            total.load(Ordering::SeqCst),
            1,
            "20 concurrent fetches of the same id must land exactly one HTTP request"
        );
    }

    /// Issue #1539: the permit wait itself must be bounded by the scan deadline, not only the
    /// per-chunk/per-requery checks around it — otherwise a scan can overrun its timeout window
    /// sitting in the semaphore queue under heavy client-wide load. No mock server is needed:
    /// the semaphore is saturated so the deadline must expire before any HTTP fetch is even
    /// attempted. The whole call is wrapped in an outer test timeout (critique M2) so a
    /// regression that reintroduces an unbounded wait fails this test rather than hanging CI.
    #[tokio::test]
    async fn fetch_record_single_flight_fails_fast_when_permit_wait_exceeds_deadline() {
        let client = client();

        let _permits: Vec<_> = futures::future::join_all(
            (0..RECORD_FETCH_CONCURRENCY)
                .map(|_| Arc::clone(&client.record_fetch_semaphore).acquire_owned()),
        )
        .await
        .into_iter()
        .map(|permit| permit.expect("semaphore is not closed"))
        .collect();

        let deadline = Instant::now() + Duration::from_millis(50);
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            client
                .fetch_record_single_flight(&crate::test_util::osv_id("UNREACHABLE-ID"), deadline),
        )
        .await
        .expect("the wait must fail at the deadline, not hang until a permit frees up");

        assert!(
            result.is_none(),
            "a permit wait that outlives the deadline must fail closed, not eventually succeed"
        );
    }

    /// Issue #1539 code-review finding: a *solo* caller (no other caller ever waits on the same
    /// advisory id) that times out must still evict its own `record_in_flight` entry — the
    /// finding-#1 fix (only evicting on `Ok`) otherwise leaves nobody to ever clean it up, leaking
    /// one entry per unique id that times out with no follower for the client's lifetime.
    #[tokio::test]
    async fn fetch_record_single_flight_solo_caller_timeout_does_not_leak_in_flight_entry() {
        let client = client();

        let _permits: Vec<_> = futures::future::join_all(
            (0..RECORD_FETCH_CONCURRENCY)
                .map(|_| Arc::clone(&client.record_fetch_semaphore).acquire_owned()),
        )
        .await
        .into_iter()
        .map(|permit| permit.expect("semaphore is not closed"))
        .collect();

        let deadline = Instant::now() + Duration::from_millis(50);
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            client.fetch_record_single_flight(&crate::test_util::osv_id("SOLO-ID"), deadline),
        )
        .await
        .expect("a solo caller must fail at its own deadline, not hang");

        assert!(
            result.is_none(),
            "a solo caller's own timeout must fail closed"
        );
        assert!(
            !client
                .record_in_flight
                .contains_key(&crate::test_util::osv_id("SOLO-ID")),
            "a solo caller's timeout must evict its own record_in_flight entry, not leak it \
             for the rest of the client's lifetime"
        );
    }

    /// Issue #1539 critique S1: `record_in_flight` is shared client-wide, so a caller joining a
    /// cell some other caller is already initializing must be bounded by *its own* deadline, not
    /// the initializer's. Caller A (near-expired deadline) starts initializing on a saturated
    /// semaphore; caller B (ample deadline) joins the same cell a moment later. Once A's timeout
    /// fires, `OnceCell::get_or_init`'s cancel-safety must let B take over its own initialization
    /// attempt with B's own deadline — proven here by releasing the permits only after A's
    /// deadline has elapsed but well before B's, so B can only succeed if it is not bound by A's
    /// (already-expired) deadline.
    #[tokio::test]
    async fn fetch_record_single_flight_bounds_each_caller_by_its_own_deadline() {
        let (addr, _in_flight, _watermark, _total) =
            spawn_mock_vuln_server(Duration::from_millis(10)).await;
        let client = Arc::new(OsvClient::with_base_url(
            Arc::new(HttpCache::new()),
            format!("http://{addr}"),
        ));

        let permits: Vec<_> = futures::future::join_all(
            (0..RECORD_FETCH_CONCURRENCY)
                .map(|_| Arc::clone(&client.record_fetch_semaphore).acquire_owned()),
        )
        .await
        .into_iter()
        .map(|permit| permit.expect("semaphore is not closed"))
        .collect();

        let short_deadline = Instant::now() + Duration::from_millis(50);
        let long_deadline = Instant::now() + Duration::from_secs(10);

        let a = tokio::spawn({
            let client = Arc::clone(&client);
            async move {
                client
                    .fetch_record_single_flight(
                        &crate::test_util::osv_id("SHARED-ID"),
                        short_deadline,
                    )
                    .await
            }
        });
        // Give A time to become the cell's initializer (queued on the saturated semaphore)
        // before B joins the same in-flight cell.
        tokio::time::sleep(Duration::from_millis(5)).await;
        let b = tokio::spawn({
            let client = Arc::clone(&client);
            async move {
                client
                    .fetch_record_single_flight(
                        &crate::test_util::osv_id("SHARED-ID"),
                        long_deadline,
                    )
                    .await
            }
        });

        // Release the permits only once A's own deadline has certainly elapsed — B must not
        // inherit A's timeout, so B can only observe `Some` if it re-initializes on its own.
        tokio::time::sleep(Duration::from_millis(100)).await;
        drop(permits);

        let a_result = tokio::time::timeout(Duration::from_secs(5), a)
            .await
            .expect("A must fail at its own deadline, not hang")
            .expect("task did not panic");
        let b_result = tokio::time::timeout(Duration::from_secs(5), b)
            .await
            .expect("B must not be bounded by A's already-expired deadline")
            .expect("task did not panic");

        assert!(
            a_result.is_none(),
            "A's own short deadline must fail its wait closed"
        );
        assert!(
            b_result.is_some(),
            "B must not be poisoned by A's timeout — it has to run its own initialization \
             attempt with its own, still-live deadline"
        );
    }

    /// Issue #1539 critique finding #1: evicting `record_in_flight`'s entry unconditionally
    /// (including on a caller's own timeout) would remove the cell out from under a *different*
    /// caller still legitimately driving it to completion, breaking single-flight coalescing
    /// (#1535). Caller A (short deadline) starts initializing on a saturated semaphore; caller B
    /// (long deadline) joins the same cell and becomes the new leader once A's timeout fires and
    /// cancels A's attempt; caller C (long deadline) joins afterward, while B is still the active
    /// initializer. If A's own timeout wrongly evicted the shared cell, C would find no map entry
    /// and start a second, redundant `GET /v1/vulns/{id}` — asserted here via the mock server's
    /// request counter staying at exactly 1.
    #[tokio::test]
    async fn fetch_record_single_flight_third_caller_reuses_cell_after_first_callers_timeout() {
        let (addr, _in_flight, _watermark, total) =
            spawn_mock_vuln_server(Duration::from_millis(10)).await;
        let client = Arc::new(OsvClient::with_base_url(
            Arc::new(HttpCache::new()),
            format!("http://{addr}"),
        ));

        let permits: Vec<_> = futures::future::join_all(
            (0..RECORD_FETCH_CONCURRENCY)
                .map(|_| Arc::clone(&client.record_fetch_semaphore).acquire_owned()),
        )
        .await
        .into_iter()
        .map(|permit| permit.expect("semaphore is not closed"))
        .collect();

        let short_deadline = Instant::now() + Duration::from_millis(50);
        let long_deadline = Instant::now() + Duration::from_secs(10);

        let a = tokio::spawn({
            let client = Arc::clone(&client);
            async move {
                client
                    .fetch_record_single_flight(
                        &crate::test_util::osv_id("SHARED-ID"),
                        short_deadline,
                    )
                    .await
            }
        });
        // Give A time to become the cell's initializer before B joins.
        tokio::time::sleep(Duration::from_millis(5)).await;
        let b = tokio::spawn({
            let client = Arc::clone(&client);
            async move {
                client
                    .fetch_record_single_flight(
                        &crate::test_util::osv_id("SHARED-ID"),
                        long_deadline,
                    )
                    .await
            }
        });

        // Wait past A's deadline (so A has timed out and, pre-fix, would have evicted the cell)
        // before C joins — B must still be the one driving the cell to completion at this point,
        // since the semaphore stays saturated until well after this.
        tokio::time::sleep(Duration::from_millis(60)).await;
        let c = tokio::spawn({
            let client = Arc::clone(&client);
            async move {
                client
                    .fetch_record_single_flight(
                        &crate::test_util::osv_id("SHARED-ID"),
                        long_deadline,
                    )
                    .await
            }
        });

        // Give C a moment to join the in-flight cell before releasing the permits B is waiting
        // on, then let B (and, transitively, C) complete.
        tokio::time::sleep(Duration::from_millis(50)).await;
        drop(permits);

        let a_result = tokio::time::timeout(Duration::from_secs(5), a)
            .await
            .expect("A must fail at its own deadline, not hang")
            .expect("task did not panic");
        let b_result = tokio::time::timeout(Duration::from_secs(5), b)
            .await
            .expect("B must not hang")
            .expect("task did not panic");
        let c_result = tokio::time::timeout(Duration::from_secs(5), c)
            .await
            .expect("C must not hang")
            .expect("task did not panic");

        assert!(a_result.is_none(), "A's own short deadline must fail");
        assert!(
            b_result.is_some(),
            "B must complete the fetch it is driving"
        );
        assert!(
            c_result.is_some(),
            "C must observe B's result by joining the same cell, not fail or hang"
        );
        assert_eq!(
            total.load(Ordering::SeqCst),
            1,
            "C must reuse B's in-flight cell rather than issuing a second, redundant fetch"
        );
    }
}

#[cfg(test)]
mod non_public_skip_reason_tests {
    use super::*;

    #[test]
    fn unresolved_repository_source_is_not_a_silent_skip() {
        use crate::lsp_helpers::ProbeDependency;

        let dep = crate::test_util::StubDependency::probe(
            crate::PackageName::new("g:a"),
            crate::parser::DependencySource::UnresolvedRepository,
        );

        assert_eq!(
            non_public_skip_reason(
                &dep,
                &crate::test_util::StubFormatter::DEFAULT,
                crate::EcosystemId::Cargo
            ),
            StructuralSkipReason::UnresolvedRepositorySource
        );
    }
}
