//! npm registry client.
//!
//! Provides access to the npm registry via:
//! - Package metadata API (<https://registry.npmjs.org/{package}>) for version lookups
//! - Search API (<https://registry.npmjs.org/-/v1/search>) for package search
//!
//! All HTTP requests are cached aggressively using ETag/Last-Modified headers.

use crate::config::DeclaredNpmRegistry;
use crate::types::{NpmDeprecation, NpmPackage, NpmVersion};
use dashmap::DashMap;
use deps_core::net_policy::{RegistryTrust, TrustedPrefix};
#[cfg(test)]
use deps_core::registry::MAX_ALTERNATE_REGISTRIES;
use deps_core::{
    BodyLimit, DepsError, EcosystemId, EgressTier, HOVER_RECENT_VERSIONS, HttpCache,
    MissingPublishTime, PublishTime, PublishTimeDemand, RegistryEndpoint, RequestHeader, Result,
    SafePathSegment, SegmentedPathName, SingleFlight, not_found_or as core_not_found_or,
    parser::DependencySource,
    registry::{KeyShape, register_capped_with_occupied},
};
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{Semaphore, SemaphorePermit};

const REGISTRY_BASE: &str = "https://registry.npmjs.org";

/// Default registry base URLs this crate fetches from.
///
/// Pinned by the `deps-engine` `persist_hosts` test against the disk-cache host allow-list, so a
/// new default host cannot silently miss (or wrongly gain) persistence (#2140).
#[doc(hidden)]
pub const DEFAULT_REGISTRY_BASES: &[&str] = &[REGISTRY_BASE];

/// Hosts serving the public registry; Yarn's default is a mirror of npmjs.
const PUBLIC_REGISTRY_HOSTS: [&str; 2] = ["registry.npmjs.org", "registry.yarnpkg.com"];

/// Returns `true` when `raw` names the public npm registry itself (#1953, #2509): an explicit
/// `registry=https://registry.npmjs.org/` is public content, not a private route.
///
/// Compares the parsed URL, so case, a default port and trailing slashes cannot disguise it;
/// userinfo, `http`, a path, a query or a fragment make it something else.
pub(crate) fn is_public_registry(raw: &str) -> bool {
    url::Url::parse(raw).is_ok_and(|url| {
        url.scheme() == "https"
            && url
                .host_str()
                .is_some_and(|host| PUBLIC_REGISTRY_HOSTS.contains(&host.trim_end_matches('.')))
            && url.port().is_none()
            && url.username().is_empty()
            && url.password().is_none()
            && url.path().trim_matches('/').is_empty()
            && url.query().is_none()
            && url.fragment().is_none()
    })
}

/// `Accept` header requesting the abbreviated packument format, which omits
/// README, changelog, and per-version `dist.signatures` data that
/// `get_versions` never uses. Cuts response size by roughly 60% (verified
/// against `express`: 804,975 bytes full vs 339,376 bytes abbreviated).
const ABBREVIATED_ACCEPT: &str = "application/vnd.npm.install-v1+json";

/// How long a derived publish-time map is trusted before a full-packument refetch, absent a
/// top-8 version-set change. Publish times of already-existing versions are immutable, so
/// this is sized for bandwidth (avoiding re-downloading a multi-MB packument on every
/// hover/keystroke), not for staleness — the top-8 set comparison below is what surfaces a
/// brand-new release promptly, independent of this TTL.
const PUBLISH_TIMES_TTL: Duration = Duration::from_hours(1);

/// How long a [`CutCause::Transient`] lookup is trusted before a retry.
///
/// Much shorter than [`PUBLISH_TIMES_TTL`] so a transient failure does not hold updates for an
/// hour. A [`CutCause::Permanent`] one keeps the full TTL, since retrying would only download
/// the same unusable packument again.
const PUBLISH_TIMES_TRANSIENT_CUT_TTL: Duration = Duration::from_mins(5);

/// Cap on the number of packages [`NpmRegistry::publish_times`] retains derived maps for.
/// Not a copy of `HttpCache::evict_entries`'s byte-budget eviction — [`parse_package_times`]
/// retains only entries whose version is in the package's actual published-version list
/// (security S-2), which bounds each entry's map to the registry-authoritative version count
/// for that package (not an attacker-controlled `time` object), so a plain count-based cap on
/// the number of packages is sufficient even though an individual package's map is no longer
/// a small constant size.
const PUBLISH_TIMES_MAX_ENTRIES: usize = 256;

/// Response limit for a full packument, which carries every release's publish time and passes
/// [`BodyLimit::DEFAULT`] for long-lived packages (#2227, #2240).
///
/// Applies on every tier; redirect rules stay per tier (see
/// [`NpmRegistry::fetch_publish_times`]).
const FULL_PACKUMENT_MAX_BYTES: BodyLimit = BodyLimit::new(96 * 1024 * 1024);

/// How long the shared, detached full-packument download may run.
///
/// Longer than any caller waits: the download is not abandoned with its first caller, so its
/// result is there for the next one.
const PUBLISH_TIMES_DOWNLOAD_DEADLINE: Duration = Duration::from_secs(30);

/// How long a caller without a [`deps_core::FetchDeadline`] of its own waits for that download.
///
/// Callers with one wait until [`deps_core::FetchDeadline::return_by`] instead, so a slow download never
/// costs them the version list.
const PUBLISH_TIMES_FETCH_TIMEOUT: Duration = Duration::from_secs(5);

/// Bounds the memory held by concurrent full-packument downloads, each up to 96 MiB.
static FULL_PACKUMENT_DOWNLOADS: Semaphore = Semaphore::const_new(MAX_FULL_PACKUMENT_DOWNLOADS);

/// A slot of the process-wide bound on concurrent full-packument downloads, for a caller that
/// downloads one outside [`NpmRegistry`]. Hold it until the body is dropped.
///
/// `None` only if the semaphore were closed, which nothing does.
pub async fn full_packument_slot() -> Option<SemaphorePermit<'static>> {
    FULL_PACKUMENT_DOWNLOADS.acquire().await.ok()
}

/// How many full packuments are downloaded at once, process-wide: a memory bound.
const MAX_FULL_PACKUMENT_DOWNLOADS: usize = 8;

/// How many of those one registry may hold, so a hanging registry cannot starve the others.
const PER_REGISTRY_DOWNLOADS: usize = 6;

/// How long a caller waits for the shared publish-time download.
#[derive(Debug, Clone, Copy)]
enum PublishTimeWait {
    /// [`PUBLISH_TIMES_FETCH_TIMEOUT`] from when the wait starts.
    Default,
    /// Until the given instant, taken from the caller's [`deps_core::FetchDeadline`].
    Until(tokio::time::Instant),
}

impl PublishTimeWait {
    fn budget(self) -> Duration {
        match self {
            Self::Default => PUBLISH_TIMES_FETCH_TIMEOUT,
            Self::Until(instant) => instant.saturating_duration_since(tokio::time::Instant::now()),
        }
    }
}

/// Display name for the npm registry used in not-found and API-response
/// error messages.
pub const REGISTRY: &str = "npm";

/// Which transport an [`NpmRegistry`] instance fetches through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NpmRegistryTier {
    /// `registry.npmjs.org` (or a test override) — `HttpCache::get_cached_with_headers`,
    /// today's path, unchanged.
    Public,
    /// A `.npmrc`-declared alternate index. [`RegistryTrust::Trusted`] (equal to a URL the user's
    /// own `~/.npmrc` declares) fetches through `HttpCache::get_cached_with_headers` on the
    /// Baseline egress; [`RegistryTrust::WorkspaceDeclared`] fetches through
    /// `HttpCache::get_cached_workspace_with_headers`, so every redirect hop is re-classified
    /// against the live [`deps_core::net_policy::RegistryAccessPolicy`].
    Declared(RegistryTrust),
}

impl NpmRegistryTier {
    /// The egress of the transport this tier fetches through (the `get_cached*` family on the
    /// Baseline egress for `Public` and a Trusted declaration, the guarded
    /// `get_cached_workspace*` family for a workspace-declared one).
    const fn egress(self) -> EgressTier {
        match self {
            Self::Public => EgressTier::Baseline,
            Self::Declared(trust) => trust.egress(),
        }
    }

    const fn cooldown_dating(self) -> CooldownDating {
        match self {
            Self::Public | Self::Declared(RegistryTrust::Trusted) => {
                CooldownDating::FreshnessOrNativeWindow
            }
            Self::Declared(RegistryTrust::WorkspaceDeclared) => CooldownDating::NativeWindowOnly,
        }
    }

    /// Whether this tier is an alternate (declared) index rather than the public registry.
    const fn is_declared(self) -> bool {
        match self {
            Self::Public => false,
            Self::Declared(_) => true,
        }
    }
}

/// Which publish-time demands make a tier download the full packument (spec 004 NFR-001).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CooldownDating {
    /// The freshness cooldown alone is enough, as is a native release-age window.
    FreshnessOrNativeWindow,
    /// Only a native release-age window: the repository chose this registry, so the cooldown
    /// adds no request to it.
    NativeWindowOnly,
}

/// Where a dependency source is fetched from: the single dispatch decision shared by version
/// lookups and [`NpmRegistry::endpoint_for`](deps_core::Registry::endpoint_for), so they cannot
/// drift apart.
enum NpmRoute {
    Public,
    Alternate(Arc<NpmRegistry>),
    /// An alternate index with no registered client. It never falls back to the public
    /// registry: that would send a private package name to `registry.npmjs.org`.
    Unregistered,
}

/// Base URL for package pages on npmjs.com
pub const NPMJS_URL: &str = "https://www.npmjs.com/package";

/// Returns the URL for a package's page on npmjs.com.
///
/// Scoped packages (`@scope/name`) keep their `@` and `/` structure — each segment is
/// percent-encoded individually so the URL still resolves, while everything else
/// (including any attempt to smuggle extra path or Markdown syntax into a segment) is
/// escaped.
///
/// Display link only, never fetched by this process — unlike the packument-fetch URL (see
/// `get_versions`'s [`SafePathSegment`] conversion via `safe_name_segments`), so it is
/// deliberately not gated against a `.`/`..` segment (see [`deps_core::is_dot_segment`]'s doc
/// for the fetch-sink-vs-display-link scope split, #379).
pub fn package_url(name: &str) -> String {
    if let Some(rest) = name.strip_prefix('@')
        && let Some((scope, pkg)) = rest.split_once('/')
    {
        return format!(
            "{NPMJS_URL}/@{}/{}",
            urlencoding::encode(scope),
            urlencoding::encode(pkg)
        );
    }
    format!("{}/{}", NPMJS_URL, urlencoding::encode(name))
}

/// Splits `name` (a bare package name, or `@scope/pkg` scoped form) into validated
/// [`SegmentedPathName`] segments before it would reach [`versions_url`], or
/// `DepsError::PackageNotFound` if either segment is exactly `.`/`..`. See
/// [`deps_core::lsp_helpers::is_dot_segment`]'s doc for why this must be rejected rather
/// than encoded (#341).
fn safe_name_segments(name: &str) -> Result<SegmentedPathName<'_>> {
    const CONTEXT: &str = "npm packument request URL";
    // `SafePathSegment::checked_or_reject` reports the full `name` in its error/log, not just
    // the rejected sub-segment — a bare ".." tells a reader far less than "@a/.." does about
    // which declared dependency triggered the rejection.
    if let Some(rest) = name.strip_prefix('@')
        && let Some((scope, pkg)) = rest.split_once('/')
    {
        return Ok(SegmentedPathName::Prefixed(
            SafePathSegment::checked_or_reject(scope, name, CONTEXT, REGISTRY)?,
            SafePathSegment::checked_or_reject(pkg, name, CONTEXT, REGISTRY)?,
        ));
    }
    SafePathSegment::checked_or_reject(name, name, CONTEXT, REGISTRY).map(SegmentedPathName::Single)
}

/// Builds the npm registry request URL for a package's version metadata.
///
/// Mirrors `package_url`'s per-segment encoding for scoped packages (`@scope/name`
/// keeps its `/` structure, with `scope` and `name` each percent-encoded
/// individually) so a malicious or unusual name can't inject extra path
/// segments or query syntax into the request. Takes [`SegmentedPathName`] rather than a raw
/// `name: &str` so an unchecked `.`/`..` segment cannot reach this builder — only
/// [`safe_name_segments`] can construct the argument.
fn versions_url(base: &str, segments: SegmentedPathName<'_>) -> String {
    match segments {
        SegmentedPathName::Prefixed(scope, pkg) => format!(
            "{base}/@{}/{}",
            urlencoding::encode(scope.as_str()),
            urlencoding::encode(pkg.as_str())
        ),
        SegmentedPathName::Single(name) => {
            format!("{base}/{}", urlencoding::encode(name.as_str()))
        }
    }
}

/// Converts a 404 response into `DepsError::PackageNotFound`, passing through
/// any other error unchanged.
fn not_found_or(err: DepsError, name: &str) -> DepsError {
    core_not_found_or(err, name, REGISTRY, &[])
}

/// Why a publish-time lookup delivered nothing, which decides how soon retrying is worthwhile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CutCause {
    /// The request failed or timed out; a retry may succeed.
    Transient,
    /// The packument itself is unusable (over the size limit or unparseable).
    Permanent,
}

impl CutCause {
    const fn of_fetch_error(error: &DepsError) -> Self {
        match error {
            // A 3xx reaches the caller only when the origin pin stopped the redirect.
            DepsError::ResponseTooLarge { .. }
            | DepsError::HttpStatus {
                status: 300..=399, ..
            } => Self::Permanent,
            _ => Self::Transient,
        }
    }
}

/// Outcome of one full-packument publish-time lookup.
#[derive(Debug, Clone)]
enum PublishTimes {
    /// The packument was read; a version absent from the map has no recorded publish time.
    Known(Arc<HashMap<String, PublishTime>>),
    /// The lookup was started and delivered nothing (fetch error, size limit, timeout or parse
    /// error), so every version's age is unknown.
    LookupCut(CutCause),
}

impl PublishTimes {
    const fn ttl(&self) -> Duration {
        match self {
            Self::Known(_) | Self::LookupCut(CutCause::Permanent) => PUBLISH_TIMES_TTL,
            Self::LookupCut(CutCause::Transient) => PUBLISH_TIMES_TRANSIENT_CUT_TTL,
        }
    }
}

/// A TTL'd, derived `{version -> PublishTime}` map built from one package's full packument,
/// plus the version set it was built against.
///
/// `top_seen` is what [`NpmRegistry::publish_times`]'s invalidation predicate compares the
/// *current* top-8 set to — comparing the map's own contents instead (e.g. "is a top-8
/// version missing from `times`") cannot self-limit when a version is genuinely, permanently
/// absent from the registry's `time` field: restamping `fetched_at` would clear the TTL
/// disjunct but leave the miss disjunct true on every subsequent call, causing an unbounded
/// refetch loop on the per-keystroke completion path.
#[derive(Debug)]
struct CachedTimes {
    fetched_at: Instant,
    times: PublishTimes,
    top_seen: Box<[String]>,
    /// [`known_versions_fingerprint`] of the version list the map was filtered against.
    known: u64,
}

/// Client for interacting with the npm registry.
///
/// Uses the npm registry API for package metadata and search.
/// All requests are cached via the provided HttpCache.
#[derive(Clone)]
pub struct NpmRegistry {
    cache: Arc<HttpCache>,
    /// Registry base URL — `REGISTRY_BASE` in production, overridden to a mockito server URL
    /// in tests via [`Self::with_public_base_for_test`] (mirrors `deps-nuget`'s
    /// `NuGetRegistry::with_service_index_url`), or to a `.npmrc`-resolved alternate index
    /// via [`Self::with_base`]. Never carries a trailing slash (see
    /// [`crate::config::NpmRegistryIndex`]'s normalization).
    registry_base: String,
    /// The endpoint [`Self::endpoint`] reports, computed on first use (the fingerprint hashes
    /// URL text, which the gate would otherwise redo for every lookup).
    endpoint: deps_core::CachedEndpoint,
    /// Derived publish-time maps, keyed by package name. Separate from `cache`: the full
    /// packument body itself is never retained anywhere (fetched through `HttpCache`'s
    /// transport-only methods, which bypass the entry-map cache) —
    /// only the small `{version: date}` map this holds survives past one call. Each
    /// alternate-registry instance gets its own map — sharing one across registries would
    /// let a public package's publish times satisfy a lookup for a same-named private one.
    publish_times: Arc<DashMap<String, CachedTimes>>,
    /// One detached full-packument download per package name. Per instance, like
    /// `publish_times`, so a public download is never joined by a private package.
    publish_flights: Arc<SingleFlight<String>>,
    /// This registry's share of [`FULL_PACKUMENT_DOWNLOADS`], acquired before it.
    download_slots: Arc<Semaphore>,
    /// [`FULL_PACKUMENT_DOWNLOADS`], except in tests that assert on its permits.
    process_slots: &'static Semaphore,
    /// Response limit of the full-packument download, on every tier.
    publish_times_limit: BodyLimit,
    /// Which transport [`Self::get_versions`]/[`Self::search`] fetch through (spec FR-008).
    tier: NpmRegistryTier,
    /// Resolved alternate-registry clients, keyed by [`DeclaredNpmRegistry::as_str`] on both
    /// registration ([`Self::register_alternate`]) and lookup ([`Self::alternate_client`]).
    /// `Arc<DashMap<..>>` (not a bare `DashMap`) because `NpmRegistry` is `Clone` and is
    /// cloned for `deps-deno`'s `DenoRegistry::with_npm` — a bare field would silently fork
    /// the map. Only the root (`Public`-tier) instance ever registers into this; an
    /// alternate instance's own map is always empty (`Self::with_base` never populates it).
    alternates: Arc<DashMap<String, Arc<Self>>>,
}

impl NpmRegistry {
    /// Creates a new npm registry client with the given HTTP cache.
    pub fn new(cache: Arc<HttpCache>) -> Self {
        Self::build(cache, REGISTRY_BASE.to_string(), NpmRegistryTier::Public)
    }

    /// Creates a new npm registry client pointed at a custom registry base URL, for
    /// pointing at a mockito server in tests.
    ///
    /// `pub` but gated behind `cfg(test)`/the `test-util` feature (M7/#312) rather than
    /// unconditionally public API: it exists purely so other workspace crates' own test
    /// builds can construct a mockable [`NpmRegistry`] (`cfg(test)` alone would not apply
    /// there, since deps-npm is a normal, non-dev dependency for e.g. `deps-deno`) —
    /// enabled via `deps-npm = { workspace = true, features = ["test-util"] }` under
    /// `[dev-dependencies]`, mirroring `deps-core`'s own `test-util` feature. Never
    /// reachable from a non-test build of a downstream crate.
    ///
    /// Always `Public`-tier: this is the pre-existing entry point every non-alternate-registry
    /// test in the workspace already uses (fetches through the ungated transport). A test
    /// exercising the `.npmrc`-alternate-registry path constructs its mock client via
    /// [`Self::with_base`] instead, so it goes through the workspace-gated transport (FR-008)
    /// and exercises the same production routing.
    #[cfg(any(test, feature = "test-util"))]
    #[must_use]
    pub fn with_public_base_for_test(cache: Arc<HttpCache>, registry_base: String) -> Self {
        Self::build(cache, registry_base, NpmRegistryTier::Public)
    }

    /// Creates an [`NpmRegistry`] client for a resolved `.npmrc` alternate registry — an
    /// ordinary production constructor (unlike `Self::with_public_base_for_test`, not gated).
    ///
    /// No `AlternateNpmClient` type exists: an alternate client *is* an [`NpmRegistry`] with
    /// a different base and a `Declared` tier carrying the index's trust, so a workspace-declared
    /// index fetches through `HttpCache::get_cached_workspace_with_headers` (FR-008's redirect-hop
    /// gating) and a trusted one through the ungated transport. Its own `alternates` map is
    /// always empty — only the root (`Public`-tier) registry this was registered on ever
    /// registers further alternates.
    #[must_use]
    pub fn with_base(cache: Arc<HttpCache>, index: &DeclaredNpmRegistry) -> Self {
        Self::build(
            cache,
            index.as_str().to_string(),
            NpmRegistryTier::Declared(index.trust()),
        )
    }

    fn build(cache: Arc<HttpCache>, registry_base: String, tier: NpmRegistryTier) -> Self {
        Self {
            cache,
            registry_base,
            endpoint: deps_core::CachedEndpoint::default(),
            publish_times: Arc::new(DashMap::new()),
            publish_flights: Arc::default(),
            download_slots: Arc::new(Semaphore::new(PER_REGISTRY_DOWNLOADS)),
            process_slots: &FULL_PACKUMENT_DOWNLOADS,
            publish_times_limit: FULL_PACKUMENT_MAX_BYTES,
            tier,
            alternates: Arc::new(DashMap::new()),
        }
    }

    /// Lowers the full-packument limit, so a test need not serve 96 MiB.
    #[cfg(test)]
    const fn with_publish_times_limit(mut self, limit: BodyLimit) -> Self {
        self.publish_times_limit = limit;
        self
    }

    /// Replaces the process-wide semaphore, which the other tests of this binary also use.
    #[cfg(test)]
    const fn with_process_slots(mut self, slots: &'static Semaphore) -> Self {
        self.process_slots = slots;
        self
    }

    /// Registers (or reuses an existing registration for) `index` as an alternate registry
    /// client, callable via [`Self::alternate_client`].
    ///
    /// A no-op when `index` is already registered with the same trust — otherwise the first
    /// successful registration for a given index URL sticks for the process lifetime. When the
    /// trust differs (the operator edited `~/.npmrc`), the newest operator set wins and the
    /// client is replaced, since trust decides the transport. Also a no-op, with a
    /// `tracing::warn!`, once [`deps_core::registry::MAX_ALTERNATE_REGISTRIES`] is reached and
    /// `index` is not already present: the dependency stays unregistered (fails closed to
    /// [`DepsError::PackageNotFound`] at fetch time, spec FR-010) rather than evicting an
    /// existing, possibly still-in-use, client.
    ///
    /// Called only from `NpmEcosystem::parse` over `NpmParseResult::resolved_registries`
    /// — the one place a per-document `.npmrc` resolution and this long-lived shared router
    /// meet. Registration is parse-time-only; there is no lazy creation on the fetch path
    /// (spec FR-010 dispatch table).
    pub fn register_alternate(&self, index: DeclaredNpmRegistry) {
        let key = index.as_str().to_string();
        let make = || Arc::new(Self::with_base(Arc::clone(&self.cache), &index));
        register_capped_with_occupied(
            &self.alternates,
            key,
            EcosystemId::Npm,
            KeyShape::Url,
            make,
            |slot| {
                if slot.tier != NpmRegistryTier::Declared(index.trust()) {
                    *slot = make();
                }
            },
        );
    }

    /// The registered client for `index`, if any — read-only, performs no registration, no
    /// validation. `index` only ever originates from an already-validated
    /// [`DeclaredNpmRegistry::as_str`], on both sides (registration above, and a dependency's
    /// own resolved [`DependencySource::AlternateRegistry`] `index` string), so lookup stays
    /// a plain map read.
    #[must_use]
    pub fn alternate_client(&self, index: &str) -> Option<Arc<Self>> {
        self.alternates.get(index).map(|entry| Arc::clone(&entry))
    }

    fn route(&self, source: &DependencySource) -> NpmRoute {
        match source {
            DependencySource::AlternateRegistry { index, .. } => self
                .alternate_client(index)
                .map_or(NpmRoute::Unregistered, NpmRoute::Alternate),
            _ => NpmRoute::Public,
        }
    }

    fn endpoint(&self) -> RegistryEndpoint {
        self.endpoint.get_or_compute(|| {
            RegistryEndpoint::from_base_str(&self.registry_base, self.tier.egress())
        })
    }

    /// Fetches all versions for a package from the npm registry.
    ///
    /// Requests the abbreviated packument (`Accept:
    /// application/vnd.npm.install-v1+json`), which omits README, changelog,
    /// and other fields `get_versions` doesn't need while keeping per-version
    /// `deprecated` status.
    ///
    /// Returns versions sorted newest-first. Includes deprecated versions.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - HTTP request fails
    /// - Response body is invalid UTF-8
    /// - JSON parsing fails
    /// - Package does not exist
    /// - `name`'s scope or package segment is exactly `.` or `..` (#341) — rejected as
    ///   [`DepsError::PackageNotFound`] rather than encoded, since percent-encoding alone
    ///   does not stop the URL parser's dot-segment normalization from retargeting the
    ///   request
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use deps_npm::NpmRegistry;
    /// # use deps_core::HttpCache;
    /// # use std::sync::Arc;
    /// # #[tokio::main]
    /// # async fn main() {
    /// let cache = Arc::new(HttpCache::new());
    /// let registry = NpmRegistry::new(cache);
    ///
    /// let versions = registry.get_versions("express").await.unwrap();
    /// assert!(!versions.is_empty());
    /// # }
    /// ```
    #[tracing::instrument(skip_all, fields(package = %deps_core::net_policy::redact_declaration_key(name)), level = "debug")]
    pub async fn get_versions(&self, name: &str) -> Result<Vec<NpmVersion>> {
        let url = versions_url(&self.registry_base, safe_name_segments(name)?);
        let headers = [RequestHeader::Accept(ABBREVIATED_ACCEPT)];
        let data = match self.tier {
            NpmRegistryTier::Public | NpmRegistryTier::Declared(RegistryTrust::Trusted) => {
                // Anonymous fetches may leave the origin (operator proxies redirect on purpose); see `trusted_origin_redirect_policy`
                self.cache.get_cached_with_headers(&url, &headers).await
            }
            NpmRegistryTier::Declared(RegistryTrust::WorkspaceDeclared) => {
                self.cache
                    .get_cached_workspace_with_headers(&url, &headers)
                    .await
            }
        }
        .map_err(|e| not_found_or(e, name))?;

        parse_package_metadata(&data)
    }

    /// Same as [`Self::get_versions`], but attaches publish times from the npm registry's
    /// `time` field when `freshness.is_enabled()` (extracted from the `Registry` trait impl's
    /// inline logic to give this crate a true inherent `get_versions_with`, matching the
    /// canonical shape every other ecosystem uses — #834 critic S1/S2).
    ///
    /// The public registry and a declared registry the user trusts (for example one from
    /// `~/.npmrc`) are dated this way. A workspace-declared registry is not: only a native
    /// release-age window asks for its publish times, see [`Self::get_versions_with_demand`].
    ///
    /// # Errors
    ///
    /// Same as [`Self::get_versions`].
    pub async fn get_versions_with(
        &self,
        name: &str,
        freshness: deps_core::FreshnessSettings,
    ) -> Result<Vec<NpmVersion>> {
        self.get_versions_with_demand(name, freshness, PublishTimeDemand::NotRequired)
            .await
    }

    /// Same as [`Self::get_versions_with`], and additionally fetches publish times, on any
    /// tier, when `demand` is [`PublishTimeDemand::NativeWindow`] even if freshness is off.
    ///
    /// The set, order and content of the versions are the same either way; only
    /// `published_at` is added.
    ///
    /// # Errors
    ///
    /// Same as [`Self::get_versions`].
    pub async fn get_versions_with_demand(
        &self,
        name: &str,
        freshness: deps_core::FreshnessSettings,
        demand: PublishTimeDemand,
    ) -> Result<Vec<NpmVersion>> {
        self.versions_waiting(name, freshness, demand, PublishTimeWait::Default)
            .await
    }

    async fn versions_waiting(
        &self,
        name: &str,
        freshness: deps_core::FreshnessSettings,
        demand: PublishTimeDemand,
        wait: PublishTimeWait,
    ) -> Result<Vec<NpmVersion>> {
        let mut versions = self.get_versions(name).await?;
        let freshness_wants_times = freshness.is_enabled()
            && self.tier.cooldown_dating() == CooldownDating::FreshnessOrNativeWindow;
        if freshness_wants_times || demand == PublishTimeDemand::NativeWindow {
            let all_versions: Vec<String> =
                versions.iter().map(|v| v.version.to_string()).collect();
            let top8 = top_n(&versions, HOVER_RECENT_VERSIONS);
            let times = self.publish_times(name, &all_versions, &top8, wait).await;
            attach_publish_times(&mut versions, &times);
        }
        Ok(versions)
    }

    /// Returns a TTL'd, derived `{version -> PublishTime}` map for `name`, downloading the full
    /// packument only when the cached entry is stale (see [`publish_times_stale`]).
    ///
    /// The download runs detached and shared: concurrent callers join one flight, and a caller
    /// that stops waiting leaves it running for the next one. `all_versions` is the package's
    /// registry-authoritative version list (from the abbreviated packument), which bounds what
    /// [`Self::fetch_publish_times`] retains from the `time` field (security S-2).
    ///
    /// Never fails the caller: a fetch or parse error yields [`PublishTimes::LookupCut`], as does
    /// a wait that ends first or a flight built for another version list. Neither of the last two
    /// is cached, so the version list is kept and a cooldown holds it until the times arrive.
    async fn publish_times(
        &self,
        name: &str,
        all_versions: &[String],
        current_top8: &[String],
        wait: PublishTimeWait,
    ) -> PublishTimes {
        let known = known_versions_fingerprint(all_versions);
        if let Some(times) = self.cached_publish_times(name, current_top8, known) {
            return times;
        }

        let leader = self.clone();
        let leader_name = name.to_string();
        let versions = all_versions.to_vec();
        let top_seen: Box<[String]> = current_top8.into();
        let flight = self
            .publish_flights
            .start_or_join(name.to_string(), async move {
                leader
                    .store_publish_times(leader_name, &versions, top_seen, known)
                    .await;
            });
        let end = flight.wait(wait.budget()).await;
        self.cached_publish_times(name, current_top8, known)
            .unwrap_or_else(|| {
                tracing::debug!(
                    package = %deps_core::net_policy::redact_declaration_key(name),
                    flight = ?end,
                    "publish times not available to this caller"
                );
                PublishTimes::LookupCut(CutCause::Transient)
            })
    }

    /// The cached outcome for `name`, unless it is stale for this version list.
    fn cached_publish_times(
        &self,
        name: &str,
        current_top8: &[String],
        known: u64,
    ) -> Option<PublishTimes> {
        self.publish_times
            .get(name)
            .filter(|cached| !publish_times_stale(cached, Instant::now(), current_top8, known))
            .map(|cached| cached.times.clone())
    }

    /// The flight's work: downloads the times and records the outcome, cut or not.
    async fn store_publish_times(
        &self,
        name: String,
        all_versions: &[String],
        top_seen: Box<[String]>,
        known: u64,
    ) {
        // Both are taken before the download's own timeout starts and held until it is parsed.
        // Always this registry's first, so no global permit is held while waiting for it.
        // Neither semaphore is ever closed.
        let Ok(_slot) = self.download_slots.acquire().await else {
            return;
        };
        let Ok(_permit) = self.process_slots.acquire().await else {
            return;
        };
        let times = self.fetch_publish_times(&name, all_versions).await;
        if self.publish_times.len() >= PUBLISH_TIMES_MAX_ENTRIES {
            self.evict_publish_times();
        }
        self.publish_times.insert(
            name,
            CachedTimes {
                fetched_at: Instant::now(),
                times,
                top_seen,
                known,
            },
        );
    }

    /// Fetches the full packument (bypassing `HttpCache`'s entry map, so the multi-MB body is
    /// never retained in the shared cache budget) and derives a `{version -> PublishTime}` map
    /// from its `time` field, retaining only entries whose version is in `known_versions`.
    ///
    /// Every tier allows [`FULL_PACKUMENT_MAX_BYTES`]. The public tier pins the request's
    /// origin, a trusted registry may redirect off its origin (#1856), and a workspace-declared
    /// one has every redirect hop re-classified against the live access policy.
    ///
    /// The `known_versions` filter (security S-2) bounds the retained map to the package's
    /// actual published-version count regardless of how many keys a pathological or
    /// malicious `time` object carries. It also drops the `created`/`modified`
    /// pseudo-entries, which are never queried, for free.
    async fn fetch_publish_times(&self, name: &str, known_versions: &[String]) -> PublishTimes {
        // `get_versions` already validated `name`, so an error here is unreachable in practice,
        // but still degrades to a cut lookup rather than panicking.
        let Ok(segments) = safe_name_segments(name) else {
            return PublishTimes::LookupCut(CutCause::Permanent);
        };
        let url = versions_url(&self.registry_base, segments);
        let headers = [RequestHeader::Accept("application/json")];
        let fetch = async {
            match self.tier {
                NpmRegistryTier::Public => match TrustedPrefix::parse(&self.registry_base) {
                    Ok(origin) => {
                        self.cache
                            .get_transport_only_with_headers_limited_trusted_origin(
                                &url,
                                &headers,
                                self.publish_times_limit,
                                &origin,
                            )
                            .await
                    }
                    // The public base is a fixed URL; only a broken test override lands here.
                    Err(_) => {
                        self.cache
                            .get_transport_only_with_headers(&url, &headers)
                            .await
                    }
                },
                NpmRegistryTier::Declared(RegistryTrust::Trusted) => {
                    self.cache
                        .get_transport_only_with_headers_limited(
                            &url,
                            &headers,
                            self.publish_times_limit,
                        )
                        .await
                }
                NpmRegistryTier::Declared(RegistryTrust::WorkspaceDeclared) => {
                    self.cache
                        .get_transport_only_workspace_with_headers_limited(
                            &url,
                            &headers,
                            self.publish_times_limit,
                        )
                        .await
                }
            }
        };
        let body = match tokio::time::timeout(PUBLISH_TIMES_DOWNLOAD_DEADLINE, fetch).await {
            Ok(Ok(body)) => body,
            Ok(Err(e)) => {
                tracing::debug!(package = %deps_core::net_policy::redact_declaration_key(name), error = %e, "full packument fetch failed, publish times unavailable");
                return PublishTimes::LookupCut(CutCause::of_fetch_error(&e));
            }
            Err(_) => {
                tracing::debug!(
                    package = %deps_core::net_policy::redact_declaration_key(name),
                    timeout_secs = PUBLISH_TIMES_DOWNLOAD_DEADLINE.as_secs(),
                    "full packument fetch timed out, publish times unavailable"
                );
                return PublishTimes::LookupCut(CutCause::Transient);
            }
        };

        // Off the async workers: a packument can be tens of megabytes of JSON.
        let known = known_versions.to_vec();
        match tokio::task::spawn_blocking(move || parse_package_times(&body, &known)).await {
            Ok(Ok(times)) => PublishTimes::Known(Arc::new(times)),
            Ok(Err(e)) => {
                tracing::debug!(package = %deps_core::net_policy::redact_declaration_key(name), error = %e, "full packument parse failed, publish times unavailable");
                PublishTimes::LookupCut(CutCause::Permanent)
            }
            // The runtime is shutting down.
            Err(e) if e.is_cancelled() => {
                tracing::debug!(package = %deps_core::net_policy::redact_declaration_key(name), "full packument parse cancelled");
                PublishTimes::LookupCut(CutCause::Transient)
            }
            Err(e) => {
                tracing::warn!(package = %deps_core::net_policy::redact_declaration_key(name), error = %e, "full packument parse task failed, publish times unavailable");
                PublishTimes::LookupCut(CutCause::Permanent)
            }
        }
    }

    /// Drops TTL-expired entries; if still at capacity, clears the whole map. A plain cap,
    /// not a copy of `HttpCache::evict_entries`'s byte-budget eviction shape — entries here
    /// are small enough that count-based eviction is sufficient.
    fn evict_publish_times(&self) {
        deps_core::cache_policy::evict_expired_then_clear_all(
            &self.publish_times,
            PUBLISH_TIMES_MAX_ENTRIES,
            |c| c.fetched_at,
            PUBLISH_TIMES_TTL,
        );
    }

    /// Finds the latest version matching the given npm semver requirement.
    ///
    /// Only returns non-deprecated, non-prerelease versions unless explicitly requested in
    /// the version requirement (e.g. `^1.0.0-beta.1` legitimately matches and returns
    /// `1.0.0-beta.2`), with one exception: under a wildcard/empty requirement
    /// (`"*"`/`""`), which answers "does this package exist / what is its newest version"
    /// for existence checks rather than "what should I recommend installing". That call
    /// prefers the newest non-deprecated, non-prerelease version; if none exists it falls
    /// straight through to the newest version overall — deprecated, a prerelease, or both
    /// (#338 NFR-001) — rather than reporting "no version found" for a package that
    /// genuinely exists. Mirrors
    /// [`Registry::select_latest_matching`](deps_core::Registry::select_latest_matching)'s
    /// wildcard branch exactly, so the two never disagree on the same input; hover
    /// (`generate_hover`) resolves "latest" through that same method rather than
    /// re-deriving it, so hover, diagnostics, and this fallback can never disagree either
    /// (#347/#348 S1).
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - HTTP request fails
    /// - Package does not exist
    /// - `req_str` is longer than [`MAX_REQUIREMENT_LEN`](deps_core::lsp_helpers::MAX_REQUIREMENT_LEN) bytes (rejected before parsing, see
    ///   [`requirement_len_exceeds_cap`](deps_core::lsp_helpers::requirement_len_exceeds_cap))
    /// - `req_str` doesn't parse as a valid npm semver range
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use deps_npm::NpmRegistry;
    /// # use deps_core::HttpCache;
    /// # use std::sync::Arc;
    /// # #[tokio::main]
    /// # async fn main() {
    /// let cache = Arc::new(HttpCache::new());
    /// let registry = NpmRegistry::new(cache);
    ///
    /// let latest = registry.get_latest_matching("express", "^4.0.0").await.unwrap();
    /// assert!(latest.is_some());
    /// # }
    /// ```
    #[tracing::instrument(skip_all, fields(package = %deps_core::net_policy::redact_declaration_key(name), req_len = req_str.len()), level = "debug")]
    pub async fn get_latest_matching(
        &self,
        name: &str,
        req_str: &str,
    ) -> Result<Option<NpmVersion>> {
        if deps_core::is_existence_wildcard_str(req_str) {
            let versions = self.get_versions(name).await?;
            // Not the generic `is_stable()` (also accepts `AdvisoryDeprecated`): #338 NFR-002
            // wants non-deprecated preferred over deprecated as a ranking, not resolvability.
            let idx =
                deps_core::select_latest_for_existence(&versions, |v| v as &dyn deps_core::Version);
            return Ok(idx.and_then(|idx| versions.into_iter().nth(idx)));
        }

        // Parsed before the fetch so an oversized or malformed requirement never pays for a
        // full packument fetch it can't use (#1653, impl-critic M2).
        let req = crate::formatter::parse_range_safe(req_str)
            .map_err(|e| DepsError::InvalidVersionReq(e.to_string()))?;
        let versions = self.get_versions(name).await?;

        Ok(versions.into_iter().find(|v| {
            let version = node_semver::Version::parse(&v.version).ok();
            version.is_some_and(|ver| req.satisfies(&ver) && !v.deprecation.is_deprecated())
        }))
    }

    /// Searches for packages by name/keywords.
    ///
    /// Returns up to `limit` results sorted by relevance.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - HTTP request fails
    /// - JSON parsing fails
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use deps_npm::NpmRegistry;
    /// # use deps_core::HttpCache;
    /// # use std::sync::Arc;
    /// # #[tokio::main]
    /// # async fn main() {
    /// let cache = Arc::new(HttpCache::new());
    /// let registry = NpmRegistry::new(cache);
    ///
    /// let results = registry.search("express", 10).await.unwrap();
    /// assert!(!results.is_empty());
    /// # }
    /// ```
    #[tracing::instrument(skip_all, fields(query = %deps_core::net_policy::url_for_tracing(query)), level = "debug")]
    pub async fn search(&self, query: &str, limit: usize) -> Result<Vec<NpmPackage>> {
        // N-M3: an alternate registry never performs a package-*name* search. Nothing else
        // enforces that today, and this method's request goes through the **ungated**
        // transport below, bypassing FR-008's redirect-hop gating if a future caller reached
        // it — so it's enforced here, not relied on via the call graph.
        if self.tier.is_declared() {
            return Ok(Vec::new());
        }

        let url = format!(
            "{}/-/v1/search?text={}&size={}",
            self.registry_base,
            urlencoding::encode(query),
            limit
        );

        let data = self.cache.get_cached(&url).await?;
        parse_search_response(&data)
    }
}

/// Package metadata response from npm registry.
#[derive(Deserialize)]
struct PackageMetadata {
    versions: std::collections::HashMap<String, VersionMetadata>,
}

/// Version metadata from npm registry.
#[derive(Deserialize)]
struct VersionMetadata {
    #[serde(default)]
    deprecated: Option<String>,
}

/// Parses JSON response from npm package metadata API.
fn parse_package_metadata(data: &[u8]) -> Result<Vec<NpmVersion>> {
    let metadata: PackageMetadata = deps_core::parse_json_checked(data)?;

    let mut versions_with_parsed: Vec<(NpmVersion, node_semver::Version)> = metadata
        .versions
        .into_iter()
        .filter_map(|(version, meta)| {
            let parsed = node_semver::Version::parse(&version).ok()?;
            Some((
                NpmVersion {
                    version: version.into(),
                    deprecation: NpmDeprecation::from_registry_field(meta.deprecated.as_deref()),
                    published_at: None,
                    missing_publish_time: None,
                },
                parsed,
            ))
        })
        .collect();

    // Reversed cmp: newest first.
    versions_with_parsed.sort_unstable_by(|a, b| b.1.cmp(&a.1));

    Ok(versions_with_parsed.into_iter().map(|(v, _)| v).collect())
}

/// Search response from npm registry.
#[derive(Deserialize)]
struct SearchResponse {
    objects: Vec<SearchObject>,
}

/// Search result object.
#[derive(Deserialize)]
struct SearchObject {
    package: SearchPackage,
}

/// Package information in search result.
#[derive(Deserialize)]
struct SearchPackage {
    name: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    links: Option<PackageLinks>,
    version: String,
}

/// Package links in search result.
#[derive(Deserialize)]
struct PackageLinks {
    #[serde(default)]
    homepage: Option<String>,
    #[serde(default)]
    repository: Option<String>,
}

/// Returns up to `n` version strings from the front of `versions`, which must already be
/// sorted newest-first (true of [`NpmRegistry::get_versions`]'s output) — this is the input
/// set [`NpmRegistry::publish_times`] invalidates its TTL cache against.
fn top_n(versions: &[NpmVersion], n: usize) -> Box<[String]> {
    versions
        .iter()
        .take(n)
        .map(|v| v.version.to_string())
        .collect()
}

/// Order-independent fingerprint of a package's version list.
fn known_versions_fingerprint(versions: &[String]) -> u64 {
    let mut sorted: Vec<&str> = versions.iter().map(String::as_str).collect();
    sorted.sort_unstable();
    deps_core::hash::fnv1a64(sorted.join("\n").as_bytes())
}

/// Whether a [`CachedTimes`] entry must be refetched: expired by its outcome's TTL, **or** built
/// against another top-8 set than `current_top8` or another version list than `known` (so a
/// release outside the top 8 is not read as undated).
///
/// Deliberately never reads the cached map's contents (only the outcome kind, for its TTL):
/// comparing the *input* set this way is what makes the predicate self-limiting. An earlier
/// design invalidated on "a top-8 version is missing from `times`" instead, which cannot
/// self-limit: a version permanently absent from the registry's `time` field would stay a miss
/// on every call, restamping `fetched_at` only clears the TTL half of the `||`, and the result
/// is an unbounded refetch loop on the per-keystroke completion path. This predicate cannot
/// regress into that shape because it never looks inside the map.
fn publish_times_stale(
    cached: &CachedTimes,
    now: Instant,
    current_top8: &[String],
    known: u64,
) -> bool {
    now.saturating_duration_since(cached.fetched_at) >= cached.times.ttl()
        || current_top8 != &*cached.top_seen
        || known != cached.known
}

/// Parses a full packument's `time` field into a `{version -> PublishTime}` map, retaining
/// only entries whose version string is in `known_versions` (security S-2: bounds the
/// retained map to the package's actual published-version count regardless of how many keys
/// the source `time` object carries — see [`NpmRegistry::fetch_publish_times`]).
///
/// The document is streamed: every field other than `time`, and every `time` entry of an
/// unknown version, is skipped without being materialized, so a registry-controlled multi-MB
/// packument costs one pass and the retained map, not a parsed copy of the whole document.
/// `time` values that are not strings (a fully-unpublished package's `time.unpublished`
/// object) are skipped too. `known_versions` is looked up via a `HashSet` built once up
/// front: some npm packages carry several thousand versions.
///
/// # Errors
///
/// Returns [`DepsError::Json`] if `data` is not a JSON object whose `time` field (when
/// present) is an object, or a [`deps_core::ParseFailureKind::NestingTooDeep`] parse error if
/// it nests deeper than [`deps_core::MAX_JSON_NESTING_DEPTH`].
fn parse_package_times(
    data: &[u8],
    known_versions: &[String],
) -> Result<HashMap<String, PublishTime>> {
    use deps_core::parser::CheckedJsonError;
    use serde::de::DeserializeSeed;

    if let Err(depth) =
        deps_core::parser::check_json_nesting_depth(data, deps_core::MAX_JSON_NESTING_DEPTH)
    {
        return Err(CheckedJsonError::NestingTooDeep { depth }.into());
    }
    let known: std::collections::HashSet<&str> =
        known_versions.iter().map(String::as_str).collect();
    let mut deserializer = serde_json::Deserializer::from_slice(data);
    let times = streaming::PackumentSeed { known: &known }
        .deserialize(&mut deserializer)
        .map_err(CheckedJsonError::Syntax)?;
    deserializer.end().map_err(CheckedJsonError::Syntax)?;
    Ok(times)
}

/// Visitors for [`parse_package_times`]: serde seeds that keep only the entries asked for.
mod streaming {
    use std::borrow::Cow;
    use std::collections::{HashMap, HashSet};
    use std::fmt;

    use deps_core::PublishTime;
    use serde::de::{
        self, DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor,
    };

    /// The packument root: yields the filtered `time` map, ignoring every other field.
    pub(super) struct PackumentSeed<'a> {
        pub(super) known: &'a HashSet<&'a str>,
    }

    impl<'de> DeserializeSeed<'de> for PackumentSeed<'_> {
        type Value = HashMap<String, PublishTime>;

        fn deserialize<D: Deserializer<'de>>(
            self,
            deserializer: D,
        ) -> Result<Self::Value, D::Error> {
            deserializer.deserialize_map(self)
        }
    }

    impl<'de> Visitor<'de> for PackumentSeed<'_> {
        type Value = HashMap<String, PublishTime>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a packument object")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut times = HashMap::new();
            while let Some(key) = map.next_key::<Cow<'de, str>>()? {
                if key == "time" {
                    times = map.next_value_seed(TimeSeed { known: self.known })?;
                } else {
                    map.next_value::<IgnoredAny>()?;
                }
            }
            Ok(times)
        }
    }

    struct TimeSeed<'a> {
        known: &'a HashSet<&'a str>,
    }

    impl<'de> DeserializeSeed<'de> for TimeSeed<'_> {
        type Value = HashMap<String, PublishTime>;

        fn deserialize<D: Deserializer<'de>>(
            self,
            deserializer: D,
        ) -> Result<Self::Value, D::Error> {
            deserializer.deserialize_map(self)
        }
    }

    impl<'de> Visitor<'de> for TimeSeed<'_> {
        type Value = HashMap<String, PublishTime>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a `time` object")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut times = HashMap::new();
            while let Some(version) = map.next_key::<Cow<'de, str>>()? {
                if self.known.contains(version.as_ref()) {
                    if let Stamp(Some(published)) = map.next_value()? {
                        times.insert(version.into_owned(), published);
                    }
                } else {
                    map.next_value::<IgnoredAny>()?;
                }
            }
            Ok(times)
        }
    }

    /// One `time` value: a timestamp when it is an RFC 3339 string, otherwise nothing; any
    /// other shape is consumed without being stored.
    struct Stamp(Option<PublishTime>);

    impl<'de> de::Deserialize<'de> for Stamp {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            deserializer.deserialize_any(StampVisitor)
        }
    }

    struct StampVisitor;

    impl<'de> Visitor<'de> for StampVisitor {
        type Value = Stamp;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a `time` value")
        }

        fn visit_str<E: de::Error>(self, value: &str) -> Result<Stamp, E> {
            Ok(Stamp(PublishTime::parse_rfc3339(value)))
        }

        fn visit_bool<E: de::Error>(self, _: bool) -> Result<Stamp, E> {
            Ok(Stamp(None))
        }

        fn visit_i64<E: de::Error>(self, _: i64) -> Result<Stamp, E> {
            Ok(Stamp(None))
        }

        fn visit_u64<E: de::Error>(self, _: u64) -> Result<Stamp, E> {
            Ok(Stamp(None))
        }

        fn visit_f64<E: de::Error>(self, _: f64) -> Result<Stamp, E> {
            Ok(Stamp(None))
        }

        fn visit_unit<E: de::Error>(self) -> Result<Stamp, E> {
            Ok(Stamp(None))
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Stamp, A::Error> {
            while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
            Ok(Stamp(None))
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Stamp, A::Error> {
            while seq.next_element::<IgnoredAny>()?.is_some() {}
            Ok(Stamp(None))
        }
    }
}

/// Boxes `versions` for the trait-object API; the set and order are unchanged.
fn boxed_versions(versions: Vec<NpmVersion>) -> Vec<Box<dyn deps_core::Version>> {
    versions
        .into_iter()
        .map(|version| Box::new(version) as Box<dyn deps_core::Version>)
        .collect()
}

/// Attaches `published_at` to each version whose string matches an entry in `times`, or marks
/// every version [`MissingPublishTime::LookupCut`] when the lookup was cut.
///
/// A version present in `versions` but absent from a known map is not an error: it simply keeps
/// `published_at == None`, unmarked. Order and set of `versions` are untouched (FR-006 guard).
fn attach_publish_times(versions: &mut [NpmVersion], times: &PublishTimes) {
    for v in versions {
        match times {
            PublishTimes::Known(known) => v.published_at = known.get(v.version.as_str()).copied(),
            PublishTimes::LookupCut(_) => {
                v.missing_publish_time = Some(MissingPublishTime::LookupCut);
            }
        }
    }
}

/// Parses JSON response from npm search API.
fn parse_search_response(data: &[u8]) -> Result<Vec<NpmPackage>> {
    let response: SearchResponse = deps_core::parse_json_checked(data)?;

    Ok(response
        .objects
        .into_iter()
        .map(|obj| {
            let pkg = obj.package;
            NpmPackage {
                name: pkg.name.into(),
                description: pkg.description,
                homepage: pkg.links.as_ref().and_then(|l| l.homepage.clone()),
                repository: pkg.links.as_ref().and_then(|l| l.repository.clone()),
                latest_version: pkg.version.into(),
            }
        })
        .collect())
}

impl NpmRegistry {
    /// Routes `source` to its registry and fetches the version list from it.
    fn routed_versions<'a>(
        &'a self,
        name: &'a deps_core::PackageName,
        source: &'a DependencySource,
        freshness: deps_core::FreshnessSettings,
        demand: PublishTimeDemand,
        wait: PublishTimeWait,
    ) -> deps_core::ecosystem::BoxFuture<'a, Result<Vec<Box<dyn deps_core::Version>>>> {
        Box::pin(async move {
            let alternate;
            let routed: &Self = match self.route(source) {
                NpmRoute::Alternate(client) => {
                    alternate = client;
                    &alternate
                }
                NpmRoute::Public => self,
                NpmRoute::Unregistered => {
                    return Err(deps_core::registry::alternate_not_registered(name));
                }
            };
            routed
                .versions_waiting(name.as_str(), freshness, demand, wait)
                .await
                .map(boxed_versions)
        })
    }
}

// Implement Registry trait for NpmRegistry
impl deps_core::Registry for NpmRegistry {
    deps_core::impl_registry_versions_method!(get_versions);

    /// Dispatches by `source` (spec FR-010): an `AlternateRegistry` whose index has a
    /// registered client routes there; one with **no** registered client is
    /// `PackageNotFound`, never a fall back to `registry.npmjs.org` (npm always sets
    /// `mirrors_public_registry: false`, so Cargo's mirror-degradation arm is dead here and must
    /// not be written — falling back would send a private package name to the public
    /// registry, the exact #248-class leak the rest of this spec closes). Every other source
    /// keeps today's public-registry path unchanged.
    fn fetch_versions<'a>(
        &'a self,
        query: deps_core::VersionQuery<'a>,
    ) -> deps_core::ecosystem::BoxFuture<'a, Result<Vec<Box<dyn deps_core::Version>>>> {
        // With a deadline the download runs elsewhere and nothing is awaited after the wait,
        // so it may be long; publish times not there by `return_by` are marked as not checked.
        let wait = query.deadline.map_or(PublishTimeWait::Default, |deadline| {
            PublishTimeWait::Until(deadline.return_by())
        });
        self.routed_versions(
            query.name,
            query.source,
            query.freshness,
            query.demand,
            wait,
        )
    }

    fn honors_publish_time_demand(&self) -> bool {
        true
    }

    fn endpoint_for(
        &self,
        _name: &deps_core::PackageName,
        source: &DependencySource,
    ) -> RegistryEndpoint {
        match self.route(source) {
            NpmRoute::Public => self.endpoint(),
            NpmRoute::Alternate(client) => client.endpoint(),
            NpmRoute::Unregistered => RegistryEndpoint::Unresolved,
        }
    }

    fn get_latest_matching<'a>(
        &'a self,
        name: &'a deps_core::PackageName,
        req: &'a deps_core::VersionReq,
        selection_context: &'a deps_core::SelectionContext,
    ) -> deps_core::ecosystem::BoxFuture<'a, Result<Option<Box<dyn deps_core::Version>>>> {
        #[cfg(any(test, feature = "test-util"))]
        deps_core::test_util::SelectionContextCapture::record(selection_context);
        #[cfg(not(any(test, feature = "test-util")))]
        let _ = selection_context;
        Box::pin(async move {
            let version = self
                .get_latest_matching(name.as_str(), req.as_str())
                .await?;
            Ok(version.map(|v| Box::new(v) as Box<dyn deps_core::Version>))
        })
    }

    /// `fetch_versions`'s `get_latest_matching`-shaped counterpart — same three-arm
    /// dispatch, same N-S1 "must never fall back to the public registry" invariant for an
    /// unregistered `AlternateRegistry` index.
    fn get_latest_matching_from<'a>(
        &'a self,
        name: &'a deps_core::PackageName,
        source: &'a DependencySource,
        req: &'a deps_core::VersionReq,
        _selection_context: &'a deps_core::SelectionContext,
    ) -> deps_core::ecosystem::BoxFuture<'a, Result<Option<Box<dyn deps_core::Version>>>> {
        Box::pin(async move {
            let version = match self.route(source) {
                NpmRoute::Alternate(client) => {
                    client
                        .get_latest_matching(name.as_str(), req.as_str())
                        .await?
                }
                NpmRoute::Public => {
                    self.get_latest_matching(name.as_str(), req.as_str())
                        .await?
                }
                NpmRoute::Unregistered => {
                    return Err(deps_core::registry::alternate_not_registered(name));
                }
            };
            Ok(version.map(|v| Box::new(v) as Box<dyn deps_core::Version>))
        })
    }

    fn search_raw<'a>(
        &'a self,
        query: &'a str,
        limit: usize,
    ) -> deps_core::ecosystem::BoxFuture<'a, Result<Vec<Box<dyn deps_core::Metadata>>>> {
        Box::pin(async move {
            let packages = self.search(query, limit).await?;
            Ok(packages
                .into_iter()
                .map(|p| Box::new(p) as Box<dyn deps_core::Metadata>)
                .collect())
        })
    }

    fn select_latest_matching(
        &self,
        versions: &[Box<dyn deps_core::Version>],
        req: &deps_core::VersionReq,
        selection_context: &deps_core::SelectionContext,
    ) -> Option<usize> {
        #[cfg(any(test, feature = "test-util"))]
        deps_core::test_util::SelectionContextCapture::record(selection_context);
        #[cfg(not(any(test, feature = "test-util")))]
        let _ = selection_context;
        if deps_core::is_existence_wildcard(req) {
            // #338: prefer the newest non-flagged, non-prerelease version, falling through to
            // the newest overall otherwise, rather than reporting "not found" for a package
            // that exists. npm never produces `RemovalStatus::Yanked`, so rung 2
            // (`!blocks_resolution()`) always matches the first (newest) entry here. Mirrors
            // `get_latest_matching`'s wildcard branch so the two never disagree (#347/#348 S1).
            return deps_core::select_latest_for_existence(versions, |v| v.as_ref());
        }
        let req_str = req.as_str();
        let parsed_req = crate::formatter::parse_range_safe(req_str).ok()?;
        versions.iter().position(|v| {
            node_semver::Version::parse(v.version_string()).is_ok_and(|ver| {
                parsed_req.satisfies(&ver) && !v.removal_status().blocks_resolution()
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::assert_matches;

    #[test]
    fn test_package_url_plain() {
        assert_eq!(package_url("react"), "https://www.npmjs.com/package/react");
    }

    #[test]
    fn test_package_url_scoped_preserves_structure() {
        assert_eq!(
            package_url("@types/node"),
            "https://www.npmjs.com/package/@types/node"
        );
    }

    #[test]
    fn test_package_url_encodes_malicious_name() {
        let url = package_url("evil)[pkg](https://evil.example");
        assert!(!url.contains(')'));
        assert!(!url.contains('('));
        assert!(!url.contains('['));
        assert!(!url.contains(']'));
    }

    #[test]
    fn test_package_url_scoped_encodes_malicious_segments() {
        let url = package_url("@evil)[/pkg](x");
        assert!(!url.contains(')'));
        assert!(!url.contains('('));
        assert!(!url.contains('['));
        assert!(!url.contains(']'));
    }

    // #758: the plain (unscoped) case is now covered universally by deps-lsp's
    // `test_registered_ecosystems_universal_invariants` (Layer 1). The scoped variant below
    // stays: Layer 1 doesn't exercise `@scope/pkg`'s split-and-reassemble path.
    #[test]
    fn test_package_url_scoped_encodes_newline_and_percent() {
        let url = package_url("@evil\n<%/pkg");
        assert!(!url.contains('\n'));
        assert!(!url.contains('<'));
        assert!(url.contains("%25"));
    }

    /// #436: npm keeps `reports_yanked() == true` (the trait default) — the registry's
    /// `removal_status()` is genuine per-version data, and the #263 in-use-version yanked
    /// check (`crates/deps-core/src/lsp_helpers/diagnostics.rs`) depends on this staying
    /// populated. Only the manifest-requirement-level diagnostic is suppressed, via
    /// `NpmFormatter::yanked_diagnostic_applies_to` — see that method's docs.
    #[test]
    fn test_registry_reports_yanked_true() {
        use deps_core::Registry;

        let registry = NpmRegistry::new(Arc::new(HttpCache::new()));
        assert!(registry.reports_yanked());
    }

    #[test]
    fn test_package_url_empty_name() {
        assert_eq!(package_url(""), "https://www.npmjs.com/package/");
    }

    #[test]
    fn test_versions_url_plain() {
        assert_eq!(
            versions_url(REGISTRY_BASE, safe_name_segments("express").unwrap()),
            "https://registry.npmjs.org/express"
        );
    }

    #[test]
    fn test_versions_url_scoped_preserves_structure() {
        assert_eq!(
            versions_url(REGISTRY_BASE, safe_name_segments("@types/node").unwrap()),
            "https://registry.npmjs.org/@types/node"
        );
    }

    #[test]
    fn test_versions_url_encodes_malicious_name() {
        // A raw `/`, `?`, or `#` in an unscoped name must not survive into
        // the path/query, since `get_versions` doesn't normalize `name`
        // before building the request URL.
        let url = versions_url(
            REGISTRY_BASE,
            safe_name_segments("evil/../secret?x=1#frag").unwrap(),
        );
        assert!(!url.contains("/../"));
        assert!(!url.contains('?'));
        assert!(!url.contains('#'));
    }

    #[test]
    fn test_versions_url_scoped_encodes_malicious_segments() {
        let url = versions_url(
            REGISTRY_BASE,
            safe_name_segments("@evil/../secret?x=1#frag").unwrap(),
        );
        assert!(!url.contains("/../"));
        assert!(!url.contains('?'));
        assert!(!url.contains('#'));
    }

    // --- #341: `.`/`..` path segments survive percent-encoding and are collapsed by the
    // URL parser's own dot-segment normalization, which a raw `!url.contains(...)` check
    // (as used by the tests above) cannot detect.
    //
    // A `versions_url(REGISTRY_BASE, "@a/..")` call demonstrating the vulnerability
    // `safe_name_segments` exists to prevent used to live here — it no longer compiles:
    // `versions_url` only accepts a `SegmentedPathName`, which only `safe_name_segments` can
    // construct, so calling the sink with an unchecked segment is now a compile error rather
    // than a runtime-tested invariant.

    /// #365 regression sweep: exercises the real production pair (`safe_name_segments` gate +
    /// `versions_url` sink) against the shared adversarial input set, guarding against a 6th
    /// recurrence of #341's defect class.
    #[test]
    fn test_versions_url_dot_segment_sweep() {
        deps_core::test_util::assert_dot_segment_gated_or_contained(
            |seg| {
                safe_name_segments(seg)
                    .ok()
                    .map(|segments| versions_url(REGISTRY_BASE, segments))
            },
            "registry.npmjs.org",
            "/",
        );
    }

    #[test]
    fn test_safe_name_segments_rejects_scoped_dot_dot_package() {
        assert!(safe_name_segments("@a/..").is_err());
    }

    #[test]
    fn test_safe_name_segments_rejects_scoped_dot_package() {
        assert!(safe_name_segments("@a/.").is_err());
    }

    #[test]
    fn test_safe_name_segments_rejects_bare_dot_dot() {
        assert!(safe_name_segments("..").is_err());
    }

    #[test]
    fn test_safe_name_segments_accepts_normal_names() {
        assert!(safe_name_segments("express").is_ok());
        assert!(safe_name_segments("@types/node").is_ok());
        assert!(safe_name_segments("left-pad").is_ok());
    }

    #[tokio::test]
    async fn test_get_versions_rejects_bare_dot_dot_as_not_found() {
        // #365 R1: the exact `PackageNotFound` variant, not the broader `is_not_found()` —
        // a live 404 would let a deleted gate go undetected by this test.
        let registry = NpmRegistry::new(Arc::new(HttpCache::new()));
        let err = registry.get_versions("..").await.unwrap_err();
        assert_matches!(err, DepsError::PackageNotFound { .. });
    }

    #[tokio::test]
    async fn test_get_versions_rejects_scoped_dot_dot_package_as_not_found() {
        let registry = NpmRegistry::new(Arc::new(HttpCache::new()));
        let err = registry.get_versions("@a/..").await.unwrap_err();
        assert_matches!(err, DepsError::PackageNotFound { .. });
    }

    #[tokio::test]
    async fn test_get_versions_rejects_scoped_dot_package_as_not_found() {
        let registry = NpmRegistry::new(Arc::new(HttpCache::new()));
        let err = registry.get_versions("@a/.").await.unwrap_err();
        assert_matches!(err, DepsError::PackageNotFound { .. });
    }

    #[test]
    fn test_parse_package_metadata() {
        let json = r#"{
  "versions": {
    "1.0.0": {},
    "1.0.1": {"deprecated": "Use 1.0.2 instead"},
    "1.0.2": {}
  },
  "dist-tags": {
    "latest": "1.0.2"
  }
}"#;

        let versions = parse_package_metadata(json.as_bytes()).unwrap();
        assert_eq!(versions.len(), 3);

        // Sorted newest first
        assert_eq!(versions[0].version, "1.0.2");
        assert!(!versions[0].deprecation.is_deprecated());

        assert_eq!(versions[1].version, "1.0.1");
        assert!(versions[1].deprecation.is_deprecated());

        assert_eq!(versions[2].version, "1.0.0");
        assert!(!versions[2].deprecation.is_deprecated());
    }

    #[test]
    fn test_parse_package_metadata_nesting_at_max_depth_accepted() {
        let depth = deps_core::MAX_JSON_NESTING_DEPTH;
        let json = format!(
            r#"{{"versions": {{}}, "extra": {}1{}}}"#,
            "[".repeat(depth - 1),
            "]".repeat(depth - 1)
        );
        assert!(parse_package_metadata(json.as_bytes()).is_ok());
    }

    #[test]
    fn test_parse_package_metadata_nesting_over_max_depth_rejected() {
        let depth = deps_core::MAX_JSON_NESTING_DEPTH + 1;
        let json = format!(
            r#"{{"versions": {{}}, "extra": {}1{}}}"#,
            "[".repeat(depth),
            "]".repeat(depth)
        );
        assert!(parse_package_metadata(json.as_bytes()).is_err());
    }

    #[test]
    fn test_parse_search_response() {
        let json = r#"{
  "objects": [
    {
      "package": {
        "name": "express",
        "description": "Fast, unopinionated web framework",
        "version": "4.18.2",
        "links": {
          "homepage": "http://expressjs.com/",
          "repository": "https://github.com/expressjs/express"
        }
      }
    }
  ]
}"#;

        let packages = parse_search_response(json.as_bytes()).unwrap();
        assert_eq!(packages.len(), 1);

        let pkg = &packages[0];
        assert_eq!(pkg.name, "express");
        assert_eq!(
            pkg.description,
            Some("Fast, unopinionated web framework".into())
        );
        assert_eq!(pkg.latest_version, "4.18.2");
        assert_eq!(pkg.homepage, Some("http://expressjs.com/".into()));
    }

    #[test]
    fn test_parse_search_response_minimal() {
        let json = r#"{
  "objects": [
    {
      "package": {
        "name": "minimal-pkg",
        "version": "1.0.0"
      }
    }
  ]
}"#;

        let packages = parse_search_response(json.as_bytes()).unwrap();
        assert_eq!(packages.len(), 1);
        assert_eq!(packages[0].name, "minimal-pkg");
        assert_eq!(packages[0].description, None);
    }

    // #758: the shared JSON-nesting-depth cap, replacing two hand-written tests.
    deps_core::json_depth_conformance! {
        mod npm_json_depth_conformance;
        parse: |bytes: &[u8]| parse_search_response(bytes);
        wrap: |nested: &str| format!(r#"{{"objects": [], "extra": {nested}}}"#);
    }

    #[test]
    fn test_parse_abbreviated_packument() {
        // Realistic abbreviated-packument shape, captured live from left-pad.
        let json = r#"{
  "name": "left-pad",
  "dist-tags": {
    "latest": "1.3.0"
  },
  "versions": {
    "1.2.0": {
      "name": "left-pad",
      "version": "1.2.0",
      "dist": {
        "shasum": "5b8a3a7765dfe001261dde915589e782f8c94d1e",
        "tarball": "https://registry.npmjs.org/left-pad/-/left-pad-1.2.0.tgz"
      }
    },
    "1.3.0": {
      "name": "left-pad",
      "version": "1.3.0",
      "dist": {
        "shasum": "5b8a3a7765dfe001261dde915589e782f8c94d1e",
        "tarball": "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz"
      },
      "deprecated": "use String.prototype.padStart()"
    }
  },
  "modified": "2022-01-01T00:00:00.000Z"
}"#;

        let versions = parse_package_metadata(json.as_bytes()).unwrap();
        assert_eq!(versions.len(), 2);
        assert_eq!(versions[0].version, "1.3.0");
        assert!(versions[0].deprecation.is_deprecated());
        assert_eq!(
            versions[0]
                .deprecation
                .payload()
                .and_then(|d| d.reason.as_deref()),
            Some("use String.prototype.padStart()")
        );
        assert_eq!(versions[1].version, "1.2.0");
        assert!(!versions[1].deprecation.is_deprecated());
        assert!(versions[1].deprecation.payload().is_none());
    }

    /// #205 M2: `"deprecated": ""` is npm's own convention for *un*-deprecating a
    /// package — the `Deprecation` payload must be `None`, not `Some` with a dangling
    /// empty reason, even though `is_deprecated()` (unaffected, pre-existing behavior)
    /// still treats a present-but-empty field as flagged.
    #[test]
    fn test_parse_abbreviated_packument_empty_string_deprecated_has_no_payload() {
        let json = r#"{
  "name": "pkg",
  "versions": {
    "1.0.0": {"deprecated": ""}
  }
}"#;
        let versions = parse_package_metadata(json.as_bytes()).unwrap();
        assert_eq!(versions.len(), 1);
        assert!(
            versions[0].deprecation.is_deprecated(),
            "removal_status derivation is unaffected"
        );
        assert!(versions[0].deprecation.payload().is_none());
    }

    #[test]
    fn test_parse_abbreviated_packument_zero_versions() {
        let json = r#"{"name": "empty-pkg", "dist-tags": {}, "versions": {}}"#;
        let versions = parse_package_metadata(json.as_bytes()).unwrap();
        assert!(versions.is_empty());
    }

    #[test]
    fn test_parse_abbreviated_packument_all_deprecated() {
        let json = r#"{
  "name": "old-pkg",
  "versions": {
    "1.0.0": {"deprecated": "use new-pkg instead"},
    "2.0.0": {"deprecated": "use new-pkg instead"}
  }
}"#;
        let versions = parse_package_metadata(json.as_bytes()).unwrap();
        assert_eq!(versions.len(), 2);
        assert!(versions.iter().all(|v| v.deprecation.is_deprecated()));
    }

    #[test]
    fn test_parse_abbreviated_packument_unusual_version_strings_skipped() {
        // Non-semver keys (build metadata typos, unicode, empty string) must
        // be filtered out rather than panicking or corrupting the sort.
        let json = r#"{
  "name": "weird-pkg",
  "versions": {
    "1.0.0": {},
    "not-a-version": {},
    "": {},
    "1.0.0-😀": {},
    "1.0.0+build.1": {}
  }
}"#;
        let versions = parse_package_metadata(json.as_bytes()).unwrap();
        assert_eq!(versions.len(), 2);
        assert!(versions.iter().any(|v| v.version == "1.0.0"));
        assert!(versions.iter().any(|v| v.version == "1.0.0+build.1"));
    }

    #[test]
    fn test_not_found_or_maps_404_to_package_not_found() {
        let err = DepsError::HttpStatus {
            url: "https://registry.npmjs.org/left-pad".into(),
            status: 404,
        };
        let result = not_found_or(err, "left-pad");
        assert_matches!(
            result,
            DepsError::PackageNotFound { package, registry, .. }
                if package == "left-pad" && registry == REGISTRY
        );
    }

    #[test]
    fn test_not_found_or_passes_through_non_404() {
        let err = DepsError::HttpStatus {
            url: "https://registry.npmjs.org/pkg-404".into(),
            status: 500,
        };
        let result = not_found_or(err, "pkg-404");
        assert_matches!(result, DepsError::HttpStatus { status: 500, .. });
    }

    #[tokio::test]
    #[ignore = "requires network access"]
    async fn test_fetch_real_express_versions() {
        let cache = Arc::new(HttpCache::new());
        let registry = NpmRegistry::new(cache);
        let versions = registry.get_versions("express").await.unwrap();

        assert!(!versions.is_empty());
        assert!(
            versions
                .iter()
                .any(|v| v.version.as_str().starts_with("4."))
        );
    }

    #[tokio::test]
    #[ignore = "requires network access"]
    async fn test_search_real() {
        let cache = Arc::new(HttpCache::new());
        let registry = NpmRegistry::new(cache);
        let results = registry.search("express", 5).await.unwrap();

        assert!(!results.is_empty());
        assert!(results.iter().any(|r| r.name == "express"));
    }

    #[tokio::test]
    #[ignore = "requires network access"]
    async fn test_get_latest_matching_real() {
        let cache = Arc::new(HttpCache::new());
        let registry = NpmRegistry::new(cache);
        let latest = registry
            .get_latest_matching("express", "^4.0.0")
            .await
            .unwrap();

        assert!(latest.is_some());
        let version = latest.unwrap();
        assert!(version.version.as_str().starts_with("4."));
        assert!(!version.deprecation.is_deprecated());
    }

    deps_core::registry_conformance! {
        mod npm_registry_conformance;
        build: NpmRegistry::new(Arc::new(HttpCache::new()));
        select_latest_matching: {
            versions: vec![
                Box::new(NpmVersion {
                    version: "2.0.0".into(),
                    deprecation: NpmDeprecation::Deprecated(None),
                    published_at: None,
                    missing_publish_time: None,
                }),
                Box::new(NpmVersion {
                    version: "1.0.0".into(),
                    deprecation: NpmDeprecation::Active,
                    published_at: None,
                    missing_publish_time: None,
                }),
            ];
            req: "*";
            expected_index: 1;
        };
    }

    deps_core::registry_conformance! {
        mod npm_registry_api_conformance;
        ty: NpmRegistry;
    }

    /// #338: every version is deprecated, but the wildcard existence/latest-for-display
    /// resolution must still return the newest one rather than `None` — a deprecated
    /// package still exists.
    #[test]
    fn test_select_latest_matching_wildcard_all_deprecated_returns_newest() {
        use deps_core::{Registry, VersionReq};

        let cache = Arc::new(HttpCache::new());
        let registry = NpmRegistry::new(cache);
        let versions: Vec<Box<dyn deps_core::Version>> = vec![
            Box::new(NpmVersion {
                version: "1.3.0".into(),
                deprecation: NpmDeprecation::Deprecated(None),
                published_at: None,
                missing_publish_time: None,
            }),
            Box::new(NpmVersion {
                version: "1.2.0".into(),
                deprecation: NpmDeprecation::Deprecated(None),
                published_at: None,
                missing_publish_time: None,
            }),
        ];
        let req = VersionReq::new("*");
        assert_eq!(
            registry.select_latest_matching(&versions, &req, &deps_core::SelectionContext::none()),
            Some(0)
        );
    }

    /// Same guarantee for the empty-requirement string, which `lifecycle.rs` treats
    /// identically to `"*"`.
    #[test]
    fn test_select_latest_matching_empty_req_all_deprecated_returns_newest() {
        use deps_core::{Registry, VersionReq};

        let cache = Arc::new(HttpCache::new());
        let registry = NpmRegistry::new(cache);
        let versions: Vec<Box<dyn deps_core::Version>> = vec![Box::new(NpmVersion {
            version: "1.0.0".into(),
            deprecation: NpmDeprecation::Deprecated(None),
            published_at: None,
            missing_publish_time: None,
        })];
        let req = VersionReq::new("");
        assert_eq!(
            registry.select_latest_matching(&versions, &req, &deps_core::SelectionContext::none()),
            Some(0)
        );
    }

    /// B1 regression: the wildcard existence check must still skip a prerelease sitting
    /// at index 0 (npm's abbreviated packument sorts newest-first regardless of
    /// prerelease status — a package that publishes canary/beta builds routinely has one
    /// at the front) and pick the newest *stable* version instead, matching pre-#338
    /// behavior and hover's `is_stable()`-based pick. #338's deprecated-fallback must not
    /// have loosened this.
    #[test]
    fn test_select_latest_matching_wildcard_skips_prerelease_at_front() {
        use deps_core::{Registry, VersionReq};

        let cache = Arc::new(HttpCache::new());
        let registry = NpmRegistry::new(cache);
        let versions: Vec<Box<dyn deps_core::Version>> = vec![
            Box::new(NpmVersion {
                version: "19.2.0-canary.1".into(),
                deprecation: NpmDeprecation::Active,
                published_at: None,
                missing_publish_time: None,
            }),
            Box::new(NpmVersion {
                version: "19.1.0".into(),
                deprecation: NpmDeprecation::Active,
                published_at: None,
                missing_publish_time: None,
            }),
        ];
        let req = VersionReq::new("*");
        assert_eq!(
            registry.select_latest_matching(&versions, &req, &deps_core::SelectionContext::none()),
            Some(1)
        );
    }

    /// B1/FR-002-style fallback: when every version is a prerelease (no stable release
    /// exists at all), the wildcard existence check still resolves to the newest version
    /// rather than `None` — a prerelease-only package still exists.
    #[test]
    fn test_select_latest_matching_wildcard_all_prerelease_falls_back_to_newest() {
        use deps_core::{Registry, VersionReq};

        let cache = Arc::new(HttpCache::new());
        let registry = NpmRegistry::new(cache);
        let versions: Vec<Box<dyn deps_core::Version>> = vec![
            Box::new(NpmVersion {
                version: "2.0.0-alpha".into(),
                deprecation: NpmDeprecation::Active,
                published_at: None,
                missing_publish_time: None,
            }),
            Box::new(NpmVersion {
                version: "1.0.0-beta".into(),
                deprecation: NpmDeprecation::Active,
                published_at: None,
                missing_publish_time: None,
            }),
        ];
        let req = VersionReq::new("*");
        assert_eq!(
            registry.select_latest_matching(&versions, &req, &deps_core::SelectionContext::none()),
            Some(0)
        );
    }

    /// #1490 fixture shared by the oversized-rejection tests below: a *parseable* 257-byte
    /// (`MAX_REQUIREMENT_LEN + 1`) range (28 `"1.0.0 || "` alternatives plus a trailing
    /// `"1.0.0"`) — deliberately parseable so a rejection can only be explained by the length
    /// gate, not an incidental parse failure (impl-critic S2).
    fn oversized_parseable_range() -> String {
        let range = format!("{}1.0.0", "1.0.0 || ".repeat(28));
        assert_eq!(range.len(), deps_core::lsp_helpers::MAX_REQUIREMENT_LEN + 1);
        assert!(
            node_semver::Range::parse(&range).is_ok(),
            "fixture must be parseable so only the length gate explains a rejection"
        );
        range
    }

    /// #1490 fixture shared by the at-cap-still-parses tests below: a valid prerelease range
    /// of exactly `MAX_REQUIREMENT_LEN` bytes, proving the cap is exclusive (`>`, not `>=`).
    fn at_cap_range() -> String {
        let prefix = "1.0.0-";
        let padding_len = deps_core::lsp_helpers::MAX_REQUIREMENT_LEN - prefix.len();
        let range = format!("{prefix}{}", "a".repeat(padding_len));
        assert_eq!(range.len(), deps_core::lsp_helpers::MAX_REQUIREMENT_LEN);
        range
    }

    /// #1490 (CWE-400): a requirement longer than `MAX_REQUIREMENT_LEN` must be rejected
    /// before it ever reaches `node_semver::Range::parse` — matches the existing `.ok()?`
    /// parse-failure semantics at this call site.
    #[test]
    fn test_select_latest_matching_oversized_req_returns_none() {
        use deps_core::{Registry, VersionReq};

        let cache = Arc::new(HttpCache::new());
        let registry = NpmRegistry::new(cache);
        let versions: Vec<Box<dyn deps_core::Version>> = vec![Box::new(NpmVersion {
            version: "1.0.0".into(),
            deprecation: NpmDeprecation::Active,
            published_at: None,
            missing_publish_time: None,
        })];
        let oversized = oversized_parseable_range();
        let req = VersionReq::new(&oversized);
        assert_eq!(
            registry.select_latest_matching(&versions, &req, &deps_core::SelectionContext::none()),
            None
        );
    }

    /// The cap is exclusive: a requirement of exactly `MAX_REQUIREMENT_LEN` bytes must still
    /// reach `node_semver::Range::parse` and resolve normally.
    #[test]
    fn test_select_latest_matching_req_at_length_cap_still_parses() {
        use deps_core::{Registry, VersionReq};

        let cache = Arc::new(HttpCache::new());
        let registry = NpmRegistry::new(cache);
        let at_cap = at_cap_range();
        let versions: Vec<Box<dyn deps_core::Version>> = vec![Box::new(NpmVersion {
            version: at_cap.clone().into(),
            deprecation: NpmDeprecation::Active,
            published_at: None,
            missing_publish_time: None,
        })];
        let req = VersionReq::new(&at_cap);
        assert_eq!(
            registry.select_latest_matching(&versions, &req, &deps_core::SelectionContext::none()),
            Some(0)
        );
    }

    /// #1639: `~*` (and its `~x`/`~X`/`~>x.2.3` wildcard-major aliases) used to hit an
    /// internal `unreachable!()` in `node_semver` 2.2.0 rather than returning `Err`, crashing
    /// this hot request-handling path (hover/completion/diagnostics all resolve through
    /// `select_latest_matching`); #1630/#1638 turned the crash into a safe `None`, but real
    /// npm resolves all of these to "any version" — asserts they now correctly select the
    /// only available candidate instead. `~1.x.3`/`~>1.x.3` are deliberately excluded here
    /// since #1646 gave them a real, precise resolution instead — see
    /// `formatter::tests::test_compile_requirement_tilde_wildcard_patch_resolves_precisely`.
    #[test]
    fn test_select_latest_matching_wildcard_major_resolves_to_any_version() {
        use deps_core::{Registry, VersionReq};

        let cache = Arc::new(HttpCache::new());
        let registry = NpmRegistry::new(cache);
        let versions: Vec<Box<dyn deps_core::Version>> = vec![Box::new(NpmVersion {
            version: "1.0.0".into(),
            deprecation: NpmDeprecation::Active,
            published_at: None,
            missing_publish_time: None,
        })];
        for requirement in ["~*", "~x", "~X", "=*", "~>x.2.3"] {
            let req = VersionReq::new(requirement);
            assert_eq!(
                registry.select_latest_matching(
                    &versions,
                    &req,
                    &deps_core::SelectionContext::none()
                ),
                Some(0),
                "requirement {requirement:?} must resolve to the only candidate"
            );
        }
    }

    /// B2: `get_latest_matching`'s wildcard branch must agree with
    /// `select_latest_matching`'s on the same prerelease-at-front shape.
    #[tokio::test]
    async fn test_get_latest_matching_wildcard_skips_prerelease_at_front() {
        let mut server = mockito::Server::new_async().await;
        let base = server.url();
        let registry = NpmRegistry::with_public_base_for_test(Arc::new(HttpCache::new()), base);

        server
            .mock("GET", "/react")
            .match_header("accept", ABBREVIATED_ACCEPT)
            .with_status(200)
            .with_body(
                r#"{"versions": {
                    "19.2.0-canary.1": {},
                    "19.1.0": {}
                }}"#,
            )
            .create_async()
            .await;

        let latest = registry.get_latest_matching("react", "*").await.unwrap();

        let version = latest.expect("react has a stable version");
        assert_eq!(version.version, "19.1.0");
    }

    /// #1490 (CWE-400): a requirement longer than `MAX_REQUIREMENT_LEN` must be rejected
    /// before it ever reaches `node_semver::Range::parse`, which allocates roughly 1.6 KB per
    /// `||` alternative and so is a resource-exhaustion vector on an unbounded string, and
    /// before the packument fetch below it, so an oversized requirement never pays for a full
    /// network round trip it can't use. The error message must state the byte limit, not
    /// embed the raw oversized value; the mock is set to `expect(0)` and asserted to prove the
    /// gate fires before the fetch (impl-critic M2).
    #[tokio::test]
    async fn test_get_latest_matching_oversized_req_rejected_before_parse() {
        let mut server = mockito::Server::new_async().await;
        let base = server.url();
        let registry = NpmRegistry::with_public_base_for_test(Arc::new(HttpCache::new()), base);

        let mock = server
            .mock("GET", "/react")
            .match_header("accept", ABBREVIATED_ACCEPT)
            .with_status(200)
            .with_body(r#"{"versions": {"19.1.0": {}}}"#)
            .expect(0)
            .create_async()
            .await;

        let oversized = oversized_parseable_range();

        let err = registry
            .get_latest_matching("react", &oversized)
            .await
            .expect_err("oversized requirement must be rejected");

        let message = err.to_string();
        assert!(message.contains("256"), "message: {message}");
        assert!(
            !message.contains(&oversized),
            "message must not embed the raw oversized value: {message}"
        );
        mock.assert_async().await;
    }

    /// #1653: a malformed requirement is rejected before the packument fetch too.
    #[tokio::test]
    async fn test_get_latest_matching_malformed_req_makes_no_request() {
        let mut server = mockito::Server::new_async().await;
        let base = server.url();
        let registry = NpmRegistry::with_public_base_for_test(Arc::new(HttpCache::new()), base);

        let mock = server
            .mock("GET", "/react")
            .match_header("accept", ABBREVIATED_ACCEPT)
            .with_status(200)
            .with_body(r#"{"versions": {"19.1.0": {}}}"#)
            .expect(0)
            .create_async()
            .await;

        registry
            .get_latest_matching("react", "not a range")
            .await
            .expect_err("malformed requirement must be rejected");
        mock.assert_async().await;
    }

    /// #1639: a `~*`-shaped requirement used to panic `node_semver::Range::parse` instead
    /// of returning `Err`, crashing the request handler on the main thread (DoS from an
    /// untrusted `package.json`); #1630/#1638 turned that into a safe `Err`, but real npm
    /// resolves all of these to "any version" — asserts they now correctly resolve the
    /// registry's only version instead. `~1.x.3`/`~>1.x.3` are deliberately excluded here
    /// since #1646 gave them a real, precise resolution instead.
    #[tokio::test]
    async fn test_get_latest_matching_wildcard_major_resolves_to_any_version() {
        let mut server = mockito::Server::new_async().await;
        let base = server.url();
        let registry = NpmRegistry::with_public_base_for_test(Arc::new(HttpCache::new()), base);

        server
            .mock("GET", "/left-pad")
            .match_header("accept", ABBREVIATED_ACCEPT)
            .with_status(200)
            .with_body(r#"{"versions": {"1.3.0": {}}}"#)
            .create_async()
            .await;

        for requirement in ["~*", "~x", "~X", "=*", "~>x.2.3"] {
            let latest = registry
                .get_latest_matching("left-pad", requirement)
                .await
                .unwrap_or_else(|e| panic!("requirement {requirement:?} must not error: {e}"));
            assert_eq!(
                latest
                    .unwrap_or_else(|| panic!("requirement {requirement:?} must resolve a version"))
                    .version,
                "1.3.0",
                "requirement {requirement:?} must resolve to the only available version"
            );
        }
    }

    /// The cap is exclusive: a requirement of exactly `MAX_REQUIREMENT_LEN` bytes must still
    /// reach `node_semver::Range::parse` and resolve normally, matching
    /// `requirement_is_unsatisfiable`'s own `> MAX_REQUIREMENT_LEN` boundary.
    #[tokio::test]
    async fn test_get_latest_matching_req_at_length_cap_still_parses() {
        let at_cap = at_cap_range();

        let mut server = mockito::Server::new_async().await;
        let base = server.url();
        let registry = NpmRegistry::with_public_base_for_test(Arc::new(HttpCache::new()), base);

        server
            .mock("GET", "/react")
            .match_header("accept", ABBREVIATED_ACCEPT)
            .with_status(200)
            .with_body(format!(r#"{{"versions": {{"{at_cap}": {{}}}}}}"#))
            .create_async()
            .await;

        let latest = registry
            .get_latest_matching("react", &at_cap)
            .await
            .unwrap();

        let version = latest.expect("exact-match requirement must resolve at the cap boundary");
        assert_eq!(version.version, at_cap.as_str());
    }

    /// N4: `get_latest_matching` and `select_latest_matching` must agree under `"*"` on
    /// the same version data, mirroring `deps-maven`'s S8 helper pattern. `entries` must
    /// already be newest-first (matching `parse_package_metadata`'s sort), since that's
    /// what both the mocked packument response and the directly-built `Vec` assume.
    /// Returns the agreed-upon version string so a caller can additionally assert on
    /// exactly which version was picked, not just that the two methods agree.
    async fn assert_get_latest_matching_agrees_with_select_latest_matching(
        name: &str,
        entries: &[(&str, bool)],
    ) -> String {
        use deps_core::{Registry, VersionReq};

        let mut server = mockito::Server::new_async().await;
        let base = server.url();
        let registry = NpmRegistry::with_public_base_for_test(Arc::new(HttpCache::new()), base);

        let versions_json: Vec<String> = entries
            .iter()
            .map(|(version, deprecated)| {
                if *deprecated {
                    format!(r#""{version}": {{"deprecated": "old"}}"#)
                } else {
                    format!(r#""{version}": {{}}"#)
                }
            })
            .collect();
        server
            .mock("GET", format!("/{name}").as_str())
            .match_header("accept", ABBREVIATED_ACCEPT)
            .with_status(200)
            .with_body(format!(
                r#"{{"versions": {{{}}}}}"#,
                versions_json.join(",")
            ))
            .create_async()
            .await;

        let via_get_latest = registry
            .get_latest_matching(name, "*")
            .await
            .unwrap()
            .expect("fixture always has a pick");

        let boxed: Vec<Box<dyn deps_core::Version>> = entries
            .iter()
            .map(|(version, deprecated)| {
                Box::new(NpmVersion {
                    version: (*version).into(),
                    deprecation: if *deprecated {
                        NpmDeprecation::Deprecated(None)
                    } else {
                        NpmDeprecation::Active
                    },
                    published_at: None,
                    missing_publish_time: None,
                }) as Box<dyn deps_core::Version>
            })
            .collect();
        let idx = registry
            .select_latest_matching(
                &boxed,
                &VersionReq::new("*"),
                &deps_core::SelectionContext::none(),
            )
            .expect("fixture always has a pick");

        assert_eq!(
            via_get_latest.version.as_str(),
            boxed[idx].version_string().as_str()
        );
        via_get_latest.version.to_string()
    }

    #[tokio::test]
    async fn test_wildcard_agreement_mixed_prerelease_and_stable() {
        assert_get_latest_matching_agrees_with_select_latest_matching(
            "react",
            &[("19.2.0-canary.1", false), ("19.1.0", false)],
        )
        .await;
    }

    #[tokio::test]
    async fn test_wildcard_agreement_all_deprecated() {
        assert_get_latest_matching_agrees_with_select_latest_matching(
            "left-pad-agree",
            &[("1.3.0", true), ("1.2.0", true)],
        )
        .await;
    }

    #[tokio::test]
    async fn test_wildcard_agreement_all_prerelease_none_deprecated() {
        assert_get_latest_matching_agrees_with_select_latest_matching(
            "canary-only",
            &[("2.0.0-alpha", false), ("1.0.0-beta", false)],
        )
        .await;
    }

    /// #347/#348 S3: rung 2 of the wildcard ladder (`!blocks_resolution()`) is always
    /// `true` for npm (it never produces `RemovalStatus::Yanked`), so it collapses
    /// straight to the newest entry overall rather than preferring an older *clean*
    /// entry over a newer *deprecated* one. Pre-refactor (when rung 2 excluded
    /// deprecated versions) this same input returned `1.0.0-beta`; it now returns
    /// `2.0.0` — a real, intentional behavior change this test pins down so it stays
    /// verified going forward instead of silently drifting.
    #[tokio::test]
    async fn test_wildcard_agreement_newest_deprecated_beats_older_clean_prerelease() {
        let picked = assert_get_latest_matching_agrees_with_select_latest_matching(
            "newest-deprecated-beats-older-clean-prerelease",
            &[("2.0.0", true), ("1.0.0-beta", false)],
        )
        .await;
        assert_eq!(picked, "2.0.0");
    }

    /// N4 (tier 2): `get_latest_matching`'s all-prerelease/none-deprecated case (W1) —
    /// the async path's own dedicated regression, alongside the shared-fixture agreement
    /// test above.
    #[tokio::test]
    async fn test_get_latest_matching_wildcard_all_prerelease_none_deprecated_returns_newest() {
        let mut server = mockito::Server::new_async().await;
        let base = server.url();
        let registry = NpmRegistry::with_public_base_for_test(Arc::new(HttpCache::new()), base);

        server
            .mock("GET", "/canary-only-solo")
            .match_header("accept", ABBREVIATED_ACCEPT)
            .with_status(200)
            .with_body(
                r#"{"versions": {
                    "2.0.0-alpha": {},
                    "1.0.0-beta": {}
                }}"#,
            )
            .create_async()
            .await;

        let latest = registry
            .get_latest_matching("canary-only-solo", "*")
            .await
            .unwrap();

        let version = latest.expect("a prerelease-only, non-deprecated package still exists");
        assert_eq!(version.version, "2.0.0-alpha");
        assert!(!version.deprecation.is_deprecated());
    }

    /// #338 NFR-001: `get_latest_matching` under a wildcard requirement, mirroring the
    /// `left-pad`-shaped real-world case (every published version deprecated), must return
    /// the newest version rather than `None`.
    #[tokio::test]
    async fn test_get_latest_matching_wildcard_all_deprecated_returns_newest() {
        let mut server = mockito::Server::new_async().await;
        let base = server.url();
        let registry = NpmRegistry::with_public_base_for_test(Arc::new(HttpCache::new()), base);

        server
            .mock("GET", "/left-pad")
            .match_header("accept", ABBREVIATED_ACCEPT)
            .with_status(200)
            .with_body(
                r#"{"versions": {
                    "1.3.0": {"deprecated": "use String.prototype.padStart()"},
                    "1.2.0": {"deprecated": "use String.prototype.padStart()"}
                }}"#,
            )
            .create_async()
            .await;

        let latest = registry.get_latest_matching("left-pad", "*").await.unwrap();

        let version = latest.expect("an all-deprecated package must still resolve a latest");
        assert_eq!(version.version, "1.3.0");
        assert!(version.deprecation.is_deprecated());
        assert!(
            version.deprecation.payload().is_some(),
            "T3/C1: when every non-prerelease version is deprecated, rung 1 finds \
             nothing and rung 2 returns a deprecated pick — the #205 finding must fire"
        );
    }

    /// #338 NFR-002 (regression): a mix of deprecated and non-deprecated versions under a
    /// wildcard requirement must still prefer the newest non-deprecated one, unchanged.
    #[tokio::test]
    async fn test_get_latest_matching_wildcard_prefers_non_deprecated_when_available() {
        let mut server = mockito::Server::new_async().await;
        let base = server.url();
        let registry = NpmRegistry::with_public_base_for_test(Arc::new(HttpCache::new()), base);

        server
            .mock("GET", "/widget")
            .match_header("accept", ABBREVIATED_ACCEPT)
            .with_status(200)
            .with_body(
                r#"{"versions": {
                    "2.0.0": {"deprecated": "use widget-next"},
                    "1.0.0": {}
                }}"#,
            )
            .create_async()
            .await;

        let latest = registry.get_latest_matching("widget", "*").await.unwrap();

        let version = latest.expect("widget has a non-deprecated version");
        assert_eq!(version.version, "1.0.0");
        assert!(!version.deprecation.is_deprecated());
        assert!(
            version.deprecation.payload().is_none(),
            "T3/C1: a partially-deprecated version list must yield no #205 finding — \
             rung 1 finds the clean 1.0.0 before rung 2 (the all-deprecated fallback) \
             ever runs; a developer expecting 'latest is deprecated' semantics here \
             would wrongly conclude the plumbing is broken"
        );
    }

    fn npm_v(s: &str) -> NpmVersion {
        NpmVersion {
            version: s.into(),
            deprecation: NpmDeprecation::Active,
            published_at: None,
            missing_publish_time: None,
        }
    }

    // --- top_n ---

    #[test]
    fn test_top_n_takes_front_of_already_sorted_list() {
        let versions = vec![npm_v("3.0.0"), npm_v("2.0.0"), npm_v("1.0.0")];
        let top = top_n(&versions, 2);
        assert_eq!(&*top, &["3.0.0".to_string(), "2.0.0".to_string()]);
    }

    #[test]
    fn test_top_n_fewer_than_n_returns_all() {
        let versions = vec![npm_v("1.0.0")];
        let top = top_n(&versions, 8);
        assert_eq!(&*top, &["1.0.0".to_string()]);
    }

    // --- attach_publish_times (FR-006: set/order untouched) ---

    #[test]
    fn test_attach_publish_times_matches_by_version_string() {
        let mut versions = vec![npm_v("1.0.0"), npm_v("2.0.0")];
        let mut times = HashMap::new();
        times.insert(
            "1.0.0".to_string(),
            PublishTime::parse_rfc3339("2020-01-01T00:00:00Z").unwrap(),
        );
        attach_publish_times(&mut versions, &PublishTimes::Known(Arc::new(times)));
        assert_eq!(
            versions[0].published_at,
            PublishTime::parse_rfc3339("2020-01-01T00:00:00Z")
        );
        assert_eq!(versions[1].published_at, None);
        // Order/set untouched.
        assert_eq!(versions[0].version, "1.0.0");
        assert_eq!(versions[1].version, "2.0.0");
    }

    #[test]
    fn test_attach_publish_times_empty_map_leaves_all_none() {
        let mut versions = vec![npm_v("1.0.0"), npm_v("2.0.0")];
        attach_publish_times(&mut versions, &PublishTimes::Known(Arc::default()));
        assert!(versions.iter().all(|v| v.published_at.is_none()));
    }

    // --- parse_package_times: C2 (object-valued time.unpublished) and absence handling ---

    #[test]
    fn test_parse_package_times_happy_path() {
        let json = r#"{"time": {
            "created": "2015-01-01T00:00:00.000Z",
            "modified": "2024-01-01T00:00:00.000Z",
            "1.0.0": "2015-01-02T00:00:00.000Z",
            "2.0.0": "2020-06-15T12:00:00.000Z"
        }}"#;
        let known = vec!["1.0.0".to_string(), "2.0.0".to_string()];
        let times = parse_package_times(json.as_bytes(), &known).unwrap();
        assert_eq!(
            times.get("2.0.0").copied(),
            PublishTime::parse_rfc3339("2020-06-15T12:00:00.000Z")
        );
        // created/modified are pseudo-entries; the known-versions filter (S-2) drops them.
        assert!(!times.contains_key("created"));
        assert!(!times.contains_key("modified"));
    }

    #[test]
    fn test_parse_package_times_filters_to_known_versions() {
        // Security S-2: a version present in `time` but outside the known-versions set
        // (e.g. old history far below the top-8 window) must not be retained.
        let json = r#"{"time": {
            "1.0.0": "2015-01-02T00:00:00.000Z",
            "2.0.0": "2020-06-15T12:00:00.000Z"
        }}"#;
        let known = vec!["2.0.0".to_string()];
        let times = parse_package_times(json.as_bytes(), &known).unwrap();
        assert!(times.contains_key("2.0.0"));
        assert!(!times.contains_key("1.0.0"));
    }

    /// Security L3: a hostile packument's bulk (other fields, unknown `time` keys, nested
    /// values of unusual shape) is skipped, and only the asked-for entries are retained.
    #[test]
    fn test_parse_package_times_streams_past_a_hostile_document() {
        let mut json = String::from(r#"{"readme": ""#);
        json.push_str(&"x".repeat(200_000));
        json.push_str(r#"","versions": {"#);
        for i in 0..5_000 {
            json.push_str(&format!(r#""0.0.{i}": {{"dist": {{"files": [1,2,3]}}}},"#));
        }
        json.push_str(r#""9.9.9": {}}, "time": {"#);
        for i in 0..50_000 {
            json.push_str(&format!(r#""0.1.{i}": "2020-01-01T00:00:00Z","#));
        }
        json.push_str(
            r#""1.0.0": "2020-06-15T12:00:00Z", "2.0.0": {"a": [1, {"b": null}]}, "3.0.0": 7}}"#,
        );
        let known = vec![
            "1.0.0".to_string(),
            "2.0.0".to_string(),
            "3.0.0".to_string(),
        ];
        let times = parse_package_times(json.as_bytes(), &known).unwrap();
        assert_eq!(times.len(), 1);
        assert!(times.contains_key("1.0.0"));
    }

    #[test]
    fn test_parse_package_times_rejects_a_non_object_time_field() {
        assert!(parse_package_times(br#"{"time": []}"#, &[]).is_err());
    }

    #[test]
    fn test_parse_package_times_object_valued_unpublished_does_not_error() {
        // Live-verified (Finding E): a fully-unpublished package's `time.unpublished` is an
        // object, not a string — typing the field as `HashMap<String, String>` would fail
        // deserialization of the whole document, so `serde_json::Value` + `.as_str()`
        // tolerates it by excluding that entry. `"unpublished"` is in `known` to prove
        // exclusion is due to the non-string value, not the known-versions filter.
        let json = r#"{"time": {
            "1.0.0": "2015-01-02T00:00:00.000Z",
            "unpublished": {"time": "2016-03-28T22:22:57.991Z", "versions": ["1.0.0"]}
        }}"#;
        let known = vec!["1.0.0".to_string(), "unpublished".to_string()];
        let times = parse_package_times(json.as_bytes(), &known).unwrap();
        assert!(times.contains_key("1.0.0"));
        assert!(!times.contains_key("unpublished"));
    }

    #[test]
    fn test_parse_package_times_missing_time_field_is_empty_map() {
        let times = parse_package_times(br#"{"name": "widget"}"#, &[]).unwrap();
        assert!(times.is_empty());
    }

    #[test]
    fn test_parse_package_times_invalid_json_errors() {
        assert!(parse_package_times(b"not json", &[]).is_err());
    }

    #[test]
    fn test_parse_package_times_deeply_nested_json_rejected_before_parse() {
        // #430: a deeply nested `time` value must be rejected by the depth
        // guard rather than handed to `serde_json::from_slice`.
        let depth = deps_core::MAX_JSON_NESTING_DEPTH + 1;
        let deeply_nested = format!(r#"{{"time":{}1{}}}"#, "[".repeat(depth), "]".repeat(depth));
        assert!(parse_package_times(deeply_nested.as_bytes(), &[]).is_err());
    }

    // --- publish_times_stale: the S1 regression this predicate must never reintroduce ---

    fn cached_times(top_seen: &[&str]) -> CachedTimes {
        CachedTimes {
            fetched_at: Instant::now(),
            times: PublishTimes::Known(Arc::default()),
            top_seen: top_seen.iter().map(|s| (*s).to_string()).collect(),
            known: 7,
        }
    }

    #[test]
    fn test_publish_times_stale_fresh_and_unchanged_top8_is_not_stale() {
        let cached = cached_times(&["2.0.0", "1.0.0"]);
        let current = vec!["2.0.0".to_string(), "1.0.0".to_string()];
        assert!(!publish_times_stale(&cached, Instant::now(), &current, 7));
    }

    #[test]
    fn test_publish_times_stale_ttl_expired_is_stale() {
        let mut cached = cached_times(&["2.0.0", "1.0.0"]);
        cached.fetched_at = Instant::now()
            .checked_sub(PUBLISH_TIMES_TTL + Duration::from_secs(1))
            .unwrap();
        let current = vec!["2.0.0".to_string(), "1.0.0".to_string()];
        assert!(publish_times_stale(&cached, Instant::now(), &current, 7));
    }

    #[test]
    fn test_publish_times_stale_top8_changed_is_stale_even_within_ttl() {
        let cached = cached_times(&["2.0.0", "1.0.0"]);
        let current = vec!["3.0.0".to_string(), "2.0.0".to_string()];
        assert!(publish_times_stale(&cached, Instant::now(), &current, 7));
    }

    #[test]
    fn test_publish_times_stale_when_the_version_list_changed_outside_the_top8() {
        let cached = cached_times(&["2.0.0", "1.0.0"]);
        let current = vec!["2.0.0".to_string(), "1.0.0".to_string()];
        assert!(publish_times_stale(&cached, Instant::now(), &current, 8));
    }

    #[test]
    fn test_known_versions_fingerprint_ignores_order_but_not_content() {
        let list = |versions: &[&str]| -> Vec<String> {
            versions.iter().map(|v| (*v).to_string()).collect()
        };
        let base = known_versions_fingerprint(&list(&["2.0.0", "1.0.0"]));
        assert_eq!(base, known_versions_fingerprint(&list(&["1.0.0", "2.0.0"])));
        assert_ne!(
            base,
            known_versions_fingerprint(&list(&["2.0.0", "1.0.0", "1.5.0"]))
        );
    }

    #[test]
    fn test_publish_times_stale_never_reads_map_contents() {
        // S1 regression guard: a top-8 version permanently absent from the cached map
        // (empty `times` here) must NOT make the predicate stale while the top-8 set is
        // unchanged and TTL hasn't expired — otherwise a version absent from the registry's
        // `time` field would refetch forever.
        let cached = cached_times(&["9.0.0-missing", "1.0.0"]);
        assert_matches!(&cached.times, PublishTimes::Known(times) if times.is_empty());
        let current = vec!["9.0.0-missing".to_string(), "1.0.0".to_string()];
        // Repeated calls, as completion would issue on every keystroke: never stale.
        for _ in 0..10 {
            assert!(!publish_times_stale(&cached, Instant::now(), &current, 7));
        }
    }

    // --- evict_publish_times ---

    #[test]
    fn test_evict_publish_times_drops_only_expired_entries() {
        let registry = NpmRegistry::new(Arc::new(HttpCache::new()));
        registry.publish_times.insert(
            "expired".to_string(),
            CachedTimes {
                fetched_at: Instant::now()
                    .checked_sub(PUBLISH_TIMES_TTL + Duration::from_secs(1))
                    .unwrap(),
                times: PublishTimes::Known(Arc::default()),
                top_seen: Box::new([]),
                known: 0,
            },
        );
        registry.publish_times.insert(
            "fresh".to_string(),
            CachedTimes {
                fetched_at: Instant::now(),
                times: PublishTimes::Known(Arc::default()),
                top_seen: Box::new([]),
                known: 0,
            },
        );

        registry.evict_publish_times();

        assert!(registry.publish_times.get("expired").is_none());
        assert!(registry.publish_times.get("fresh").is_some());
    }

    #[test]
    fn test_evict_publish_times_clears_all_when_still_at_capacity_after_ttl_sweep() {
        let registry = NpmRegistry::new(Arc::new(HttpCache::new()));
        for i in 0..PUBLISH_TIMES_MAX_ENTRIES {
            registry.publish_times.insert(
                format!("pkg-{i}"),
                CachedTimes {
                    fetched_at: Instant::now(),
                    times: PublishTimes::Known(Arc::default()),
                    top_seen: Box::new([]),
                    known: 0,
                },
            );
        }

        registry.evict_publish_times();

        assert!(registry.publish_times.is_empty());
    }

    // --- publish_times: cache-hit path via directly-manipulated cache state ---
    //
    // Pre-seeded entry exercises the cache-hit branch without network; miss/refetch is
    // covered end-to-end via mockito below.

    #[tokio::test]
    async fn test_publish_times_cache_hit_returns_same_arc_without_refetch() {
        let registry = NpmRegistry::new(Arc::new(HttpCache::new()));
        let mut times = HashMap::new();
        times.insert(
            "1.0.0".to_string(),
            PublishTime::parse_rfc3339("2020-01-01T00:00:00Z").unwrap(),
        );
        let times = Arc::new(times);
        registry.publish_times.insert(
            "widget".to_string(),
            CachedTimes {
                fetched_at: Instant::now(),
                times: PublishTimes::Known(Arc::clone(&times)),
                top_seen: vec!["1.0.0".to_string()].into_boxed_slice(),
                known: known_versions_fingerprint(&["1.0.0".to_string()]),
            },
        );

        let current_top8 = vec!["1.0.0".to_string()];
        let result = lookup(&registry, &current_top8).await;

        assert_matches!(result, PublishTimes::Known(cached) if Arc::ptr_eq(&cached, &times));
    }

    /// H1: a caller without a deadline must wait less than the bulk fetch loop's outer
    /// per-package timeout (10s default), or a slow full packument would consume it and lose
    /// the version list too (#339). Callers with a deadline stop at its lookup cutoff.
    #[test]
    fn test_publish_times_fetch_timeout_is_tighter_than_default_outer_fetch_timeout() {
        assert!(PUBLISH_TIMES_FETCH_TIMEOUT < Duration::from_secs(10));
    }

    // --- publish_times / get_versions_with: end-to-end via mockito (S3 — the mandatory
    // plan §5 hit-count regression guards) ---

    /// A lookup by a caller with no deadline, whose version list is its newest eight.
    async fn lookup(registry: &NpmRegistry, versions: &[String]) -> PublishTimes {
        registry
            .publish_times("widget", versions, versions, PublishTimeWait::Default)
            .await
    }

    fn known(times: PublishTimes) -> Arc<HashMap<String, PublishTime>> {
        match times {
            PublishTimes::Known(times) => times,
            PublishTimes::LookupCut(_) => panic!("publish-time lookup was cut"),
        }
    }

    fn full_packument_body(entries: &[(&str, &str)]) -> String {
        let time_entries: Vec<String> = entries
            .iter()
            .map(|(version, published)| format!(r#""{version}": "{published}""#))
            .collect();
        format!(r#"{{"time": {{{}}}}}"#, time_entries.join(","))
    }

    #[tokio::test]
    async fn test_publish_times_end_to_end_missing_version_causes_exactly_one_fetch_across_repeated_calls()
     {
        // S1 regression guard (plan §5): a top-8 version permanently absent from `time`
        // must not cause a refetch on every call — mock hit count stays at 1 across 10 calls.
        let mut server = mockito::Server::new_async().await;
        let base = server.url();
        let registry = NpmRegistry::with_public_base_for_test(Arc::new(HttpCache::new()), base);

        let body = full_packument_body(&[
            ("1.0.0", "2020-01-01T00:00:00Z"),
            ("2.0.0", "2021-01-01T00:00:00Z"),
        ]);
        let mock = server
            .mock("GET", "/widget")
            .match_header("accept", "application/json")
            .with_status(200)
            .with_body(body)
            .expect(1)
            .create_async()
            .await;

        let top8 = vec![
            "3.0.0-missing".to_string(),
            "2.0.0".to_string(),
            "1.0.0".to_string(),
        ];

        for _ in 0..10 {
            let times = known(lookup(&registry, &top8).await);
            assert!(!times.contains_key("3.0.0-missing"));
            assert!(times.contains_key("2.0.0"));
        }

        mock.assert_async().await;
    }

    #[tokio::test]
    async fn test_publish_times_end_to_end_top8_change_triggers_exactly_one_refetch_then_stable() {
        let mut server = mockito::Server::new_async().await;
        let base = server.url();
        let registry = NpmRegistry::with_public_base_for_test(Arc::new(HttpCache::new()), base);

        // Pre-seed a fresh entry for an *old* top8 — the fetch below must happen exactly
        // once, triggered by the top8 mismatch, never by TTL expiry.
        registry.publish_times.insert(
            "widget".to_string(),
            CachedTimes {
                fetched_at: Instant::now(),
                times: PublishTimes::Known(Arc::default()),
                top_seen: vec!["1.0.0".to_string()].into_boxed_slice(),
                known: known_versions_fingerprint(&["1.0.0".to_string()]),
            },
        );

        let body = full_packument_body(&[
            ("1.0.0", "2020-01-01T00:00:00Z"),
            ("2.0.0", "2022-06-01T00:00:00Z"),
        ]);
        let mock = server
            .mock("GET", "/widget")
            .match_header("accept", "application/json")
            .with_status(200)
            .with_body(body)
            .expect(1)
            .create_async()
            .await;

        let new_top8 = vec!["2.0.0".to_string(), "1.0.0".to_string()];

        let first = known(lookup(&registry, &new_top8).await);
        assert!(first.contains_key("2.0.0"));

        // Repeated calls with the now-current top8: no further refetch.
        for _ in 0..5 {
            lookup(&registry, &new_top8).await;
        }

        mock.assert_async().await;
    }

    #[tokio::test]
    async fn test_get_versions_with_disabled_issues_only_abbreviated_request() {
        use deps_core::{FreshnessSettings, PackageName, Registry};

        let mut server = mockito::Server::new_async().await;
        let base = server.url();
        let registry = NpmRegistry::with_public_base_for_test(Arc::new(HttpCache::new()), base);

        let abbrev_mock = server
            .mock("GET", "/widget")
            .match_header("accept", ABBREVIATED_ACCEPT)
            .with_status(200)
            .with_body(r#"{"versions": {"1.0.0": {}}}"#)
            .create_async()
            .await;
        // No mock registered for `Accept: application/json` — a request there fails the test.

        let versions = Registry::fetch_versions(
            &registry,
            deps_core::VersionQuery {
                name: &PackageName::new("widget"),
                source: &deps_core::DependencySource::Registry,
                freshness: FreshnessSettings::Disabled,
                demand: deps_core::PublishTimeDemand::NotRequired,
                deadline: None,
            },
        )
        .await
        .unwrap();

        assert_eq!(versions.len(), 1);
        assert!(versions[0].published_at().is_none());
        abbrev_mock.assert_async().await;
    }

    /// Issue #483: a cheap proof that `network.offline` actually holds at the
    /// `deps-core::cache::HttpCache` choke point for a non-Cargo ecosystem, not just for
    /// `deps-core`'s own unit tests.
    #[tokio::test]
    async fn test_get_versions_offline_issues_zero_network_requests() {
        let mut server = mockito::Server::new_async().await;
        let base = server.url();
        let cache = Arc::new(HttpCache::new());
        cache.set_offline(deps_core::NetworkMode::Offline);
        let registry = NpmRegistry::with_public_base_for_test(cache, base);

        let mock = server
            .mock("GET", "/widget")
            .with_status(200)
            .with_body(r#"{"versions": {"1.0.0": {}}}"#)
            .expect(0)
            .create_async()
            .await;

        let err = registry.get_versions("widget").await.unwrap_err();
        assert!(err.is_offline(), "expected Offline, got {err:?}");
        mock.assert_async().await;
    }

    #[tokio::test]
    async fn test_get_versions_with_enabled_issues_both_requests_and_attaches_times() {
        use deps_core::{FreshnessSettings, PackageName, Registry};

        let mut server = mockito::Server::new_async().await;
        let base = server.url();
        let registry = NpmRegistry::with_public_base_for_test(Arc::new(HttpCache::new()), base);

        let abbrev_mock = server
            .mock("GET", "/widget")
            .match_header("accept", ABBREVIATED_ACCEPT)
            .with_status(200)
            .with_body(r#"{"versions": {"1.0.0": {}}}"#)
            .create_async()
            .await;
        let full_mock = server
            .mock("GET", "/widget")
            .match_header("accept", "application/json")
            .with_status(200)
            .with_body(r#"{"time": {"1.0.0": "2020-01-01T00:00:00Z"}}"#)
            .create_async()
            .await;

        let versions = Registry::fetch_versions(
            &registry,
            deps_core::VersionQuery {
                name: &PackageName::new("widget"),
                source: &deps_core::DependencySource::Registry,
                freshness: FreshnessSettings::default(),
                demand: deps_core::PublishTimeDemand::NotRequired,
                deadline: None,
            },
        )
        .await
        .unwrap();

        assert_eq!(versions.len(), 1);
        assert!(versions[0].published_at().is_some());
        abbrev_mock.assert_async().await;
        full_mock.assert_async().await;
    }

    #[tokio::test]
    async fn test_get_versions_with_covers_version_outside_top8_window() {
        // Regression guard: the retention filter must be the package's full version list,
        // not just the top-8 TTL-invalidation slice — else npm regains NuGet's tail gap.
        use deps_core::{FreshnessSettings, PackageName, Registry};

        let mut server = mockito::Server::new_async().await;
        let base = server.url();
        let registry = NpmRegistry::with_public_base_for_test(Arc::new(HttpCache::new()), base);

        let abbrev_versions: String = (1..=10)
            .map(|n| format!(r#""{n}.0.0": {{}}"#))
            .collect::<Vec<_>>()
            .join(",");
        let abbrev_mock = server
            .mock("GET", "/widget")
            .match_header("accept", ABBREVIATED_ACCEPT)
            .with_status(200)
            .with_body(format!(r#"{{"versions": {{{abbrev_versions}}}}}"#))
            .create_async()
            .await;

        let time_entries: String = (1..=10)
            .map(|n| format!(r#""{n}.0.0": "20{n:02}-01-01T00:00:00Z""#))
            .collect::<Vec<_>>()
            .join(",");
        let full_mock = server
            .mock("GET", "/widget")
            .match_header("accept", "application/json")
            .with_status(200)
            .with_body(format!(r#"{{"time": {{{time_entries}}}}}"#))
            .create_async()
            .await;

        let versions = Registry::fetch_versions(
            &registry,
            deps_core::VersionQuery {
                name: &PackageName::new("widget"),
                source: &deps_core::DependencySource::Registry,
                freshness: FreshnessSettings::default(),
                demand: deps_core::PublishTimeDemand::NotRequired,
                deadline: None,
            },
        )
        .await
        .unwrap();

        // 10 versions sorted newest-first (10.0.0 .. 1.0.0); the top-8 window is
        // 10.0.0..=3.0.0, so 2.0.0 and 1.0.0 fall outside it.
        assert_eq!(versions.len(), 10);
        let outside_top8 = versions
            .iter()
            .find(|v| v.version_string() == "1.0.0")
            .unwrap();
        assert!(outside_top8.published_at().is_some());

        abbrev_mock.assert_async().await;
        full_mock.assert_async().await;
    }

    // --- #2212: a cut publish-time lookup fails the cooldown closed ---

    /// A public full-packument limit small enough to exceed in a test.
    const SMALL_LIMIT: BodyLimit = BodyLimit::new(1024);

    /// Versions `2.0.0`/`1.0.0` from a mock registry whose full packument answers
    /// `full_status` with `full_body`.
    async fn versions_with_full_packument(
        full_status: usize,
        full_body: &str,
        freshness: deps_core::FreshnessSettings,
    ) -> Vec<Box<dyn deps_core::Version>> {
        use deps_core::{PackageName, Registry};

        let mut server = mockito::Server::new_async().await;
        let registry =
            NpmRegistry::with_public_base_for_test(Arc::new(HttpCache::new()), server.url())
                .with_publish_times_limit(SMALL_LIMIT);
        let _abbrev_mock = server
            .mock("GET", "/widget")
            .match_header("accept", ABBREVIATED_ACCEPT)
            .with_status(200)
            .with_body(r#"{"versions": {"1.0.0": {}, "2.0.0": {}}}"#)
            .create_async()
            .await;
        let _full_mock = server
            .mock("GET", "/widget")
            .match_header("accept", "application/json")
            .with_status(full_status)
            .with_body(full_body)
            .create_async()
            .await;

        Registry::fetch_versions(
            &registry,
            deps_core::VersionQuery {
                name: &PackageName::new("widget"),
                source: &deps_core::DependencySource::Registry,
                freshness,
                demand: deps_core::PublishTimeDemand::NotRequired,
                deadline: None,
            },
        )
        .await
        .unwrap()
    }

    fn latest_is_held_as_unknown(latest: &dyn deps_core::Version) -> bool {
        use deps_core::lsp_helpers::{
            CooldownBlocker, CooldownDisposition, NewestEligible, PackageVersions,
            cooldown_disposition,
        };

        let mut cached = PackageVersions::latest_only(latest.version_string().as_str());
        if let Some(missing) = latest.missing_publish_time() {
            cached = cached.with_missing_publish_time(missing);
        }
        matches!(
            cooldown_disposition(
                &cached,
                &deps_core::NormalizedName::for_test("widget"),
                deps_core::FreshnessSettings::default(),
                None,
                None,
                PublishTime::from_unix_secs(2_000_000_000),
            ),
            CooldownDisposition::Blocked {
                by: CooldownBlocker::PublishTimeUnknown,
                newest: NewestEligible::Undetermined,
            }
        )
    }

    #[tokio::test]
    async fn test_cut_publish_time_lookup_marks_every_version_and_holds_latest() {
        let oversized = " ".repeat(SMALL_LIMIT.bytes() + 1);
        for (status, body) in [(500, ""), (200, oversized.as_str()), (200, "not json")] {
            let versions =
                versions_with_full_packument(status, body, deps_core::FreshnessSettings::default())
                    .await;

            assert_eq!(versions.len(), 2);
            assert!(versions.iter().all(|v| v.published_at().is_none()
                && v.missing_publish_time() == Some(MissingPublishTime::LookupCut)));
            assert!(latest_is_held_as_unknown(versions[0].as_ref()));
        }
    }

    #[tokio::test]
    async fn test_successful_lookup_without_time_entry_is_unmarked() {
        for body in ["{}", r#"{"time": {"1.0.0": "2020-01-01T00:00:00Z"}}"#] {
            let versions =
                versions_with_full_packument(200, body, deps_core::FreshnessSettings::default())
                    .await;

            assert!(versions.iter().all(|v| v.missing_publish_time().is_none()));
            assert!(!latest_is_held_as_unknown(versions[0].as_ref()));
        }
    }

    #[tokio::test]
    async fn test_disabled_freshness_never_marks_a_missing_publish_time() {
        let versions =
            versions_with_full_packument(500, "", deps_core::FreshnessSettings::Disabled).await;

        assert!(versions.iter().all(|v| v.missing_publish_time().is_none()));
    }

    #[test]
    fn test_publish_times_stale_only_a_transient_cut_expires_early() {
        let current = vec!["1.0.0".to_string()];
        let mut cached = cached_times(&["1.0.0"]);
        let later = cached.fetched_at + PUBLISH_TIMES_TRANSIENT_CUT_TTL;
        assert!(!publish_times_stale(&cached, later, &current, 7));

        cached.times = PublishTimes::LookupCut(CutCause::Permanent);
        assert!(!publish_times_stale(&cached, later, &current, 7));
        assert!(publish_times_stale(
            &cached,
            cached.fetched_at + PUBLISH_TIMES_TTL,
            &current,
            7
        ));

        cached.times = PublishTimes::LookupCut(CutCause::Transient);
        assert!(publish_times_stale(&cached, later, &current, 7));
        assert!(!publish_times_stale(
            &cached,
            cached.fetched_at,
            &current,
            7
        ));
    }

    #[tokio::test]
    async fn test_fetch_publish_times_types_the_cut_cause() {
        let oversized = " ".repeat(SMALL_LIMIT.bytes() + 1);
        for (status, body, expected) in [
            (500, "", CutCause::Transient),
            (404, "", CutCause::Transient),
            (200, oversized.as_str(), CutCause::Permanent),
            (200, "not json", CutCause::Permanent),
            // A redirect the origin pin stops: retrying would be stopped again.
            (302, "", CutCause::Permanent),
        ] {
            let mut server = mockito::Server::new_async().await;
            let registry =
                NpmRegistry::with_public_base_for_test(Arc::new(HttpCache::new()), server.url())
                    .with_publish_times_limit(SMALL_LIMIT);
            let _mock = server
                .mock("GET", "/widget")
                .with_status(status)
                .with_body(body)
                .create_async()
                .await;

            let times = registry.fetch_publish_times("widget", &[]).await;

            assert_matches!(
                times,
                PublishTimes::LookupCut(cause) if cause == expected,
                "status {status}: {times:?}"
            );
        }
    }

    #[tokio::test]
    async fn test_cut_lookup_is_cached_and_not_refetched_within_its_ttl() {
        for (status, body) in [(500, ""), (200, "not json")] {
            let mut server = mockito::Server::new_async().await;
            let registry =
                NpmRegistry::with_public_base_for_test(Arc::new(HttpCache::new()), server.url());
            let mock = server
                .mock("GET", "/widget")
                .with_status(status)
                .with_body(body)
                .expect(1)
                .create_async()
                .await;
            let top8 = vec!["1.0.0".to_string()];

            for _ in 0..3 {
                let times = lookup(&registry, &top8).await;
                assert_matches!(times, PublishTimes::LookupCut(_));
            }

            mock.assert_async().await;
        }
    }

    /// A server that reads one request, reports it, and never answers.
    fn silent_server() -> (String, tokio::sync::oneshot::Receiver<()>) {
        use std::io::Read;

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let (received, request) = tokio::sync::oneshot::channel();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _read = stream.read(&mut [0_u8; 4096]).unwrap();
            received.send(()).unwrap();
            std::thread::sleep(Duration::from_secs(120));
        });
        (base, request)
    }

    #[tokio::test]
    async fn test_hung_full_packument_times_out_as_a_transient_cut() {
        let (base, request) = silent_server();
        let registry = NpmRegistry::with_public_base_for_test(Arc::new(HttpCache::new()), base);
        let lookup = tokio::spawn(async move { registry.fetch_publish_times("widget", &[]).await });
        // Paused only once connected: on a paused clock the connect timeout would outrun the
        // real connect.
        request.await.unwrap();
        tokio::time::pause();
        let paused = tokio::time::Instant::now();

        let times = lookup.await.unwrap();

        // Short of the deadline by the real time spent connecting, far past the connect timeout.
        assert!(paused.elapsed() + Duration::from_secs(10) > PUBLISH_TIMES_DOWNLOAD_DEADLINE);
        assert!(paused.elapsed() <= PUBLISH_TIMES_DOWNLOAD_DEADLINE + Duration::from_secs(1));
        assert_matches!(times, PublishTimes::LookupCut(CutCause::Transient));
    }

    #[tokio::test]
    async fn test_offline_full_packument_lookup_marks_cached_versions() {
        use deps_core::{FreshnessSettings, PackageName, Registry};

        let mut server = mockito::Server::new_async().await;
        let cache = Arc::new(HttpCache::new());
        let registry = NpmRegistry::with_public_base_for_test(Arc::clone(&cache), server.url());
        let abbrev_mock = server
            .mock("GET", "/widget")
            .match_header("accept", ABBREVIATED_ACCEPT)
            .with_status(200)
            .with_body(r#"{"versions": {"1.0.0": {}}}"#)
            .expect(1)
            .create_async()
            .await;
        let full_mock = server
            .mock("GET", "/widget")
            .match_header("accept", "application/json")
            .expect(0)
            .create_async()
            .await;
        let name = PackageName::new("widget");
        Registry::fetch_versions(
            &registry,
            deps_core::VersionQuery {
                name: &name,
                source: &deps_core::DependencySource::Registry,
                freshness: deps_core::FreshnessSettings::Disabled,
                demand: deps_core::PublishTimeDemand::NotRequired,
                deadline: None,
            },
        )
        .await
        .unwrap();
        cache.set_offline(deps_core::NetworkMode::Offline);

        let versions = Registry::fetch_versions(
            &registry,
            deps_core::VersionQuery {
                name: &name,
                source: &deps_core::DependencySource::Registry,
                freshness: FreshnessSettings::default(),
                demand: deps_core::PublishTimeDemand::NotRequired,
                deadline: None,
            },
        )
        .await
        .unwrap();

        assert_eq!(
            versions[0].missing_publish_time(),
            Some(MissingPublishTime::LookupCut)
        );
        assert_matches!(
            registry.publish_times.get("widget").as_deref(),
            Some(CachedTimes {
                times: PublishTimes::LookupCut(CutCause::Transient),
                ..
            })
        );
        abbrev_mock.assert_async().await;
        full_mock.assert_async().await;
    }

    // --- fetch_versions: how long a caller with a deadline waits for the download ---

    /// `fetch_versions` under a `timeout_secs` deadline while the shared download lands
    /// after `landing`. The version list comes from the offline cache and the download is a
    /// stand-in flight, so paused time is exact.
    async fn versions_with_download_landing_after(
        timeout_secs: u64,
        landing: Duration,
    ) -> (Vec<Box<dyn deps_core::Version>>, NpmRegistry) {
        use deps_core::policy_config::FetchTimeout;
        use deps_core::{FreshnessSettings, PackageName, Registry};

        let mut server = mockito::Server::new_async().await;
        let cache = Arc::new(HttpCache::new());
        let registry = NpmRegistry::with_public_base_for_test(Arc::clone(&cache), server.url());
        let _abbrev_mock = server
            .mock("GET", "/widget")
            .with_status(200)
            .with_body(r#"{"versions": {"1.0.0": {}}}"#)
            .create_async()
            .await;
        registry.get_versions("widget").await.unwrap();
        cache.set_offline(deps_core::NetworkMode::Offline);
        tokio::time::pause();

        let leader = registry.clone();
        drop(
            registry
                .publish_flights
                .start_or_join("widget".to_string(), async move {
                    tokio::time::sleep(landing).await;
                    let listed = vec!["1.0.0".to_string()];
                    let published = PublishTime::from_unix_secs(1_000);
                    leader.publish_times.insert(
                        "widget".to_string(),
                        CachedTimes {
                            fetched_at: Instant::now(),
                            times: PublishTimes::Known(Arc::new(HashMap::from([(
                                "1.0.0".to_string(),
                                published,
                            )]))),
                            known: known_versions_fingerprint(&listed),
                            top_seen: listed.into(),
                        },
                    );
                }),
        );

        let timeout = FetchTimeout::try_from_secs(timeout_secs).unwrap();
        let name = PackageName::new("widget");
        let versions = tokio::time::timeout(
            timeout.as_duration(),
            Registry::fetch_versions(
                &registry,
                deps_core::VersionQuery {
                    name: &name,
                    source: &DependencySource::Registry,
                    freshness: FreshnessSettings::default(),
                    demand: PublishTimeDemand::NotRequired,
                    deadline: Some(deps_core::FetchDeadline::starting_now(timeout)),
                },
            ),
        )
        .await
        .expect("the version list beats the caller's timeout")
        .unwrap();
        (versions, registry)
    }

    #[tokio::test]
    async fn test_get_versions_within_uses_a_download_landing_before_return_by() {
        for (timeout_secs, millis) in [(5, 4_500), (1, 700)] {
            let (versions, _) =
                versions_with_download_landing_after(timeout_secs, Duration::from_millis(millis))
                    .await;
            tokio::time::resume();

            assert!(
                versions[0].published_at().is_some(),
                "{timeout_secs}s timeout, landing after {millis} ms"
            );
        }
    }

    #[tokio::test]
    async fn test_get_versions_within_returns_an_uncached_cut_after_return_by() {
        for (timeout_secs, millis) in [(5, 4_900), (1, 900)] {
            let (versions, registry) =
                versions_with_download_landing_after(timeout_secs, Duration::from_millis(millis))
                    .await;

            assert_eq!(
                versions[0].missing_publish_time(),
                Some(MissingPublishTime::LookupCut),
                "{timeout_secs}s timeout, landing after {millis} ms"
            );
            assert!(registry.publish_times.get("widget").is_none());
            tokio::time::resume();
        }
    }

    /// A server of full packuments that records how many requests it held at once.
    fn counting_packument_server() -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        use std::io::{Read, Write};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let (in_flight, peak) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let observed = Arc::clone(&peak);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let (in_flight, peak) = (Arc::clone(&in_flight), Arc::clone(&peak));
                std::thread::spawn(move || {
                    let mut request = [0_u8; 4096];
                    let _read = stream.read(&mut request).unwrap();
                    peak.fetch_max(
                        in_flight.fetch_add(1, Ordering::SeqCst) + 1,
                        Ordering::SeqCst,
                    );
                    std::thread::sleep(Duration::from_millis(200));
                    in_flight.fetch_sub(1, Ordering::SeqCst);
                    let body = r#"{"time": {"1.0.0": "2020-01-01T00:00:00Z"}}"#;
                    write!(
                        stream,
                        "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .unwrap();
                });
            }
        });
        (base, observed)
    }

    /// A stand-in for [`FULL_PACKUMENT_DOWNLOADS`] that no other test holds permits of.
    fn own_process_slots() -> &'static Semaphore {
        Box::leak(Box::new(Semaphore::new(MAX_FULL_PACKUMENT_DOWNLOADS)))
    }

    #[tokio::test]
    async fn test_full_packument_downloads_are_bounded_across_registries_and_all_land() {
        let (base, peak) = counting_packument_server();
        let cache = Arc::new(HttpCache::new());
        let slots = own_process_slots();
        let registries = [(); 2].map(|()| {
            NpmRegistry::with_public_base_for_test(Arc::clone(&cache), base.clone())
                .with_process_slots(slots)
        });
        let listed = vec!["1.0.0".to_string()];
        let wait = PublishTimeWait::Until(tokio::time::Instant::now() + Duration::from_secs(30));

        let mut lookups = tokio::task::JoinSet::new();
        for registry in &registries {
            for index in 0..PER_REGISTRY_DOWNLOADS {
                let (registry, listed) = (registry.clone(), listed.clone());
                lookups.spawn(async move {
                    registry
                        .publish_times(&format!("pkg-{index}"), &listed, &listed, wait)
                        .await
                });
            }
        }
        let outcomes = lookups.join_all().await;

        assert!(
            outcomes
                .iter()
                .all(|times| matches!(times, PublishTimes::Known(_))),
            "{outcomes:?}"
        );
        assert!(
            registries
                .iter()
                .all(|registry| registry.publish_times.len() == PER_REGISTRY_DOWNLOADS)
        );
        assert_eq!(
            peak.load(std::sync::atomic::Ordering::SeqCst),
            MAX_FULL_PACKUMENT_DOWNLOADS
        );
    }

    /// A server whose `/stuck-*` packuments answer after `stall`; every other one at once.
    fn stalling_packument_server(stall: Duration) -> String {
        use std::io::{Read, Write};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                std::thread::spawn(move || {
                    let mut request = [0_u8; 4096];
                    let read = stream.read(&mut request).unwrap();
                    let stuck = request
                        .get(..read)
                        .is_some_and(|head| head.starts_with(b"GET /stuck-"));
                    if stuck {
                        std::thread::sleep(stall);
                    }
                    let body = r#"{"time": {"1.0.0": "2020-01-01T00:00:00Z"}}"#;
                    // An abandoned client may be gone by now.
                    drop(write!(
                        stream,
                        "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    ));
                });
            }
        });
        base
    }

    async fn lookup_within(registry: &NpmRegistry, name: &str, millis: u64) -> PublishTimes {
        let listed = vec!["1.0.0".to_string()];
        let wait =
            PublishTimeWait::Until(tokio::time::Instant::now() + Duration::from_millis(millis));
        registry.publish_times(name, &listed, &listed, wait).await
    }

    /// Fills every download slot of `registry` with a stalled packument nobody waits for.
    async fn abandon_stuck_downloads(registry: &NpmRegistry) {
        let mut stuck = tokio::task::JoinSet::new();
        for index in 0..PER_REGISTRY_DOWNLOADS {
            let registry = registry.clone();
            stuck.spawn(
                async move { lookup_within(&registry, &format!("stuck-{index}"), 200).await },
            );
        }
        stuck.join_all().await;
    }

    #[tokio::test]
    async fn test_a_hanging_registry_does_not_starve_another_one() {
        let cache = Arc::new(HttpCache::new());
        let base = stalling_packument_server(Duration::from_secs(60));
        let slots = own_process_slots();
        let hanging = NpmRegistry::with_public_base_for_test(Arc::clone(&cache), base.clone())
            .with_process_slots(slots);
        let public = NpmRegistry::with_public_base_for_test(cache, base).with_process_slots(slots);

        abandon_stuck_downloads(&hanging).await;

        assert_matches!(
            lookup_within(&public, "quick", 2_000).await,
            PublishTimes::Known(_)
        );
    }

    /// The documented limit: within one registry, stuck downloads delay its other lookups until
    /// a slot frees. The cut is not cached, so the next call gets the times.
    #[tokio::test]
    async fn test_stuck_downloads_within_one_registry_make_others_wait_for_a_free_slot() {
        let registry = NpmRegistry::with_public_base_for_test(
            Arc::new(HttpCache::new()),
            stalling_packument_server(Duration::from_millis(1_500)),
        )
        .with_process_slots(own_process_slots());

        abandon_stuck_downloads(&registry).await;

        assert_matches!(
            lookup_within(&registry, "quick", 200).await,
            PublishTimes::LookupCut(CutCause::Transient)
        );
        assert!(registry.publish_times.get("quick").is_none());
        assert_matches!(
            lookup_within(&registry, "quick", 5_000).await,
            PublishTimes::Known(_)
        );
    }

    // --- #312: clone shares publish_times/HttpCache, which DenoRegistry::with_npm relies
    // on to dedupe the full-packument fetch for a package in both package.json and deno.json ---

    #[tokio::test]
    async fn test_clone_shares_publish_times_cache_avoiding_duplicate_full_packument_fetch() {
        let mut server = mockito::Server::new_async().await;
        let base = server.url();
        let registry = NpmRegistry::with_public_base_for_test(Arc::new(HttpCache::new()), base);
        let shared = registry.clone();

        let abbrev_mock = server
            .mock("GET", "/widget")
            .match_header("accept", ABBREVIATED_ACCEPT)
            .with_status(200)
            .with_body(r#"{"versions": {"1.0.0": {}}}"#)
            .expect(2)
            .create_async()
            .await;
        let full_mock = server
            .mock("GET", "/widget")
            .match_header("accept", "application/json")
            .with_status(200)
            .with_body(r#"{"time": {"1.0.0": "2020-01-01T00:00:00Z"}}"#)
            .expect(1)
            .create_async()
            .await;

        use deps_core::{FreshnessSettings, PackageName, Registry};

        let first = Registry::fetch_versions(
            &registry,
            deps_core::VersionQuery {
                name: &PackageName::new("widget"),
                source: &deps_core::DependencySource::Registry,
                freshness: FreshnessSettings::default(),
                demand: deps_core::PublishTimeDemand::NotRequired,
                deadline: None,
            },
        )
        .await
        .unwrap();
        assert!(first[0].published_at().is_some());

        // A clone, standing in for a second ecosystem instance (e.g. DenoRegistry::npm),
        // must reuse the cached publish-time map rather than refetching.
        let second = Registry::fetch_versions(
            &shared,
            deps_core::VersionQuery {
                name: &PackageName::new("widget"),
                source: &deps_core::DependencySource::Registry,
                freshness: FreshnessSettings::default(),
                demand: deps_core::PublishTimeDemand::NotRequired,
                deadline: None,
            },
        )
        .await
        .unwrap();
        assert!(second[0].published_at().is_some());

        abbrev_mock.assert_async().await;
        full_mock.assert_async().await;
    }

    // --- NFR-006 live verification (real network, run explicitly with `--ignored`) ---

    #[tokio::test]
    #[ignore = "requires network access"]
    async fn test_live_npm_get_versions_with_attaches_publish_times() {
        use deps_core::{FreshnessSettings, PackageName, Registry};

        let registry = NpmRegistry::new(Arc::new(HttpCache::new()));
        let versions = Registry::fetch_versions(
            &registry,
            deps_core::VersionQuery {
                name: &PackageName::new("express"),
                source: &deps_core::DependencySource::Registry,
                freshness: FreshnessSettings::default(),
                demand: deps_core::PublishTimeDemand::NotRequired,
                deadline: None,
            },
        )
        .await
        .unwrap();

        assert!(!versions.is_empty());
        assert!(versions.iter().take(5).any(|v| v.published_at().is_some()));
    }

    #[tokio::test]
    #[ignore = "requires network access"]
    async fn test_live_npm_publish_times_ttl_cache_avoids_second_fetch() {
        let registry = NpmRegistry::new(Arc::new(HttpCache::new()));
        let top8 = vec!["4.18.2".to_string()];

        let first = known(
            registry
                .publish_times("express", &top8, &top8, PublishTimeWait::Default)
                .await,
        );
        assert!(!first.is_empty());

        // Within TTL and unchanged top-8: must return the identical Arc, not refetch.
        let second = known(
            registry
                .publish_times("express", &top8, &top8, PublishTimeWait::Default)
                .await,
        );
        assert!(Arc::ptr_eq(&first, &second));
    }

    // --- Alternate-registry router (spec FR-008/FR-010, N-S1, N-M3, M2) ---

    fn all_policy() -> deps_core::net_policy::RegistryAccessPolicy {
        deps_core::net_policy::RegistryAccessPolicy::new(
            deps_core::net_policy::WorkspaceRegistryAccess::All,
        )
    }

    /// S6/N-C1: mockito binds `http://127.0.0.1`, so registering it as an alternate needs
    /// both gates open — the `cfg(test)` `http`-loopback carve-out in `NpmRegistryIndex::new`
    /// (automatic in a test binary) **and** the runtime policy (`WorkspaceRegistryAccess::All`
    /// here, since the default `PublicOnly` denies `HostClass::Loopback`).
    fn alternate_index(raw: &str) -> DeclaredNpmRegistry {
        deps_core::net_policy::OperatorRegistries::default()
            .classify::<crate::config::NpmRegistryIndexKind>(raw, raw, &all_policy())
            .unwrap()
    }

    #[tokio::test]
    async fn test_get_versions_from_routes_alternate_registry_never_public() {
        use deps_core::PackageName;

        let mut alt_server = mockito::Server::new_async().await;
        let alt_mock = alt_server
            .mock("GET", "/@myorg/internal-lib")
            .with_status(200)
            .with_body(r#"{"versions": {"1.0.0": {}}}"#)
            .create_async()
            .await;

        let mut public_server = mockito::Server::new_async().await;
        let public_mock = public_server
            .mock("GET", mockito::Matcher::Any)
            .with_status(200)
            .with_body(r#"{"versions": {"9.9.9": {}}}"#)
            .expect(0)
            .create_async()
            .await;

        let cache = Arc::new(HttpCache::new());
        cache.set_registry_policy(deps_core::net_policy::WorkspaceRegistryAccess::All);
        let registry =
            NpmRegistry::with_public_base_for_test(Arc::clone(&cache), public_server.url());
        let index = alternate_index(&alt_server.url());
        registry.register_alternate(index.clone());

        let source = DependencySource::AlternateRegistry {
            index: index.as_str().to_string(),
            mirrors_public_registry: false,
        };
        let versions = deps_core::Registry::fetch_versions(
            &registry,
            deps_core::VersionQuery {
                name: &PackageName::new("@myorg/internal-lib"),
                source: &source,
                freshness: deps_core::FreshnessSettings::default(),
                demand: deps_core::PublishTimeDemand::NotRequired,
                deadline: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(versions.len(), 1);

        alt_mock.assert_async().await;
        public_mock.assert_async().await;
    }

    /// Blocker-3 (review): proves an alternate-registry fetch actually goes through
    /// `HttpCache::get_cached_workspace_with_headers` (`Self::get_versions`'s
    /// `WorkspaceDeclared` arm, `:376`) rather than the ungated baseline transport
    /// `get_cached_with_headers` uses — the transport FR-008's whole redirect-hop SSRF-gating
    /// architecture depends on, and until now the only thing asserting *which client* served
    /// a request, never *which transport tier*.
    ///
    /// Proven the same way `deps-core`'s
    /// `test_get_cached_and_get_cached_workspace_do_not_share_an_entry` proves it: the
    /// workspace tier writes under a policy-prefixed cache key distinct from the baseline
    /// tier's bare-URL key (`HttpCache::cache_key`), so a same-URL fetch through the plain
    /// baseline tier right after an alternate fetch lands in a **second, separate** cache
    /// entry — `cache.len() == 2`. Request count alone can't distinguish this: `HttpCache`
    /// always revalidates over the network on a hit too (no `ETag`/`Last-Modified` here), so
    /// both the "separate keys" and "shared key" cases make exactly two requests either way —
    /// only the entry count tells them apart. If `:376` were ever reverted to the ungated
    /// `get_cached_with_headers`, the alternate fetch above would write under the *baseline*
    /// key, the plain `get_cached` call below would hit that same entry, and `cache.len()`
    /// would be `1`, failing this test.
    #[tokio::test]
    async fn test_alternate_registry_fetch_uses_workspace_cache_key_namespace() {
        use deps_core::PackageName;

        let mut alt_server = mockito::Server::new_async().await;
        let alt_mock = alt_server
            .mock("GET", "/@myorg/internal-lib")
            .with_status(200)
            .with_body(r#"{"versions": {"1.0.0": {}}}"#)
            .expect(2)
            .create_async()
            .await;

        let cache = Arc::new(HttpCache::new());
        cache.set_registry_policy(deps_core::net_policy::WorkspaceRegistryAccess::All);
        let registry = NpmRegistry::new(Arc::clone(&cache));
        let index = alternate_index(&alt_server.url());
        registry.register_alternate(index.clone());

        let source = DependencySource::AlternateRegistry {
            index: index.as_str().to_string(),
            mirrors_public_registry: false,
        };
        deps_core::Registry::fetch_versions(
            &registry,
            deps_core::VersionQuery {
                name: &PackageName::new("@myorg/internal-lib"),
                source: &source,
                freshness: deps_core::FreshnessSettings::default(),
                demand: deps_core::PublishTimeDemand::NotRequired,
                deadline: None,
            },
        )
        .await
        .unwrap();

        // Same URL, fetched through the *baseline* tier directly.
        let url = format!("{}/@myorg/internal-lib", alt_server.url());
        cache.get_cached(&url).await.unwrap();

        assert_eq!(
            cache.len(),
            2,
            "alternate fetch and baseline fetch of the same URL must land in distinct cache \
             entries, proving the alternate fetch used the workspace-tier key namespace"
        );
        alt_mock.assert_async().await;
    }

    /// Spec 099 D2 (impl-critic S1): under native demand the publish-times fetch of a declared
    /// registry follows its tier. A workspace-declared registry goes through the gated
    /// transport, so a redirect hop to another host is refused and the versions stay undated; a
    /// trusted one uses the baseline transport, follows the same redirect and dates them.
    #[tokio::test]
    async fn test_declared_registry_publish_times_follow_the_tier_transport() {
        use deps_core::{FreshnessSettings, PublishTimeDemand};

        async fn dated(trusted: bool) -> bool {
            let mut target = mockito::Server::new_async().await;
            let _times = target
                .mock("GET", "/widget")
                .with_status(200)
                .with_body(r#"{"time": {"1.0.0": "2020-01-01T00:00:00Z"}}"#)
                .create_async()
                .await;
            let mut alternate = mockito::Server::new_async().await;
            let _abbreviated = alternate
                .mock("GET", "/widget")
                .match_header("accept", ABBREVIATED_ACCEPT)
                .with_status(200)
                .with_body(r#"{"versions": {"1.0.0": {}}}"#)
                .create_async()
                .await;
            let _redirect = alternate
                .mock("GET", "/widget")
                .match_header("accept", "application/json")
                .with_status(302)
                .with_header("location", &format!("{}/widget", target.url()))
                .create_async()
                .await;

            let index = if trusted {
                trusted_index(&alternate.url())
            } else {
                alternate_index(&alternate.url())
            };
            let registry = NpmRegistry::with_base(Arc::new(HttpCache::new()), &index);
            let versions = registry
                .get_versions_with_demand(
                    "widget",
                    FreshnessSettings::Disabled,
                    PublishTimeDemand::NativeWindow,
                )
                .await
                .unwrap();
            versions
                .iter()
                .all(|version| version.published_at.is_some())
        }

        assert!(
            dated(true).await,
            "a trusted registry follows the redirect and dates its versions"
        );
        assert!(
            !dated(false).await,
            "a workspace-declared registry must not follow the redirect hop"
        );
    }

    /// #2240: both declared tiers apply the full-packument limit; a body over it is a cut
    /// lookup that marks every version, a body within it dates them.
    #[tokio::test]
    async fn test_declared_registry_publish_times_apply_the_packument_limit() {
        use deps_core::{FreshnessSettings, PublishTimeDemand};

        let within = r#"{"time": {"1.0.0": "2020-01-01T00:00:00Z"}}"#.to_string();
        let oversized = format!("{within}{}", " ".repeat(SMALL_LIMIT.bytes()));
        for index_of in [trusted_index, alternate_index] {
            for (body, fits) in [(&within, true), (&oversized, false)] {
                let mut server = mockito::Server::new_async().await;
                let _abbreviated = server
                    .mock("GET", "/widget")
                    .match_header("accept", ABBREVIATED_ACCEPT)
                    .with_body(r#"{"versions": {"1.0.0": {}}}"#)
                    .create_async()
                    .await;
                let _full = server
                    .mock("GET", "/widget")
                    .match_header("accept", "application/json")
                    .with_body(body)
                    .create_async()
                    .await;
                let index = index_of(&server.url());
                let registry = NpmRegistry::with_base(Arc::new(HttpCache::new()), &index)
                    .with_publish_times_limit(SMALL_LIMIT);

                let versions = registry
                    .get_versions_with_demand(
                        "widget",
                        FreshnessSettings::Disabled,
                        PublishTimeDemand::NativeWindow,
                    )
                    .await
                    .unwrap();

                let trust = index.trust();
                assert_eq!(versions[0].published_at.is_some(), fits, "{trust:?}");
                assert_eq!(
                    versions[0].missing_publish_time,
                    (!fits).then_some(MissingPublishTime::LookupCut),
                    "{trust:?}"
                );
            }
        }
    }

    /// Versions of `widget` read through a declared registry from `index_of` with only the freshness
    /// cooldown active, asserting the full packument is requested `full_requests` times.
    async fn versions_under_freshness_only(
        index_of: fn(&str) -> DeclaredNpmRegistry,
        full_requests: usize,
    ) -> Vec<Box<dyn deps_core::Version>> {
        let mut server = mockito::Server::new_async().await;
        let _abbreviated = server
            .mock("GET", "/widget")
            .match_header("accept", ABBREVIATED_ACCEPT)
            .with_body(r#"{"versions": {"1.0.0": {}}}"#)
            .create_async()
            .await;
        let full = server
            .mock("GET", "/widget")
            .match_header("accept", "application/json")
            .match_header("authorization", mockito::Matcher::Missing)
            .with_body(r#"{"time": {"1.0.0": "2020-01-01T00:00:00Z"}}"#)
            .expect(full_requests)
            .create_async()
            .await;
        let mut public = mockito::Server::new_async().await;
        let public_mock = public
            .mock("GET", mockito::Matcher::Any)
            .expect(0)
            .create_async()
            .await;

        let cache = Arc::new(HttpCache::new());
        cache.set_registry_policy(deps_core::net_policy::WorkspaceRegistryAccess::All);
        let registry = NpmRegistry::with_public_base_for_test(cache, public.url());
        let index = index_of(&server.url());
        registry.register_alternate(index.clone());

        let versions = deps_core::Registry::fetch_versions(
            &registry,
            deps_core::VersionQuery {
                name: &deps_core::PackageName::new("widget"),
                source: &DependencySource::AlternateRegistry {
                    index: index.as_str().to_string(),
                    mirrors_public_registry: false,
                },
                freshness: deps_core::FreshnessSettings::default(),
                demand: deps_core::PublishTimeDemand::NotRequired,
                deadline: None,
            },
        )
        .await
        .unwrap();

        full.assert_async().await;
        public_mock.assert_async().await;
        versions
    }

    /// #2252: the freshness cooldown alone dates a registry the user declared.
    #[tokio::test]
    async fn test_freshness_dates_a_trusted_declared_registry() {
        let versions = versions_under_freshness_only(trusted_index, 1).await;

        assert!(versions[0].published_at().is_some());
        assert!(versions[0].missing_publish_time().is_none());
    }

    /// Spec 004 NFR-001: a workspace-declared registry gets no extra request for freshness.
    #[tokio::test]
    async fn test_freshness_leaves_a_workspace_declared_registry_undated() {
        let versions = versions_under_freshness_only(alternate_index, 0).await;

        assert!(versions[0].published_at().is_none());
        assert!(versions[0].missing_publish_time().is_none());
    }

    /// N-S1: an `AlternateRegistry` source whose index was never registered must return
    /// `PackageNotFound`, never a fall back to the public registry — asserted independently
    /// for both `fetch_versions` and `get_latest_matching_from`, since Cargo's own
    /// precedent notes this exact arm enumeration "has been wrong twice during design review".
    #[tokio::test]
    async fn test_get_versions_from_unregistered_alternate_never_falls_back_to_public() {
        use deps_core::PackageName;

        let mut public_server = mockito::Server::new_async().await;
        let public_mock = public_server
            .mock("GET", mockito::Matcher::Any)
            .with_status(200)
            .with_body(r#"{"versions": {"9.9.9": {}}}"#)
            .expect(0)
            .create_async()
            .await;

        let cache = Arc::new(HttpCache::new());
        let registry = NpmRegistry::with_public_base_for_test(cache, public_server.url());
        let source = DependencySource::AlternateRegistry {
            index: "https://never-registered.example".to_string(),
            mirrors_public_registry: false,
        };

        let result = deps_core::Registry::fetch_versions(
            &registry,
            deps_core::VersionQuery {
                name: &PackageName::new("@myorg/internal-lib"),
                source: &source,
                freshness: deps_core::FreshnessSettings::default(),
                demand: deps_core::PublishTimeDemand::NotRequired,
                deadline: None,
            },
        )
        .await;
        match result {
            Err(err) => assert_matches!(
                err,
                DepsError::PackageNotFound {
                    registry: "alternate registry (not registered)",
                    ..
                }
            ),
            Ok(_) => panic!("expected an unregistered alternate to fail closed"),
        }
        public_mock.assert_async().await;
    }

    #[tokio::test]
    async fn test_get_latest_matching_from_unregistered_alternate_never_falls_back_to_public() {
        use deps_core::{PackageName, VersionReq};

        let mut public_server = mockito::Server::new_async().await;
        let public_mock = public_server
            .mock("GET", mockito::Matcher::Any)
            .with_status(200)
            .with_body(r#"{"versions": {"9.9.9": {}}}"#)
            .expect(0)
            .create_async()
            .await;

        let cache = Arc::new(HttpCache::new());
        let registry = NpmRegistry::with_public_base_for_test(cache, public_server.url());
        let source = DependencySource::AlternateRegistry {
            index: "https://never-registered.example".to_string(),
            mirrors_public_registry: false,
        };

        let result = deps_core::Registry::get_latest_matching_from(
            &registry,
            &PackageName::new("@myorg/internal-lib"),
            &source,
            &VersionReq::new("*"),
            &deps_core::SelectionContext::none(),
        )
        .await;
        match result {
            Err(err) => assert_matches!(
                err,
                DepsError::PackageNotFound {
                    registry: "alternate registry (not registered)",
                    ..
                }
            ),
            Ok(_) => panic!("expected an unregistered alternate to fail closed"),
        }
        public_mock.assert_async().await;
    }

    #[tokio::test]
    async fn test_get_versions_from_registry_source_uses_public_client() {
        use deps_core::PackageName;

        let mut public_server = mockito::Server::new_async().await;
        public_server
            .mock("GET", "/express")
            .with_status(200)
            .with_body(r#"{"versions": {"4.0.0": {}}}"#)
            .create_async()
            .await;

        let cache = Arc::new(HttpCache::new());
        let registry = NpmRegistry::with_public_base_for_test(cache, public_server.url());
        let versions = deps_core::Registry::fetch_versions(
            &registry,
            deps_core::VersionQuery {
                name: &PackageName::new("express"),
                source: &DependencySource::Registry,
                freshness: deps_core::FreshnessSettings::default(),
                demand: deps_core::PublishTimeDemand::NotRequired,
                deadline: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(versions.len(), 1);
    }

    /// N-M3: an alternate (`WorkspaceDeclared`-tier) instance never performs a package-name
    /// search, even if called directly — the enforcement of the "an alternate never searches"
    /// invariant, not just the (today-true) claim that nothing routes there.
    #[tokio::test]
    async fn test_search_on_alternate_tier_returns_empty_without_request() {
        let mut alt_server = mockito::Server::new_async().await;
        let mock = alt_server
            .mock("GET", mockito::Matcher::Any)
            .expect(0)
            .create_async()
            .await;

        let cache = Arc::new(HttpCache::new());
        let index = alternate_index(&alt_server.url());
        let alternate = NpmRegistry::with_base(cache, &index);

        let results = alternate.search("express", 10).await.unwrap();
        assert!(results.is_empty());
        mock.assert_async().await;
    }

    #[test]
    fn test_register_alternate_is_idempotent() {
        let cache = Arc::new(HttpCache::new());
        let registry = NpmRegistry::new(cache);
        let index = alternate_index("https://npm.pkg.github.com");

        registry.register_alternate(index.clone());
        let first = registry.alternate_client(index.as_str()).unwrap();
        registry.register_alternate(index.clone());
        let second = registry.alternate_client(index.as_str()).unwrap();

        assert!(Arc::ptr_eq(&first, &second));
    }

    /// The gate keys its breaker on `endpoint_for`, so it must follow `fetch_versions`'s
    /// route: the public registry, one endpoint per `.npmrc` scope registry (two registries of
    /// one host and different paths are different endpoints), and nothing for an unregistered
    /// index.
    #[test]
    fn test_endpoint_for_follows_the_dispatch_route() {
        use deps_core::{EgressTier, PackageName, Registry, RegistryEndpoint};

        let registry = NpmRegistry::new(Arc::new(HttpCache::new()));
        let local = alternate_index("https://art.corp/api/npm/local/");
        let remote = alternate_index("https://art.corp/api/npm/remote/");
        registry.register_alternate(local.clone());
        registry.register_alternate(remote.clone());
        let name = PackageName::new("@corp/pkg");
        let via = |index: &DeclaredNpmRegistry| {
            registry.endpoint_for(
                &name,
                &DependencySource::AlternateRegistry {
                    index: index.as_str().to_string(),
                    mirrors_public_registry: false,
                },
            )
        };

        let public = registry.endpoint_for(&name, &DependencySource::Registry);

        assert_eq!(
            public,
            RegistryEndpoint::from_base_str("https://registry.npmjs.org", EgressTier::Baseline)
        );
        assert_eq!(
            via(&local),
            RegistryEndpoint::from_base_str(local.as_str(), EgressTier::Guarded)
        );
        assert_ne!(via(&local), via(&remote));
        assert_ne!(via(&local), public);
        let unregistered = alternate_index("https://elsewhere.corp/npm/");
        assert_eq!(via(&unregistered), RegistryEndpoint::Unresolved);
    }

    #[test]
    fn test_register_alternate_capacity_cap() {
        let cache = Arc::new(HttpCache::new());
        let registry = NpmRegistry::new(cache);

        for i in 0..MAX_ALTERNATE_REGISTRIES {
            let index = alternate_index(&format!("https://registry-{i}.example"));
            registry.register_alternate(index);
        }
        assert_eq!(registry.alternates.len(), MAX_ALTERNATE_REGISTRIES);

        let overflow = alternate_index("https://overflow.example");
        registry.register_alternate(overflow.clone());
        assert_eq!(registry.alternates.len(), MAX_ALTERNATE_REGISTRIES);
        assert!(registry.alternate_client(overflow.as_str()).is_none());
    }

    // #824: a validated `NpmRegistryIndex` can still carry `?_authToken=...` (userinfo is
    // rejected, the query string is not) — the cap-reached warn must redact it.
    #[test]
    fn test_register_alternate_redacts_query_credential_on_cap_reached() {
        let cache = Arc::new(HttpCache::new());
        let registry = NpmRegistry::new(cache);

        for i in 0..MAX_ALTERNATE_REGISTRIES {
            let index = alternate_index(&format!("https://registry-{i}.example"));
            registry.register_alternate(index);
        }

        let overflow = alternate_index("https://overflow.example/?_authToken=SUPERSECRET_TOKEN");
        let log = deps_core::test_util::capture_tracing_output(|| {
            registry.register_alternate(overflow);
        });

        assert!(
            log.contains("npm alternate registry cap reached"),
            "log: {log}"
        );
        assert!(!log.contains("SUPERSECRET_TOKEN"), "log: {log}");
        assert!(
            log.contains("overflow.example"),
            "redaction must not remove the non-secret host: {log}"
        );
    }

    /// M2: `NpmRegistry` is `Clone` and `deps-lsp` hands a clone to `deps-deno`'s
    /// `DenoRegistry::with_npm` — `alternates` must be the *same* map after cloning, not a
    /// forked copy, or npm and Deno would each see only their own registrations.
    #[test]
    fn test_clone_shares_alternates_map() {
        let cache = Arc::new(HttpCache::new());
        let registry = NpmRegistry::new(cache);
        let cloned = registry.clone();

        let index = alternate_index("https://npm.pkg.github.com");
        registry.register_alternate(index.clone());

        assert!(cloned.alternate_client(index.as_str()).is_some());
    }

    /// #1856: an anonymous `Trusted` fetch follows a cross-origin redirect, as an operator proxy
    /// that redirects to object storage needs.
    #[tokio::test]
    async fn test_trusted_fetch_follows_cross_origin_redirect() {
        let mut proxy = mockito::Server::new_async().await;
        let mut storage = mockito::Server::new_async().await;
        let _redirect = proxy
            .mock("GET", "/left-pad")
            .with_status(302)
            .with_header("location", &format!("{}/blob/left-pad", storage.url()))
            .create_async()
            .await;
        let _blob = storage
            .mock("GET", "/blob/left-pad")
            .with_status(200)
            .with_body(r#"{"versions":{"1.3.0":{}}}"#)
            .create_async()
            .await;

        let cache = Arc::new(HttpCache::new());
        let registry = NpmRegistry::with_base(cache, &trusted_index(&proxy.url()));
        let versions = registry.get_versions("left-pad").await.unwrap();
        assert_eq!(versions.len(), 1);
    }

    /// #1856: the never-a-registry floor still stops a `Trusted` fetch's redirect hop.
    #[tokio::test]
    async fn test_trusted_fetch_stops_redirect_to_cloud_metadata() {
        let mut proxy = mockito::Server::new_async().await;
        let _redirect = proxy
            .mock("GET", "/left-pad")
            .with_status(302)
            .with_header("location", "https://169.254.169.254/latest/meta-data/")
            .create_async()
            .await;

        let cache = Arc::new(HttpCache::new());
        let registry = NpmRegistry::with_base(cache, &trusted_index(&proxy.url()));
        assert_matches!(
            registry.get_versions("left-pad").await,
            Err(DepsError::HttpStatus { status: 302, .. })
        );
    }

    fn trusted_index(raw: &str) -> DeclaredNpmRegistry {
        let operator = deps_core::net_policy::OperatorRegistries::declared_in(
            &deps_core::config_trust::OperatorPath::for_test("/home/me/.npmrc"),
            [raw],
        );
        operator
            .classify::<crate::config::NpmRegistryIndexKind>(raw, raw, &all_policy())
            .unwrap()
    }

    /// Spec 084: a Trusted index reports the Baseline egress, a workspace-declared one Guarded.
    #[test]
    fn test_alternate_endpoint_egress_follows_trust() {
        use deps_core::{PackageName, Registry, RegistryEndpoint};

        let registry = NpmRegistry::new(Arc::new(HttpCache::new()));
        let trusted = trusted_index("https://npm.trusted.example");
        let declared = alternate_index("https://npm.declared.example");
        registry.register_alternate(trusted.clone());
        registry.register_alternate(declared.clone());

        let name = PackageName::new("pkg");
        let endpoint = |index: &DeclaredNpmRegistry| {
            registry.endpoint_for(
                &name,
                &DependencySource::AlternateRegistry {
                    index: index.as_str().to_string(),
                    mirrors_public_registry: false,
                },
            )
        };
        assert_eq!(
            endpoint(&trusted),
            RegistryEndpoint::from_base_str(trusted.as_str(), EgressTier::Baseline)
        );
        assert_eq!(
            endpoint(&declared),
            RegistryEndpoint::from_base_str(declared.as_str(), EgressTier::Guarded)
        );
    }

    /// The newest operator set wins: re-registering a URL with a different trust replaces the
    /// client, because trust decides the transport.
    #[test]
    fn test_register_alternate_replaces_the_client_when_trust_changes() {
        let registry = NpmRegistry::new(Arc::new(HttpCache::new()));
        let url = "https://npm.pkg.github.com";

        registry.register_alternate(alternate_index(url));
        let declared = registry.alternate_client(url).unwrap();
        assert_eq!(
            declared.tier,
            NpmRegistryTier::Declared(RegistryTrust::WorkspaceDeclared)
        );

        registry.register_alternate(trusted_index(url));
        let trusted = registry.alternate_client(url).unwrap();
        assert_eq!(
            trusted.tier,
            NpmRegistryTier::Declared(RegistryTrust::Trusted)
        );
        assert!(!Arc::ptr_eq(&declared, &trusted));

        registry.register_alternate(trusted_index(url));
        assert!(Arc::ptr_eq(
            &trusted,
            &registry.alternate_client(url).unwrap()
        ));
    }

    #[test]
    fn test_with_base_sets_workspace_declared_tier_and_empty_alternates() {
        let cache = Arc::new(HttpCache::new());
        let index = alternate_index("https://npm.pkg.github.com");
        let alternate = NpmRegistry::with_base(cache, &index);

        assert_eq!(
            alternate.tier,
            NpmRegistryTier::Declared(RegistryTrust::WorkspaceDeclared)
        );
        assert!(alternate.alternates.is_empty());
        assert_eq!(alternate.registry_base, "https://npm.pkg.github.com");
    }
}
