//! proxy.golang.org registry client.
//!
//! Provides access to Go module proxy via:
//! - `/{module}/@v/list` - list all versions
//! - `/{module}/@v/{version}.info` - version metadata
//! - `/{module}/@v/{version}.mod` - go.mod file
//! - `/{module}/@latest` - latest version info
//!
//! All HTTP requests are cached aggressively using ETag/Last-Modified headers.
//!
//! # Examples
//!
//! ```no_run
//! use deps_go::GoRegistry;
//! use deps_core::HttpCache;
//! use std::sync::Arc;
//!
//! #[tokio::main(flavor = "current_thread")]
//! async fn main() {
//!     let cache = Arc::new(HttpCache::new());
//!     let registry = GoRegistry::new(cache);
//!
//!     let versions = registry.get_versions("github.com/gin-gonic/gin").await.unwrap();
//!     println!("Latest gin: {}", versions[0].version);
//! }
//! ```

use crate::config::{ChainSeparator, GoProxyChain, GoProxyHop, GoProxyKind};
use crate::types::GoVersion;
use crate::version::{escape_module_path, escape_version, is_pseudo_version};
use dashmap::DashMap;
#[cfg(test)]
use deps_core::net_policy::OperatorRegistries;
use deps_core::net_policy::{DeclaredRegistry, RegistryTrust};
use deps_core::parser::DependencySource;
#[cfg(test)]
use deps_core::registry::MAX_ALTERNATE_REGISTRIES;
use deps_core::{
    ChainNotFound, CooldownWindow, DepsError, EcosystemId, EgressTier, ErrorOrigin, FetchDeadline,
    FreshnessSettings, HttpCache, InvalidPackageName, MissingPublishTime, PackageName, PublishTime,
    RegistryEndpoint, Result, is_dot_segment,
    lsp_helpers::warn_rejected_value,
    not_found_or as core_not_found_or,
    registry::{KeyShape, register_capped},
};
use serde::Deserialize;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;

const PROXY_BASE: &str = "https://proxy.golang.org";

/// Default registry base URLs this crate fetches from.
///
/// Pinned by the `deps-engine` `persist_hosts` test against the disk-cache host allow-list, so a
/// new default host cannot silently miss (or wrongly gain) persistence (#2140).
#[doc(hidden)]
pub const DEFAULT_REGISTRY_BASES: &[&str] = &[PROXY_BASE, crate::config::GO_DEFAULT_PROXY_URL];

/// Display name for the Go module proxy used in not-found and API-response
/// error messages.
pub const REGISTRY: &str = "Go proxy";

/// Base URL for Go package documentation
pub const PKG_GO_DEV_URL: &str = "https://pkg.go.dev";

/// Which transport/behavior a [`GoRegistry`] instance uses (spec 034 FR-004/FR-006/FR-011).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GoRegistryTier {
    /// `proxy.golang.org` (or a test override) — `HttpCache::get_cached`, today's path,
    /// unchanged, never subject to `registries.workspace_registries` (FR-011).
    Public,
    /// A `$GOENV`-declared `GOPROXY` hop. [`RegistryTrust::Trusted`] (the operator's own file, the
    /// only provenance a hop has today) fetches through `HttpCache::get_cached` on the Baseline
    /// egress with the system proxy; [`RegistryTrust::WorkspaceDeclared`] would fetch through
    /// `HttpCache::get_cached_workspace`, re-classifying every redirect hop against the live
    /// [`deps_core::net_policy::RegistryAccessPolicy`].
    Declared(RegistryTrust),
    /// A [`GoProxyHop::Direct`]/[`GoProxyHop::Off`] sentinel (FR-004/FR-006) — every inherent
    /// fetch method short-circuits to [`DepsError::PackageNotFound`] before building any URL
    /// or issuing any request. Both sentinels are observably identical: phase 1 has no
    /// direct-VCS resolution mechanism, and `off` disallows downloads outright. The
    /// [`ProxyBypass`] records which of the reasons applies, for the reported not-found.
    Terminal(ProxyBypass),
}

/// Where the publish-date walk reads `.info` answers from.
trait InfoSource {
    /// The already-cached answer for `version`; costs no request.
    fn cached(&self, version: &str) -> Option<Result<GoVersion>>;

    /// Requests `version`'s answer.
    fn fetch(&self, version: &str) -> impl Future<Output = Result<GoVersion>> + Send;
}

/// The `.info` endpoint of one hop for one module. Only for a hop that
/// [`GoRegistry::dates_versions`]: it reads the baseline cache namespace.
struct ProxyInfo<'a> {
    registry: &'a GoRegistry,
    module_path: &'a str,
}

impl InfoSource for ProxyInfo<'_> {
    fn cached(&self, version: &str) -> Option<Result<GoVersion>> {
        let url = version_url_at(&self.registry.proxy_base, self.module_path, version, "info");
        let data = self.registry.cache.peek_cached(&url)?;
        Some(parse_version_info(self.module_path, &data))
    }

    fn fetch(&self, version: &str) -> impl Future<Output = Result<GoVersion>> + Send {
        self.registry.get_version_info(self.module_path, version)
    }
}

/// Fills `published_at` on the newest stable entries of `versions` (sorted newest first),
/// stopping [`DATED_BELOW_STOP`] versions after the first one older than `cooldown`, at a
/// failed lookup, after [`MAX_INFO_REQUESTS`] requests or at `cutoff`; the entries a failure or
/// limit left undated are marked [`MissingPublishTime::LookupCut`].
///
/// Semver order is not publish order, so the versions right below the stop point are dated
/// too: a backport for an older minor line sorts there. One further below stays undated.
async fn date_newest(
    source: &(impl InfoSource + Sync),
    versions: &mut [GoVersion],
    cooldown: CooldownWindow,
    cutoff: Instant,
) {
    let now = PublishTime::now();
    let mut requests = 0;
    let mut below_stop_left: Option<usize> = None;
    let mut stable = versions
        .iter_mut()
        .filter(|v| !v.retracted && !deps_core::Version::is_prerelease(*v));

    while let Some(version) = stable.next() {
        if let Some(left) = below_stop_left.as_mut() {
            if *left == 0 {
                return;
            }
            *left -= 1;
        }
        // The `/@latest` fallback entry already carries its date.
        if version.published_at.is_none() {
            let number = version.version.as_str();
            let Some(info) = lookup_info(source, number, &mut requests, cutoff).await else {
                let window_rest = below_stop_left.unwrap_or(usize::MAX);
                for undated in std::iter::once(version).chain(stable.take(window_rest)) {
                    undated.missing_publish_time = Some(MissingPublishTime::LookupCut);
                }
                return;
            };
            version.published_at = info.published_at;
        }
        match version.published_at {
            Some(at) if below_stop_left.is_none() && !cooldown.contains(at.age_secs_from(now)) => {
                below_stop_left = Some(DATED_BELOW_STOP);
            }
            Some(_) => {}
            None => version.missing_publish_time = Some(MissingPublishTime::LookupCut),
        }
    }
}

/// One `.info` lookup, cached answer first. `None` when it failed or hit the request cap or
/// `cutoff`, which bound requests only.
async fn lookup_info(
    source: &(impl InfoSource + Sync),
    version: &str,
    requests: &mut usize,
    cutoff: Instant,
) -> Option<GoVersion> {
    let info = if let Some(info) = source.cached(version) {
        info
    } else {
        if *requests == MAX_INFO_REQUESTS || Instant::now() >= cutoff {
            return None;
        }
        *requests += 1;
        let Ok(info) = tokio::time::timeout_at(cutoff, source.fetch(version)).await else {
            tracing::debug!("Go publish-date lookup ran out of time");
            return None;
        };
        info
    };
    info.inspect_err(|error| tracing::debug!(%error, "Go publish-date lookup failed"))
        .ok()
}

fn boxed(versions: Vec<GoVersion>) -> Vec<Box<dyn deps_core::Version>> {
    versions
        .into_iter()
        .map(|v| Box::new(v) as Box<dyn deps_core::Version>)
        .collect()
}

/// Why a [`GoRegistryTier::Terminal`] hop issues no proxy request.
///
/// Carried by the tier so the not-found a bypassed lookup reports names the real reason
/// instead of claiming the module is missing from the proxy (#1901).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProxyBypass {
    /// The module matched `GOPRIVATE`/`GONOPROXY`/`GONOSUMDB`, routing it to the bypass chain.
    Private,
    /// A `GOPROXY` chain ended in the `direct` sentinel.
    Direct,
    /// A `GOPROXY` chain ended in the `off` sentinel.
    Off,
}

impl ProxyBypass {
    /// The registry label for the not-found a bypassed lookup reports.
    const fn registry_label(self) -> &'static str {
        match self {
            Self::Private => "Go proxy (bypassed: module matches GOPRIVATE/GONOPROXY/GONOSUMDB)",
            Self::Direct => "Go proxy (bypassed: GOPROXY=direct)",
            Self::Off => "Go proxy (disabled: GOPROXY=off)",
        }
    }

    /// The not-found for `module_path`, raised locally because no request was made.
    fn not_found(self, module_path: &str) -> DepsError {
        tracing::debug!(bypass = ?self, "Go proxy lookup skipped: no request made");
        DepsError::not_found_locally(module_path, self.registry_label())
    }
}

impl GoRegistryTier {
    /// The egress of the transport this tier fetches through, or `None` for `Terminal`, which
    /// short-circuits before any request.
    const fn egress(self) -> Option<EgressTier> {
        match self {
            Self::Public => Some(EgressTier::Baseline),
            Self::Declared(trust) => Some(trust.egress()),
            Self::Terminal(_) => None,
        }
    }
}

/// Where a dependency source is fetched from: the single dispatch decision shared by version
/// lookups and [`Registry::endpoint_for`](deps_core::Registry::endpoint_for), so they cannot
/// drift apart.
enum GoRoute {
    Public,
    Chain(Arc<GoRegistry>),
    /// An alternate index with no registered chain. It never falls back to
    /// `proxy.golang.org`: that would send a private module path to the public proxy.
    Unregistered,
}

/// Maximum allowed module path length to prevent DoS
pub(crate) const MAX_MODULE_PATH_LENGTH: usize = 500;

/// Maximum allowed version string length
pub(crate) const MAX_VERSION_LENGTH: usize = 128;

/// How long after the start of a fetch publish-date requests stop (`/@v/list` included) when
/// the caller states no [`FetchDeadline`].
const UNDEADLINED_LOOKUP_BUDGET: Duration = Duration::from_millis(800);

/// Most `.info` requests one enrichment sends; cached responses do not count.
const MAX_INFO_REQUESTS: usize = 16;

/// Stable versions dated below the first one older than the cooldown window (#2219).
const DATED_BELOW_STOP: usize = 4;

/// Validates a module path for length and basic format.
///
/// Rejections render through [`InvalidPackageName`] (#1514) — propagated into
/// [`DepsError::InvalidPackageName`] via `#[from]` at every `?` call site in this module —
/// rather than [`DepsError::InvalidVersionReq`], which is for a malformed version-requirement
/// string, not a malformed module path (#399 originally deferred this split).
///
/// # Errors
///
/// Returns error if:
/// - Path is empty
/// - Path exceeds MAX_MODULE_PATH_LENGTH
/// - Any `/`-separated segment is exactly `.`/`..`
///
/// `pub(crate)` (not private) so `crate::formatter::GoFormatter::validate_package_name` can
/// reuse the same structural rule for its "Invalid package name" diagnostic lint (#402).
pub(crate) fn validate_module_path(
    module_path: &str,
) -> std::result::Result<(), InvalidPackageName> {
    if module_path.is_empty() {
        return Err(InvalidPackageName::new("module path is empty"));
    }

    if module_path.len() > MAX_MODULE_PATH_LENGTH {
        return Err(InvalidPackageName::new(format!(
            "module path exceeds maximum length of {MAX_MODULE_PATH_LENGTH} characters"
        )));
    }

    // `escape_module_path` deliberately passes `.` and `/` through unescaped — the Go
    // module proxy protocol requires literal `/` for multi-segment paths, and Go module
    // paths legitimately contain dots within a segment (e.g. `golang.org/x/mod`). But a
    // segment that is *exactly* `.`/`..` is never a valid module path component, and once
    // spliced into `{PROXY_BASE}/{escaped}/@v/list` (etc.) it is silently collapsed by the
    // URL parser's dot-segment normalization — the same defect class as #341/#349/#357/#361.
    if module_path.split('/').any(is_dot_segment) {
        warn_rejected_value("is_dot_segment", "Go module proxy request URL", module_path);
        return Err(InvalidPackageName::new(format!(
            "module path '{}' contains a `.`/`..` path segment",
            deps_core::net_policy::redact_declaration_key(module_path)
        )));
    }

    Ok(())
}

/// Builds the Go module proxy request URL for a module's version list, against `base`
/// (`PROXY_BASE` for the public root; a resolved `$GOENV`-declared `GOPROXY` hop's own URL
/// otherwise — spec 034 FR-013). Callers must run [`validate_module_path`] first —
/// `escape_module_path` passes `.`/`/` through unescaped by design, so a `.`/`..` path
/// segment reaches this unfiltered.
fn versions_list_url_at(base: &str, module_path: &str) -> String {
    let escaped = escape_module_path(module_path);
    format!("{base}/{escaped}/@v/list")
}

/// Validates a version string for length and basic format.
///
/// # Errors
///
/// Returns error if:
/// - Version is empty
/// - Version exceeds MAX_VERSION_LENGTH
/// - Version contains path traversal sequences
fn validate_version_string(version: &str) -> Result<()> {
    if version.is_empty() {
        return Err(DepsError::InvalidVersionReq(
            "version string is empty".into(),
        ));
    }

    if version.len() > MAX_VERSION_LENGTH {
        return Err(DepsError::InvalidVersionReq(format!(
            "version string exceeds maximum length of {MAX_VERSION_LENGTH} characters"
        )));
    }

    // Check for path traversal attempts
    if version.contains("..") || version.contains('/') || version.contains('\\') {
        return Err(DepsError::InvalidVersionReq(
            "version string contains invalid characters".into(),
        ));
    }

    Ok(())
}

/// Returns the URL for a module's documentation page on pkg.go.dev.
///
/// Each `/`-separated path segment is percent-encoded individually via
/// `urlencoding::encode` (the same helper every other ecosystem uses), so `/` survives
/// as the legitimate path separator in Go module paths (e.g.
/// `github.com/gin-gonic/gin`) while every other character — including `%`, which a
/// hand-rolled denylist would otherwise miss — is escaped.
///
/// Display link only, never fetched by this process — unlike a registry-fetch URL
/// builder, so it is deliberately not gated against a `.`/`..` module-path segment (see
/// [`deps_core::is_dot_segment`]'s doc for the fetch-sink-vs-display-link scope split, #379).
pub fn package_url(module_path: &str) -> String {
    let encoded = module_path
        .split('/')
        .map(urlencoding::encode)
        .collect::<Vec<_>>()
        .join("/");
    format!("{PKG_GO_DEV_URL}/{encoded}")
}

/// Builds a `/@v/{version}.{suffix}` proxy URL (e.g. `.info`, `.mod`) for a module.
///
/// Both `module_path` and `version` are escaped via `escape_module_path` and
/// `escape_version` respectively before interpolation, so a version string
/// carrying `?`, `#`, or whitespace cannot retarget the request to a
/// different endpoint or inject a query string / fragment (#377).
fn version_url_at(base: &str, module_path: &str, version: &str, suffix: &str) -> String {
    let escaped_module = escape_module_path(module_path);
    let escaped_version = escape_version(version);
    format!("{base}/{escaped_module}/@v/{escaped_version}.{suffix}")
}

/// Converts a `404`/`410` response into `DepsError::PackageNotFound`, passing through any
/// other error unchanged.
///
/// `410 Gone` is included alongside `404` (spec 034 C1): the Go toolchain's own module-proxy
/// client (`cmd/go/internal/web/api.go`) treats both as "module/version not found", and
/// Athens/JFrog Artifactory/Sonatype Nexus/GitLab's Go proxy implementations — the exact
/// `GOPROXY` chain hops this feature targets — return `410` for an absent module. Missing this
/// left a real `410` response falling into `get_versions_chained`'s transport-failure arm,
/// halting chain resolution instead of falling through to the next hop (FR-005).
fn not_found_or(err: DepsError, module_path: &str) -> DepsError {
    core_not_found_or(err, module_path, REGISTRY, &[410])
}

/// Records a hop's miss in `last_miss`, except that a recorded [`DepsError::HostBlockedByPolicy`]
/// is never overwritten: a later hop that merely found nothing must not hide a policy block.
fn record_miss(last_miss: &mut Result<Vec<GoVersion>>, miss: Result<Vec<GoVersion>>) {
    if !matches!(last_miss, Err(DepsError::HostBlockedByPolicy { .. })) {
        *last_miss = miss;
    }
}

/// The not-found a chain reports after a miss on a hop of `tier`: when no hop reached an
/// endpoint and the missing hop was a bypass, names the bypass instead of the proxy (#1901).
fn chain_not_found(not_found: ChainNotFound, module_path: &str, tier: GoRegistryTier) -> DepsError {
    let miss = not_found.error(module_path, REGISTRY);
    match (tier, miss.origin()) {
        (GoRegistryTier::Terminal(bypass), ErrorOrigin::Unattributed) => {
            DepsError::not_found_locally(module_path, bypass.registry_label())
        }
        (GoRegistryTier::Terminal(_), ErrorOrigin::Endpoint)
        | (GoRegistryTier::Public | GoRegistryTier::Declared(_), _) => miss,
    }
}

/// Client for interacting with proxy.golang.org.
///
/// Uses the Go module proxy protocol for version lookups and metadata.
/// All requests are cached via the provided HttpCache.
#[derive(Clone)]
pub struct GoRegistry {
    cache: Arc<HttpCache>,
    /// Version-fetch base for **this client's own hop** — `PROXY_BASE` for the public root; a
    /// resolved [`DeclaredRegistry`]'s own URL for a `$GOENV`-declared `GOPROXY` hop; unused
    /// (never reached — every fetch short-circuits first) for a `Terminal`-tier client.
    proxy_base: String,
    /// The endpoint [`Self::endpoint`] reports, computed on first use (the fingerprint hashes
    /// URL text, which the gate would otherwise redo for every lookup).
    endpoint: deps_core::CachedEndpoint,
    /// Which transport/behavior this client uses (spec 034 FR-004/FR-006/FR-011).
    tier: GoRegistryTier,
    /// Resolved chain-router clients, keyed by [`GoProxyChain::key`] (a `GOPROXY` chain) or
    /// [`crate::config::GOPRIVATE_CHAIN_KEY`] (the `GOPRIVATE`-bypass chain). Only the root
    /// (`Public`-tier) instance this crate constructs via [`Self::new`] ever registers into
    /// this or is ever looked up by [`Self::alternate_client`] — a chain-hop leaf's own map is
    /// always empty by construction, mirroring `deps-pypi`'s identical `alternates` invariant.
    alternates: Arc<DashMap<String, Arc<Self>>>,
    /// Resolved, already-constructed hop clients this instance falls through to when it (hop
    /// 0) misses (spec FR-005), each paired with the [`ChainSeparator`] governing the
    /// transition *into* it (spec 034 S2 — `,` = fall through only on not-found, `|` = fall
    /// through on any error). Empty for the `Public`-tier root and every leaf hop — populated
    /// only on the *head* client [`Self::register_alternate`] builds for a multi-hop chain.
    fallback_chain: Vec<(ChainSeparator, Arc<Self>)>,
}

impl GoRegistry {
    /// Creates a new Go registry client with the given HTTP cache.
    pub fn new(cache: Arc<HttpCache>) -> Self {
        Self {
            cache,
            proxy_base: PROXY_BASE.to_string(),
            endpoint: deps_core::CachedEndpoint::default(),
            tier: GoRegistryTier::Public,
            alternates: Arc::new(DashMap::new()),
            fallback_chain: Vec::new(),
        }
    }

    /// Creates a `Public`-tier [`GoRegistry`] client pointed at a custom proxy base URL, for
    /// pointing at a mockito server in tests.
    ///
    /// `Public`-tier (not `WorkspaceDeclared`) so it fetches through the ungated
    /// `HttpCache::get_cached` transport, exercising the exact same routing a plain
    /// `DependencySource::Registry` dependency uses in production — unlike
    /// [`Self::with_base`], which is `WorkspaceDeclared`-tier and requires opting the cache
    /// into `WorkspaceRegistryAccess::All` first (that constructor exists specifically to
    /// exercise the `$GOENV`-declared `GOPROXY`-hop path, not the plain public-registry
    /// path this mirrors — deps-npm's `NpmRegistry::with_public_base_for_test` is the
    /// analogous constructor there).
    ///
    /// `#[cfg(test)]` only, not gated behind a `test-util` feature: unlike `deps-npm`
    /// (consumed by `deps-deno`'s own test builds), no other workspace crate depends on
    /// `deps-go` as a library, so this never needs to be reachable outside this crate's own
    /// tests.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_public_base_for_test(cache: Arc<HttpCache>, proxy_base: String) -> Self {
        Self {
            cache,
            proxy_base,
            endpoint: deps_core::CachedEndpoint::default(),
            tier: GoRegistryTier::Public,
            alternates: Arc::new(DashMap::new()),
            fallback_chain: Vec::new(),
        }
    }

    /// Creates a [`GoRegistry`] client for one resolved `$GOENV`-declared `GOPROXY` hop, fetching
    /// through the transport its [`RegistryTrust`] selects (see [`GoRegistryTier::Declared`]).
    ///
    /// `fallback_chain` is empty for every call except the *head* client
    /// [`Self::register_alternate`] builds for a multi-hop chain — every other hop is a leaf with
    /// nothing further to fall through to, matching `deps-pypi`'s identical design.
    #[must_use]
    fn with_base(
        cache: Arc<HttpCache>,
        url: &DeclaredRegistry<GoProxyKind>,
        fallback_chain: Vec<(ChainSeparator, Arc<Self>)>,
    ) -> Self {
        Self {
            cache,
            proxy_base: url.as_str().to_string(),
            endpoint: deps_core::CachedEndpoint::default(),
            tier: GoRegistryTier::Declared(url.trust()),
            alternates: Arc::new(DashMap::new()),
            fallback_chain,
        }
    }

    /// Creates a `Terminal`-tier client (spec FR-004/FR-006) for a
    /// [`GoProxyHop::Direct`]/[`GoProxyHop::Off`] chain entry — every inherent fetch method
    /// short-circuits to [`DepsError::PackageNotFound`] before ever building a URL, so
    /// `proxy_base` is left empty (never read).
    #[must_use]
    fn terminal(
        cache: Arc<HttpCache>,
        fallback_chain: Vec<(ChainSeparator, Arc<Self>)>,
        bypass: ProxyBypass,
    ) -> Self {
        Self {
            cache,
            proxy_base: String::new(),
            endpoint: deps_core::CachedEndpoint::default(),
            tier: GoRegistryTier::Terminal(bypass),
            alternates: Arc::new(DashMap::new()),
            fallback_chain,
        }
    }

    /// Builds the client for one [`GoProxyHop`] — a leaf with an empty `fallback_chain`,
    /// shared by [`Self::register_alternate`] for every hop after the first.
    fn hop_client(cache: &Arc<HttpCache>, hop: &GoProxyHop) -> Arc<Self> {
        Arc::new(match hop {
            GoProxyHop::Url(url) => Self::with_base(Arc::clone(cache), url, Vec::new()),
            GoProxyHop::Direct => {
                Self::terminal(Arc::clone(cache), Vec::new(), ProxyBypass::Direct)
            }
            GoProxyHop::Off => Self::terminal(Arc::clone(cache), Vec::new(), ProxyBypass::Off),
            GoProxyHop::PrivateBypass => {
                Self::terminal(Arc::clone(cache), Vec::new(), ProxyBypass::Private)
            }
        })
    }

    /// Builds the full hop chain for one [`GoProxyChain`] and inserts the head into
    /// `root.alternates` under `chain.key`. Idempotent per key (a repeat registration for the
    /// same key is a no-op), capacity-capped at
    /// [`deps_core::registry::MAX_ALTERNATE_REGISTRIES`] — a dependency resolved to an
    /// unregistered chain degrades to [`DepsError::PackageNotFound`], never to a
    /// `proxy.golang.org` lookup by name (spec FR-009/FR-013). Mirrors
    /// `deps_pypi::PypiRegistry::register_alternate` exactly in shape.
    pub fn register_alternate(root: &Arc<Self>, chain: &GoProxyChain) {
        let Some((first_hop, rest_hops)) = chain.hops.split_first() else {
            // Defensive: `GoEnvConfig::resolved_chains` never produces an empty-hop chain.
            return;
        };

        register_capped(
            &root.alternates,
            chain.key.clone(),
            EcosystemId::Go,
            KeyShape::Opaque,
            || {
                // `chain.separators[i]` is the separator between `hops[i]` and `hops[i + 1]`
                // (spec 034 S2); `rest_hops[i]` is `hops[i + 1]`, so both are indexed by `i`
                // here. A shorter/empty `separators` (every hand-built test chain, and the
                // single-hop `GOPRIVATE` chain) defaults every transition to `NotFoundOnly`.
                let fallback_chain: Vec<(ChainSeparator, Arc<Self>)> = rest_hops
                    .iter()
                    .enumerate()
                    .map(|(i, hop)| {
                        let sep = chain
                            .separators
                            .get(i)
                            .copied()
                            .unwrap_or(ChainSeparator::NotFoundOnly);
                        (sep, Self::hop_client(&root.cache, hop))
                    })
                    .collect();

                let head = match first_hop {
                    GoProxyHop::Url(url) => {
                        Self::with_base(Arc::clone(&root.cache), url, fallback_chain)
                    }
                    GoProxyHop::PrivateBypass => Self::terminal(
                        Arc::clone(&root.cache),
                        fallback_chain,
                        ProxyBypass::Private,
                    ),
                    GoProxyHop::Direct => {
                        Self::terminal(Arc::clone(&root.cache), fallback_chain, ProxyBypass::Direct)
                    }
                    GoProxyHop::Off => {
                        Self::terminal(Arc::clone(&root.cache), fallback_chain, ProxyBypass::Off)
                    }
                };
                Arc::new(head)
            },
        );
    }

    /// The registered client for `index` (a [`GoProxyChain::key`] or
    /// [`crate::config::GOPRIVATE_CHAIN_KEY`]), if any — read-only, performs no registration,
    /// no validation.
    ///
    /// Only ever meaningful on the **root**: a chain-hop leaf's own `alternates` map is
    /// always empty by construction (`Self::with_base`/`Self::terminal` never populate
    /// it).
    #[must_use]
    pub fn alternate_client(&self, index: &str) -> Option<Arc<Self>> {
        self.alternates.get(index).map(|entry| Arc::clone(&entry))
    }

    fn route(&self, source: &DependencySource) -> GoRoute {
        match source {
            DependencySource::AlternateRegistry { index, .. } => self
                .alternate_client(index)
                .map_or(GoRoute::Unregistered, GoRoute::Chain),
            // Private, or a `GOPROXY` that was rejected: the public proxy must not see the name.
            DependencySource::CustomRegistry { .. } => GoRoute::Unregistered,
            _ => GoRoute::Public,
        }
    }

    /// The network path of a lookup through this client: the proxy base of each hop that makes
    /// a request, in walk order. A `Terminal` hop makes none, so a chain of only `Terminal`
    /// hops has no endpoint.
    fn endpoint(&self) -> RegistryEndpoint {
        self.endpoint.get_or_compute(|| {
            RegistryEndpoint::chain_from_strs(
                std::iter::once(self)
                    .chain(self.fallback_chain.iter().map(|(_, hop)| hop.as_ref()))
                    .filter_map(|hop| Some((hop.proxy_base.as_str(), hop.tier.egress()?))),
            )
        })
    }

    /// Fetches the hop's `/@v/list` like the go command and the public path do, so exact pins,
    /// outdated and unsatisfiable checks see every published version. Only when the list is
    /// absent (`404`/`410`) or empty — an untagged/pseudo-version-only module (#364), or a proxy
    /// that does not serve `/@v/list` — does it fall back to `/@latest`, yielding a one-entry
    /// list; `GoFormatter` treats such a list as too incomplete to call a pin unsatisfiable.
    /// When `/@latest` fails too, the list's own outcome is returned, so the chain's
    /// fall-through semantics are those of the list request alone. Any other list error
    /// (transport failure, policy block) is returned as is.
    async fn get_versions_with_latest_fallback(&self, module_path: &str) -> Result<Vec<GoVersion>> {
        let list = self.get_versions(module_path).await;
        match &list {
            Ok(versions) if !versions.is_empty() => return list,
            Ok(_) | Err(DepsError::PackageNotFound { .. }) => {}
            Err(_) => return list,
        }
        match self.get_latest_stable(module_path).await {
            Ok(latest) => Ok(vec![latest]),
            Err(_) => list,
        }
    }

    /// Fetches `url` through the transport this client's tier selects.
    async fn fetch_bytes(&self, url: &str) -> Result<bytes::Bytes> {
        match self.tier {
            GoRegistryTier::Public | GoRegistryTier::Declared(RegistryTrust::Trusted) => {
                // Anonymous fetches may leave the origin (operator proxies redirect on purpose); see `trusted_origin_redirect_policy`
                self.cache.get_cached(url).await
            }
            GoRegistryTier::Declared(RegistryTrust::WorkspaceDeclared) => {
                self.cache.get_cached_workspace(url).await
            }
            GoRegistryTier::Terminal(bypass) => Err(bypass.not_found("direct/off hop")),
        }
    }

    /// FR-005/NFR-006: tries `self` (hop 0) first, then each already-resolved
    /// `Self::fallback_chain` entry in order (each via
    /// [`Self::get_versions_with_latest_fallback`], S3). A [`GoProxyHop::Direct`]/
    /// [`GoProxyHop::Off`] hop's `Terminal`-tier fetch always returns `PackageNotFound` with
    /// no network request, which this loop treats the same as an ordinary not-found response
    /// and falls through past — implementing FR-005's "explicit not-found continues to the
    /// next hop" rule uniformly for a proxy 404/410 and for reaching a terminal sentinel
    /// (US-003).
    ///
    /// A transport failure (connection error, timeout, 5xx) on a hop is terminal for the
    /// whole chain **unless** the [`ChainSeparator`] governing the transition to the next hop
    /// is [`ChainSeparator::AnyError`] (spec 034 S2, the `|`-separator case) — mirrors
    /// `deps-pypi`'s identical FR-005(c) trade-off for the default `,`-separated case:
    /// silently falling through on transport failure risks resolving a module through a
    /// fallback the user did not intend for the reachability state they are actually in.
    #[tracing::instrument(skip_all, fields(package = %deps_core::net_policy::redact_declaration_key(module_path)), level = "debug")]
    async fn get_versions_chained(
        &self,
        module_path: &str,
        freshness: FreshnessSettings,
        cutoff: Instant,
    ) -> Result<Vec<GoVersion>> {
        // Hoisted once (code-review S4): the chain-fallback loop below can otherwise redact
        // `module_path` once per hop plus once more per `PackageNotFound` — idempotent
        // (`redact_declaration_key`'s own contract), so reusing the same redacted string is
        // both cheaper and immune to a future fallback-chain-length bump multiplying the cost.
        let redacted_module_path = deps_core::net_policy::redact_declaration_key(module_path);
        let mut not_found = ChainNotFound::new();
        let mut last_miss: Result<Vec<GoVersion>> =
            Err(not_found.error(&redacted_module_path, REGISTRY));

        // `next_seps[k]` is the separator governing hop `k`'s fallback to hop `k + 1` — `None`
        // past the last hop (nothing to fall through to, so any error there is unconditionally
        // terminal regardless of separator).
        let hops: Vec<&Self> = std::iter::once(self)
            .chain(self.fallback_chain.iter().map(|(_, hop)| hop.as_ref()))
            .collect();
        let next_seps: Vec<Option<ChainSeparator>> = self
            .fallback_chain
            .iter()
            .map(|(sep, _)| Some(*sep))
            .chain(std::iter::once(None))
            .collect();

        for (hop, next_sep) in hops.iter().zip(next_seps.iter()) {
            match hop.get_versions_with_latest_fallback(module_path).await {
                Ok(mut versions) if !versions.is_empty() => {
                    hop.date_versions(module_path, &mut versions, freshness, cutoff)
                        .await;
                    return Ok(versions);
                }
                Ok(empty) => {
                    not_found.record_answered_empty();
                    record_miss(&mut last_miss, Ok(empty));
                }
                Err(miss @ DepsError::PackageNotFound { .. }) => {
                    not_found.record(&miss);
                    record_miss(
                        &mut last_miss,
                        Err(chain_not_found(not_found, &redacted_module_path, hop.tier)),
                    );
                }
                Err(other) => match next_sep {
                    Some(ChainSeparator::AnyError) => {
                        tracing::warn!(
                            module = %redacted_module_path,
                            error = %other,
                            "Go alternate-proxy chain hop failed, but the `|` separator \
                             tolerates any error; falling through to the next hop"
                        );
                        record_miss(&mut last_miss, Err(other));
                    }
                    _ => {
                        tracing::warn!(
                            module = %redacted_module_path,
                            error = %other,
                            "Go alternate-proxy chain resolution halted on a transport error — \
                             not falling back to proxy.golang.org or the next configured hop"
                        );
                        return Err(match last_miss {
                            Err(blocked @ DepsError::HostBlockedByPolicy { .. }) => blocked,
                            _ => other.into_chain_halt(),
                        });
                    }
                },
            }
        }

        last_miss
    }

    /// Fetches all versions for a module from the `/@v/list` endpoint.
    ///
    /// Returns versions in registry order (not sorted). Includes pseudo-versions.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - HTTP request fails
    /// - Response body is invalid UTF-8
    /// - Module does not exist (404)
    /// - Module path is invalid or too long
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use deps_go::GoRegistry;
    /// # use deps_core::HttpCache;
    /// # use std::sync::Arc;
    /// # #[tokio::main(flavor = "current_thread")]
    /// # async fn main() {
    /// let cache = Arc::new(HttpCache::new());
    /// let registry = GoRegistry::new(cache);
    ///
    /// let versions = registry.get_versions("github.com/gin-gonic/gin").await.unwrap();
    /// assert!(!versions.is_empty());
    /// # }
    /// ```
    #[tracing::instrument(skip_all, fields(package = %deps_core::net_policy::redact_declaration_key(module_path)), level = "debug")]
    pub async fn get_versions(&self, module_path: &str) -> Result<Vec<GoVersion>> {
        if let GoRegistryTier::Terminal(bypass) = self.tier {
            return Err(bypass.not_found(module_path));
        }
        validate_module_path(module_path)?;

        let url = versions_list_url_at(&self.proxy_base, module_path);

        let data = self
            .fetch_bytes(&url)
            .await
            .map_err(|e| not_found_or(e, module_path))?;

        parse_version_list(&data)
    }

    /// Like [`Self::get_versions`], but also dates the newest stable versions so the release
    /// cooldown can hold them: `/@v/list` carries no publish dates (#2203).
    ///
    /// Only the canonical public proxy is asked, and only while `freshness` is enabled. Walking newest
    /// first, it reads each `/@v/{version}.info` (cached responses first) until the first
    /// version older than the cooldown window, a failed lookup, 16 requests, or 800 ms from the
    /// start of the call (`Registry::fetch_versions` stops at the caller's
    /// [`FetchDeadline::lookup_cutoff`] instead). Stable versions a failure or limit left undated report
    /// [`MissingPublishTime::LookupCut`]; `.info` never changes, so later calls get further
    /// through the cache.
    ///
    /// # Errors
    ///
    /// Same as [`Self::get_versions`]; a failed `.info` lookup is not an error.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use deps_go::GoRegistry;
    /// # use deps_core::{FreshnessSettings, HttpCache};
    /// # use std::sync::Arc;
    /// # #[tokio::main(flavor = "current_thread")]
    /// # async fn main() {
    /// let registry = GoRegistry::new(Arc::new(HttpCache::new()));
    ///
    /// let versions = registry
    ///     .get_versions_with("github.com/gin-gonic/gin", FreshnessSettings::default())
    ///     .await
    ///     .unwrap();
    /// assert!(!versions.is_empty());
    /// # }
    /// ```
    pub async fn get_versions_with(
        &self,
        module_path: &str,
        freshness: FreshnessSettings,
    ) -> Result<Vec<GoVersion>> {
        let cutoff = Instant::now() + UNDEADLINED_LOOKUP_BUDGET;
        self.get_versions_dated(module_path, freshness, cutoff)
            .await
    }

    /// [`Self::get_versions_with`] with publish-date requests stopping at `cutoff`.
    async fn get_versions_dated(
        &self,
        module_path: &str,
        freshness: FreshnessSettings,
        cutoff: Instant,
    ) -> Result<Vec<GoVersion>> {
        let mut versions = self.get_versions(module_path).await?;
        self.date_versions(module_path, &mut versions, freshness, cutoff)
            .await;
        Ok(versions)
    }

    /// The versions of `name` from wherever `source` routes, dated until `cutoff`.
    async fn get_versions_routed(
        &self,
        name: &deps_core::PackageName,
        source: &DependencySource,
        freshness: FreshnessSettings,
        cutoff: Instant,
    ) -> Result<Vec<Box<dyn deps_core::Version>>> {
        let versions = match self.route(source) {
            GoRoute::Chain(client) => {
                client
                    .get_versions_chained(name.as_str(), freshness, cutoff)
                    .await?
            }
            GoRoute::Public => {
                self.get_versions_dated(name.as_str(), freshness, cutoff)
                    .await?
            }
            GoRoute::Unregistered => {
                return Err(deps_core::registry::alternate_not_registered(name));
            }
        };
        Ok(boxed(versions))
    }

    /// Whether this client's hop is the canonical public proxy, the only one asked for publish
    /// dates: the built-in root, or an operator's own `GOPROXY` entry naming it.
    fn dates_versions(&self) -> bool {
        match self.tier {
            GoRegistryTier::Public => true,
            GoRegistryTier::Declared(RegistryTrust::Trusted) => self.proxy_base == PROXY_BASE,
            GoRegistryTier::Declared(RegistryTrust::WorkspaceDeclared)
            | GoRegistryTier::Terminal(_) => false,
        }
    }

    /// Dates `versions` through this hop when it [`Self::dates_versions`] and `freshness` is
    /// enabled.
    #[tracing::instrument(skip_all, fields(package = %deps_core::net_policy::redact_declaration_key(module_path)), level = "debug")]
    async fn date_versions(
        &self,
        module_path: &str,
        versions: &mut [GoVersion],
        freshness: FreshnessSettings,
        cutoff: Instant,
    ) {
        // A zero window (`--cooldown 0`) holds nothing, so no date is worth a request.
        if let Some(cooldown) = freshness.cooldown().filter(|window| window.contains(0))
            && self.dates_versions()
        {
            let source = ProxyInfo {
                registry: self,
                module_path,
            };
            date_newest(&source, versions, cooldown, cutoff).await;
        }
    }

    /// Fetches version metadata from the `/@v/{version}.info` endpoint.
    ///
    /// Returns version with timestamp information.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - HTTP request fails
    /// - JSON parsing fails
    /// - Module path or version string is invalid
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use deps_go::GoRegistry;
    /// # use deps_core::HttpCache;
    /// # use std::sync::Arc;
    /// # #[tokio::main(flavor = "current_thread")]
    /// # async fn main() {
    /// let cache = Arc::new(HttpCache::new());
    /// let registry = GoRegistry::new(cache);
    ///
    /// let info = registry.get_version_info("github.com/gin-gonic/gin", "v1.9.1").await.unwrap();
    /// assert_eq!(info.version, "v1.9.1");
    /// # }
    /// ```
    #[tracing::instrument(skip_all, fields(package = %deps_core::net_policy::redact_declaration_key(module_path), version = ?version), level = "debug")]
    pub async fn get_version_info(&self, module_path: &str, version: &str) -> Result<GoVersion> {
        if let GoRegistryTier::Terminal(bypass) = self.tier {
            return Err(bypass.not_found(module_path));
        }
        validate_module_path(module_path)?;
        validate_version_string(version)?;

        let url = version_url_at(&self.proxy_base, module_path, version, "info");

        let data = self
            .fetch_bytes(&url)
            .await
            .map_err(|e| not_found_or(e, module_path))?;

        parse_version_info(module_path, &data)
    }

    /// Fetches latest version using the Go proxy's `/@latest` endpoint.
    ///
    /// The Go proxy protocol defines `/@latest` as "the latest known version" — in the
    /// common case a stable tag, but it can resolve to a prerelease or pseudo-version when
    /// the module has no stable tag at all (#834 critic M4: named `_stable` because that is
    /// the overwhelmingly common case this method exists to serve, not because the proxy
    /// contractually guarantees it). [`GoVersion::is_pseudo`] on the returned value reflects
    /// the actual result either way — the `Registry::get_latest_matching` trait impl's own
    /// `/@v/list` fallback (used only when this call errors, e.g. a 404) does filter
    /// explicitly on `!is_pseudo`, but this method's own successful result is returned
    /// as-is, unfiltered.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - HTTP request fails
    /// - JSON parsing fails
    /// - Module path is invalid
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use deps_go::GoRegistry;
    /// # use deps_core::HttpCache;
    /// # use std::sync::Arc;
    /// # #[tokio::main(flavor = "current_thread")]
    /// # async fn main() {
    /// let cache = Arc::new(HttpCache::new());
    /// let registry = GoRegistry::new(cache);
    ///
    /// let latest = registry.get_latest_stable("github.com/gin-gonic/gin").await.unwrap();
    /// assert!(!latest.is_pseudo);
    /// # }
    /// ```
    #[tracing::instrument(skip_all, fields(package = %deps_core::net_policy::redact_declaration_key(module_path)), level = "debug")]
    pub async fn get_latest_stable(&self, module_path: &str) -> Result<GoVersion> {
        if let GoRegistryTier::Terminal(bypass) = self.tier {
            return Err(bypass.not_found(module_path));
        }
        validate_module_path(module_path)?;

        let escaped = escape_module_path(module_path);
        let url = format!("{}/{escaped}/@latest", self.proxy_base);

        let data = self
            .fetch_bytes(&url)
            .await
            .map_err(|e| not_found_or(e, module_path))?;

        parse_version_info(module_path, &data)
    }

    /// Finds "the latest version" for `module_path`.
    ///
    /// `req` is currently unused — this extracts the `Registry` trait impl's pre-existing
    /// behavior unchanged (#834 is a naming-only refactor; not a behavior change) into a
    /// true inherent method, matching every other ecosystem's `get_latest_matching`
    /// signature (critic S2). Tries [`Self::get_latest_stable`] (the proxy's `/@latest`
    /// endpoint) first, falling back to the first non-pseudo, non-retracted entry in
    /// [`Self::get_versions`]'s `/@v/list` result when `/@latest` errors (it is optional
    /// per the Go proxy spec).
    ///
    /// # Errors
    ///
    /// Returns an error only if both the `/@latest` fast path and the `/@v/list` fallback
    /// fail.
    pub async fn get_latest_matching(
        &self,
        module_path: &str,
        _req: &str,
    ) -> Result<Option<GoVersion>> {
        if let Ok(version) = self.get_latest_stable(module_path).await {
            return Ok(Some(version));
        }
        let versions = self.get_versions(module_path).await?;
        Ok(versions.into_iter().find(|v| !v.is_pseudo && !v.retracted))
    }

    /// Fetches the go.mod file for a specific version.
    ///
    /// Returns the raw content of the go.mod file.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - HTTP request fails
    /// - Response body is invalid UTF-8
    /// - Module path or version string is invalid
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use deps_go::GoRegistry;
    /// # use deps_core::HttpCache;
    /// # use std::sync::Arc;
    /// # #[tokio::main(flavor = "current_thread")]
    /// # async fn main() {
    /// let cache = Arc::new(HttpCache::new());
    /// let registry = GoRegistry::new(cache);
    ///
    /// let go_mod = registry.get_go_mod("github.com/gin-gonic/gin", "v1.9.1").await.unwrap();
    /// assert!(go_mod.contains("module github.com/gin-gonic/gin"));
    /// # }
    /// ```
    #[tracing::instrument(skip_all, fields(package = %deps_core::net_policy::redact_declaration_key(module_path), version = ?version), level = "debug")]
    pub async fn get_go_mod(&self, module_path: &str, version: &str) -> Result<String> {
        if let GoRegistryTier::Terminal(bypass) = self.tier {
            return Err(bypass.not_found(module_path));
        }
        validate_module_path(module_path)?;
        validate_version_string(version)?;

        let url = version_url_at(&self.proxy_base, module_path, version, "mod");

        let data = self
            .fetch_bytes(&url)
            .await
            .map_err(|e| not_found_or(e, module_path))?;

        std::str::from_utf8(&data)
            .map(std::string::ToString::to_string)
            .map_err(|e| DepsError::parse_error("go.mod", &e))
    }
}

impl GoRegistry {
    /// The module path the `go.mod` of `version` declares, asked through the route `source`
    /// resolves to; `None` when no proxy may see the module or the file has no `module` line.
    pub(crate) async fn declared_module_path(
        &self,
        module_path: &str,
        source: &DependencySource,
        version: &str,
    ) -> Result<Option<PackageName>> {
        let go_mod = match self.route(source) {
            GoRoute::Public => self.get_go_mod(module_path, version).await?,
            GoRoute::Chain(client) => client.get_go_mod_chained(module_path, version).await?,
            GoRoute::Unregistered => return Ok(None),
        };
        Ok(crate::parser::declared_module_path(&go_mod)
            .filter(|declared| validate_module_path(declared.as_str()).is_ok()))
    }

    /// [`Self::get_go_mod`] over the hop chain, falling through as
    /// [`Self::get_versions_chained`] does.
    async fn get_go_mod_chained(&self, module_path: &str, version: &str) -> Result<String> {
        let mut hop = self;
        let mut rest = self.fallback_chain.iter();
        loop {
            let error = match hop.get_go_mod(module_path, version).await {
                Ok(go_mod) => return Ok(go_mod),
                Err(error) => error,
            };
            let Some((separator, next)) = rest.next() else {
                return Err(error);
            };
            if !matches!(error, DepsError::PackageNotFound { .. })
                && *separator != ChainSeparator::AnyError
            {
                return Err(error);
            }
            hop = next;
        }
    }
}

/// Version info response from proxy.golang.org.
#[derive(Deserialize)]
struct VersionInfo {
    #[serde(rename = "Version")]
    version: String,
    #[serde(rename = "Time")]
    time: String,
}

/// Parses newline-separated version list from `/@v/list` endpoint.
///
/// Versions are sorted in descending order (newest first) to ensure
/// `find_latest_stable` returns the correct latest version.
fn parse_version_list(data: &[u8]) -> Result<Vec<GoVersion>> {
    let content = std::str::from_utf8(data)
        .map_err(|e| DepsError::parse_error("Go module proxy version list", &e))?;

    // Schwartzian transform: precomputes sort keys to avoid re-parsing on every comparison.
    let mut versions_with_keys: Vec<(GoVersion, Option<semver::Version>)> = content
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            let is_pseudo = is_pseudo_version(line);
            let sort_key = parse_sort_key(line, is_pseudo);
            let version = GoVersion {
                version: line.into(),
                // `/@v/list` carries no dates — a documented Go-specific
                // limitation of this Ch2 path, not a parse failure.
                published_at: None,
                is_pseudo,
                retracted: false,
                missing_publish_time: None,
            };
            (version, sort_key)
        })
        .collect();

    versions_with_keys.sort_by(|a, b| match (&b.1, &a.1) {
        (Some(v1), Some(v2)) => v1.cmp(v2),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => b.0.version.as_str().cmp(a.0.version.as_str()),
    });

    Ok(versions_with_keys.into_iter().map(|(v, _)| v).collect())
}

/// Parses a version string into a semver::Version for sorting.
/// Uses precomputed is_pseudo flag to avoid regex during sort.
fn parse_sort_key(version: &str, is_pseudo: bool) -> Option<semver::Version> {
    use crate::version::{base_version_from_pseudo, strict_semver};

    if !is_pseudo && let Some(canonical) = strict_semver(version) {
        return Some(canonical);
    }

    let clean = version.trim_start_matches('v').replace("+incompatible", "");
    let cmp_str = if is_pseudo {
        base_version_from_pseudo(version).unwrap_or(clean)
    } else {
        clean
    };

    // Parse only the X.Y.Z part, ignoring prerelease suffix
    let base = cmp_str.split('-').next().unwrap_or(&cmp_str);
    semver::Version::parse(base.trim_start_matches('v')).ok()
}

/// Parses JSON version info from `/@v/{version}.info` or `/@latest` endpoint.
fn parse_version_info(module_path: &str, data: &[u8]) -> Result<GoVersion> {
    let info: VersionInfo =
        deps_core::parse_json_checked(data).map_err(|e| DepsError::ApiResponse {
            package: module_path.to_string().into(),
            registry: REGISTRY,
            source: e.into_serde_json(),
        })?;

    let is_pseudo = is_pseudo_version(&info.version);
    Ok(GoVersion {
        version: info.version.into(),
        published_at: deps_core::PublishTime::parse_rfc3339(&info.time),
        is_pseudo,
        retracted: false,
        missing_publish_time: None,
    })
}

impl deps_core::Registry for GoRegistry {
    deps_core::impl_registry_versions_method!(get_versions);

    /// Both the public and the chain path ignore the requirement in
    /// [`get_latest_matching`](deps_core::Registry::get_latest_matching).
    fn selects_by_requirement(&self) -> bool {
        false
    }

    fn get_latest_matching<'a>(
        &'a self,
        name: &'a deps_core::PackageName,
        req: &'a deps_core::VersionReq,
        selection_context: &'a deps_core::SelectionContext,
    ) -> deps_core::ecosystem::BoxFuture<'a, deps_core::Result<Option<Box<dyn deps_core::Version>>>>
    {
        #[cfg(test)]
        deps_core::test_util::SelectionContextCapture::record(selection_context);
        #[cfg(not(test))]
        let _ = selection_context;
        Box::pin(async move {
            let version = self
                .get_latest_matching(name.as_str(), req.as_str())
                .await?;
            Ok(version.map(|v| Box::new(v) as Box<dyn deps_core::Version>))
        })
    }

    /// Dispatches by `source` (spec 034 FR-013): an `AlternateRegistry` whose index has a
    /// registered client routes through `GoRegistry::get_versions_chained` (FR-005's chain
    /// walk); one with **no** registered client is `PackageNotFound`, never a fall back to
    /// `proxy.golang.org` (`mirrors_public_registry` never affects routing here: there is no
    /// mirror-degradation arm, and it must not be written — falling back would send a private
    /// module path to the public proxy, the exact class of leak FR-008/FR-009 close). Every other source keeps today's
    /// public-registry path unchanged.
    fn fetch_versions<'a>(
        &'a self,
        query: deps_core::VersionQuery<'a>,
    ) -> deps_core::ecosystem::BoxFuture<'a, deps_core::Result<Vec<Box<dyn deps_core::Version>>>>
    {
        let cutoff = query.deadline.map_or_else(
            || Instant::now() + UNDEADLINED_LOOKUP_BUDGET,
            FetchDeadline::lookup_cutoff,
        );
        Box::pin(self.get_versions_routed(query.name, query.source, query.freshness, cutoff))
    }

    fn endpoint_for(
        &self,
        _name: &deps_core::PackageName,
        source: &DependencySource,
    ) -> RegistryEndpoint {
        match self.route(source) {
            GoRoute::Public => self.endpoint(),
            GoRoute::Chain(client) => client.endpoint(),
            GoRoute::Unregistered => RegistryEndpoint::Unresolved,
        }
    }

    /// `fetch_versions`'s `get_latest_matching`-shaped counterpart — same dispatch, same
    /// "never fall back to `proxy.golang.org` for an unregistered `AlternateRegistry`"
    /// invariant. Derived from `GoRegistry::get_versions_chained` +
    /// [`deps_core::Registry::select_latest_matching`] (mirrors `deps-pypi`'s identical
    /// derivation) rather than an independent per-hop matching walk — the winning hop (first
    /// hop with a non-empty version list) is selected once, and matching happens only within
    /// that single hop's list. No `/@latest` fast path for a chain hop (unlike the plain
    /// public-registry path below): phase 1 keeps this simple and correct rather than
    /// optimizing an extra request off the private-proxy path.
    fn get_latest_matching_from<'a>(
        &'a self,
        name: &'a deps_core::PackageName,
        source: &'a DependencySource,
        req: &'a deps_core::VersionReq,
        selection_context: &'a deps_core::SelectionContext,
    ) -> deps_core::ecosystem::BoxFuture<'a, deps_core::Result<Option<Box<dyn deps_core::Version>>>>
    {
        Box::pin(async move {
            match self.route(source) {
                GoRoute::Chain(client) => {
                    // Undated: selection never reads publish dates.
                    let versions = boxed(
                        client
                            .get_versions_chained(
                                name.as_str(),
                                FreshnessSettings::Disabled,
                                Instant::now(),
                            )
                            .await?,
                    );
                    let idx = deps_core::Registry::select_latest_matching(
                        client.as_ref(),
                        &versions,
                        req,
                        selection_context,
                    );
                    Ok(idx.and_then(|i| versions.into_iter().nth(i)))
                }
                // Preserves the plain public-registry path's existing `/@latest`
                // fast-path/`/@v/list`-fallback behavior unchanged (NFR-005).
                GoRoute::Public => {
                    deps_core::Registry::get_latest_matching(self, name, req, selection_context)
                        .await
                }
                GoRoute::Unregistered => Err(deps_core::registry::alternate_not_registered(name)),
            }
        })
    }

    fn search_raw<'a>(
        &'a self,
        _query: &'a str,
        _limit: usize,
    ) -> deps_core::ecosystem::BoxFuture<'a, deps_core::Result<Vec<Box<dyn deps_core::Metadata>>>>
    {
        // proxy.golang.org doesn't support search
        Box::pin(async move { Ok(vec![]) })
    }

    fn select_latest_matching(
        &self,
        versions: &[Box<dyn deps_core::Version>],
        _req: &deps_core::VersionReq,
        selection_context: &deps_core::SelectionContext,
    ) -> Option<usize> {
        #[cfg(test)]
        deps_core::test_util::SelectionContextCapture::record(selection_context);
        #[cfg(not(test))]
        let _ = selection_context;
        // Mirrors the `/@v/list` fallback branch of the inherent `get_latest_matching`
        // above (the `/@latest` fast path isn't reachable here: this method is a pure,
        // no-I/O pick over an already-fetched list). `req` is ignored, matching that
        // fallback — Go module requirements are exact pins/MVS, not ranges.
        //
        // Go deliberately opts out of the shared existence-check ladder
        // (`deps_core::select_latest_for_existence`, see #364): Go has no real per-version
        // retraction (`retracted` is hardcoded `false`, see `reports_yanked` below), so the
        // ladder's rung 3 would return `Some(0)` unconditionally on an all-prerelease `/@v/
        // list` and short-circuit the `/@latest` fallback in `lifecycle.rs`, which resolves
        // pseudo-versions `/@v/list` never enumerates.
        versions
            .iter()
            .position(|v| !v.is_prerelease() && !v.removal_status().blocks_resolution())
    }

    // `Version::removal_status` is hardcoded to `Available` (`registry.rs:354`, `:401`) —
    // the proxy's `/@v/list` fast path never surfaces `retract` data, so a
    // yanked-check probe here would always come back empty (#233).
    fn reports_yanked(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::assert_matches;

    #[test]
    fn test_parse_version_list() {
        let data = b"v1.0.0\nv1.0.1\nv1.1.0\nv2.0.0\n";

        let versions = parse_version_list(data).unwrap();
        assert_eq!(versions.len(), 4);
        assert_eq!(versions[0].version, "v2.0.0");
        assert_eq!(versions[1].version, "v1.1.0");
        assert_eq!(versions[2].version, "v1.0.1");
        assert_eq!(versions[3].version, "v1.0.0");
        assert!(!versions[0].is_pseudo);
    }

    #[test]
    fn test_parse_version_list_with_pseudo() {
        let data = b"v1.0.0\nv0.0.0-20191109021931-daa7c04131f5\nv1.1.0\n";

        let versions = parse_version_list(data).unwrap();
        assert_eq!(versions.len(), 3);
        // Pseudo-version sorts by its base version (v0.0.0), last here.
        assert_eq!(versions[0].version, "v1.1.0");
        assert!(!versions[0].is_pseudo);
        assert_eq!(versions[1].version, "v1.0.0");
        assert!(!versions[1].is_pseudo);
        assert!(versions[2].is_pseudo);
    }

    #[test]
    fn test_parse_version_list_orders_prereleases_below_their_release() {
        for suffix in ["", "+incompatible"] {
            let data = format!(
                "v2.5.0-rc.0{suffix}\nv2.5.0-rc.2{suffix}\nv2.5.0{suffix}\nv2.5.0-rc.1{suffix}\n"
            );

            let order: Vec<_> = parse_version_list(data.as_bytes())
                .unwrap()
                .into_iter()
                .map(|v| v.version.to_string())
                .collect();

            assert_eq!(
                order,
                [
                    format!("v2.5.0{suffix}"),
                    format!("v2.5.0-rc.2{suffix}"),
                    format!("v2.5.0-rc.1{suffix}"),
                    format!("v2.5.0-rc.0{suffix}"),
                ]
            );
        }
    }

    #[test]
    fn test_parse_version_list_empty() {
        let data = b"";
        let versions = parse_version_list(data).unwrap();
        assert_eq!(versions.len(), 0);
    }

    #[test]
    fn test_parse_version_list_blank_lines() {
        let data = b"\n\n\n";
        let versions = parse_version_list(data).unwrap();
        assert_eq!(versions.len(), 0);
    }

    #[test]
    fn test_parse_version_info() {
        let json = r#"{"Version":"v1.9.1","Time":"2023-07-18T14:30:00Z"}"#;
        let version = parse_version_info("github.com/gin-gonic/gin", json.as_bytes()).unwrap();
        assert_eq!(version.version, "v1.9.1");
        assert_eq!(
            version.published_at,
            deps_core::PublishTime::parse_rfc3339("2023-07-18T14:30:00Z")
        );
        assert!(!version.is_pseudo);
    }

    #[test]
    fn test_parse_version_info_with_malformed_time() {
        let json = r#"{"Version":"v1.9.1","Time":"not-a-timestamp"}"#;
        let version = parse_version_info("github.com/gin-gonic/gin", json.as_bytes()).unwrap();
        assert!(
            version.published_at.is_none(),
            "malformed Time degrades to None, not an error"
        );
    }

    #[test]
    fn test_parse_version_info_pseudo() {
        let json =
            r#"{"Version":"v0.0.0-20191109021931-daa7c04131f5","Time":"2019-11-09T02:19:31Z"}"#;
        let version = parse_version_info("github.com/gin-gonic/gin", json.as_bytes()).unwrap();
        assert_eq!(version.version, "v0.0.0-20191109021931-daa7c04131f5");
        assert!(version.is_pseudo);
    }

    #[test]
    fn test_parse_version_info_invalid_json() {
        let json = b"not json";
        let result = parse_version_info("github.com/gin-gonic/gin", json);
        assert!(result.is_err());
    }

    // #758: the shared JSON-nesting-depth cap, replacing
    // test_parse_version_info_nesting_at_max_depth_accepted/_over_max_depth_rejected.
    deps_core::json_depth_conformance! {
        mod go_json_depth_conformance;
        parse: |bytes: &[u8]| parse_version_info("github.com/gin-gonic/gin", bytes);
        wrap: |nested: &str| format!(r#"{{"Version": "v1.0.0", "Time": "2024-01-01T00:00:00Z", "extra": {nested}}}"#);
    }

    #[test]
    fn test_not_found_or_maps_404_to_package_not_found() {
        let err = DepsError::HttpStatus {
            url: "https://proxy.golang.org/github.com/x/y/@v/list".into(),
            status: 404,
        };
        let result = not_found_or(err, "github.com/x/y");
        assert_matches!(
            result,
            DepsError::PackageNotFound { package, registry, .. }
                if package == "github.com/x/y" && registry == REGISTRY
        );
    }

    #[test]
    fn test_not_found_or_passes_through_non_404() {
        let err = DepsError::HttpStatus {
            url: "https://proxy.golang.org/github.com/x/y/@v/list".into(),
            status: 500,
        };
        let result = not_found_or(err, "github.com/x/y");
        assert_matches!(result, DepsError::HttpStatus { status: 500, .. });
    }

    /// C1: a `410 Gone` response (Athens/Artifactory/Nexus/GitLab's not-found status) maps to
    /// `PackageNotFound` exactly like `404`, so FR-005's chain fallback fires for it too.
    #[test]
    fn test_not_found_or_maps_410_to_package_not_found() {
        let err = DepsError::HttpStatus {
            url: "https://goproxy.mycorp.example/github.com/x/y/@v/list".into(),
            status: 410,
        };
        let result = not_found_or(err, "github.com/x/y");
        assert_matches!(
            result,
            DepsError::PackageNotFound { package, registry, .. }
                if package == "github.com/x/y" && registry == REGISTRY
        );
    }

    #[test]
    fn test_package_url() {
        assert_eq!(
            package_url("github.com/gin-gonic/gin"),
            "https://pkg.go.dev/github.com/gin-gonic/gin"
        );
        assert_eq!(
            package_url("golang.org/x/crypto"),
            "https://pkg.go.dev/golang.org/x/crypto"
        );
    }

    #[test]
    fn test_package_url_encodes_malicious_chars() {
        let url = package_url("github.com/evil](https://evil.example)[pkg");
        assert!(!url.contains('('));
        assert!(!url.contains(')'));
        assert!(!url.contains('['));
        assert!(!url.contains(']'));
        assert!(
            url.contains("github.com/evil"),
            "legitimate path preserved: {url}"
        );
    }

    // #758: this hostile newline/autolink/percent payload case is now covered universally by
    // deps-lsp's `test_registered_ecosystems_universal_invariants` (Layer 1), via
    // `deps_core::conformance::HOSTILE_DISPLAY_LINK_PAYLOAD` — this crate's own copy is
    // redundant and has been removed.

    #[test]
    fn test_package_url_empty_module_path() {
        assert_eq!(package_url(""), "https://pkg.go.dev/");
    }

    /// Exercises `version_url` — the exact helper `get_version_info`/`get_go_mod` call —
    /// with a legitimate version, proving no regression: the URL is the expected literal
    /// string, not just "doesn't panic". Binds the guard to the production sink: deleting
    /// escaping from `version_url` would fail this test.
    #[test]
    fn test_info_url_construction_legitimate_version() {
        let url = version_url_at(PROXY_BASE, "github.com/gin-gonic/gin", "v1.9.1", "info");
        assert_eq!(
            url,
            "https://proxy.golang.org/github.com/gin-gonic/gin/@v/v1.9.1.info"
        );
    }

    /// Same as above for a pseudo-version, which carries a `-` and digits only — must
    /// also pass through unescaped.
    #[test]
    fn test_info_url_construction_pseudo_version() {
        let url = version_url_at(
            PROXY_BASE,
            "github.com/user/repo",
            "v0.0.0-20210101000000-abcdef123456",
            "info",
        );
        assert_eq!(
            url,
            "https://proxy.golang.org/github.com/user/repo/@v/v0.0.0-20210101000000-abcdef123456.info"
        );
    }

    /// #377 regression guard: a version string carrying `?`/`#`/space (which
    /// `validate_version_string` does NOT reject — only `..`, `/`, `\` are rejected) must
    /// not be able to inject a query string or fragment into the `.info` URL. Calls
    /// `version_url` directly (the same helper `get_version_info` calls) rather than
    /// duplicating its `format!` logic, so removing the escaping from the production sink
    /// fails this test.
    #[test]
    fn test_info_url_construction_rejects_query_and_fragment_injection() {
        let cases = [
            ("v1?a=b", "v1%3Fa%3Db"),
            ("v1#frag", "v1%23frag"),
            ("v1 x", "v1%20x"),
            ("v1&x=y", "v1%26x%3Dy"),
        ];

        for (raw_version, expected_escaped) in cases {
            let url = version_url_at(PROXY_BASE, "github.com/gin-gonic/gin", raw_version, "info");
            let expected_url = format!(
                "https://proxy.golang.org/github.com/gin-gonic/gin/@v/{expected_escaped}.info"
            );
            assert_eq!(url, expected_url, "raw version: {raw_version:?}");

            // The base URL up to the module path is fixed and query/fragment-free;
            // everything after MUST stay within the path component.
            let after_base = url
                .strip_prefix("https://proxy.golang.org/")
                .expect("URL must start with the proxy base");
            assert!(
                !after_base.contains('?'),
                "constructed URL must not contain a bare '?' for input {raw_version:?}: {url}"
            );
            assert!(
                !after_base.contains('#'),
                "constructed URL must not contain a bare '#' for input {raw_version:?}: {url}"
            );
            assert!(
                !after_base.contains(' '),
                "constructed URL must not contain a raw space for input {raw_version:?}: {url}"
            );
        }
    }

    /// Same construction proof for `get_go_mod`'s `.mod` URL via `version_url`.
    #[test]
    fn test_mod_url_construction_legitimate_version() {
        let url = version_url_at(PROXY_BASE, "github.com/gin-gonic/gin", "v1.9.1", "mod");
        assert_eq!(
            url,
            "https://proxy.golang.org/github.com/gin-gonic/gin/@v/v1.9.1.mod"
        );
    }

    /// #377 regression guard for the `.mod` endpoint — same injection proof as
    /// `test_info_url_construction_rejects_query_and_fragment_injection`, mirroring
    /// `get_go_mod`'s URL construction instead of `get_version_info`'s.
    #[test]
    fn test_mod_url_construction_rejects_query_and_fragment_injection() {
        let cases = [
            ("v1?a=b", "v1%3Fa%3Db"),
            ("v1#frag", "v1%23frag"),
            ("v1 x", "v1%20x"),
        ];

        for (raw_version, expected_escaped) in cases {
            let url = version_url_at(PROXY_BASE, "github.com/gin-gonic/gin", raw_version, "mod");
            let expected_url = format!(
                "https://proxy.golang.org/github.com/gin-gonic/gin/@v/{expected_escaped}.mod"
            );
            assert_eq!(url, expected_url, "raw version: {raw_version:?}");

            let after_base = url
                .strip_prefix("https://proxy.golang.org/")
                .expect("URL must start with the proxy base");
            assert!(!after_base.contains('?'), "raw version: {raw_version:?}");
            assert!(!after_base.contains('#'), "raw version: {raw_version:?}");
        }
    }

    /// #377 S1 regression guard: `version_url` must case-fold uppercase in the version
    /// segment the same way `escape_module_path` folds module paths — a raw uppercase
    /// segment 404s against the real proxy (live-verified during review).
    #[test]
    fn test_info_url_construction_case_folds_uppercase_version() {
        let url = version_url_at(PROXY_BASE, "github.com/user/repo", "v1.7.0-RC", "info");
        assert_eq!(
            url,
            "https://proxy.golang.org/github.com/user/repo/@v/v1.7.0-!r!c.info"
        );
    }

    /// #365 end-to-end coverage (critic S2): exercises the real production
    /// `get_versions` — not a reimplemented gate+sink pair — proving the gate is actually
    /// wired into the call path a real completion/hover/diagnostic request would take. No
    /// mock is needed: the gate must reject before any network request is issued.
    /// The dot-segment gate rejects with `DepsError::InvalidPackageName`, not
    /// `PackageNotFound` — this crate's existing not-found mapping is unrelated to the
    /// dot-segment gate and is left unchanged.
    #[tokio::test]
    async fn test_get_versions_rejects_bare_dot_dot_segment() {
        let registry = GoRegistry::new(Arc::new(HttpCache::new()));
        let err = registry
            .get_versions("github.com/user/..")
            .await
            .unwrap_err();
        assert_matches!(err, DepsError::InvalidPackageName(_));
    }

    #[tokio::test]
    #[ignore = "requires network access"]
    async fn test_fetch_real_gin_versions() {
        let cache = Arc::new(HttpCache::new());
        let registry = GoRegistry::new(cache);
        let versions = registry
            .get_versions("github.com/gin-gonic/gin")
            .await
            .unwrap();

        assert!(!versions.is_empty());
        assert!(
            versions
                .iter()
                .any(|v| v.version.as_str().starts_with("v1."))
        );
    }

    #[tokio::test]
    #[ignore = "requires network access"]
    async fn test_fetch_real_version_info() {
        let cache = Arc::new(HttpCache::new());
        let registry = GoRegistry::new(cache);
        let info = registry
            .get_version_info("github.com/gin-gonic/gin", "v1.9.1")
            .await
            .unwrap();

        assert_eq!(info.version, "v1.9.1");
        assert!(info.published_at.is_some());
    }

    #[tokio::test]
    #[ignore = "requires network access"]
    async fn test_fetch_real_latest() {
        let cache = Arc::new(HttpCache::new());
        let registry = GoRegistry::new(cache);
        let latest = registry
            .get_latest_stable("github.com/gin-gonic/gin")
            .await
            .unwrap();

        assert!(latest.version.as_str().starts_with('v'));
        assert!(!latest.is_pseudo);
    }

    #[tokio::test]
    #[ignore = "requires network access"]
    async fn test_fetch_real_go_mod() {
        let cache = Arc::new(HttpCache::new());
        let registry = GoRegistry::new(cache);
        let go_mod = registry
            .get_go_mod("github.com/gin-gonic/gin", "v1.9.1")
            .await
            .unwrap();

        assert!(go_mod.contains("module github.com/gin-gonic/gin"));
    }

    #[tokio::test]
    #[ignore = "requires network access"]
    async fn test_module_not_found() {
        let cache = Arc::new(HttpCache::new());
        let registry = GoRegistry::new(cache);
        let result = registry
            .get_versions("github.com/nonexistent/module12345")
            .await;
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_version_list_mixed_stable_and_pseudo() {
        let data = b"v1.0.0\nv1.1.0-0.20200101000000-abcdefabcdef\nv1.2.0\nv1.2.1-beta.1\n";
        let versions = parse_version_list(data).unwrap();
        assert_eq!(versions.len(), 4);
        assert_eq!(versions[0].version, "v1.2.1-beta.1");
        assert!(!versions[0].is_pseudo); // prerelease, not pseudo
        assert_eq!(versions[1].version, "v1.2.0");
        assert!(!versions[1].is_pseudo);
        assert!(versions[2].is_pseudo); // pseudo-version based on v1.1.0
        assert_eq!(versions[3].version, "v1.0.0");
        assert!(!versions[3].is_pseudo);
    }

    #[test]
    fn test_parse_version_list_invalid_utf8() {
        let data = &[0xFF, 0xFE, 0xFD];
        let result = parse_version_list(data);
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_version_info_missing_fields() {
        let json = r#"{"Version":"v1.0.0"}"#;
        let result = parse_version_info("github.com/gin-gonic/gin", json.as_bytes());
        assert!(result.is_err());
    }

    #[test]
    fn test_validate_module_path_empty() {
        let result = validate_module_path("");
        match result {
            Err(err) => assert_eq!(err.reason(), "module path is empty"),
            other => panic!("expected InvalidPackageName, got {other:?}"),
        }
    }

    #[test]
    fn test_validate_module_path_too_long() {
        let long_path = "a".repeat(MAX_MODULE_PATH_LENGTH + 1);
        let result = validate_module_path(&long_path);
        assert!(result.is_err());
    }

    #[test]
    fn test_validate_module_path_valid() {
        let result = validate_module_path("github.com/user/repo");
        assert!(result.is_ok());
    }

    #[test]
    fn test_validate_module_path_rejects_bare_dot_dot_segment() {
        let result = validate_module_path("github.com/user/..");
        assert!(result.is_err());
    }

    #[test]
    fn test_validate_module_path_rejects_bare_dot_segment() {
        let result = validate_module_path("./evil");
        assert!(result.is_err());
    }

    #[test]
    fn test_validate_module_path_accepts_dots_within_a_segment() {
        // A dot inside a segment (a real Go module path, e.g. a domain component) is not a
        // dot-segment and must stay valid.
        assert!(validate_module_path("golang.org/x/mod").is_ok());
    }

    /// Code-review finding #1 (post-critic-review sweep, #1209): `validate_module_path`'s
    /// dot-segment rejection message embedded the raw `module_path` directly into
    /// `DepsError::InvalidVersionReq`'s `Display` text — a different sink from the
    /// `package`-field tracing fixes this PR made everywhere else, reachable through the same
    /// `error = %e` fields this PR already redacted at the `package` level (e.g.
    /// `deps-engine::classify::fetch`'s "fetch failed" WARN).
    #[test]
    fn test_validate_module_path_rejects_dot_segment_message_redacts_credential_shaped_input() {
        let result = validate_module_path("deploy:AUDITSENTINEL0000@git.internal.corp/..");
        let Err(error) = result else {
            panic!("expected a dot-segment rejection");
        };
        assert!(
            !error.to_string().contains("AUDITSENTINEL0000"),
            "error message leaked a credential-shaped module path: {error}"
        );
    }

    /// Demonstrates the vulnerability the `validate_module_path` dot-segment check exists
    /// to prevent: `versions_list_url` alone (with no caller-side guard) builds a URL that,
    /// once parsed, has escaped the module path segment entirely.
    #[test]
    fn test_versions_list_url_bare_dot_dot_normalizes_above_proxy_root() {
        let url = versions_list_url_at(PROXY_BASE, "..");
        let parsed = url::Url::parse(&url).unwrap();
        assert_eq!(parsed.path(), "/@v/list", "parsed path: {}", parsed.path());
    }

    /// #365 regression sweep: exercises the real production pair (`validate_module_path`
    /// gate + `versions_list_url` sink) against the shared adversarial input set, guarding
    /// against a 6th recurrence of the dot-segment defect class in this crate.
    #[test]
    fn test_versions_list_url_dot_segment_sweep() {
        deps_core::test_util::assert_dot_segment_gated_or_contained(
            |seg| {
                validate_module_path(seg)
                    .ok()
                    .map(|()| versions_list_url_at(PROXY_BASE, seg))
            },
            "proxy.golang.org",
            "/",
        );
    }

    #[test]
    fn test_validate_version_string_empty() {
        let result = validate_version_string("");
        match result {
            Err(DepsError::InvalidVersionReq(msg)) => assert_eq!(msg, "version string is empty"),
            other => panic!("expected InvalidVersionReq, got {other:?}"),
        }
    }

    #[test]
    fn test_validate_version_string_too_long() {
        let long_version = "v".to_string() + &"1".repeat(MAX_VERSION_LENGTH);
        let result = validate_version_string(&long_version);
        assert!(result.is_err());
        assert_matches!(result, Err(DepsError::InvalidVersionReq(_)));
    }

    #[test]
    fn test_validate_version_string_path_traversal() {
        let result = validate_version_string("v1.0.0/../etc/passwd");
        assert!(result.is_err());
        assert_matches!(result, Err(DepsError::InvalidVersionReq(_)));
    }

    #[test]
    fn test_validate_version_string_slashes() {
        let result = validate_version_string("v1.0.0/malicious");
        assert!(result.is_err());

        let result = validate_version_string("v1.0.0\\malicious");
        assert!(result.is_err());
    }

    #[test]
    fn test_validate_version_string_valid() {
        let result = validate_version_string("v1.0.0");
        assert!(result.is_ok());

        let result = validate_version_string("v0.0.0-20191109021931-daa7c04131f5");
        assert!(result.is_ok());
    }

    /// S8 regression guard: `select_latest_matching`'s pure pick must agree with
    /// `get_latest_matching`'s `/@v/list` fallback branch (the `/@latest` fast path is
    /// unreachable from `select_latest_matching`, which is pure and has no I/O) for an
    /// ordinary, non-empty version list — the exact class of divergence Maven's S3/S7 hit.
    #[test]
    fn test_select_latest_matching_agrees_with_get_latest_matching_list_fallback() {
        use deps_core::{Registry, VersionReq};

        let cache = Arc::new(HttpCache::new());
        let registry = GoRegistry::new(cache);
        let typed = vec![
            GoVersion {
                version: "v2.0.0-pseudo".into(),
                published_at: None,
                is_pseudo: true,
                retracted: false,
                missing_publish_time: None,
            },
            GoVersion {
                version: "v1.5.0".into(),
                published_at: None,
                is_pseudo: false,
                retracted: true,
                missing_publish_time: None,
            },
            GoVersion {
                version: "v1.0.0".into(),
                published_at: None,
                is_pseudo: false,
                retracted: false,
                missing_publish_time: None,
            },
        ];

        // Mirrors get_latest_matching's `/@v/list` fallback branch exactly.
        let fallback_pick = typed
            .iter()
            .find(|v| !v.is_pseudo && !v.retracted)
            .map(|v| v.version.to_string());

        let boxed: Vec<Box<dyn deps_core::Version>> = typed
            .into_iter()
            .map(|v| Box::new(v) as Box<dyn deps_core::Version>)
            .collect();
        let idx = registry
            .select_latest_matching(
                &boxed,
                &VersionReq::new("*"),
                &deps_core::SelectionContext::none(),
            )
            .expect("non-empty list must select an index");

        assert_eq!(Some(boxed[idx].version_string().to_string()), fallback_pick);
        assert_eq!(fallback_pick.as_deref(), Some("v1.0.0"));
    }

    deps_core::registry_conformance! {
        mod go_registry_conformance;
        build: GoRegistry::new(Arc::new(HttpCache::new()));
        select_latest_matching: {
            versions: vec![
                Box::new(GoVersion {
                    version: "v2.0.0".into(),
                    published_at: None,
                    is_pseudo: false,
                    retracted: true,
                    missing_publish_time: None,
                }),
                Box::new(GoVersion {
                    version: "v1.0.0".into(),
                    published_at: None,
                    is_pseudo: false,
                    retracted: false,
                    missing_publish_time: None,
                }),
            ];
            req: "*";
            expected_index: 1;
        };
    }

    /// #364 regression guard: Go deliberately does NOT adopt the shared existence-check
    /// ladder's rung 3 (`deps_core::select_latest_for_existence`'s unconditional "newest
    /// overall" fallback). A non-empty but all-pseudo-version `/@v/list` (every entry
    /// `is_prerelease()`) must still yield `None` here so the fetch loop's `/@latest`
    /// fallback in `lifecycle.rs` keeps firing — adopting rung 3 would return `Some(0)`
    /// unconditionally and short-circuit that fallback, silently returning a pseudo-version
    /// instead of resolving through the more complete `/@latest` endpoint.
    #[test]
    fn test_select_latest_matching_all_prerelease_stays_none_go_opts_out_of_ladder() {
        use deps_core::{Registry, VersionReq};

        let cache = Arc::new(HttpCache::new());
        let registry = GoRegistry::new(cache);
        let versions: Vec<Box<dyn deps_core::Version>> = vec![
            Box::new(GoVersion {
                version: "v0.0.0-20191109021931-daa7c04131f5".into(),
                published_at: None,
                is_pseudo: true,
                retracted: false,
                missing_publish_time: None,
            }),
            Box::new(GoVersion {
                version: "v1.0.0-beta.1".into(),
                published_at: None,
                is_pseudo: false,
                retracted: false,
                missing_publish_time: None,
            }),
        ];
        let req = VersionReq::new("*");
        assert_eq!(
            registry.select_latest_matching(&versions, &req, &deps_core::SelectionContext::none()),
            None,
            "Go must not fall through to rung 3; a non-empty all-prerelease list must \
             still yield None so the /@latest fallback fires"
        );
    }

    // --- spec 034: GOPROXY/GOPRIVATE chain routing ---

    use deps_core::net_policy::{RegistryAccessPolicy, WorkspaceRegistryAccess};

    fn all_policy() -> RegistryAccessPolicy {
        RegistryAccessPolicy::new(WorkspaceRegistryAccess::All)
    }

    fn url_hop(raw: &str, policy: &RegistryAccessPolicy) -> GoProxyHop {
        GoProxyHop::Url(
            OperatorRegistries::default()
                .classify::<GoProxyKind>(raw, raw, policy)
                .unwrap(),
        )
    }

    #[test]
    fn test_register_alternate_and_alternate_client_roundtrip() {
        let cache = Arc::new(HttpCache::new());
        let root = Arc::new(GoRegistry::new(Arc::clone(&cache)));
        let chain = GoProxyChain {
            key: "go-proxy:test".to_string(),
            hops: vec![url_hop("https://goproxy.mycorp.example", &all_policy())],
            ..Default::default()
        };
        GoRegistry::register_alternate(&root, &chain);
        assert!(root.alternate_client("go-proxy:test").is_some());
        assert!(root.alternate_client("nonexistent").is_none());
    }

    /// The gate keys its breaker on `endpoint_for`, so it must follow `fetch_versions`'s
    /// route: the public proxy, the proxy hops of a registered chain in order, skipping the
    /// `direct`/`off` sentinels that make no request, and nothing for an unregistered chain or
    /// one made only of sentinels.
    #[test]
    fn test_endpoint_for_follows_the_dispatch_route() {
        use deps_core::{EgressTier, PackageName, Registry, RegistryEndpoint};

        let root = Arc::new(GoRegistry::new(Arc::new(HttpCache::new())));
        let policy = all_policy();
        let register = |key: &str, hops: Vec<GoProxyHop>| {
            let chain = GoProxyChain {
                key: key.to_string(),
                hops,
                ..Default::default()
            };
            GoRegistry::register_alternate(&root, &chain);
        };
        let (a, b) = ("https://a.example", "https://b.example");
        register("one", vec![url_hop(a, &policy)]);
        register("with-direct", vec![url_hop(a, &policy), GoProxyHop::Direct]);
        register("two", vec![url_hop(a, &policy), url_hop(b, &policy)]);
        register("only-off", vec![GoProxyHop::Off]);
        let name = PackageName::new("example.com/mod");
        let endpoint = |source: &DependencySource| root.endpoint_for(&name, source);
        let via = |key: &str| DependencySource::AlternateRegistry {
            index: key.to_string(),
            mirrors_public_registry: false,
        };

        assert_eq!(
            endpoint(&DependencySource::Registry),
            RegistryEndpoint::from_base_str("https://proxy.golang.org", EgressTier::Baseline)
        );
        assert_eq!(
            endpoint(&via("one")),
            RegistryEndpoint::from_base_str(a, EgressTier::Guarded)
        );
        assert_eq!(endpoint(&via("with-direct")), endpoint(&via("one")));
        assert_ne!(endpoint(&via("two")), endpoint(&via("one")));
        assert_eq!(endpoint(&via("only-off")), RegistryEndpoint::Unresolved);
        assert_eq!(endpoint(&via("missing")), RegistryEndpoint::Unresolved);
    }

    /// Spec 084: a hop the operator's `$GOENV` declares is `Trusted`, so it reports the Baseline
    /// egress (system proxy) and fetches through the ungated transport.
    #[test]
    fn test_trusted_goenv_hop_reports_baseline_egress() {
        use deps_core::net_policy::{RegistryAccessPolicy, WorkspaceRegistryAccess};
        use deps_core::{EgressTier, PackageName, Registry, RegistryEndpoint};

        let root = Arc::new(GoRegistry::new(Arc::new(HttpCache::new())));
        let url = "https://goproxy.mycorp.example";
        let operator = OperatorRegistries::declared_in(
            &deps_core::config_trust::OperatorPath::for_test("/home/me/go/env"),
            [url],
        );
        let off = RegistryAccessPolicy::new(WorkspaceRegistryAccess::Off);
        let hop = operator.classify::<GoProxyKind>(url, url, &off).unwrap();
        assert_eq!(hop.trust(), RegistryTrust::Trusted);
        GoRegistry::register_alternate(
            &root,
            &GoProxyChain {
                key: "trusted".to_string(),
                hops: vec![GoProxyHop::Url(hop)],
                ..Default::default()
            },
        );

        let endpoint = root.endpoint_for(
            &PackageName::new("example.com/mod"),
            &DependencySource::AlternateRegistry {
                index: "trusted".to_string(),
                mirrors_public_registry: false,
            },
        );
        assert_eq!(
            endpoint,
            RegistryEndpoint::from_base_str(url, EgressTier::Baseline)
        );
    }

    #[test]
    fn test_register_alternate_idempotent() {
        let cache = Arc::new(HttpCache::new());
        let root = Arc::new(GoRegistry::new(Arc::clone(&cache)));
        let chain = GoProxyChain {
            key: "go-proxy:test".to_string(),
            hops: vec![url_hop("https://goproxy.mycorp.example", &all_policy())],
            ..Default::default()
        };
        GoRegistry::register_alternate(&root, &chain);
        let first = root.alternate_client("go-proxy:test").unwrap();
        GoRegistry::register_alternate(&root, &chain);
        let second = root.alternate_client("go-proxy:test").unwrap();
        assert!(Arc::ptr_eq(&first, &second));
    }

    /// US-001: a registered single-hop chain routes `fetch_versions` there instead of
    /// `proxy.golang.org`.
    #[tokio::test]
    async fn test_get_versions_from_routes_to_registered_alternate() {
        use deps_core::{FreshnessSettings, Registry};

        let mut alt_server = mockito::Server::new_async().await;
        alt_server
            .mock("GET", "/github.com/gin-gonic/gin/@v/list")
            .with_status(200)
            .with_body("v1.9.1\n")
            .create_async()
            .await;

        let cache = Arc::new(HttpCache::new());
        cache.set_registry_policy(WorkspaceRegistryAccess::All);
        let root = Arc::new(GoRegistry::new(Arc::clone(&cache)));
        let policy = all_policy();
        let chain = GoProxyChain {
            key: "go-proxy:test".to_string(),
            hops: vec![url_hop(&alt_server.url(), &policy)],
            ..Default::default()
        };
        GoRegistry::register_alternate(&root, &chain);

        let source = DependencySource::AlternateRegistry {
            index: "go-proxy:test".to_string(),
            mirrors_public_registry: false,
        };
        let versions = root
            .fetch_versions(deps_core::VersionQuery {
                name: &deps_core::PackageName::new("github.com/gin-gonic/gin"),
                source: &source,
                freshness: FreshnessSettings::default(),
                demand: deps_core::PublishTimeDemand::NotRequired,
                deadline: None,
            })
            .await
            .unwrap();
        assert_eq!(versions.len(), 1);
    }

    fn trusted_registry(url: &str) -> Arc<GoRegistry> {
        let operator = OperatorRegistries::declared_in(
            &deps_core::config_trust::OperatorPath::for_test("/home/me/go/env"),
            [url],
        );
        let hop = operator
            .classify::<GoProxyKind>(url, url, &all_policy())
            .unwrap();
        assert_eq!(hop.trust(), RegistryTrust::Trusted);
        let root = Arc::new(GoRegistry::new(Arc::new(HttpCache::new())));
        GoRegistry::register_alternate(
            &root,
            &GoProxyChain {
                key: "go-proxy:trusted".to_string(),
                hops: vec![GoProxyHop::Url(hop)],
                ..Default::default()
            },
        );
        root
    }

    async fn trusted_versions(root: &GoRegistry) -> Result<usize> {
        use deps_core::{FreshnessSettings, Registry};

        let source = DependencySource::AlternateRegistry {
            index: "go-proxy:trusted".to_string(),
            mirrors_public_registry: false,
        };
        root.fetch_versions(deps_core::VersionQuery {
            name: &deps_core::PackageName::new("example.com/m"),
            source: &source,
            freshness: FreshnessSettings::default(),
            demand: deps_core::PublishTimeDemand::NotRequired,
            deadline: None,
        })
        .await
        .map(|versions| versions.len())
    }

    /// #1856: an anonymous `Trusted` fetch follows a cross-origin redirect, as an Athens proxy in
    /// redirect mode needs.
    #[tokio::test]
    async fn test_trusted_fetch_follows_cross_origin_redirect() {
        let mut proxy = mockito::Server::new_async().await;
        let mut storage = mockito::Server::new_async().await;
        let _redirect = proxy
            .mock("GET", "/example.com/m/@v/list")
            .with_status(302)
            .with_header("location", &format!("{}/blob/list", storage.url()))
            .create_async()
            .await;
        let _blob = storage
            .mock("GET", "/blob/list")
            .with_status(200)
            .with_body("v1.0.0\n")
            .create_async()
            .await;

        let root = trusted_registry(&proxy.url());
        assert_eq!(trusted_versions(&root).await.unwrap(), 1);
    }

    /// #1856: the never-a-registry floor still stops a `Trusted` fetch's redirect hop.
    #[tokio::test]
    async fn test_trusted_fetch_stops_redirect_to_cloud_metadata() {
        let mut proxy = mockito::Server::new_async().await;
        let _redirect = proxy
            .mock("GET", "/example.com/m/@v/list")
            .with_status(302)
            .with_header("location", "https://169.254.169.254/latest/meta-data/")
            .create_async()
            .await;

        let root = trusted_registry(&proxy.url());
        let client = root.alternate_client("go-proxy:trusted").unwrap();
        let url = format!("{}/example.com/m/@v/list", proxy.url());
        assert_matches!(
            client.fetch_bytes(&url).await,
            Err(DepsError::HttpStatus { status: 302, .. })
        );
    }

    /// #1444 M2/M3: `get_latest_matching_from`'s `AlternateRegistry` branch must forward the
    /// caller's own `SelectionContext` to the alternate client's `select_latest_matching`
    /// (via [`deps_core::Registry::select_latest_matching`]), not silently substitute a
    /// fresh `SelectionContext::none()` — a regression that would be invisible to every
    /// other assertion, since Go never reads `minimum_stability` itself. Uses
    /// [`deps_core::test_util::SelectionContextCapture`], which `GoRegistry::select_latest_matching`
    /// records into under `#[cfg(test)]`.
    #[tokio::test]
    async fn test_get_latest_matching_from_alternate_forwards_selection_context() {
        use deps_core::test_util::SelectionContextCapture;
        use deps_core::{Registry, SelectionContext, StabilityFloor, VersionReq};

        let mut alt_server = mockito::Server::new_async().await;
        alt_server
            .mock("GET", "/github.com/gin-gonic/gin/@v/list")
            .with_status(200)
            .with_body("v1.9.1\n")
            .create_async()
            .await;

        let cache = Arc::new(HttpCache::new());
        cache.set_registry_policy(WorkspaceRegistryAccess::All);
        let root = Arc::new(GoRegistry::new(Arc::clone(&cache)));
        let policy = all_policy();
        let chain = GoProxyChain {
            key: "go-proxy:test".to_string(),
            hops: vec![url_hop(&alt_server.url(), &policy)],
            ..Default::default()
        };
        GoRegistry::register_alternate(&root, &chain);

        let source = DependencySource::AlternateRegistry {
            index: "go-proxy:test".to_string(),
            mirrors_public_registry: false,
        };
        let sentinel = SelectionContext::with_minimum_stability(StabilityFloor::Rc);
        SelectionContextCapture::reset();
        let _ = root
            .get_latest_matching_from(
                &deps_core::PackageName::new("github.com/gin-gonic/gin"),
                &source,
                &VersionReq::new("*"),
                &sentinel,
            )
            .await
            .unwrap();

        assert_eq!(
            SelectionContextCapture::last(),
            Some(sentinel),
            "the alternate branch must forward the caller's SelectionContext, not a fresh \
             SelectionContext::none()"
        );
    }

    /// FR-005: a module absent from hop 0 (explicit not-found) falls through to hop 1.
    #[tokio::test]
    async fn test_get_versions_from_falls_through_on_not_found() {
        use deps_core::{FreshnessSettings, Registry};

        let mut hop0 = mockito::Server::new_async().await;
        hop0.mock("GET", mockito::Matcher::Any)
            .with_status(404)
            .create_async()
            .await;
        let mut hop1 = mockito::Server::new_async().await;
        hop1.mock("GET", "/github.com/gin-gonic/gin/@v/list")
            .with_status(200)
            .with_body("v1.9.1\n")
            .create_async()
            .await;

        let cache = Arc::new(HttpCache::new());
        cache.set_registry_policy(WorkspaceRegistryAccess::All);
        let root = Arc::new(GoRegistry::new(Arc::clone(&cache)));
        let policy = all_policy();
        let chain = GoProxyChain {
            key: "go-proxy:test".to_string(),
            hops: vec![url_hop(&hop0.url(), &policy), url_hop(&hop1.url(), &policy)],
            ..Default::default()
        };
        GoRegistry::register_alternate(&root, &chain);

        let source = DependencySource::AlternateRegistry {
            index: "go-proxy:test".to_string(),
            mirrors_public_registry: false,
        };
        let versions = root
            .fetch_versions(deps_core::VersionQuery {
                name: &deps_core::PackageName::new("github.com/gin-gonic/gin"),
                source: &source,
                freshness: FreshnessSettings::default(),
                demand: deps_core::PublishTimeDemand::NotRequired,
                deadline: None,
            })
            .await
            .unwrap();
        assert_eq!(versions.len(), 1);
    }

    /// #1854: every hop answering a real 404/410 reports a not-found that vouches for the
    /// endpoint; an unregistered chain (a local refusal) does not.
    #[tokio::test]
    async fn test_chain_not_found_origin_follows_the_wire() {
        use deps_core::{ErrorOrigin, FreshnessSettings, PackageName, Registry};

        let mut hop0 = mockito::Server::new_async().await;
        hop0.mock("GET", mockito::Matcher::Any)
            .with_status(404)
            .create_async()
            .await;
        let mut hop1 = mockito::Server::new_async().await;
        hop1.mock("GET", mockito::Matcher::Any)
            .with_status(410)
            .create_async()
            .await;

        let cache = Arc::new(HttpCache::new());
        cache.set_registry_policy(WorkspaceRegistryAccess::All);
        let root = Arc::new(GoRegistry::new(Arc::clone(&cache)));
        let policy = all_policy();
        GoRegistry::register_alternate(
            &root,
            &GoProxyChain {
                key: "go-proxy:test".to_string(),
                hops: vec![url_hop(&hop0.url(), &policy), url_hop(&hop1.url(), &policy)],
                ..Default::default()
            },
        );
        let name = PackageName::new("github.com/gin-gonic/gin");
        let source = |index: &str| DependencySource::AlternateRegistry {
            index: index.to_string(),
            mirrors_public_registry: false,
        };
        let error = root
            .fetch_versions(deps_core::VersionQuery {
                name: &name,
                source: &source("go-proxy:test"),
                freshness: FreshnessSettings::default(),
                demand: deps_core::PublishTimeDemand::NotRequired,
                deadline: None,
            })
            .await
            .err()
            .expect("an error");
        assert!(error.is_not_found());
        assert_eq!(error.origin(), ErrorOrigin::Endpoint);

        let error = root
            .fetch_versions(deps_core::VersionQuery {
                name: &name,
                source: &source("missing"),
                freshness: FreshnessSettings::default(),
                demand: deps_core::PublishTimeDemand::NotRequired,
                deadline: None,
            })
            .await
            .err()
            .expect("an error");
        assert_eq!(error.origin(), ErrorOrigin::Unattributed);
    }

    /// C1: a `410 Gone` not-found response (Athens/Artifactory/Nexus/GitLab's shape) falls
    /// through to the next hop exactly like a `404` — the primary GOPROXY chain-fallback
    /// scenario (US-001) against the real-world proxies this feature targets.
    #[tokio::test]
    async fn test_get_versions_from_falls_through_on_410() {
        use deps_core::{FreshnessSettings, Registry};

        let mut hop0 = mockito::Server::new_async().await;
        hop0.mock("GET", mockito::Matcher::Any)
            .with_status(410)
            .create_async()
            .await;
        let mut hop1 = mockito::Server::new_async().await;
        hop1.mock("GET", "/github.com/gin-gonic/gin/@v/list")
            .with_status(200)
            .with_body("v1.9.1\n")
            .create_async()
            .await;

        let cache = Arc::new(HttpCache::new());
        cache.set_registry_policy(WorkspaceRegistryAccess::All);
        let root = Arc::new(GoRegistry::new(Arc::clone(&cache)));
        let policy = all_policy();
        let chain = GoProxyChain {
            key: "go-proxy:test".to_string(),
            hops: vec![url_hop(&hop0.url(), &policy), url_hop(&hop1.url(), &policy)],
            ..Default::default()
        };
        GoRegistry::register_alternate(&root, &chain);

        let source = DependencySource::AlternateRegistry {
            index: "go-proxy:test".to_string(),
            mirrors_public_registry: false,
        };
        let versions = root
            .fetch_versions(deps_core::VersionQuery {
                name: &deps_core::PackageName::new("github.com/gin-gonic/gin"),
                source: &source,
                freshness: FreshnessSettings::default(),
                demand: deps_core::PublishTimeDemand::NotRequired,
                deadline: None,
            })
            .await
            .unwrap();
        assert_eq!(versions.len(), 1);
    }

    /// FR-005: a transport failure (5xx) on hop 0 is terminal for the whole chain — never
    /// silently falls through to hop 1.
    #[tokio::test]
    async fn test_get_versions_from_transport_failure_is_terminal() {
        use deps_core::{FreshnessSettings, Registry};

        let mut hop0 = mockito::Server::new_async().await;
        hop0.mock("GET", mockito::Matcher::Any)
            .with_status(500)
            .create_async()
            .await;
        let mut hop1 = mockito::Server::new_async().await;
        let hop1_mock = hop1
            .mock("GET", mockito::Matcher::Any)
            .with_status(200)
            .with_body("v1.9.1\n")
            .expect(0)
            .create_async()
            .await;

        let cache = Arc::new(HttpCache::new());
        cache.set_registry_policy(WorkspaceRegistryAccess::All);
        let root = Arc::new(GoRegistry::new(Arc::clone(&cache)));
        let policy = all_policy();
        let chain = GoProxyChain {
            key: "go-proxy:test".to_string(),
            hops: vec![url_hop(&hop0.url(), &policy), url_hop(&hop1.url(), &policy)],
            ..Default::default()
        };
        GoRegistry::register_alternate(&root, &chain);

        let source = DependencySource::AlternateRegistry {
            index: "go-proxy:test".to_string(),
            mirrors_public_registry: false,
        };
        let result = root
            .fetch_versions(deps_core::VersionQuery {
                name: &deps_core::PackageName::new("github.com/gin-gonic/gin"),
                source: &source,
                freshness: FreshnessSettings::default(),
                demand: deps_core::PublishTimeDemand::NotRequired,
                deadline: None,
            })
            .await;
        assert_matches!(result.err(), Some(DepsError::ChainResolutionHalted));
        hop1_mock.assert_async().await;
    }

    /// S2: with a `|`-separated chain, a transport failure (5xx) on hop 0 falls through to
    /// hop 1 instead of halting — the opposite of the `,`-separated default tested above.
    #[tokio::test]
    async fn test_pipe_separator_falls_through_on_transport_failure() {
        use deps_core::{FreshnessSettings, Registry};

        let mut hop0 = mockito::Server::new_async().await;
        hop0.mock("GET", mockito::Matcher::Any)
            .with_status(500)
            .create_async()
            .await;
        let mut hop1 = mockito::Server::new_async().await;
        hop1.mock("GET", "/github.com/gin-gonic/gin/@v/list")
            .with_status(200)
            .with_body("v1.9.1\n")
            .create_async()
            .await;

        let cache = Arc::new(HttpCache::new());
        cache.set_registry_policy(WorkspaceRegistryAccess::All);
        let root = Arc::new(GoRegistry::new(Arc::clone(&cache)));
        let policy = all_policy();
        let chain = GoProxyChain {
            key: "go-proxy:test".to_string(),
            hops: vec![url_hop(&hop0.url(), &policy), url_hop(&hop1.url(), &policy)],
            separators: vec![ChainSeparator::AnyError],
            ..Default::default()
        };
        GoRegistry::register_alternate(&root, &chain);

        let source = DependencySource::AlternateRegistry {
            index: "go-proxy:test".to_string(),
            mirrors_public_registry: false,
        };
        let versions = root
            .fetch_versions(deps_core::VersionQuery {
                name: &deps_core::PackageName::new("github.com/gin-gonic/gin"),
                source: &source,
                freshness: FreshnessSettings::default(),
                demand: deps_core::PublishTimeDemand::NotRequired,
                deadline: None,
            })
            .await
            .unwrap();
        assert_eq!(versions.len(), 1);
    }

    /// Resolves `github.com/gin-gonic/gin` through a chain whose hop 0 is the `localhost` name
    /// (allowed at parse time under `All`, rejected by the connect-time resolver guard) followed
    /// by `hop1`, joined by `separator`. Clients are built directly, bypassing config validation.
    async fn resolve_through_blocked_hop0(
        separator: ChainSeparator,
        hop1: &mockito::Server,
    ) -> Result<Vec<Box<dyn deps_core::Version>>> {
        use deps_core::{FreshnessSettings, Registry};

        let port = hop1.socket_address().port();
        let cache = Arc::new(HttpCache::new());
        cache.set_registry_policy(WorkspaceRegistryAccess::All);
        let root = Arc::new(GoRegistry::new(Arc::clone(&cache)));
        let policy = all_policy();
        let chain = GoProxyChain {
            key: "go-proxy:blocked".to_string(),
            hops: vec![
                url_hop(&format!("http://localhost:{port}"), &policy),
                url_hop(&hop1.url(), &policy),
            ],
            separators: vec![separator],
            ..Default::default()
        };
        GoRegistry::register_alternate(&root, &chain);
        let source = DependencySource::AlternateRegistry {
            index: "go-proxy:blocked".to_string(),
            mirrors_public_registry: false,
        };
        root.fetch_versions(deps_core::VersionQuery {
            name: &deps_core::PackageName::new("github.com/gin-gonic/gin"),
            source: &source,
            freshness: FreshnessSettings::default(),
            demand: deps_core::PublishTimeDemand::NotRequired,
            deadline: None,
        })
        .await
    }

    #[tokio::test]
    async fn test_policy_blocked_hop_halts_comma_chain_with_actionable_error() {
        let mut hop1 = mockito::Server::new_async().await;
        let untouched = hop1
            .mock("GET", mockito::Matcher::Any)
            .with_status(200)
            .with_body("v1.9.1\n")
            .expect(0)
            .create_async()
            .await;
        let result = resolve_through_blocked_hop0(ChainSeparator::NotFoundOnly, &hop1).await;
        assert_matches!(result.err(), Some(DepsError::HostBlockedByPolicy { .. }));
        untouched.assert_async().await;
    }

    #[tokio::test]
    async fn test_policy_block_survives_a_later_not_found_on_pipe_chain() {
        let mut hop1 = mockito::Server::new_async().await;
        hop1.mock("GET", mockito::Matcher::Any)
            .with_status(404)
            .create_async()
            .await;
        let result = resolve_through_blocked_hop0(ChainSeparator::AnyError, &hop1).await;
        assert_matches!(result.err(), Some(DepsError::HostBlockedByPolicy { .. }));
    }

    #[tokio::test]
    async fn test_policy_block_survives_a_later_empty_list_on_pipe_chain() {
        let mut hop1 = mockito::Server::new_async().await;
        hop1.mock("GET", "/github.com/gin-gonic/gin/@v/list")
            .with_status(200)
            .with_body("")
            .create_async()
            .await;
        hop1.mock("GET", "/github.com/gin-gonic/gin/@latest")
            .with_status(404)
            .create_async()
            .await;
        let result = resolve_through_blocked_hop0(ChainSeparator::AnyError, &hop1).await;
        assert_matches!(result.err(), Some(DepsError::HostBlockedByPolicy { .. }));
    }

    #[tokio::test]
    async fn test_policy_block_survives_a_later_hop_error_on_pipe_chain() {
        let mut hop1 = mockito::Server::new_async().await;
        hop1.mock("GET", mockito::Matcher::Any)
            .with_status(500)
            .create_async()
            .await;
        let result = resolve_through_blocked_hop0(ChainSeparator::AnyError, &hop1).await;
        assert_matches!(result.err(), Some(DepsError::HostBlockedByPolicy { .. }));
    }

    #[tokio::test]
    async fn test_pipe_chain_falls_through_a_policy_blocked_hop_to_a_hit() {
        let mut hop1 = mockito::Server::new_async().await;
        hop1.mock("GET", "/github.com/gin-gonic/gin/@v/list")
            .with_status(200)
            .with_body("v1.9.1\n")
            .create_async()
            .await;
        let versions = resolve_through_blocked_hop0(ChainSeparator::AnyError, &hop1)
            .await
            .unwrap();
        assert_eq!(versions.len(), 1);
    }

    async fn chain_versions(
        hops: &[&mockito::ServerGuard],
        separators: Vec<ChainSeparator>,
    ) -> Result<Vec<String>> {
        use deps_core::{FreshnessSettings, Registry};

        let cache = Arc::new(HttpCache::new());
        cache.set_registry_policy(WorkspaceRegistryAccess::All);
        let root = Arc::new(GoRegistry::new(Arc::clone(&cache)));
        let policy = all_policy();
        GoRegistry::register_alternate(
            &root,
            &GoProxyChain {
                key: "go-proxy:test".to_string(),
                hops: hops
                    .iter()
                    .map(|hop| url_hop(&hop.url(), &policy))
                    .collect(),
                separators,
                ..Default::default()
            },
        );
        let source = DependencySource::AlternateRegistry {
            index: "go-proxy:test".to_string(),
            mirrors_public_registry: false,
        };
        root.fetch_versions(deps_core::VersionQuery {
            name: &deps_core::PackageName::new("github.com/gin-gonic/gin"),
            source: &source,
            freshness: FreshnessSettings::default(),
            demand: deps_core::PublishTimeDemand::NotRequired,
            deadline: None,
        })
        .await
        .map(|versions| {
            versions
                .iter()
                .map(|version| version.version_string().to_string())
                .collect()
        })
    }

    const GIN_LIST: &str = "/github.com/gin-gonic/gin/@v/list";
    const GIN_LATEST: &str = "/github.com/gin-gonic/gin/@latest";

    /// A1: a chain hop serving `/@v/list` yields the whole list, not just `/@latest`, so an older
    /// pin is neither unsatisfiable nor hides the newer-version hint.
    #[tokio::test]
    async fn test_chain_hop_returns_the_full_version_list() {
        let mut hop = mockito::Server::new_async().await;
        hop.mock("GET", GIN_LIST)
            .with_status(200)
            .with_body("v1.6.0\nv1.9.1\nv1.12.0\n")
            .create_async()
            .await;
        let latest = hop
            .mock("GET", GIN_LATEST)
            .with_status(200)
            .with_body(r#"{"Version":"v1.12.0","Time":"2024-01-01T00:00:00Z"}"#)
            .expect(0)
            .create_async()
            .await;

        let versions = chain_versions(&[&hop], Vec::new()).await.unwrap();
        assert_eq!(versions, ["v1.12.0", "v1.9.1", "v1.6.0"]);
        latest.assert_async().await;
    }

    /// A1: a proxy answering `404` for `/@v/list` falls back to `/@latest` alone.
    #[tokio::test]
    async fn test_chain_hop_list_404_falls_back_to_latest_only() {
        let mut hop = mockito::Server::new_async().await;
        hop.mock("GET", GIN_LIST)
            .with_status(404)
            .create_async()
            .await;
        hop.mock("GET", GIN_LATEST)
            .with_status(200)
            .with_body(r#"{"Version":"v1.12.0","Time":"2024-01-01T00:00:00Z"}"#)
            .create_async()
            .await;

        let versions = chain_versions(&[&hop], Vec::new()).await.unwrap();
        assert_eq!(versions, ["v1.12.0"]);
    }

    /// A1: list `404` and `/@latest` `404` is an ordinary miss, so the chain falls through.
    #[tokio::test]
    async fn test_chain_falls_through_when_list_and_latest_both_miss() {
        let mut first = mockito::Server::new_async().await;
        first
            .mock("GET", GIN_LIST)
            .with_status(404)
            .create_async()
            .await;
        first
            .mock("GET", GIN_LATEST)
            .with_status(404)
            .create_async()
            .await;
        let mut second = mockito::Server::new_async().await;
        second
            .mock("GET", GIN_LIST)
            .with_status(200)
            .with_body("v1.9.1\n")
            .create_async()
            .await;

        let versions = chain_versions(&[&first, &second], vec![ChainSeparator::NotFoundOnly])
            .await
            .unwrap();
        assert_eq!(versions, ["v1.9.1"]);
    }

    /// A1: a `,` chain still halts on a transport error from the list request.
    #[tokio::test]
    async fn test_comma_chain_halts_on_list_server_error() {
        let mut first = mockito::Server::new_async().await;
        first
            .mock("GET", GIN_LIST)
            .with_status(500)
            .create_async()
            .await;
        let second = mockito::Server::new_async().await;

        let result = chain_versions(&[&first, &second], vec![ChainSeparator::NotFoundOnly]).await;
        assert!(result.is_err());
    }

    /// S3: a chain hop whose `/@v/list` is empty (an untagged/pseudo-version-only module, the
    /// same class of module #364 added the `/@latest` fallback for on the public path) still
    /// yields version data via `/@latest`, instead of silently losing it.
    #[tokio::test]
    async fn test_chain_hop_falls_back_to_latest_when_list_is_empty() {
        use deps_core::{FreshnessSettings, Registry};

        let mut hop = mockito::Server::new_async().await;
        hop.mock("GET", "/github.com/gin-gonic/gin/@latest")
            .with_status(200)
            .with_body(
                r#"{"Version":"v0.0.0-20191109021931-daa7c04131f5","Time":"2019-11-09T02:19:31Z"}"#,
            )
            .create_async()
            .await;
        hop.mock("GET", "/github.com/gin-gonic/gin/@v/list")
            .with_status(200)
            .with_body("")
            .create_async()
            .await;

        let cache = Arc::new(HttpCache::new());
        cache.set_registry_policy(WorkspaceRegistryAccess::All);
        let root = Arc::new(GoRegistry::new(Arc::clone(&cache)));
        let policy = all_policy();
        let chain = GoProxyChain {
            key: "go-proxy:test".to_string(),
            hops: vec![url_hop(&hop.url(), &policy)],
            ..Default::default()
        };
        GoRegistry::register_alternate(&root, &chain);

        let source = DependencySource::AlternateRegistry {
            index: "go-proxy:test".to_string(),
            mirrors_public_registry: false,
        };
        let versions = root
            .fetch_versions(deps_core::VersionQuery {
                name: &deps_core::PackageName::new("github.com/gin-gonic/gin"),
                source: &source,
                freshness: FreshnessSettings::default(),
                demand: deps_core::PublishTimeDemand::NotRequired,
                deadline: None,
            })
            .await
            .unwrap();
        assert_eq!(versions.len(), 1);
        assert!(
            versions[0].is_prerelease(),
            "expected the pseudo-version from /@latest"
        );
    }

    /// US-003/FR-006: falling through past every proxy hop to a `direct` terminal hop shows
    /// no data, with zero requests for that hop.
    #[tokio::test]
    async fn test_direct_terminal_hop_shows_no_data_zero_requests() {
        use deps_core::{FreshnessSettings, Registry};

        let mut hop0 = mockito::Server::new_async().await;
        hop0.mock("GET", mockito::Matcher::Any)
            .with_status(404)
            .create_async()
            .await;

        let cache = Arc::new(HttpCache::new());
        cache.set_registry_policy(WorkspaceRegistryAccess::All);
        let root = Arc::new(GoRegistry::new(Arc::clone(&cache)));
        let policy = all_policy();
        let chain = GoProxyChain {
            key: "go-proxy:test".to_string(),
            hops: vec![url_hop(&hop0.url(), &policy), GoProxyHop::Direct],
            ..Default::default()
        };
        GoRegistry::register_alternate(&root, &chain);

        let source = DependencySource::AlternateRegistry {
            index: "go-proxy:test".to_string(),
            mirrors_public_registry: false,
        };
        let result = root
            .fetch_versions(deps_core::VersionQuery {
                name: &deps_core::PackageName::new("github.com/gin-gonic/gin"),
                source: &source,
                freshness: FreshnessSettings::default(),
                demand: deps_core::PublishTimeDemand::NotRequired,
                deadline: None,
            })
            .await;
        assert_matches!(result.err(), Some(DepsError::PackageNotFound { .. }));
    }

    /// SC-002 (issue #559 follow-up): a `GOPRIVATE`-matched module's resolved source routes
    /// to the bypass chain *and* the registered `GOPROXY` chain never receives a request for
    /// it — combined into one resolution call, where previously each half was proven by a
    /// separate unit test.
    #[tokio::test]
    async fn test_goprivate_bypass_sends_zero_requests_to_goproxy() {
        use deps_core::{FreshnessSettings, Registry};

        let mut public_proxy = mockito::Server::new_async().await;
        let public_mock = public_proxy
            .mock("GET", mockito::Matcher::Any)
            .with_status(200)
            .with_body("v1.9.1\n")
            .expect(0)
            .create_async()
            .await;

        let content = format!(
            "GOPROXY={},direct\nGOPRIVATE=git.mycorp.example/*\n",
            public_proxy.url()
        );
        let policy = all_policy();
        let go_config = crate::config::GoEnvConfig::parse(
            &content,
            &deps_core::config_trust::OperatorPath::for_test("/home/me/go/env"),
            &policy,
        );
        let source = go_config.resolve_source_for("git.mycorp.example/internal/auth");
        assert_eq!(
            source,
            DependencySource::AlternateRegistry {
                index: crate::config::GOPRIVATE_CHAIN_KEY.to_string(),
                mirrors_public_registry: false,
            }
        );

        let cache = Arc::new(HttpCache::new());
        cache.set_registry_policy(WorkspaceRegistryAccess::All);
        let root = Arc::new(GoRegistry::new(Arc::clone(&cache)));
        for chain in go_config.resolved_chains() {
            GoRegistry::register_alternate(&root, &chain);
        }

        let result = root
            .fetch_versions(deps_core::VersionQuery {
                name: &deps_core::PackageName::new("git.mycorp.example/internal/auth"),
                source: &source,
                freshness: FreshnessSettings::default(),
                demand: deps_core::PublishTimeDemand::NotRequired,
                deadline: None,
            })
            .await;
        assert_matches!(result.err(), Some(DepsError::PackageNotFound { .. }));
        public_mock.assert_async().await;
    }

    /// #1901: a bypassed lookup reports the bypass reason, locally attributed, instead of
    /// "not found on Go proxy".
    #[tokio::test]
    async fn test_bypass_not_found_names_reason_and_is_unattributed() {
        use deps_core::{FreshnessSettings, Registry};

        let cases = [
            (
                crate::config::GOPRIVATE_CHAIN_KEY,
                GoProxyHop::PrivateBypass,
                "GOPRIVATE",
            ),
            ("go-proxy:direct", GoProxyHop::Direct, "GOPROXY=direct"),
            ("go-proxy:off", GoProxyHop::Off, "GOPROXY=off"),
        ];
        for (key, hop, expected) in cases {
            let root = Arc::new(GoRegistry::new(Arc::new(HttpCache::new())));
            GoRegistry::register_alternate(
                &root,
                &GoProxyChain {
                    key: key.to_string(),
                    hops: vec![hop],
                    ..Default::default()
                },
            );
            let source = DependencySource::AlternateRegistry {
                index: key.to_string(),
                mirrors_public_registry: false,
            };
            let err = root
                .fetch_versions(deps_core::VersionQuery {
                    name: &deps_core::PackageName::new("git.corp.example/internal/auth"),
                    source: &source,
                    freshness: FreshnessSettings::default(),
                    demand: deps_core::PublishTimeDemand::NotRequired,
                    deadline: None,
                })
                .await
                .err()
                .expect("bypassed lookup must miss");
            assert_eq!(err.origin(), ErrorOrigin::Unattributed, "{key}");
            assert!(err.to_string().contains(expected), "{key}: {err}");
        }
    }

    /// #1901: a miss on a real proxy hop keeps the plain "Go proxy" label even when the chain
    /// ends in `direct`.
    #[tokio::test]
    async fn test_proxy_miss_before_direct_keeps_proxy_label() {
        use deps_core::{FreshnessSettings, Registry};

        let mut server = mockito::Server::new_async().await;
        let _mock = server
            .mock("GET", mockito::Matcher::Any)
            .with_status(404)
            .create_async()
            .await;
        let cache = Arc::new(HttpCache::new());
        cache.set_registry_policy(WorkspaceRegistryAccess::All);
        let root = Arc::new(GoRegistry::new(Arc::clone(&cache)));
        let policy = all_policy();
        GoRegistry::register_alternate(
            &root,
            &GoProxyChain {
                key: "go-proxy:hop-direct".to_string(),
                hops: vec![url_hop(&server.url(), &policy), GoProxyHop::Direct],
                ..Default::default()
            },
        );
        let source = DependencySource::AlternateRegistry {
            index: "go-proxy:hop-direct".to_string(),
            mirrors_public_registry: false,
        };
        let err = root
            .fetch_versions(deps_core::VersionQuery {
                name: &deps_core::PackageName::new("example.com/missing"),
                source: &source,
                freshness: FreshnessSettings::default(),
                demand: deps_core::PublishTimeDemand::NotRequired,
                deadline: None,
            })
            .await
            .err()
            .expect("miss");
        assert_eq!(err.origin(), ErrorOrigin::Endpoint);
        assert!(err.to_string().ends_with("not found on Go proxy"), "{err}");
    }

    /// US-004: `GOPROXY=off` shows no data and issues zero requests.
    #[tokio::test]
    async fn test_off_hop_zero_requests() {
        use deps_core::{FreshnessSettings, Registry};

        let cache = Arc::new(HttpCache::new());
        let root = Arc::new(GoRegistry::new(Arc::clone(&cache)));
        let chain = GoProxyChain {
            key: "go-proxy:off".to_string(),
            hops: vec![GoProxyHop::Off],
            ..Default::default()
        };
        GoRegistry::register_alternate(&root, &chain);

        let source = DependencySource::AlternateRegistry {
            index: "go-proxy:off".to_string(),
            mirrors_public_registry: false,
        };
        let result = root
            .fetch_versions(deps_core::VersionQuery {
                name: &deps_core::PackageName::new("github.com/gin-gonic/gin"),
                source: &source,
                freshness: FreshnessSettings::default(),
                demand: deps_core::PublishTimeDemand::NotRequired,
                deadline: None,
            })
            .await;
        assert_matches!(result.err(), Some(DepsError::PackageNotFound { .. }));
    }

    /// An `AlternateRegistry` source whose index has no registered client is
    /// `PackageNotFound`, never resolved by falling through to the plain public-registry
    /// path.
    #[test]
    fn a_custom_registry_source_has_no_public_route() {
        let registry = GoRegistry::new(Arc::new(HttpCache::new()));
        let source = DependencySource::CustomRegistry {
            url: "http://proxy.corp.invalid".to_string(),
        };

        let name = deps_core::PackageName::new("corp.example/x");
        let endpoint = deps_core::Registry::endpoint_for(&registry, &name, &source);
        assert_eq!(endpoint, RegistryEndpoint::Unresolved);
    }

    #[tokio::test]
    async fn test_unregistered_alternate_never_falls_back_to_public() {
        use deps_core::{FreshnessSettings, Registry};

        let cache = Arc::new(HttpCache::new());
        let root = Arc::new(GoRegistry::new(cache));
        let source = DependencySource::AlternateRegistry {
            index: "never-registered".to_string(),
            mirrors_public_registry: false,
        };
        let result = root
            .fetch_versions(deps_core::VersionQuery {
                name: &deps_core::PackageName::new("github.com/gin-gonic/gin"),
                source: &source,
                freshness: FreshnessSettings::default(),
                demand: deps_core::PublishTimeDemand::NotRequired,
                deadline: None,
            })
            .await;
        assert_matches!(
            result.err(),
            Some(DepsError::PackageNotFound {
                registry: "alternate registry (not registered)",
                ..
            })
        );
    }

    /// FR-013: `get_latest_matching_from` routes an `AlternateRegistry` source to the
    /// registered chain and picks the matching version.
    #[tokio::test]
    async fn test_get_latest_matching_from_routes_to_alternate() {
        use deps_core::{Registry, VersionReq};

        let mut alt_server = mockito::Server::new_async().await;
        alt_server
            .mock("GET", "/github.com/gin-gonic/gin/@v/list")
            .with_status(200)
            .with_body("v1.9.0\nv1.9.1\n")
            .create_async()
            .await;

        let cache = Arc::new(HttpCache::new());
        cache.set_registry_policy(WorkspaceRegistryAccess::All);
        let root = Arc::new(GoRegistry::new(Arc::clone(&cache)));
        let policy = all_policy();
        let chain = GoProxyChain {
            key: "go-proxy:test".to_string(),
            hops: vec![url_hop(&alt_server.url(), &policy)],
            ..Default::default()
        };
        GoRegistry::register_alternate(&root, &chain);

        let source = DependencySource::AlternateRegistry {
            index: "go-proxy:test".to_string(),
            mirrors_public_registry: false,
        };
        let latest = root
            .get_latest_matching_from(
                &deps_core::PackageName::new("github.com/gin-gonic/gin"),
                &source,
                &VersionReq::new("*"),
                &deps_core::SelectionContext::none(),
            )
            .await
            .unwrap();
        assert!(latest.is_some());
    }

    /// A plain `DependencySource::Registry` source keeps the existing public-registry path
    /// unchanged (NFR-005): `fetch_versions` routes it through the public root
    /// → `GoRegistry::get_versions_dated`, which requests only `/@v/list` when it fails (the `/@latest` fast
    /// path belongs to `get_latest_matching`, not this call path — no mock for it here).
    ///
    /// #1034 (impl-critic S1): asserts the mock was actually hit (`assert_async`) and matches
    /// the specific `PackageNotFound` variant, not a bare `is_err()` — mockito answers an
    /// unmatched request with its own `501`, which a bare `is_err()` can't distinguish from
    /// the intended mocked `404`, so a real regression (e.g. `PackageNotFound` from zero
    /// requests) would previously have passed too.
    #[tokio::test]
    async fn test_get_versions_from_plain_registry_source_unchanged() {
        use deps_core::{FreshnessSettings, Registry};

        let mut server = mockito::Server::new_async().await;
        let list_mock = server
            .mock("GET", "/github.com/nonexistent/module12345/@v/list")
            .with_status(404)
            .create_async()
            .await;

        let cache = Arc::new(HttpCache::new());
        let root = GoRegistry::with_public_base_for_test(cache, server.url());
        let result = root
            .fetch_versions(deps_core::VersionQuery {
                name: &deps_core::PackageName::new("github.com/nonexistent/module12345"),
                source: &DependencySource::Registry,
                freshness: FreshnessSettings::default(),
                demand: deps_core::PublishTimeDemand::NotRequired,
                deadline: None,
            })
            .await;

        list_mock.assert_async().await;
        let Err(err) = result else {
            panic!("expected the mocked 404 to surface as an error");
        };
        assert_matches!(err, DepsError::PackageNotFound { .. });
    }

    #[test]
    fn test_alternate_registries_cap_enforced() {
        let cache = Arc::new(HttpCache::new());
        let root = Arc::new(GoRegistry::new(cache));
        let policy = all_policy();
        for i in 0..MAX_ALTERNATE_REGISTRIES {
            let chain = GoProxyChain {
                key: format!("go-proxy:cap-{i}"),
                hops: vec![url_hop("https://goproxy.mycorp.example", &policy)],
                ..Default::default()
            };
            GoRegistry::register_alternate(&root, &chain);
        }
        assert_eq!(root.alternates.len(), MAX_ALTERNATE_REGISTRIES);

        let overflow = GoProxyChain {
            key: "go-proxy:overflow".to_string(),
            hops: vec![url_hop("https://goproxy.mycorp.example", &policy)],
            ..Default::default()
        };
        GoRegistry::register_alternate(&root, &overflow);
        assert_eq!(root.alternates.len(), MAX_ALTERNATE_REGISTRIES);
        assert!(root.alternate_client("go-proxy:overflow").is_none());
    }

    // #969 (impl-critic M5/S3): the cap-reached warn line itself was unverified for this
    // crate — only the resulting map state was, unlike cargo/npm/pypi's equivalent tests.
    // Uses a real `hash_routing_key`-shaped overflow key (not an arbitrary literal) to prove
    // `KeyShape::Opaque` actually keeps the digest intact rather than collapsing it to
    // `RedactedUrl`'s "<prefix>:***" false-positive rendering (S3).
    #[test]
    fn test_alternate_registries_cap_reached_logs_ecosystem_and_key() {
        let cache = Arc::new(HttpCache::new());
        let root = Arc::new(GoRegistry::new(cache));
        let policy = all_policy();
        for i in 0..MAX_ALTERNATE_REGISTRIES {
            let chain = GoProxyChain {
                key: format!("go-proxy:cap-{i}"),
                hops: vec![url_hop("https://goproxy.mycorp.example", &policy)],
                ..Default::default()
            };
            GoRegistry::register_alternate(&root, &chain);
        }

        let overflow_key = deps_core::hash_routing_key("go-proxy", std::iter::once("overflow"));
        let overflow = GoProxyChain {
            key: overflow_key.clone(),
            hops: vec![url_hop("https://goproxy.mycorp.example", &policy)],
            ..Default::default()
        };
        let log = deps_core::test_util::capture_tracing_output(|| {
            GoRegistry::register_alternate(&root, &overflow);
        });

        assert!(
            log.contains("go alternate registry cap reached"),
            "log: {log}"
        );
        assert!(
            log.contains(&overflow_key),
            "the opaque hash must survive intact, not collapse to a redacted '***': {log}"
        );
    }

    const MODULE: &str = "example.com/lib";
    const RECENT: &str = "2999-01-01T00:00:00Z";
    const OLD: &str = "2020-01-01T00:00:00Z";

    async fn mock_list(server: &mut mockito::Server, versions: &[String]) {
        server
            .mock("GET", "/example.com/lib/@v/list")
            .with_body(versions.join("\n"))
            .create_async()
            .await;
    }

    async fn mock_info(
        server: &mut mockito::Server,
        version: &str,
        time: &str,
        hits: usize,
    ) -> mockito::Mock {
        server
            .mock(
                "GET",
                format!("/example.com/lib/@v/{version}.info").as_str(),
            )
            .with_body(format!(r#"{{"Version":"{version}","Time":"{time}"}}"#))
            .expect(hits)
            .create_async()
            .await
    }

    /// Mocks every `.info` request, expecting `hits` of them in total.
    async fn mock_any_info(server: &mut mockito::Server, hits: usize) -> mockito::Mock {
        server
            .mock("GET", mockito::Matcher::Regex(r"\.info$".into()))
            .with_body(format!(r#"{{"Version":"v1.0.0","Time":"{RECENT}"}}"#))
            .expect(hits)
            .create_async()
            .await
    }

    fn public_registry(server: &mockito::Server) -> GoRegistry {
        GoRegistry::with_public_base_for_test(Arc::new(HttpCache::new()), server.url())
    }

    fn dated(versions: &[GoVersion]) -> Vec<&str> {
        versions
            .iter()
            .filter(|v| v.published_at.is_some())
            .map(|v| v.version.as_str())
            .collect()
    }

    fn owned(versions: &[&str]) -> Vec<String> {
        versions.iter().map(ToString::to_string).collect()
    }

    fn lookup_cut(versions: &[GoVersion]) -> Vec<&str> {
        versions
            .iter()
            .filter(|v| {
                deps_core::Version::missing_publish_time(*v) == Some(MissingPublishTime::LookupCut)
            })
            .map(|v| v.version.as_str())
            .collect()
    }

    #[test]
    fn test_only_the_canonical_public_proxy_is_dated() {
        let dates = |url: &str| {
            trusted_registry(url)
                .alternate_client("go-proxy:trusted")
                .unwrap()
                .dates_versions()
        };
        assert!(dates("https://proxy.golang.org"));
        assert!(dates("https://proxy.golang.org/"));
        assert!(!dates("https://goproxy.mycorp.example"));

        let cache = Arc::new(HttpCache::new());
        assert!(GoRegistry::new(Arc::clone(&cache)).dates_versions());
        let GoProxyHop::Url(declared) = url_hop(PROXY_BASE, &all_policy()) else {
            panic!("expected a URL hop");
        };
        assert!(!GoRegistry::with_base(Arc::clone(&cache), &declared, Vec::new()).dates_versions());
        assert!(!GoRegistry::terminal(cache, Vec::new(), ProxyBypass::Off).dates_versions());
    }

    #[tokio::test]
    async fn test_chain_dates_through_the_answering_hop() {
        let mut server = mockito::Server::new_async().await;
        mock_list(&mut server, &owned(&["v1.0.0"])).await;
        let info = mock_info(&mut server, "v1.0.0", RECENT, 1).await;
        let chain = GoRegistry::terminal(
            Arc::new(HttpCache::new()),
            vec![(
                ChainSeparator::NotFoundOnly,
                Arc::new(public_registry(&server)),
            )],
            ProxyBypass::Direct,
        );

        let versions = chain
            .get_versions_chained(
                MODULE,
                FreshnessSettings::default(),
                Instant::now() + UNDEADLINED_LOOKUP_BUDGET,
            )
            .await
            .unwrap();

        assert_eq!(dated(&versions), ["v1.0.0"]);
        info.assert_async().await;
    }

    #[tokio::test]
    async fn test_enrichment_stops_at_first_version_outside_the_window() {
        let mut server = mockito::Server::new_async().await;
        mock_list(&mut server, &owned(&["v1.0.0", "v1.1.0", "v1.2.0"])).await;
        let newest = mock_info(&mut server, "v1.2.0", RECENT, 1).await;
        let old = mock_info(&mut server, "v1.1.0", OLD, 1).await;
        let beyond = mock_info(&mut server, "v1.0.0", OLD, 1).await;

        let versions = public_registry(&server)
            .get_versions_with(MODULE, FreshnessSettings::default())
            .await
            .unwrap();

        assert_eq!(dated(&versions), ["v1.2.0", "v1.1.0", "v1.0.0"]);
        assert!(lookup_cut(&versions).is_empty());
        assert_eq!(versions.len(), 3);
        newest.assert_async().await;
        old.assert_async().await;
        beyond.assert_async().await;
    }

    /// #2219: `v1.10.0` is old, a backport `v1.9.5` was cut yesterday, 7-day cooldown.
    #[tokio::test]
    async fn test_recent_backport_below_an_old_release_is_dated_and_inside_the_window() {
        let mut server = mockito::Server::new_async().await;
        mock_list(&mut server, &owned(&["v1.9.4", "v1.9.5", "v1.10.0"])).await;
        let _newest = mock_info(&mut server, "v1.10.0", OLD, 1).await;
        let _backport = mock_info(&mut server, "v1.9.5", RECENT, 1).await;
        let _held = mock_info(&mut server, "v1.9.4", OLD, 1).await;
        let cooldown = CooldownWindow::from_secs(7 * 24 * 3600);

        let versions = public_registry(&server)
            .get_versions_with(MODULE, FreshnessSettings::Enabled { cooldown })
            .await
            .unwrap();

        let backport = versions.iter().find(|v| v.version == "v1.9.5").unwrap();
        let published = backport.published_at.expect("the backport must be dated");
        assert!(cooldown.contains(published.age_secs_from(PublishTime::now())));
        assert!(lookup_cut(&versions).is_empty());
    }

    #[tokio::test]
    async fn test_enrichment_skips_prerelease_and_pseudo_versions() {
        let mut server = mockito::Server::new_async().await;
        mock_list(
            &mut server,
            &owned(&[
                "v1.0.0",
                "v1.1.0-rc.1",
                "v1.2.1-0.20240101000000-abcdefabcdef",
            ]),
        )
        .await;
        let stable = mock_info(&mut server, "v1.0.0", RECENT, 1).await;
        let unstable = server
            .mock(
                "GET",
                mockito::Matcher::Regex(r"(rc\.1|abcdef)\.info$".into()),
            )
            .expect(0)
            .create_async()
            .await;

        let versions = public_registry(&server)
            .get_versions_with(MODULE, FreshnessSettings::default())
            .await
            .unwrap();

        assert_eq!(dated(&versions), ["v1.0.0"]);
        stable.assert_async().await;
        unstable.assert_async().await;
    }

    #[tokio::test]
    async fn test_enrichment_request_cap_and_cache_progress() {
        let mut server = mockito::Server::new_async().await;
        let list: Vec<String> = (0..20).map(|minor| format!("v1.{minor}.0")).collect();
        mock_list(&mut server, &list).await;
        let info = mock_any_info(&mut server, 20).await;
        let registry = public_registry(&server);
        let fetch = || registry.get_versions_with(MODULE, FreshnessSettings::default());

        let first = fetch().await.unwrap();
        assert_eq!(dated(&first).len(), MAX_INFO_REQUESTS);
        assert_eq!(lookup_cut(&first), ["v1.3.0", "v1.2.0", "v1.1.0", "v1.0.0"]);
        let second = fetch().await.unwrap();
        assert_eq!(dated(&second).len(), 20);
        assert!(lookup_cut(&second).is_empty());
        assert_eq!(dated(&fetch().await.unwrap()).len(), 20);
        info.assert_async().await;
    }

    /// A plain registry source goes through the public proxy and comes back dated, not only
    /// the cooldown-aware `get_versions_with` entry point.
    #[tokio::test]
    async fn test_get_versions_from_public_route_dates_the_newest_versions() {
        use deps_core::Registry;

        let mut server = mockito::Server::new_async().await;
        mock_list(&mut server, &owned(&["v1.0.0", "v1.1.0"])).await;
        let newest = mock_info(&mut server, "v1.1.0", RECENT, 1).await;
        let older = mock_info(&mut server, "v1.0.0", OLD, 1).await;

        let versions = public_registry(&server)
            .fetch_versions(deps_core::VersionQuery {
                name: &deps_core::PackageName::new(MODULE),
                source: &DependencySource::Registry,
                freshness: FreshnessSettings::default(),
                demand: deps_core::PublishTimeDemand::NotRequired,
                deadline: None,
            })
            .await
            .unwrap();

        let dated: Vec<_> = versions
            .iter()
            .filter(|v| v.published_at().is_some())
            .map(|v| v.version_string().to_string())
            .collect();
        assert_eq!(dated, ["v1.1.0", "v1.0.0"]);
        newest.assert_async().await;
        older.assert_async().await;
    }

    #[tokio::test]
    async fn test_enrichment_failure_leaves_the_rest_undated() {
        let mut server = mockito::Server::new_async().await;
        mock_list(&mut server, &owned(&["v1.0.0", "v1.1.0"])).await;
        let failing = server
            .mock("GET", "/example.com/lib/@v/v1.1.0.info")
            .with_status(500)
            .create_async()
            .await;
        let beyond = mock_info(&mut server, "v1.0.0", RECENT, 0).await;

        let versions = public_registry(&server)
            .get_versions_with(MODULE, FreshnessSettings::default())
            .await
            .unwrap();

        assert!(dated(&versions).is_empty());
        assert_eq!(lookup_cut(&versions), ["v1.1.0", "v1.0.0"]);
        failing.assert_async().await;
        beyond.assert_async().await;
    }

    #[tokio::test]
    async fn test_enrichment_timeout_leaves_the_rest_undated() {
        let mut server = mockito::Server::new_async().await;
        mock_list(&mut server, &owned(&["v1.0.0"])).await;
        server
            .mock("GET", "/example.com/lib/@v/v1.0.0.info")
            .with_chunked_body(|writer| {
                std::thread::sleep(UNDEADLINED_LOOKUP_BUDGET * 3);
                writer.write_all(br#"{"Version":"v1.0.0","Time":"2999-01-01T00:00:00Z"}"#)
            })
            .create_async()
            .await;

        let versions = public_registry(&server)
            .get_versions_with(MODULE, FreshnessSettings::default())
            .await
            .unwrap();

        assert!(dated(&versions).is_empty());
        assert_eq!(lookup_cut(&versions), ["v1.0.0"]);
    }

    #[tokio::test]
    async fn test_no_info_requests_when_freshness_disabled_or_proxy_is_not_canonical() {
        let mut server = mockito::Server::new_async().await;
        mock_list(&mut server, &owned(&["v1.0.0"])).await;
        let info = mock_any_info(&mut server, 0).await;

        let disabled = public_registry(&server)
            .get_versions_with(MODULE, FreshnessSettings::Disabled)
            .await
            .unwrap();
        let declared = trusted_registry(&server.url())
            .alternate_client("go-proxy:trusted")
            .unwrap()
            .get_versions_with(MODULE, FreshnessSettings::default())
            .await
            .unwrap();

        let cache = Arc::new(HttpCache::new());
        cache.set_registry_policy(WorkspaceRegistryAccess::All);
        let GoProxyHop::Url(url) = url_hop(&server.url(), &all_policy()) else {
            panic!("expected a URL hop");
        };
        let workspace = GoRegistry::with_base(cache, &url, Vec::new())
            .get_versions_with(MODULE, FreshnessSettings::default())
            .await
            .unwrap();

        let zero_window = public_registry(&server)
            .get_versions_with(
                MODULE,
                FreshnessSettings::Enabled {
                    cooldown: CooldownWindow::from_secs(0),
                },
            )
            .await
            .unwrap();

        for versions in [disabled, declared, workspace, zero_window] {
            assert_eq!(versions.len(), 1);
            assert!(dated(&versions).is_empty());
            assert!(lookup_cut(&versions).is_empty());
        }
        info.assert_async().await;
    }

    /// An `.info` source with a fixed latency in virtual time; the first `cached` versions
    /// of a `v1.{minor}.0` list answer without a request.
    struct FakeInfo {
        latency: Duration,
        cached: usize,
        started: std::sync::Mutex<Vec<Instant>>,
    }

    impl FakeInfo {
        fn new(latency_ms: u64, cached: usize) -> Self {
            Self {
                latency: Duration::from_millis(latency_ms),
                cached,
                started: std::sync::Mutex::default(),
            }
        }

        fn requests(&self) -> Vec<Instant> {
            self.started.lock().unwrap().clone()
        }

        fn answer(version: &str) -> Result<GoVersion> {
            parse_version_info(
                MODULE,
                format!(r#"{{"Version":"{version}","Time":"{RECENT}"}}"#).as_bytes(),
            )
        }
    }

    impl InfoSource for FakeInfo {
        fn cached(&self, version: &str) -> Option<Result<GoVersion>> {
            let minor: usize = version.split('.').nth(1)?.parse().ok()?;
            (minor < self.cached).then(|| Self::answer(version))
        }

        async fn fetch(&self, version: &str) -> Result<GoVersion> {
            self.started.lock().unwrap().push(Instant::now());
            tokio::time::sleep(self.latency).await;
            Self::answer(version)
        }
    }

    /// Answers each version with its date from `times`, else with `fallback`; with neither, the
    /// lookup fails.
    struct TimedInfo {
        times: Vec<(&'static str, &'static str)>,
        fallback: Option<&'static str>,
        requested: std::sync::Mutex<Vec<String>>,
    }

    impl TimedInfo {
        fn new(times: Vec<(&'static str, &'static str)>) -> Self {
            Self {
                times,
                fallback: None,
                requested: std::sync::Mutex::default(),
            }
        }

        fn all(time: &'static str) -> Self {
            Self {
                fallback: Some(time),
                ..Self::new(Vec::new())
            }
        }

        fn requested(&self) -> Vec<String> {
            self.requested.lock().unwrap().clone()
        }
    }

    impl InfoSource for TimedInfo {
        fn cached(&self, _version: &str) -> Option<Result<GoVersion>> {
            None
        }

        fn fetch(&self, version: &str) -> impl Future<Output = Result<GoVersion>> + Send {
            self.requested.lock().unwrap().push(version.to_string());
            let answer = self
                .times
                .iter()
                .find(|(listed, _)| *listed == version)
                .map(|(_, time)| *time)
                .or(self.fallback)
                .ok_or_else(|| DepsError::not_found_locally(MODULE, "test source"))
                .and_then(|time| {
                    parse_version_info(
                        MODULE,
                        format!(r#"{{"Version":"{version}","Time":"{time}"}}"#).as_bytes(),
                    )
                });
            std::future::ready(answer)
        }
    }

    fn newest_first(names: &[&str]) -> Vec<GoVersion> {
        parse_version_list(names.join("\n").as_bytes()).unwrap()
    }

    #[tokio::test]
    async fn test_backport_just_below_the_stop_point_is_dated() {
        let source = TimedInfo::new(vec![("v1.10.0", OLD), ("v1.9.5", RECENT), ("v1.9.4", OLD)]);
        let mut versions = newest_first(&["v1.10.0", "v1.9.5", "v1.9.4"]);

        walk_timed(&source, &mut versions).await;

        assert_eq!(dated(&versions), ["v1.10.0", "v1.9.5", "v1.9.4"]);
    }

    #[tokio::test]
    async fn test_dating_stops_a_bounded_number_of_versions_below_the_stop_point() {
        let names: Vec<String> = (0..12).rev().map(|minor| format!("v1.{minor}.0")).collect();
        let source = TimedInfo::all(OLD);
        let mut versions = newest_first(&names.iter().map(String::as_str).collect::<Vec<_>>());

        walk_timed(&source, &mut versions).await;

        assert_eq!(source.requested().len(), 1 + DATED_BELOW_STOP);
        assert_eq!(dated(&versions).len(), 1 + DATED_BELOW_STOP);
        assert!(lookup_cut(&versions).is_empty());
    }

    #[tokio::test]
    async fn test_failed_lookup_below_the_stop_point_cuts_only_the_rest_of_the_window() {
        let source = TimedInfo::new(vec![("v1.9.0", OLD), ("v1.8.0", OLD)]);
        let mut versions = newest_first(&[
            "v1.9.0", "v1.8.0", "v1.7.0", "v1.6.0", "v1.5.0", "v1.4.0", "v1.3.0",
        ]);

        walk_timed(&source, &mut versions).await;

        assert_eq!(dated(&versions), ["v1.9.0", "v1.8.0"]);
        assert_eq!(lookup_cut(&versions), ["v1.7.0", "v1.6.0", "v1.5.0"]);
    }

    async fn walk_timed(source: &TimedInfo, versions: &mut [GoVersion]) {
        let cutoff = Instant::now() + Duration::from_secs(5);
        date_newest(source, versions, CooldownWindow::DEFAULT, cutoff).await;
    }

    /// `v1.0.0` upwards, listed oldest first so the cached ones are reached first.
    fn undated_list(len: usize) -> Vec<GoVersion> {
        let list: Vec<String> = (0..len).map(|minor| format!("v1.{minor}.0")).collect();
        let mut versions = parse_version_list(list.join("\n").as_bytes()).unwrap();
        versions.reverse();
        versions
    }

    fn deadline_of(secs: u64) -> FetchDeadline {
        FetchDeadline::starting_now(
            deps_core::policy_config::FetchTimeout::try_from_secs(secs).unwrap(),
        )
    }

    async fn walk(source: &FakeInfo, versions: &mut [GoVersion], cutoff: Instant) {
        date_newest(source, versions, CooldownWindow::DEFAULT, cutoff).await;
    }

    #[tokio::test(start_paused = true)]
    async fn test_no_lookup_starts_after_the_cutoff_of_a_short_deadline() {
        let started = Instant::now();
        let deadline = deadline_of(1);
        let source = FakeInfo::new(300, 0);
        let mut versions = undated_list(10);

        walk(&source, &mut versions, deadline.lookup_cutoff()).await;

        let cutoff = started + Duration::from_millis(800);
        assert!(source.requests().iter().all(|at| *at < cutoff));
        assert_eq!(dated(&versions).len(), 2);
        assert_eq!(lookup_cut(&versions).len(), 8);
    }

    #[tokio::test(start_paused = true)]
    async fn test_longer_deadline_dates_a_partial_list_before_the_timeout() {
        let started = Instant::now();
        let deadline = deadline_of(5);
        let source = FakeInfo::new(500, 0);
        let mut versions = undated_list(12);

        walk(&source, &mut versions, deadline.lookup_cutoff()).await;

        assert!(Instant::now() < started + Duration::from_secs(5));
        let reached = dated(&versions).len();
        assert!((7..=8).contains(&reached), "{reached}");
        assert_eq!(lookup_cut(&versions).len(), 12 - reached);
    }

    #[tokio::test(start_paused = true)]
    async fn test_cached_answers_make_no_request_and_do_not_count() {
        let source = FakeInfo::new(1, 5);
        let mut versions = undated_list(MAX_INFO_REQUESTS + 8);

        walk(&source, &mut versions, deadline_of(5).lookup_cutoff()).await;

        assert_eq!(source.requests().len(), MAX_INFO_REQUESTS);
        assert_eq!(dated(&versions).len(), MAX_INFO_REQUESTS + 5);

        let past_cutoff = FakeInfo::new(1, 5);
        let mut versions = undated_list(8);
        walk(&past_cutoff, &mut versions, Instant::now()).await;

        assert!(past_cutoff.requests().is_empty());
        assert_eq!(dated(&versions).len(), 5);
        assert_eq!(lookup_cut(&versions).len(), 3);
    }

    #[tokio::test]
    async fn test_list_arriving_after_the_cutoff_sends_no_info_request() {
        use deps_core::Registry;

        let mut server = mockito::Server::new_async().await;
        let deadline = deadline_of(1);
        server
            .mock("GET", "/example.com/lib/@v/list")
            .with_chunked_body(move |writer| {
                std::thread::sleep(Duration::from_millis(900));
                writer.write_all(b"v1.0.0\nv1.1.0\n")
            })
            .create_async()
            .await;
        let info = mock_any_info(&mut server, 0).await;

        let versions = public_registry(&server)
            .fetch_versions(deps_core::VersionQuery {
                name: &deps_core::PackageName::new(MODULE),
                source: &DependencySource::Registry,
                freshness: FreshnessSettings::default(),
                demand: deps_core::PublishTimeDemand::NotRequired,
                deadline: Some(deadline),
            })
            .await
            .unwrap();

        assert_eq!(versions.len(), 2);
        assert!(versions.iter().all(|v| v.published_at().is_none()
            && v.missing_publish_time() == Some(MissingPublishTime::LookupCut)));
        info.assert_async().await;
    }
}
