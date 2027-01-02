//! Maven Central registry client.
//!
//! Uses `maven-metadata.xml` from Maven Central CDN for version fetching
//! (fast, CDN-cached) and Solr search API for package search (full-text).

use crate::types::{ArtifactInfo, MavenVersion};
use crate::version::compare_versions;
use bytes::Bytes;
use dashmap::DashMap;
use deps_core::operator_routing::endpoint::{CONFIGURED_INDEX, OperatorClients, OperatorEndpoint};
use deps_core::operator_routing::{IndexReporter, OperatorIndex};
use deps_core::xml_bounds::ErrorDetail;
use deps_core::{
    DepsError, EgressTier, ErrorOrigin, HttpCache, PublishTime, RegistryEndpoint, Result,
    error::LookupBudget,
    lsp_helpers::warn_rejected_value,
    maven_coordinate_path,
    net_policy::{RedactedUrl, redact_parse_error_for_log},
};
use deps_core::{EcosystemId, FetchDeadline, not_found_or};
use quick_xml::events::Event;
use quick_xml::reader::Reader;
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

const MAVEN_REPO_BASE: &str = "https://repo1.maven.org/maven2";

/// Display name for Maven Central used in not-found and API-response error
/// messages. Reused by `deps-gradle`, which resolves through this registry.
pub const REGISTRY: &str = "Maven Central";
const GOOGLE_MAVEN_BASE: &str = "https://dl.google.com/dl/android/maven2";
const GRADLE_PLUGIN_PORTAL_BASE: &str = "https://plugins.gradle.org/m2";
const MAVEN_SEARCH_BASE: &str = "https://search.maven.org/solrsearch/select";

/// Default registry base URLs this crate fetches from.
///
/// Pinned by the `deps-engine` `persist_hosts` test against the disk-cache host allow-list, so a
/// new default host cannot silently miss (or wrongly gain) persistence (#2140).
#[doc(hidden)]
pub const DEFAULT_REGISTRY_BASES: &[&str] = &[
    MAVEN_REPO_BASE,
    GOOGLE_MAVEN_BASE,
    GRADLE_PLUGIN_PORTAL_BASE,
    MAVEN_SEARCH_BASE,
];

/// Per-attempt timeouts for `search`'s retry loop: first attempt, then second.
///
/// `search.maven.org/solrsearch` fails intermittently as a silent, zero-byte hang
/// rather than a clean HTTP error — live-verified 2026-08-24 (#274): identical
/// back-to-back requests for the same popular query (`guava`, `spring`) alternate
/// between a fast success and a full hang, with no correlation to query content that
/// would make the failure predictable or avoidable by query shape alone; failures also
/// arrive in multi-second correlated bursts, not independently per request.
///
/// The second attempt gets a larger timeout than the first: a cold TCP+TLS handshake
/// on a higher-latency link can push a genuinely healthy response past a tight budget
/// (live-verified successful response time: ~0.4s on a low-latency link vs. an
/// estimated ~1.0s on a 150ms-RTT one), and `tokio::time::timeout` cancels the first
/// attempt's connection without returning it to `reqwest`'s pool, so the second attempt
/// always pays the handshake cold again and needs the extra headroom.
///
/// Their sum, plus [`SEARCH_RETRY_DELAY`], is deliberately larger than
/// `deps_core::completion::COMPLETION_SEARCH_TIMEOUT` — enforced by
/// `test_search_attempt_budget_exceeds_completion_search_timeout` below. On a total
/// failure with no stale cache to serve (see `search_with_retry`'s `stale` fallback),
/// `search` must not finish before the caller's own timeout does: `deps-lsp`'s
/// completion handler otherwise cannot tell a fast empty/error result apart from
/// "genuinely no results," and re-runs a wasted fallback search against the same
/// struggling registry instead of taking its existing skip-fallback path.
///
/// This guarantee only covers `solrsearch`'s dominant *hang* failure mode, where both
/// attempts run their full timeout. A fast-failing, retryable error (e.g. connection
/// refused, DNS failure) still exhausts both attempts and returns well inside the 2s
/// deadline — the handler's `Ok(empty)` branch still runs the fallback search for that
/// failure mode, same as before this fix. Not a regression, but worth noting since M1's
/// 4xx-is-terminal guard means that failure mode is the one most likely to return fast.
const SEARCH_ATTEMPT_TIMEOUTS: [Duration; 2] =
    [Duration::from_millis(1000), Duration::from_millis(1200)];

/// Delay between `search` retry attempts.
const SEARCH_RETRY_DELAY: Duration = Duration::from_millis(100);

/// `rows` value used for every `solrsearch` request, regardless of the caller's
/// requested `limit` (#282 gap 2).
///
/// `search`'s caller-facing result count is still capped at `limit` by
/// `parse_search_response`'s `.take(limit)` — this only fixes the *request URL*,
/// which doubles as `HttpCache`'s cache key. `deps-lsp`'s completion handler calls
/// `search` with `limit=20` for its primary (typed-field) search and `limit=50`
/// for its fallback search; before this constant, those two calls built different
/// URLs (`rows=20` vs `rows=50`) and so never shared a cache entry, making
/// `HttpCache::peek_cached`'s stale-fallback (see `search_with_retry`) always miss on
/// the fallback path even when a same-query result was already cached moments earlier
/// by the primary path. Set to the largest `limit` any caller passes, so a smaller
/// request is always answerable from the same cache entry as a larger one.
const SEARCH_CACHE_ROWS: usize = 50;

/// TTL for `MavenCentralRegistry::recent_search_failures` (#282 gap 1).
///
/// A completion request's own fallback search (`deps-lsp`'s `completion.rs`, once its
/// extracted query matches the primary path's — see `extract_prefix`'s XML-tag
/// stripping) issues a second `search` call for the same query within the same
/// request, well inside `COMPLETION_SEARCH_TIMEOUT`, whenever the first call fails
/// *fast* (DNS failure, connection refused) rather than hanging —
/// `SEARCH_ATTEMPT_TIMEOUTS`'s hang-mode guarantee (see its doc) only protects against
/// the hang case, not this one. Reusing `COMPLETION_SEARCH_TIMEOUT` as the TTL is sized
/// to comfortably span that in-request duplicate-call window without also suppressing a
/// legitimate retry on a later, unrelated completion request for the same prefix.
///
/// By design, this memo is never populated for the hang failure mode itself: a hang
/// exhausts `SEARCH_ATTEMPT_TIMEOUTS`' full budget, which `deps-lsp`'s own outer
/// `COMPLETION_SEARCH_TIMEOUT` deadline always wins against first (see that constant's
/// doc) — the whole `search` future, including the code that would record a
/// failure here, is cancelled before it can run. That's fine: the hang case is already
/// handled by the caller's existing skip-fallback path, so no second call happens for
/// this memo to prevent.
const RECENT_FAILURE_TTL: Duration = deps_core::lsp_helpers::COMPLETION_SEARCH_TIMEOUT;

/// Root Google-Maven-hosted groups, without a trailing dot: [`is_google_group`] matches
/// a group equal to one of these roots *or* nested under it (`root` followed by `.`).
///
/// Impl-critic (issue #1479 review): storing these dot-terminated (`"com.google.firebase."`)
/// and matching via a bare `starts_with` used to reject the bare root group itself —
/// `com.google.firebase`/`com.google.gms` are real, live groupIds (`firebase-analytics`,
/// `firebase-bom`, `google-services`), not just prefixes for their sub-packages, and
/// 404 against Maven Central while resolving `200` against Google Maven, same as any
/// nested sub-package.
const GOOGLE_GROUP_ROOTS: &[&str] = &[
    "androidx",
    "com.google.firebase",
    "com.google.android",
    "com.google.gms",
    "com.android",
];

/// Whether `group_id` is Google-Maven-hosted: equal to one of [`GOOGLE_GROUP_ROOTS`], or a
/// dotted sub-package of one (`root.anything`) — deliberately not a plain `starts_with`
/// against a dot-suffixed root, which would silently reject the bare root group itself.
pub(crate) fn is_google_group(group_id: &str) -> bool {
    GOOGLE_GROUP_ROOTS.iter().any(|root| {
        group_id
            .strip_prefix(root)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
    })
}

/// Repository base URL used to resolve `group_id`'s coordinates.
///
/// Google-hosted groups (`androidx.*`, `com.google.firebase.*`, `com.google.android.*`,
/// `com.google.gms.*`, `com.android.*`) resolve against Google Maven, everything else
/// against Maven Central.
///
/// This is also the first base of this crate's own version-lookup routing. `deps-gradle`'s
/// independent tier-3 POM license fetch (`deps_gradle::license::fetch_license`) reuses it
/// rather than
/// re-deriving the same routing rule as a local constant — a prior copy that only took
/// the Maven-Central default branch is what caused issue #1479 (androidx/Firebase
/// dependencies never getting a license).
///
/// # Examples
///
/// ```
/// use deps_maven::registry::repo_base_for_group;
///
/// assert_eq!(
///     repo_base_for_group("androidx.core"),
///     "https://dl.google.com/dl/android/maven2"
/// );
/// assert_eq!(
///     repo_base_for_group("org.apache.commons"),
///     "https://repo1.maven.org/maven2"
/// );
/// ```
pub fn repo_base_for_group(group_id: &str) -> &'static str {
    if is_google_group(group_id) {
        GOOGLE_MAVEN_BASE
    } else {
        MAVEN_REPO_BASE
    }
}

/// Whose default repositories a [`MavenCentralRegistry`] resolves against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BuildTool {
    /// `pom.xml`: Maven does not resolve from the Gradle Plugin Portal by default.
    Maven,
    /// Gradle scripts and catalogs, whose plugins are published to the Plugin Portal.
    Gradle,
}

/// Which repositories serve a coordinate's `maven-metadata.xml`: the single routing decision
/// shared by [`metadata_urls`] and
/// [`Registry::endpoint_for`](deps_core::Registry::endpoint_for), so they cannot drift apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MavenRoute {
    /// Google-hosted groups: Google Maven only, they are not mirrored elsewhere.
    Google,
    /// Maven Central only.
    Central,
    /// A Gradle plugin marker: the versions of Maven Central and the Gradle Plugin Portal
    /// combined, since Central lacks the releases published before a plugin moved there.
    ///
    /// The portal has no post-quantum key exchange (#2447), so no other coordinate may reach it.
    CentralAndPluginPortal,
}

/// Whether `group_id:artifact_id` is a Gradle plugin marker, `{id}:{id}.gradle.plugin`.
///
/// # Examples
///
/// ```
/// use deps_maven::registry::is_plugin_marker;
///
/// assert!(is_plugin_marker("a.b", "a.b.gradle.plugin"));
/// assert!(!is_plugin_marker("a.b", "library"));
/// ```
#[must_use]
pub fn is_plugin_marker(group_id: &str, artifact_id: &str) -> bool {
    artifact_id.strip_suffix(".gradle.plugin") == Some(group_id)
}

impl MavenRoute {
    fn of(build_tool: BuildTool, group_id: &str, artifact_id: &str) -> Self {
        if is_google_group(group_id) {
            Self::Google
        } else if build_tool == BuildTool::Gradle && is_plugin_marker(group_id, artifact_id) {
            Self::CentralAndPluginPortal
        } else {
            Self::Central
        }
    }

    /// The repository bases `get_metadata` queries, all of them, in order.
    const fn bases(self) -> &'static [&'static str] {
        match self {
            Self::Google => &[GOOGLE_MAVEN_BASE],
            Self::Central => &[MAVEN_REPO_BASE],
            Self::CentralAndPluginPortal => &[MAVEN_REPO_BASE, GRADLE_PLUGIN_PORTAL_BASE],
        }
    }

    /// Every base is reached through the system-proxy `get_cached` path.
    fn endpoint(self) -> RegistryEndpoint {
        static GOOGLE: LazyLock<RegistryEndpoint> =
            LazyLock::new(|| MavenRoute::Google.compute_endpoint());
        static CENTRAL: LazyLock<RegistryEndpoint> =
            LazyLock::new(|| MavenRoute::Central.compute_endpoint());
        static PLUGIN: LazyLock<RegistryEndpoint> =
            LazyLock::new(|| MavenRoute::CentralAndPluginPortal.compute_endpoint());
        match self {
            Self::Google => *GOOGLE,
            Self::Central => *CENTRAL,
            Self::CentralAndPluginPortal => *PLUGIN,
        }
    }

    fn compute_endpoint(self) -> RegistryEndpoint {
        RegistryEndpoint::chain_from_strs(
            self.bases()
                .iter()
                .map(|base| (*base, EgressTier::Baseline)),
        )
    }
}

/// Returns the URL for a coordinate's page on Maven Central (or maven.google.com for a
/// Google-group coordinate), falling back to a Central search query when `name` is not a
/// `groupId:artifactId` pair.
///
/// Display link only, never fetched by this process — unlike `metadata_urls` (a fetch
/// sink), so it is deliberately not gated against a `.`/`..` segment (see
/// [`deps_core::is_dot_segment`]'s doc for the fetch-sink-vs-display-link scope split, #379).
pub fn package_url(name: &str) -> String {
    let parts: Vec<&str> = name.splitn(2, ':').collect();
    if let [group_id, artifact_id] = parts.as_slice() {
        let (group_id, artifact_id) = (*group_id, *artifact_id);
        if is_google_group(group_id) {
            format!(
                "https://maven.google.com/web/index.html#{}:{}",
                urlencoding::encode(group_id),
                urlencoding::encode(artifact_id)
            )
        } else {
            format!(
                "https://central.sonatype.com/artifact/{}/{}",
                urlencoding::encode(group_id),
                urlencoding::encode(artifact_id)
            )
        }
    } else {
        format!(
            "https://central.sonatype.com/search?q={}",
            urlencoding::encode(name)
        )
    }
}

/// Moves the entry that should be considered "latest" to the front of `versions`, in place:
///
/// - If `release` (maven-metadata.xml's `<release>` element — the authoritative "last
///   deployed" version, which is not necessarily the qualifier-sorted top entry: it can
///   legitimately be a milestone/RC that was the most recent deploy) names an entry present
///   in `versions`, that entry moves to the front. A `release` naming something absent from
///   `versions` (malformed/inconsistent metadata) leaves the list untouched — there's
///   nothing in it to move, and nothing can be synthesized without violating the "index into
///   an existing slice" contract `select_latest_matching` needs.
/// - If `release` is absent (`<release>` missing from the metadata entirely, common for
///   Gradle Plugin Portal and older artifacts), the first non-prerelease entry moves to the
///   front instead — reproducing `get_latest_matching`'s pre-existing else-branch, so
///   an artifact without `<release>` doesn't report a prerelease as "latest" just because it
///   happens to sort first (S7: this was the actual bug behind an earlier version of this
///   fix, which only handled the `release`-present case).
///
/// This lets every consumer of the (already sorted) list — `select_latest_matching`'s
/// pure `Some(0)` pick (`Registry::get_versions` is the only round trip available to it,
/// with no side channel for `<release>`), hover's "Recent versions" `*(latest)*` marker,
/// and completion's version list — agree with the wildcard pick without a second registry
/// call: `get_versions` and `get_latest_matching` already fetch
/// `(versions, release)` from the same single `get_metadata` call, so reordering here is free.
fn move_release_to_front(versions: &mut Vec<MavenVersion>, release: Option<&str>) {
    let target = match release {
        Some(release) => versions.iter().position(|v| v.version == release),
        None => versions
            .iter()
            .position(|v| !crate::version::is_prerelease(v.version.as_str())),
    };
    let Some(pos) = target else { return };
    if pos != 0 {
        let entry = versions.remove(pos);
        versions.insert(0, entry);
    }
}

/// Picks the "latest" version for a wildcard (`*`/empty) requirement from already-fetched
/// `(versions, release)` metadata: prefers the `<release>`-designated entry — synthesizing a
/// placeholder `MavenVersion` if `release` names something absent from `versions`, since
/// `<release>` is still authoritative even when the metadata is otherwise inconsistent,
/// *unless* `release` itself is a prerelease (#340 edge case — see below) — else the first
/// non-prerelease entry, else the first entry.
///
/// Shares its release-present/absent decision shape with [`move_release_to_front`], but
/// differs in the one case that function structurally cannot handle: `release` naming an
/// entry absent from `versions`. `move_release_to_front` must return an index into the
/// existing slice (or no-op), so it can't invent an entry; this function returns an owned
/// `MavenVersion` and has no such constraint, so it trusts `release` unconditionally instead
/// — the same asymmetry `get_latest_matching` had before this extraction. The one
/// exception: when `release` is absent from `versions` AND is itself a prerelease, this
/// returns `None` rather than synthesizing it. This is the sole path through which this
/// function is reachable in production (`Registry::get_latest_matching`'s only caller,
/// `deps-lsp`'s bulk fetch loop, only falls back to it when
/// `Registry::select_latest_matching`'s wildcard branch returned `None`, which for Maven
/// only happens when `versions` is empty) — so without this guard, a
/// `<release>`-names-a-prerelease-absent-from-an-empty-`<versions>`-list metadata shape
/// (malformed but real: `parse_metadata_xml` parses `<release>` and `<versions>`
/// independently) would reproduce #340 through this one narrow, otherwise-unscoped corner.
/// Trade-off, not a free fix: `None` here surfaces as diagnostics' "Unknown package" for
/// this narrow malformed shape — the inverse of #338's general "don't report a resolvable
/// package as unknown" principle. Accepted deliberately (returning `None` rather than
/// inventing a version is the safer failure mode for metadata this inconsistent), not
/// something this function's normal contract silently absorbs.
fn pick_wildcard_latest(versions: &[MavenVersion], release: Option<&str>) -> Option<MavenVersion> {
    if let Some(rel) = release {
        if let Some(found) = versions.iter().find(|v| v.version == rel) {
            return Some(found.clone());
        }
        if crate::version::is_prerelease(rel) {
            return None;
        }
        return Some(MavenVersion {
            version: rel.into(),
            published_at: None,
        });
    }
    versions
        .iter()
        .find(|v| !crate::version::is_prerelease(v.version.as_str()))
        .or_else(|| versions.first())
        .cloned()
}

/// Whether `base` (a metadata directory URL returned by `get_metadata`) is served by
/// Maven Central specifically, i.e. whether fetching its directory listing is worth the
/// request.
///
/// Google Maven's listing always 404s (no negative caching in [`HttpCache`], so an
/// unconditional fetch would retry forever) and the Gradle Plugin Portal's listing has no
/// date column (a wasted fetch+parse every time) — both must cost zero extra requests, not
/// one doomed one, so this checks the specific winning base rather than "some base exists".
fn should_fetch_listing(base: &str) -> bool {
    base.starts_with(MAVEN_REPO_BASE)
}

/// Attaches `published_at` to each version whose string matches an entry in `times`.
///
/// A version present in `versions` but absent from `times` (or vice versa) is not an
/// error: it simply keeps/never gets a `published_at`. Order is untouched — this must run
/// before [`move_release_to_front`] so ordering stays governed by that function alone.
fn attach_publish_times(versions: &mut [MavenVersion], times: &HashMap<String, PublishTime>) {
    for v in versions {
        v.published_at = times.get(v.version.as_str()).copied();
    }
}

/// A repository the operator puts in the place of Central.
#[derive(Clone)]
struct Mirror {
    base: String,
    access: OperatorEndpoint,
}

/// Registry client implementing [`deps_core::Registry`] for Maven coordinates.
///
/// Google-hosted groups resolve against Google Maven, everything else against Maven Central.
/// Only a client built with [`Self::for_gradle`] also tries the Gradle Plugin Portal, and
/// only for plugin marker coordinates.
#[derive(Clone)]
pub struct MavenCentralRegistry {
    cache: Arc<HttpCache>,
    build_tool: BuildTool,
    /// Query -> instant of its last unrecoverable live search failure (#282 gap 1).
    ///
    /// Checked at the top of `search`: a repeat call for the same query within
    /// `RECENT_FAILURE_TTL` returns immediately without a network attempt. A `DashMap`
    /// (like `HttpCache::entries`) rather than a `Mutex<HashMap<_>>`, so concurrent
    /// completion requests for different queries don't contend on one lock and a panic
    /// while holding a shard can't poison the whole map. Wrapped in `Arc` (`DashMap`
    /// itself clones its contents, not a shared handle) so every `Clone` of this
    /// registry shares one map, matching `cache`'s sharing semantics.
    recent_search_failures: Arc<DashMap<String, tokio::time::Instant>>,
    /// The clients of the mirrors the operator's settings name.
    indexes: OperatorClients<Self>,
    /// The mirror this client asks for every coordinate, `None` for the public repositories.
    mirror: Option<Mirror>,
    /// Replaces [`MAVEN_REPO_BASE`] so a mock server can stand in for Maven Central.
    #[cfg(test)]
    central_base: Option<String>,
    /// Replaces [`GRADLE_PLUGIN_PORTAL_BASE`] the same way.
    #[cfg(test)]
    portal_base: Option<String>,
}

impl MavenCentralRegistry {
    /// Creates a client for `pom.xml` dependencies, backed by the given shared HTTP cache.
    ///
    /// It never contacts the Gradle Plugin Portal.
    pub fn new(cache: Arc<HttpCache>) -> Self {
        Self::with_build_tool(cache, BuildTool::Maven)
    }

    /// Creates a client for Gradle dependencies and plugins.
    ///
    /// A plugin marker coordinate (`{id}:{id}.gradle.plugin`) missing from Maven Central is
    /// also looked up on the Gradle Plugin Portal. Library coordinates are not, so private
    /// names do not travel to that host (#2447).
    ///
    /// # Examples
    ///
    /// ```
    /// use std::sync::Arc;
    /// use deps_core::HttpCache;
    /// use deps_maven::MavenCentralRegistry;
    ///
    /// let registry = MavenCentralRegistry::for_gradle(Arc::new(HttpCache::new()));
    /// # let _ = registry;
    /// ```
    pub fn for_gradle(cache: Arc<HttpCache>) -> Self {
        Self::with_build_tool(cache, BuildTool::Gradle)
    }

    fn with_build_tool(cache: Arc<HttpCache>, build_tool: BuildTool) -> Self {
        Self {
            cache,
            build_tool,
            recent_search_failures: Arc::new(DashMap::new()),
            indexes: OperatorClients::new(),
            mirror: None,
            #[cfg(test)]
            central_base: None,
            #[cfg(test)]
            portal_base: None,
        }
    }

    /// Registers the operator's `index`, a mirror of Central, and returns the key a source
    /// names it by. `reporter` hears of every lookup that gives no data.
    ///
    /// `None` when the table of clients is full.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::sync::Arc;
    /// use deps_core::net_policy::MapEnv;
    /// use deps_core::operator_routing::{IndexVariable, OperatorIndex, OperatorRoutes};
    /// use deps_core::{EcosystemId, HttpCache};
    /// use deps_maven::MavenCentralRegistry;
    ///
    /// let env = MapEnv::new().with_var("MAVEN_REPO_CENTRAL", "https://maven.corp.example");
    /// let index = OperatorIndex::from_env(&env, IndexVariable::MavenRepoCentral).unwrap();
    /// let reporter = OperatorRoutes::default().index_reporter(EcosystemId::Maven, &index);
    /// let registry = MavenCentralRegistry::new(Arc::new(HttpCache::new()));
    ///
    /// assert!(registry.register_operator_index(&index, reporter).is_some());
    /// ```
    #[must_use]
    pub fn register_operator_index(
        &self,
        index: &OperatorIndex,
        reporter: IndexReporter,
    ) -> Option<String> {
        self.indexes
            .register(EcosystemId::Maven, index, reporter, |url, access| Self {
                mirror: Some(Mirror {
                    base: url.to_string(),
                    access,
                }),
                ..Self::with_build_tool(Arc::clone(&self.cache), self.build_tool)
            })
    }

    fn own_endpoint(&self, name: &deps_core::PackageName) -> RegistryEndpoint {
        if let Some(mirror) = &self.mirror {
            return RegistryEndpoint::from_base_str(&mirror.base, EgressTier::Baseline);
        }
        // A coordinate `route` rejects fails locally, so it is not re-checked.
        name.as_str().split_once(':').map_or(
            RegistryEndpoint::Unresolved,
            |(group_id, artifact_id)| {
                MavenRoute::of(self.build_tool, group_id, artifact_id).endpoint()
            },
        )
    }

    /// [`Self::get_metadata`] from `mirror`. Only coordinates it stands in for are given its
    /// source.
    async fn mirror_metadata(
        &self,
        mirror: &Mirror,
        name: &str,
        deadline: Option<FetchDeadline>,
    ) -> Result<(Vec<MavenVersion>, Option<String>, Option<String>)> {
        let Some((_, coordinate_path)) = route(self.build_tool, name)? else {
            return Ok((vec![], None, None));
        };
        let url = format!("{}/{coordinate_path}/maven-metadata.xml", mirror.base);
        mirror
            .access
            .observe(
                deadline,
                |(versions, ..): &(Vec<MavenVersion>, _, _)| !versions.is_empty(),
                async {
                    let data = mirror
                        .access
                        .get(&self.cache, &url, None)
                        .await
                        .map_err(|e| not_found_or(e, name, CONFIGURED_INDEX, &[]))?;
                    let (versions, release) = parse_metadata_xml(&data)?;
                    Ok((versions, release, None))
                },
            )
            .await
    }

    /// Points the Maven Central base at `base` (a mock server) for tests.
    #[cfg(test)]
    pub(crate) fn with_central_base_for_test(mut self, base: String) -> Self {
        self.central_base = Some(base);
        self
    }

    /// Points the Plugin Portal base at `base` (a mock server) for tests.
    #[cfg(test)]
    fn with_portal_base_for_test(mut self, base: String) -> Self {
        self.portal_base = Some(base);
        self
    }

    /// `url` with a repository base swapped for its test override, if one is set.
    #[cfg(test)]
    fn rebase_for_test(&self, url: String) -> String {
        [
            (&self.central_base, MAVEN_REPO_BASE),
            (&self.portal_base, GRADLE_PLUGIN_PORTAL_BASE),
        ]
        .into_iter()
        .find_map(|(base, real)| Some(format!("{}{}", base.as_ref()?, url.strip_prefix(real)?)))
        .unwrap_or(url)
    }

    #[cfg(not(test))]
    #[expect(
        clippy::unused_self,
        reason = "mirrors the test build, where the bases can be overridden"
    )]
    const fn rebase_for_test(&self, url: String) -> String {
        url
    }

    /// Whether `base` is the Maven Central directory whose listing carries publish times; the
    /// test override is mapped back to the real base so the production predicate decides.
    #[cfg(test)]
    fn serves_publish_times(&self, base: &str) -> bool {
        match self
            .central_base
            .as_deref()
            .and_then(|central| base.strip_prefix(central))
        {
            Some(rest) => should_fetch_listing(&format!("{MAVEN_REPO_BASE}{rest}")),
            None => should_fetch_listing(base),
        }
    }

    #[cfg(not(test))]
    #[expect(
        clippy::unused_self,
        reason = "mirrors the test build, where the base can be overridden"
    )]
    fn serves_publish_times(&self, base: &str) -> bool {
        should_fetch_listing(base)
    }

    /// Fetches and parses `maven-metadata.xml` from every repository of the coordinate's
    /// route, combining their versions and keeping the highest `<release>` among them.
    ///
    /// A repository without the artifact (404) is skipped. Any other failure fails the
    /// lookup: a partial list would report an existing version as unsatisfiable.
    ///
    /// Also returns the directory URL of the first repository that served the artifact.
    #[tracing::instrument(skip_all, fields(package = %deps_core::net_policy::redact_declaration_key(name)), level = "debug")]
    async fn get_metadata(
        &self,
        name: &str,
        deadline: Option<FetchDeadline>,
    ) -> Result<(Vec<MavenVersion>, Option<String>, Option<String>)> {
        if let Some(mirror) = &self.mirror {
            return self.mirror_metadata(mirror, name, deadline).await;
        }
        // Hoisted once (code-review S3): the loop below can redact `name` more than once.
        let redacted_name = deps_core::net_policy::redact_declaration_key(name);
        let urls: Vec<String> = metadata_urls(self.build_tool, name)?
            .into_iter()
            .map(|url| self.rebase_for_test(url))
            .collect();
        if urls.is_empty() {
            tracing::debug!(package = %redacted_name, "skipping: invalid groupId:artifactId format");
            return Ok((vec![], None, None));
        }

        let mut versions: Vec<MavenVersion> = Vec::new();
        let mut release = None;
        let mut base = None;
        let mut not_found = None;
        for url in &urls {
            match self.cache.get_cached(url).await {
                Ok(data) => {
                    let (found, found_release) = parse_metadata_xml(&data)?;
                    versions.extend(found);
                    release = release
                        .into_iter()
                        .chain(found_release)
                        .max_by(|a, b| compare_versions(a, b));
                    base =
                        base.or_else(|| url.strip_suffix("maven-metadata.xml").map(str::to_string));
                }
                Err(e) => {
                    tracing::debug!(
                        package = %redacted_name,
                        url = %RedactedUrl::new(url),
                        error = %e,
                        "metadata fetch failed"
                    );
                    if !e.is_not_found() {
                        tracing::warn!(package = %redacted_name, error = %e, "metadata lookup failed");
                        return Err(e);
                    }
                    not_found = Some(e);
                }
            }
        }

        if base.is_none()
            && let Some(e) = not_found
        {
            tracing::warn!(package = %redacted_name, error = %e, "all metadata URLs failed");
            return Err(e);
        }

        if urls.len() > 1 {
            versions.sort_by(|a, b| {
                compare_versions(b.version.as_str(), a.version.as_str())
                    .then_with(|| b.version.as_str().cmp(a.version.as_str()))
            });
            versions.dedup_by(|a, b| a.version.as_str() == b.version.as_str());
        }
        Ok((versions, release, base))
    }

    /// Fetches the directory listing at `base` (a Maven Central artifact directory URL,
    /// trailing slash) and returns the version → publish-time map parsed from it.
    ///
    /// Never fails the caller: any fetch error, timeout, or unparseable body degrades to
    /// an empty map, logged at `debug`, so a listing outage never affects the version list
    /// itself — only whether ages are shown alongside it.
    #[tracing::instrument(skip_all, fields(url = %RedactedUrl::new(base)), level = "debug")]
    async fn fetch_publish_times(&self, base: &str) -> HashMap<String, PublishTime> {
        match self.cache.get_cached(base).await {
            Ok(data) => parse_publish_times(&data),
            Err(e) => {
                tracing::debug!(
                    url = %RedactedUrl::new(base),
                    error = %e,
                    "listing fetch failed, publish times unavailable"
                );
                HashMap::new()
            }
        }
    }

    /// Same as [`Self::get_versions`], but attaches [`MavenVersion::published_at`]
    /// from the `repo1.maven.org` directory listing when `freshness.is_enabled()` and the
    /// artifact resolved through Maven Central.
    ///
    /// The listing fetch is gated on the winning base being Maven Central specifically —
    /// not merely present — because Google Maven's listing always 404s (no negative
    /// caching in [`HttpCache`], so an unconditional fetch would retry forever) and the
    /// Gradle Plugin Portal's listing has no date column (a wasted fetch+parse on every
    /// call). Both degrade to zero extra requests here rather than one doomed one.
    ///
    /// Takes [`deps_core::FreshnessSettings`] (not a bare `bool`) so this inherent method's
    /// signature matches `deps-cargo`'s and the `Registry` trait's `get_versions_with`
    /// exactly — the same name never means three different call shapes across crates (#834
    /// critic S1).
    ///
    /// # Errors
    ///
    /// Returns an error if fetching or parsing the artifact's metadata fails.
    #[tracing::instrument(skip_all, fields(package = %deps_core::net_policy::redact_declaration_key(name)), level = "debug")]
    pub async fn get_versions_with(
        &self,
        name: &str,
        freshness: deps_core::FreshnessSettings,
    ) -> Result<Vec<MavenVersion>> {
        self.versions_before(name, freshness, None).await
    }

    /// [`Self::get_versions_with`] for a caller that gives up at `deadline`.
    async fn versions_before(
        &self,
        name: &str,
        freshness: deps_core::FreshnessSettings,
        deadline: Option<FetchDeadline>,
    ) -> Result<Vec<MavenVersion>> {
        let (mut versions, release, base) = self.get_metadata(name, deadline).await?;
        if freshness.is_enabled()
            && let Some(base) = base.as_deref().filter(|b| self.serves_publish_times(b))
        {
            let times = self.fetch_publish_times(base).await;
            attach_publish_times(&mut versions, &times);
        }
        move_release_to_front(&mut versions, release.as_deref());
        Ok(versions)
    }

    /// Fetches all available versions, without publish-time enrichment.
    ///
    /// Delegates to [`Self::get_versions_with`] with freshness disabled so the two
    /// paths cannot drift apart.
    ///
    /// # Errors
    ///
    /// Same as [`Self::get_versions_with`].
    #[tracing::instrument(skip_all, fields(package = %deps_core::net_policy::redact_declaration_key(name)), level = "debug")]
    pub async fn get_versions(&self, name: &str) -> Result<Vec<MavenVersion>> {
        self.get_versions_with(name, deps_core::FreshnessSettings::Disabled)
            .await
    }

    /// Returns the version matching `req` exactly, or the latest stable/release version
    /// when `req` is empty or `"*"`.
    ///
    /// # Errors
    ///
    /// Returns an error if fetching or parsing the artifact's metadata fails.
    #[tracing::instrument(skip_all, fields(package = %deps_core::net_policy::redact_declaration_key(name), version = ?req), level = "debug")]
    pub async fn get_latest_matching(&self, name: &str, req: &str) -> Result<Option<MavenVersion>> {
        let (versions, release, _base) = self.get_metadata(name, None).await?;
        // For Maven MVP: exact string match, or latest stable if req is empty/wildcard
        if deps_core::is_existence_wildcard_str(req) {
            return Ok(pick_wildcard_latest(&versions, release.as_deref()));
        }
        Ok(versions.into_iter().find(|v| v.version == req))
    }

    /// Searches Maven Central for artifacts matching `query`.
    ///
    /// Retries against `solrsearch` via `search_with_retry`, falling back to a stale
    /// cached result (if any) on failure, to work around its silent-timeout
    /// unreliability (#274) without exceeding the caller's own completion deadline. See
    /// `SEARCH_ATTEMPT_TIMEOUTS` and `search_with_retry` for the retry/fallback policy.
    ///
    /// A query that failed live within the last `RECENT_FAILURE_TTL` short-circuits to
    /// the same error with no network attempt at all (#282 gap 1) — this is what keeps
    /// a completion request's own fallback search (`deps-lsp`'s `completion.rs`) from
    /// doubling live request volume against an endpoint that is already fast-failing
    /// for this query, since a fast failure (unlike a hang) returns well inside the
    /// caller's own deadline and so does not get skipped by that deadline alone.
    ///
    /// The request always asks `solrsearch` for `SEARCH_CACHE_ROWS` rows regardless of
    /// `limit` (#282 gap 2), so that calls with different `limit`s for the same `query`
    /// share one `HttpCache` entry — `limit` only trims the parsed result afterward via
    /// `parse_search_response`.
    ///
    /// # Errors
    ///
    /// Returns the last error (an HTTP/network error, or a synthesized timeout error)
    /// if every attempt fails and no cached result is available to fall back to.
    #[tracing::instrument(skip_all, fields(query = %deps_core::net_policy::url_for_tracing(query)), level = "debug")]
    pub async fn search(&self, query: &str, limit: usize) -> Result<Vec<ArtifactInfo>> {
        debug_assert!(
            limit <= SEARCH_CACHE_ROWS,
            "search's limit ({limit}) exceeds SEARCH_CACHE_ROWS ({SEARCH_CACHE_ROWS}); \
             raise SEARCH_CACHE_ROWS to cover every caller's requested limit"
        );

        if is_recently_failed(&self.recent_search_failures, query) {
            return Err(DepsError::RecentlyFailed);
        }

        let url = search_url(query);
        let data = search_with_retry(
            || self.cache.get_cached(&url),
            || self.cache.peek_cached(&url),
        )
        .await;

        let data = match data {
            Ok(data) => data,
            Err(e) => {
                // Skip recording an offline block (issue #483 M2): unlike a genuine
                // registry failure, this isn't evidence the query itself is problematic,
                // and poisoning `recent_search_failures` with `RECENT_FAILURE_TTL` would
                // leave search silently broken after `network.offline` flips back to
                // `false`, until the TTL expires on its own.
                if !e.is_offline() {
                    record_search_failure(&self.recent_search_failures, query);
                }
                return Err(e);
            }
        };

        // Only clear the failure memo once the body is confirmed parseable: an HTTP 200
        // with a zero-byte/garbage body is `solrsearch`'s documented failure signature
        // (#274), and `search_with_retry` reports that as `Ok`. Clearing on fetch alone
        // would erase a real failure record without recording the parse failure that
        // follows.
        match parse_search_response(&data, limit) {
            Ok(results) => {
                record_search_success(&self.recent_search_failures, query);
                Ok(results)
            }
            Err(e) => {
                record_search_failure(&self.recent_search_failures, query);
                Err(e)
            }
        }
    }
}

/// Whether `segment` is safe to interpolate into a Solr `a:` field query as an
/// artifact-id prefix.
///
/// Same allowlist as [`deps_core::is_safe_maven_coordinate_segment`] (`[A-Za-z0-9._-]`,
/// not a dot-segment, 128-byte cap), but — unlike that function — also accepts an empty
/// string: an empty artifact-prefix segment is the valid "group only" case (FR-002,
/// `com.google.guava:`), not a rejected value. Kept local to `deps-maven` rather than
/// added to `deps-core`, since this Solr-query-prefix shape is specific to this caller.
fn is_safe_maven_artifact_prefix_segment(segment: &str) -> bool {
    segment.is_empty() || deps_core::is_safe_maven_coordinate_segment(segment)
}

/// Translates a Gradle/Maven `Package`-completion prefix into the Solr `q` query Maven
/// Central's `solrsearch` endpoint expects, per spec `073`'s FR-001..FR-004.
///
/// `detect_dsl_context`'s `Package` arm (`deps-gradle`), this function's originating
/// caller, guarantees a 0-or-1-colon `prefix` — but `search_url` (and so this function)
/// has two other callers with no such guarantee: `deps-maven`'s own `pom.xml` field
/// completion and `deps-lsp`'s `fallback_completion` path, either of which can pass an
/// arbitrary-colon-count string. Only the first `:` (via `split_once`) is ever
/// meaningful here; everything past it, including any further colons, lands in
/// `artifact_prefix` and is handled the same way a single extra character would be — by
/// the allowlist check below, never by an upstream invariant:
///
/// - 0 colons: returned unchanged, sent as free-text `q=<prefix>`.
/// - 1 colon, non-empty group and artifact-prefix: `g:<group> AND a:<artifact-prefix>*`.
/// - 1 colon, non-empty group, empty artifact-prefix: `g:<group>` alone.
/// - 1 colon, empty group, or either segment failing the allowlist: falls back to the
///   0-colon free-text behavior (FR-004/NFR-005 edge case) rather than sending a
///   rejected/unescaped segment as a Solr *field* query. This fallback is not itself a
///   new injection guarantee — a rejected segment still reaches Solr verbatim as
///   free-text `q`, with the same Lucene-syntax exposure `search_url` already had before
///   this fix (live-confirmed: a crafted prefix like `zzzqqq OR g:com.google.guava:x`
///   still executes the injected `OR` clause as free text). NFR-002 is met only for the
///   translated (allowlist-passing) path, matching this project's existing
///   allowlist-not-escape posture — real `groupId`/`artifactId` values never need this
///   fallback, so it is reached only by adversarial or malformed input, same as before.
fn solr_query_for_prefix(prefix: &str) -> String {
    let Some((group, artifact_prefix)) = prefix.split_once(':') else {
        return prefix.to_string();
    };
    if group.is_empty()
        || !deps_core::is_safe_maven_coordinate_segment(group)
        || !is_safe_maven_artifact_prefix_segment(artifact_prefix)
    {
        return prefix.to_string();
    }
    if artifact_prefix.is_empty() {
        format!("g:{group}")
    } else {
        format!("g:{group} AND a:{artifact_prefix}*")
    }
}

/// Builds the `solrsearch` request URL for `query`.
///
/// Deliberately takes no `limit`: the URL doubles as `HttpCache`'s cache key, and
/// always requesting [`SEARCH_CACHE_ROWS`] rows keeps that key identical across calls
/// for the same `query` regardless of the caller's requested `limit` (#282 gap 2).
///
/// `query` is first translated by [`solr_query_for_prefix`] (spec `073`): a
/// `group:partial-artifact`-shaped completion prefix is rewritten into a Solr
/// field-query (`g:<group> AND a:<artifact-prefix>*`) instead of being forwarded
/// verbatim, since Maven Central's Solr endpoint otherwise parses the raw colon as an
/// invalid `field:value` query and returns `HTTP 400` (#1457). Still a pure,
/// deterministic function of `query` alone, so it remains a stable `HttpCache` key
/// (FR-006).
fn search_url(query: &str) -> String {
    format!(
        "{MAVEN_SEARCH_BASE}?q={q}&rows={SEARCH_CACHE_ROWS}&wt=json",
        q = urlencoding::encode(&solr_query_for_prefix(query)),
    )
}

/// Whether `query` failed live within [`RECENT_FAILURE_TTL`], per `failures`.
fn is_recently_failed(failures: &DashMap<String, tokio::time::Instant>, query: &str) -> bool {
    failures
        .get(query)
        .is_some_and(|failed_at| failed_at.elapsed() < RECENT_FAILURE_TTL)
}

/// Records `query`'s live search failure, pruning already-expired entries first so
/// `failures` doesn't grow unbounded over the server's lifetime. Pruning only happens
/// here (on a new failure), not on every lookup, so `failures` can transiently hold
/// entries older than `RECENT_FAILURE_TTL` between failures — harmless, since
/// `is_recently_failed` still checks each entry's age itself before trusting it.
fn record_search_failure(failures: &DashMap<String, tokio::time::Instant>, query: &str) {
    failures.retain(|_, failed_at| failed_at.elapsed() < RECENT_FAILURE_TTL);
    failures.insert(query.to_string(), tokio::time::Instant::now());
}

/// Clears `query`'s failure record, if any, after a fully successful (fetched and
/// parsed) `search` call.
fn record_search_success(failures: &DashMap<String, tokio::time::Instant>, query: &str) {
    failures.remove(query);
}

/// Whether a failed search attempt is worth retrying live (#274).
///
/// An allowlist of transient endpoint faults: an HTTP 5xx, a transport failure that reached the
/// endpoint ([`ErrorOrigin::Endpoint`], e.g. a connection reset or a body read
/// error), and a lookup that overran its time or scan budget. A client-side timeout is retried
/// by the caller before this is consulted, since `solrsearch`'s dominant failure mode is a
/// silent hang, not a clean error.
///
/// Everything else is terminal: a 4xx (a 400 means the query itself is malformed, and a 429
/// must NOT be retried immediately — that adds to the very request volume this endpoint's
/// undocumented rate limiting reacts to), `DepsError::Offline` (issue #483: deterministic and
/// permanent for the duration of the config), configuration faults, DNS resolution failures
/// (no connection was attempted) and a 200 response that does not parse, such as an HTML
/// error page from a proxy. Retrying those only pays [`SEARCH_RETRY_DELAY`] on a path with a
/// user-facing completion deadline.
fn is_retryable_error(e: &DepsError) -> bool {
    match e {
        DepsError::HttpStatus { status, .. } => (500..600).contains(status),
        DepsError::RegistryError { .. } => e.origin() == ErrorOrigin::Endpoint,
        DepsError::BudgetExceeded(_) => true,
        _ => false,
    }
}

/// Retries `fetch` across [`SEARCH_ATTEMPT_TIMEOUTS`], each attempt bounded by its own
/// timeout, falling back to a synchronous, non-network `stale` cache peek after any
/// failed attempt (whether it timed out or returned a retryable error) before trying
/// again or giving up (#274).
///
/// The stale check runs after *every* failed attempt, not only once all attempts are
/// exhausted: `solrsearch`'s dominant failure mode is a multi-second hang, and
/// [`SEARCH_ATTEMPT_TIMEOUTS`] plus [`SEARCH_RETRY_DELAY`] are deliberately sized to
/// outlast the caller's own completion deadline on total failure — checking only after
/// full exhaustion would mean this fallback rarely gets a chance to run for that
/// dominant failure mode, since the caller's own timeout would cancel the whole future
/// first. Checking eagerly also serves a repeat query without paying out the full
/// retry budget when cached data is already available (though still only after the
/// first attempt's timeout has elapsed, not instantly).
///
/// Extracted from `search` so the retry/timeout/backoff/stale-fallback mechanics
/// can be unit-tested with a fake `fetch`/`stale` pair under `tokio::time::pause`,
/// without a real HTTPS endpoint: `HttpCache` has no test-mode escape hatch for a
/// mocked server across a crate boundary (its `ensure_https`, in
/// `crates/deps-core/src/cache/guard.rs`, only relaxes for `#[cfg(test)]` within `deps-core`'s
/// own compilation, which does not apply when `deps-maven` links it as a normal
/// dependency).
async fn search_with_retry<F, Fut, S>(mut fetch: F, stale: S) -> Result<Bytes>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<Bytes>>,
    S: Fn() -> Option<Bytes>,
{
    let mut last_err = None;
    for (i, attempt_timeout) in SEARCH_ATTEMPT_TIMEOUTS.iter().enumerate() {
        let retryable = match tokio::time::timeout(*attempt_timeout, fetch()).await {
            Ok(Ok(body)) => return Ok(body),
            Ok(Err(e)) => {
                let retryable = is_retryable_error(&e);
                tracing::debug!(attempt = i + 1, error = %e, retryable, "solrsearch attempt failed");
                last_err = Some(e);
                retryable
            }
            Err(_) => {
                tracing::debug!(attempt = i + 1, timeout = ?attempt_timeout, "solrsearch attempt timed out");
                last_err = Some(DepsError::BudgetExceeded(LookupBudget::Time));
                true
            }
        };

        if let Some(body) = stale() {
            tracing::warn!("solrsearch: serving stale cached result after a failed live attempt");
            return Ok(body);
        }

        if !retryable || i + 1 == SEARCH_ATTEMPT_TIMEOUTS.len() {
            break;
        }
        tokio::time::sleep(SEARCH_RETRY_DELAY).await;
    }
    // `SEARCH_ATTEMPT_TIMEOUTS` is a compile-time non-empty array, so the loop above always
    // runs at least once.
    #[expect(
        clippy::expect_used,
        reason = "the attempt array is non-empty, so `last_err` is set"
    )]
    let e = last_err
        .expect("SEARCH_ATTEMPT_TIMEOUTS is non-empty, so at least one attempt always runs");
    Err(e)
}

/// Returns ordered list of maven-metadata.xml URLs to try for the given package.
///
/// The bases are those of the coordinate's [`MavenRoute`].
///
/// Returns `Ok(vec![])` (treated by [`MavenCentralRegistry::get_metadata`] as "no versions
/// found") only for a malformed `groupId:artifactId` pair with no `:` separator.
///
/// Returns `Err(DepsError::PackageNotFound)` — mirroring `deps-dart`'s `SafePathSegment` gate
/// (#349) — when [`maven_coordinate_path`] rejects the coordinate: a `groupId`/`artifactId`
/// containing `../` (or other path-breakout characters, or an empty `.`-separated group
/// component, #702) must never reach the URL construction below, since the resulting path
/// is interpolated into the request URL unescaped. Propagating this as an error (rather
/// than folding it into the empty-URL-list case) keeps it distinguishable from a genuine
/// 404, so hover correctly renders nothing for a rejected coordinate instead of a broken
/// "package not found" section (#366).
fn metadata_urls(build_tool: BuildTool, name: &str) -> Result<Vec<String>> {
    Ok(match route(build_tool, name)? {
        None => vec![],
        Some((route, coordinate_path)) => route
            .bases()
            .iter()
            .map(|base| format!("{base}/{coordinate_path}/maven-metadata.xml"))
            .collect(),
    })
}

/// Routes `name` (`groupId:artifactId`) and validates its coordinate path.
///
/// `Ok(None)` for a name with no `:` separator; `Err(PackageNotFound)` for a coordinate
/// [`maven_coordinate_path`] rejects (see [`metadata_urls`]).
fn route(build_tool: BuildTool, name: &str) -> Result<Option<(MavenRoute, String)>> {
    let Some((group_id, artifact_id)) = name.split_once(':') else {
        return Ok(None);
    };
    let Some(coordinate_path) = maven_coordinate_path(group_id, artifact_id) else {
        warn_rejected_value(
            "maven_coordinate_path",
            "maven metadata URL groupId:artifactId",
            name,
        );
        return Err(DepsError::not_found_locally(name, REGISTRY));
    };
    let route = MavenRoute::of(build_tool, group_id, artifact_id);
    Ok(Some((route, coordinate_path)))
}

/// Parses maven-metadata.xml to extract version list and the authoritative release version.
///
/// Returns `(versions, release)` where `release` is the `<release>` element from
/// `<versioning>`, if present. Use `release` as the authoritative latest stable version
/// instead of sorting all versions.
///
/// # Errors
///
/// Returns `DepsError::ParseError` if the XML is malformed, or
/// `DepsError::BudgetExceeded(LookupBudget::Scan)` if the document exceeds
/// [`deps_core::xml_bounds::MAX_METADATA_VERSIONS`]/[`deps_core::xml_bounds::MAX_METADATA_BYTES_SCANNED`]
/// (#698). A malformed-XML error's `Display` text is passed through
/// [`deps_core::net_policy::redact_parse_error_for_log`] before being wrapped into
/// the `ParseError` (#1249): `quick_xml::Error` can embed the offending tag/attribute name
/// verbatim, which can itself be credential-shaped when the metadata response body is
/// attacker-influenced. A truncated `versions` list — whether from silently stopping at a parse error or
/// from silently breaking out of the scan loop once the budget is exhausted, rather than
/// surfacing either as an error — would itself be a source of the same "real version missing
/// from `available`" false-positive class this PR's diagnostic guards against elsewhere; a
/// legitimate `maven-metadata.xml` never approaches either bound (real Maven Central
/// artifacts top out around 3-4k versions), so hitting it only ever means a hostile or
/// broken response, which must degrade to "no versions" via `Err`, never a plausible-looking
/// partial list.
fn parse_metadata_xml(data: &[u8]) -> Result<(Vec<MavenVersion>, Option<String>)> {
    let mut reader = Reader::from_reader(data);
    let mut versions = Vec::new();
    let mut release: Option<String> = None;
    let mut in_versions = false;
    let mut in_version = false;
    let mut in_release = false;
    let mut buf = Vec::new();

    loop {
        if deps_core::xml_bounds::exhausted(versions.len(), reader.buffer_position()) {
            return Err(DepsError::BudgetExceeded(LookupBudget::Scan));
        }
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => match e.name().as_ref() {
                "versions" => in_versions = true,
                "version" if in_versions => in_version = true,
                "release" if !in_versions => in_release = true,
                _ => {}
            },
            Ok(Event::End(e)) => match e.name().as_ref() {
                "versions" => in_versions = false,
                "version" => in_version = false,
                "release" => in_release = false,
                _ => {}
            },
            Ok(Event::Text(e)) => {
                let text = quick_xml::escape::unescape(&e).unwrap_or_default();
                let s = text.trim().to_string();
                if s.is_empty() {
                    buf.clear();
                    continue;
                }
                if in_version {
                    versions.push(MavenVersion {
                        version: s.into(),
                        published_at: None,
                    });
                } else if in_release {
                    release = Some(s);
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => {
                return Err(DepsError::parse_error(
                    "maven-metadata.xml",
                    &redact_parse_error_for_log(&ErrorDetail(&e).to_string()),
                ));
            }
            _ => {}
        }
        buf.clear();
    }

    versions.sort_by(|a, b| compare_versions(b.version.as_str(), a.version.as_str()));
    Ok((versions, release))
}

/// Fuzz-only entry point for [`parse_metadata_xml`], the `maven-metadata.xml` registry
/// response parser (issue #691). Gated on the `fuzzing` Cargo feature (never enabled by
/// this crate's own default set) so this stays out of the crate's public API surface in a
/// normal build.
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub fn fuzz_parse_metadata_xml(data: &[u8]) {
    let _ = parse_metadata_xml(data);
}

/// Parses a Maven Central directory listing (`repo1.maven.org/maven2/{g}/{a}/`) into a
/// version → publish-time map.
///
/// Line-oriented, not a full HTML parser: each line is checked independently for both an
/// anchor `href` (never the display text, which Maven Central sometimes pads or wraps in
/// a `title=` attribute) and a `YYYY-MM-DD HH:MM` timestamp anywhere on the line; a line
/// missing either yields nothing. This is what makes the Gradle Plugin Portal's dateless
/// `<pre><a href="X/">X/</a></pre>` listing format — and any other listing that carries no
/// date column — parse to an empty map instead of a guess.
///
/// Bounded by the same 32 MiB response cap [`HttpCache`] applies to every fetch (not a
/// meaningfully tight bound on its own); real listings are far smaller (up to ~245 KB /
/// ~2000 anchors observed for a large artifact).
// `date_str` is `find_date_time`'s output: an `is_date_time_shape`-validated all-ASCII
// 16-byte window (`registry.rs:764`), so its `[..10]`/`[11..16]` sub-slices are always char
// boundaries.
fn parse_publish_times(html: &[u8]) -> HashMap<String, PublishTime> {
    let mut map = HashMap::new();
    let text = String::from_utf8_lossy(html);
    let Some(pre) = extract_pre_block(&text) else {
        return map;
    };

    for line in pre.lines() {
        let Some(href) = extract_href(line) else {
            continue;
        };
        // Only directory entries (trailing `/`) are version directories — a sibling file
        // entry (`maven-metadata.xml`, `.md5`, `.sha1`, ...) also carries an href and a
        // date, but is never a version, so keeping it out of the map avoids polluting it
        // with keys that will just never be looked up.
        let Some(version) = href.strip_suffix('/') else {
            continue;
        };
        if version.is_empty() || version == ".." {
            continue;
        }
        let Some(date_str) = find_date_time(line) else {
            continue;
        };
        #[expect(
            clippy::string_slice,
            reason = "`find_date_time` returns an all-ASCII 16-byte window"
        )]
        let rfc3339 = format!("{}T{}:00Z", &date_str[..10], &date_str[11..16]);
        if let Some(published) = PublishTime::parse_rfc3339(&rfc3339) {
            map.insert(version.to_string(), published);
        }
    }

    map
}

/// Slices out the body of the first `<pre>...</pre>` block, case-sensitively (Maven
/// Central and the Gradle Plugin Portal both emit lowercase tags). Returns `None` when no
/// `<pre>` block is present, so a page shaped nothing like a directory listing yields an
/// empty map rather than scanning arbitrary HTML for anchor-shaped text.
// All offsets come from `find` of ASCII tokens (`"<pre"`, `'>'`, `"</pre"`), so every slice
// bound is always a char boundary.
fn extract_pre_block(html: &str) -> Option<&str> {
    let open = html.find("<pre")?;
    #[expect(
        clippy::string_slice,
        reason = "offsets come from `find` of ASCII tokens, so they are char boundaries"
    )]
    let content_start = html[open..].find('>')? + open + 1;
    #[expect(
        clippy::string_slice,
        reason = "offsets come from `find` of ASCII tokens, so they are char boundaries"
    )]
    let close = html[content_start..].find("</pre")?;
    #[expect(
        clippy::string_slice,
        reason = "offsets come from `find` of ASCII tokens, so they are char boundaries"
    )]
    let block = &html[content_start..content_start + close];
    Some(block)
}

/// Extracts an anchor's `href` attribute value from a listing line, ignoring display text.
// Both offsets come from `find` of ASCII tokens (`"href=\""`, `'"'`), so both slice bounds
// are always char boundaries.
fn extract_href(line: &str) -> Option<&str> {
    let idx = line.find("href=\"")?;
    #[expect(
        clippy::string_slice,
        reason = "offsets come from `find` of ASCII tokens, so they are char boundaries"
    )]
    let rest = &line[idx + 6..];
    let end = rest.find('"')?;
    #[expect(
        clippy::string_slice,
        reason = "offsets come from `find` of ASCII tokens, so they are char boundaries"
    )]
    let href = &rest[..end];
    Some(href)
}

/// Finds the first `YYYY-MM-DD HH:MM` substring anywhere in `line`, independent of column
/// alignment or padding. All matched bytes are ASCII, so the returned slice's byte offsets
/// are always valid `str` char boundaries.
// All matched bytes are ASCII (per doc comment above), so this slice's byte offsets are
// always valid char boundaries.
fn find_date_time(line: &str) -> Option<&str> {
    let bytes = line.as_bytes();
    let window = 16; // "YYYY-MM-DD HH:MM"
    if bytes.len() < window {
        return None;
    }
    for (start, candidate) in bytes.windows(window).enumerate() {
        if is_date_time_shape(candidate) {
            #[expect(clippy::string_slice, reason = "the matched window is ASCII")]
            let date_time = &line[start..start + window];
            return Some(date_time);
        }
    }
    None
}

fn is_date_time_shape(b: &[u8]) -> bool {
    matches!(
        b,
        [y1, y2, y3, y4, b'-', m1, m2, b'-', d1, d2, b' ', h1, h2, b':', n1, n2]
            if [y1, y2, y3, y4, m1, m2, d1, d2, h1, h2, n1, n2]
                .iter()
                .all(|c| c.is_ascii_digit())
    )
}

#[derive(Deserialize)]
struct SolrSearchResponse {
    response: SolrSearchBody,
}

#[derive(Deserialize)]
struct SolrSearchBody {
    #[serde(default)]
    docs: Vec<SearchDoc>,
}

#[derive(Deserialize)]
struct SearchDoc {
    g: String,
    a: String,
    #[serde(rename = "latestVersion")]
    latest_version: Option<String>,
}

fn parse_search_response(data: &[u8], limit: usize) -> Result<Vec<ArtifactInfo>> {
    let response: SolrSearchResponse = deps_core::parse_json_checked(data)?;

    let results = response
        .response
        .docs
        .into_iter()
        .take(limit)
        .map(|d| {
            let name = format!("{}:{}", d.g, d.a);
            ArtifactInfo {
                group_id: d.g,
                artifact_id: d.a,
                name: name.into(),
                description: None,
                latest_version: d.latest_version.unwrap_or_default().into(),
                repository: None,
            }
        })
        .collect();

    Ok(results)
}

impl deps_core::Registry for MavenCentralRegistry {
    deps_core::impl_registry_versions_method!(get_versions);
    deps_core::impl_operator_index_methods!(|client, query| client.versions_before(
        query.name.as_str(),
        query.freshness,
        query.deadline
    ));

    fn get_latest_matching<'a>(
        &'a self,
        name: &'a deps_core::PackageName,
        req: &'a deps_core::VersionReq,
        _selection_context: &'a deps_core::SelectionContext,
    ) -> deps_core::ecosystem::BoxFuture<'a, Result<Option<Box<dyn deps_core::Version>>>> {
        Box::pin(async move {
            let version = self
                .get_latest_matching(name.as_str(), req.as_str())
                .await?;
            Ok(version.map(|v| Box::new(v) as Box<dyn deps_core::Version>))
        })
    }

    fn search_raw<'a>(
        &'a self,
        query: &'a str,
        limit: usize,
    ) -> deps_core::ecosystem::BoxFuture<'a, Result<Vec<Box<dyn deps_core::Metadata>>>> {
        Box::pin(async move {
            let results = self.search(query, limit).await?;
            Ok(results
                .into_iter()
                .map(|m| Box::new(m) as Box<dyn deps_core::Metadata>)
                .collect())
        })
    }

    fn select_latest_matching(
        &self,
        versions: &[Box<dyn deps_core::Version>],
        req: &deps_core::VersionReq,
        _selection_context: &deps_core::SelectionContext,
    ) -> Option<usize> {
        // `versions` is `get_versions`'s output, which already moved the maven-metadata.xml
        // `<release>` entry to the front (`move_release_to_front`). Unlike npm's curated
        // `dist-tags.latest`, Maven Central's `<release>`/`<latest>` tags carry no
        // prerelease semantics — they simply track the most recently *deployed* artifact,
        // which can itself be a prerelease. So index 0 is trusted only when it isn't one;
        // otherwise scan for the newest non-prerelease entry. When every version is a
        // prerelease (#340), this does NOT fall back to raw index 0 either — see the
        // version-comparison scan below (M1) — since `move_release_to_front` may have
        // hoisted a `<release>`-tagged prerelease that isn't actually the newest deployed
        // one. This keeps `select_latest_matching` (no I/O, no side channel) agreeing with
        // hover's `is_stable()`-based pick whenever a stable version exists.
        let req_str = req.as_str();
        if deps_core::is_existence_wildcard(req) {
            if versions.is_empty() {
                return None;
            }
            if let Some(idx) = versions.iter().position(|v| !v.is_prerelease()) {
                return Some(idx);
            }
            // FR-002: every version is a prerelease. Don't just trust index 0 here —
            // `move_release_to_front` may have hoisted a `<release>`-tagged prerelease
            // that isn't actually the newest deployed one (M1); scan by actual version
            // comparison instead, same comparator `get_versions` already sorted by.
            return versions
                .iter()
                .enumerate()
                .max_by(|(_, a), (_, b)| {
                    crate::version::compare_versions(
                        a.version_string().as_str(),
                        b.version_string().as_str(),
                    )
                })
                .map(|(idx, _)| idx);
        }
        versions.iter().position(|v| v.version_string() == req_str)
    }

    fn prepare_selection_for<'a>(
        &'a self,
        versions: &'a [Box<dyn deps_core::Version>],
        in_use: &[deps_core::ConcreteVersion],
    ) -> Box<dyn deps_core::PreparedSelection + 'a> {
        Box::new(crate::flavour::FlavouredSelection::new(
            self, versions, in_use,
        ))
    }

    fn build_variant(
        &self,
        version: &deps_core::ConcreteVersion,
    ) -> Option<deps_core::BuildVariant> {
        crate::flavour::build_variant(version.as_str())
    }

    // Maven Central has no retraction concept (`types.rs:98`) — `removal_status`
    // uses the trait's default `Available`. Also covers Gradle, whose `registry()`
    // returns its own instance of this same `MavenCentralRegistry` type (#233).
    fn reports_yanked(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use deps_core::error::{ResolutionFailure, SanitizedRegistryError};
    use std::assert_matches;

    fn freshness(enabled: bool) -> deps_core::FreshnessSettings {
        if enabled {
            deps_core::FreshnessSettings::default()
        } else {
            deps_core::FreshnessSettings::Disabled
        }
    }

    #[test]
    fn test_repo_base_for_group_central() {
        assert_eq!(repo_base_for_group("org.apache.commons"), MAVEN_REPO_BASE);
        assert_eq!(repo_base_for_group("com.example"), MAVEN_REPO_BASE);
        // com.google.protobuf is on Maven Central, not Google Maven
        assert_eq!(repo_base_for_group("com.google.protobuf"), MAVEN_REPO_BASE);
    }

    #[test]
    fn test_repo_base_for_group_google() {
        assert_eq!(repo_base_for_group("androidx.core"), GOOGLE_MAVEN_BASE);
        assert_eq!(
            repo_base_for_group("com.google.firebase.crashlytics"),
            GOOGLE_MAVEN_BASE
        );
        assert_eq!(
            repo_base_for_group("com.google.android.gms"),
            GOOGLE_MAVEN_BASE
        );
        assert_eq!(
            repo_base_for_group("com.google.gms.google-services"),
            GOOGLE_MAVEN_BASE
        );
        assert_eq!(repo_base_for_group("com.android.tools"), GOOGLE_MAVEN_BASE);
    }

    /// Issue #1479 impl-critic: the bare root groupId (no sub-package) is itself a real,
    /// live Maven coordinate for these two — `com.google.firebase` (`firebase-analytics`,
    /// `firebase-bom`, `firebase-auth`) and `com.google.gms` (`google-services`) — not
    /// just a prefix for their sub-packages. Live-verified: Maven Central 404s, Google
    /// Maven 200s with a `<licenses>` block for both. A dot-terminated-prefix
    /// `starts_with` check rejects the bare root (it's shorter than the prefix string),
    /// silently falling through to Maven Central and 404ing — exactly the #1479 bug this
    /// fix targets, reintroduced one level down.
    #[test]
    fn test_repo_base_for_group_google_bare_root() {
        assert_eq!(
            repo_base_for_group("com.google.firebase"),
            GOOGLE_MAVEN_BASE
        );
        assert_eq!(repo_base_for_group("com.google.gms"), GOOGLE_MAVEN_BASE);
        assert_eq!(repo_base_for_group("androidx"), GOOGLE_MAVEN_BASE);
        assert_eq!(repo_base_for_group("com.android"), GOOGLE_MAVEN_BASE);
        assert_eq!(repo_base_for_group("com.google.android"), GOOGLE_MAVEN_BASE);
    }

    /// A group that merely shares a root's characters without the required `.` boundary
    /// must not be mistaken for that root (e.g. `com.android2.foo` is not `com.android`).
    #[test]
    fn test_repo_base_for_group_rejects_partial_root_match() {
        assert_eq!(repo_base_for_group("com.android2.foo"), MAVEN_REPO_BASE);
        assert_eq!(repo_base_for_group("androidxtra"), MAVEN_REPO_BASE);
    }

    #[test]
    fn test_package_url_central() {
        assert_eq!(
            package_url("org.apache.commons:commons-lang3"),
            "https://central.sonatype.com/artifact/org.apache.commons/commons-lang3"
        );
    }

    #[test]
    fn test_package_url_google() {
        assert_eq!(
            package_url("androidx.core:core-ktx"),
            "https://maven.google.com/web/index.html#androidx.core:core-ktx"
        );
        assert_eq!(
            package_url("com.google.firebase.crashlytics:firebase-crashlytics"),
            "https://maven.google.com/web/index.html#com.google.firebase.crashlytics:firebase-crashlytics"
        );
    }

    #[test]
    fn test_package_url_no_colon() {
        let url = package_url("bad");
        assert!(url.contains("search.maven") || url.contains("sonatype.com"));
    }

    #[test]
    fn test_package_url_encodes_malicious_group_and_artifact() {
        let url = package_url("evil)[:pkg](x");
        assert!(!url.contains('('));
        assert!(!url.contains(')'));
        assert!(!url.contains('['));
        assert!(!url.contains(']'));
    }

    #[test]
    fn test_package_url_google_encodes_malicious_group_and_artifact() {
        let url = package_url("androidx.evil)[:pkg](x");
        assert!(url.contains("maven.google.com"));
        assert!(!url.contains('('));
        assert!(!url.contains(')'));
        assert!(!url.contains('['));
        assert!(!url.contains(']'));
    }

    // #758: the generic newline/autolink/percent hostile-payload check this test used to
    // provide is now covered for every ecosystem by Layer 1 (`deps-lsp`'s
    // `test_registered_ecosystems_universal_invariants`) and, at the per-crate level, by
    // `formatter.rs`'s `test_package_url_hostile_display_link_payload_is_safe` (which
    // exercises this exact `package_url` function through `MavenFormatter::package_url`).
    // `test_package_url_encodes_malicious_group_and_artifact`/`_google_...` above stay
    // hand-written: the shared hostile fixture does contain a `:` (from its embedded
    // `https://`), so it exercises this function's `groupId:artifactId` split branch too —
    // but its `groupId` half never matches a `GOOGLE_GROUP_ROOTS` entry, so it never reaches
    // the Google-routing branch `_google_encodes_malicious_group_and_artifact` covers. Both
    // hand-written tests also assert general bracket-safety properties rather than pinning
    // an exact encoded string, which is why they stay separate from
    // `formatter_conformance!`'s literal `package_url` pair list.

    #[test]
    fn test_metadata_urls_library_never_reaches_plugin_portal() {
        for build_tool in [BuildTool::Maven, BuildTool::Gradle] {
            let urls = metadata_urls(build_tool, "org.apache.commons:commons-lang3").unwrap();
            assert_eq!(urls.len(), 1);
            assert!(urls[0].starts_with(MAVEN_REPO_BASE));
        }
    }

    #[test]
    fn test_metadata_urls_plugin_marker_by_build_tool() {
        let name = "com.example.plug:com.example.plug.gradle.plugin";
        assert_eq!(metadata_urls(BuildTool::Maven, name).unwrap().len(), 1);
        let urls = metadata_urls(BuildTool::Gradle, name).unwrap();
        assert_eq!(urls.len(), 2);
        assert!(urls[1].starts_with(GRADLE_PLUGIN_PORTAL_BASE));
    }

    #[test]
    fn test_metadata_urls_foreign_marker_suffix_stays_on_central() {
        let urls = metadata_urls(BuildTool::Gradle, "com.corp:internal.gradle.plugin").unwrap();
        assert_eq!(urls.len(), 1);
    }

    /// Fetches the marker `a.b:a.b.gradle.plugin` from mocked Central and Plugin Portal,
    /// each answering with a status and the versions of its metadata, the last one being
    /// its `<release>`.
    async fn marker_versions(
        central: (usize, &[&str]),
        portal: (usize, &[&str]),
    ) -> Result<Vec<String>> {
        let path = "/a/b/a.b.gradle.plugin/maven-metadata.xml";
        let mut servers = Vec::new();
        for (status, versions) in [central, portal] {
            let list = versions.join("</version><version>");
            let release = versions.last().copied().unwrap_or_default();
            let mut server = mockito::Server::new_async().await;
            server
                .mock("GET", path)
                .with_status(status)
                .with_body(format!(
                    "<metadata><versioning><release>{release}</release><versions><version>{list}</version></versions></versioning></metadata>"
                ))
                .create_async()
                .await;
            servers.push(server);
        }
        let registry = MavenCentralRegistry::for_gradle(Arc::new(HttpCache::new()))
            .with_central_base_for_test(servers[0].url())
            .with_portal_base_for_test(servers[1].url());
        let found = registry.get_versions("a.b:a.b.gradle.plugin").await?;
        Ok(found.iter().map(|v| v.version.to_string()).collect())
    }

    /// Central's marker metadata can start later than the Plugin Portal's.
    #[tokio::test]
    async fn test_plugin_marker_versions_are_merged() {
        let found = marker_versions((200, &["1.7.0", "2.0.0"]), (200, &["1.5.0", "1.7.0"])).await;
        assert_eq!(found.unwrap(), ["2.0.0", "1.7.0", "1.5.0"]);
    }

    /// An older `<release>` in one repository must not displace a newer one in the other.
    #[tokio::test]
    async fn test_plugin_marker_keeps_the_higher_release() {
        let central_newer = marker_versions((200, &["2.0.0"]), (200, &["1.5.0"])).await;
        assert_eq!(central_newer.unwrap(), ["2.0.0", "1.5.0"]);
        let portal_newer = marker_versions((200, &["1.5.0"]), (200, &["2.0.0"])).await;
        assert_eq!(portal_newer.unwrap(), ["2.0.0", "1.5.0"]);
    }

    #[tokio::test]
    async fn test_plugin_marker_missing_from_one_repository() {
        let portal_only = marker_versions((404, &[]), (200, &["1.0"])).await;
        assert_eq!(portal_only.unwrap(), ["1.0"]);
        let central_only = marker_versions((200, &["1.0"]), (404, &[])).await;
        assert_eq!(central_only.unwrap(), ["1.0"]);
    }

    #[tokio::test]
    async fn test_plugin_marker_partial_failure_is_an_error() {
        assert!(
            marker_versions((200, &["2.0.0"]), (500, &[]))
                .await
                .is_err()
        );
        assert!(
            marker_versions((500, &[]), (200, &["1.5.0"]))
                .await
                .is_err()
        );
        let absent = marker_versions((404, &[]), (404, &[])).await;
        assert!(absent.unwrap_err().is_not_found());
    }

    #[test]
    fn test_select_latest_matching_wildcard_prerelease_only() {
        use deps_core::{Registry, SelectionContext, VersionReq};

        let registry = MavenCentralRegistry::new(Arc::new(HttpCache::new()));
        let versions: Vec<Box<dyn deps_core::Version>> = vec![Box::new(MavenVersion {
            version: "1.0.0-SNAPSHOT".into(),
            published_at: None,
        })];
        for req in ["*", ""] {
            let picked = registry.select_latest_matching(
                &versions,
                &VersionReq::new(req),
                &SelectionContext::default(),
            );
            assert_eq!(picked, Some(0));
        }
    }

    #[test]
    fn test_metadata_urls_google_has_one_url() {
        let urls = metadata_urls(BuildTool::Maven, "androidx.core:core-ktx").unwrap();
        assert_eq!(urls.len(), 1);
        assert_eq!(
            urls[0],
            "https://dl.google.com/dl/android/maven2/androidx/core/core-ktx/maven-metadata.xml"
        );

        let urls = metadata_urls(
            BuildTool::Maven,
            "com.google.firebase.crashlytics:firebase-crashlytics",
        )
        .unwrap();
        assert_eq!(urls.len(), 1);
        assert_eq!(
            urls[0],
            "https://dl.google.com/dl/android/maven2/com/google/firebase/crashlytics/firebase-crashlytics/maven-metadata.xml"
        );
    }

    #[test]
    fn test_metadata_urls_no_colon() {
        assert!(metadata_urls(BuildTool::Maven, "bad").unwrap().is_empty());
    }

    /// #702: an empty `.`-separated groupId component (`com..evil`) must be rejected, not
    /// collapsed into an empty path segment (`com//evil`) by a naive `.replace('.', "/")`.
    #[test]
    fn test_metadata_urls_rejects_empty_group_component() {
        assert_rejected_as_not_found(metadata_urls(BuildTool::Maven, "com..evil:artifact"));
    }

    /// #702: an all-dot groupId (`...`) splits into only empty components and must be
    /// rejected — it is not caught by the whole-string dot-segment check alone, since `...`
    /// is neither exactly `.` nor `..`.
    #[test]
    fn test_metadata_urls_rejects_all_dot_group() {
        assert_rejected_as_not_found(metadata_urls(BuildTool::Maven, "...:artifact"));
    }

    /// #702/M3: the shared helper must keep the existing 128-byte whole-string length cap,
    /// not just per-component validation — a multi-segment groupId whose *total* length
    /// exceeds 128 bytes must still be rejected even though each individual segment is
    /// short enough to pass on its own.
    #[test]
    fn test_metadata_urls_rejects_over_length_multi_segment_group() {
        let long_group = std::iter::repeat_n("a".repeat(20), 10)
            .collect::<Vec<_>>()
            .join(".");
        assert!(long_group.len() > 128);
        assert_rejected_as_not_found(metadata_urls(
            BuildTool::Maven,
            &format!("{long_group}:artifact"),
        ));
    }

    /// #702: a dotless groupId (`junit`) is a normal, valid case — it splits to a single
    /// segment and must resolve exactly as before.
    #[test]
    fn test_metadata_urls_accepts_dotless_group() {
        let urls = metadata_urls(BuildTool::Maven, "junit:junit").unwrap();
        assert_eq!(
            urls[0],
            "https://repo1.maven.org/maven2/junit/junit/maven-metadata.xml"
        );
    }

    /// #366: a rejected coordinate must surface specifically as `PackageNotFound`, not
    /// merely *some* error — `DepsError::is_not_found()` (checked by
    /// `deps-lsp/src/document/lifecycle.rs`) is what keeps the diagnostic classified as
    /// "Unknown package" rather than "Registry lookup failed", and is also what makes
    /// `generate_hover`'s `.ok()?` chain return `None` the same way it already does for a
    /// genuine 404.
    fn assert_rejected_as_not_found(result: Result<Vec<String>>) {
        let err = result.expect_err("rejected coordinate must be Err");
        assert_matches!(
            err,
            DepsError::PackageNotFound { .. },
            "expected PackageNotFound, got {err:?}"
        );
        assert!(err.is_not_found());
    }

    /// #349: `com.example:../../../admin` (confirmed live) must not escape the `maven2`
    /// prefix via the artifact_id segment. The fix rejects the coordinate outright
    /// (`is_safe_maven_coordinate_segment` gate) rather than attempting to
    /// escape/percent-encode it, so the correct regression assertion is that *no* metadata
    /// URL is built at all — there is structurally nothing left for a
    /// `url::Url::parse` check to validate once the request itself is suppressed.
    ///
    /// #366: the rejection is a distinct error (`PackageNotFound`), not the same empty-list
    /// case as a malformed `groupId:artifactId` pair — this is what lets hover distinguish
    /// "not found" from a security-gated coordinate and return `None` for both.
    #[test]
    fn test_metadata_urls_rejects_path_traversal_artifact_id() {
        assert_rejected_as_not_found(metadata_urls(
            BuildTool::Maven,
            "com.example:../../../admin",
        ));
    }

    /// #349: same guard, but the traversal sits in the groupId segment instead.
    #[test]
    fn test_metadata_urls_rejects_path_traversal_group_id() {
        assert_rejected_as_not_found(metadata_urls(BuildTool::Maven, "../../../admin:artifact"));
    }

    /// M1 (impl-critic): a literal `..` artifactId is made only of otherwise-allowed
    /// characters (`is_safe_maven_coordinate_segment`'s charset permits `.`), so it used to
    /// slip past the gate even though it is not a real Maven coordinate segment —
    /// `metadata_urls("com.example:..")` collapsed to `/maven2/com/maven-metadata.xml`,
    /// dropping the `example`/artifactId path components via dot-segment normalization.
    /// Confined to the `maven2` prefix (not a breakout, per the critique), but must still
    /// be rejected outright like any other dot-segment gate in this PR.
    #[test]
    fn test_metadata_urls_rejects_literal_dot_dot_artifact_id() {
        assert_rejected_as_not_found(metadata_urls(BuildTool::Maven, "com.example:.."));
        assert_rejected_as_not_found(metadata_urls(BuildTool::Maven, "a:.."));
    }

    /// M1: same guard for a literal `.` artifactId/groupId.
    #[test]
    fn test_metadata_urls_rejects_literal_dot_segment() {
        assert_rejected_as_not_found(metadata_urls(BuildTool::Maven, "com.example:."));
        assert_rejected_as_not_found(metadata_urls(BuildTool::Maven, ".:artifact"));
    }

    /// #365 regression sweep: exercises the real production, self-gating `metadata_urls`
    /// sink against the shared adversarial input set (varying artifactId, then groupId),
    /// guarding against a 6th recurrence of #349's defect class.
    #[test]
    fn test_metadata_urls_dot_segment_sweep() {
        deps_core::test_util::assert_dot_segment_gated_or_contained(
            |seg| {
                metadata_urls(BuildTool::Maven, &format!("com.example:{seg}"))
                    .ok()
                    .and_then(|urls| urls.into_iter().next())
            },
            "repo1.maven.org",
            "/maven2/",
        );
        deps_core::test_util::assert_dot_segment_gated_or_contained(
            |seg| {
                metadata_urls(BuildTool::Maven, &format!("{seg}:artifact"))
                    .ok()
                    .and_then(|urls| urls.into_iter().next())
            },
            "repo1.maven.org",
            "/maven2/",
        );
    }

    /// #349: a legitimate coordinate must still resolve to a URL confined to the
    /// `maven2` (or Gradle Plugin Portal) prefix — verified structurally via
    /// `url::Url::parse`, not a raw-string `contains` check, so a future regression that
    /// reintroduces unescaped interpolation without breaking the existing exact-string
    /// tests would still be caught here.
    #[test]
    fn test_metadata_urls_parsed_url_stays_within_maven2_prefix() {
        let urls = metadata_urls(BuildTool::Maven, "org.apache.commons:commons-lang3").unwrap();
        let parsed = url::Url::parse(&urls[0]).unwrap();
        let segments: Vec<&str> = parsed.path_segments().unwrap().collect();
        assert_eq!(
            segments,
            vec![
                "maven2",
                "org",
                "apache",
                "commons",
                "commons-lang3",
                "maven-metadata.xml"
            ]
        );
    }

    #[test]
    fn test_parse_metadata_xml() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<metadata>
  <groupId>org.apache.commons</groupId>
  <artifactId>commons-lang3</artifactId>
  <versioning>
    <latest>3.14.0</latest>
    <release>3.14.0</release>
    <versions>
      <version>3.12.0</version>
      <version>3.13.0</version>
      <version>3.14.0</version>
    </versions>
  </versioning>
</metadata>"#;

        let (versions, release) = parse_metadata_xml(xml.as_bytes()).unwrap();
        assert_eq!(versions.len(), 3);
        assert_eq!(versions[0].version, "3.14.0");
        assert_eq!(versions[1].version, "3.13.0");
        assert_eq!(versions[2].version, "3.12.0");
        assert_eq!(release.as_deref(), Some("3.14.0"));
    }

    #[test]
    fn test_parse_metadata_xml_empty() {
        let xml = r#"<?xml version="1.0"?><metadata><versioning><versions></versions></versioning></metadata>"#;
        let (versions, release) = parse_metadata_xml(xml.as_bytes()).unwrap();
        assert!(versions.is_empty());
        assert!(release.is_none());
    }

    #[test]
    fn test_parse_metadata_xml_legacy_versions_release_wins() {
        // Guava scenario: legacy bare-qualifier r03-r09 releases must sort below
        // properly-formed numeric releases, and <release> is authoritative for latest stable.
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<metadata>
  <groupId>com.google.guava</groupId>
  <artifactId>guava</artifactId>
  <versioning>
    <latest>33.5.0-jre</latest>
    <release>33.5.0-jre</release>
    <versions>
      <version>r03</version>
      <version>r05</version>
      <version>r09</version>
      <version>14.0</version>
      <version>33.4.0-jre</version>
      <version>33.5.0-jre</version>
    </versions>
  </versioning>
</metadata>"#;

        let (versions, release) = parse_metadata_xml(xml.as_bytes()).unwrap();
        assert_eq!(versions.len(), 6);
        assert_eq!(release.as_deref(), Some("33.5.0-jre"));

        let ordered: Vec<&str> = versions.iter().map(|v| v.version.as_str()).collect();
        assert_eq!(
            ordered,
            vec!["33.5.0-jre", "33.4.0-jre", "14.0", "r09", "r05", "r03"],
            "numeric releases must sort above legacy bare qualifiers"
        );
    }

    #[test]
    fn test_parse_metadata_xml_mixed_segment_count_sort_does_not_panic() {
        // C1 regression guard: an artifact publishing both a 2- and 3-segment
        // spelling of the same release plus a same-base above-release
        // qualifier build used to make compare_versions a non-total order
        // (#182's absent-as-zero rule collided with qualifier ranking at the
        // flat segment index), which panics `Vec::sort_by`'s total-order
        // detector. compare_versions must stay total-order; range/interval
        // normalization lives in compare_versions_for_range instead.
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<metadata>
  <groupId>com.example</groupId>
  <artifactId>widget</artifactId>
  <versioning>
    <versions>
      <version>1.0</version>
      <version>1.0.0</version>
      <version>1.0-jre</version>
    </versions>
  </versioning>
</metadata>"#;

        let (versions, _release) = parse_metadata_xml(xml.as_bytes()).unwrap();
        let ordered: Vec<&str> = versions.iter().map(|v| v.version.as_str()).collect();
        assert_eq!(ordered, vec!["1.0.0", "1.0-jre", "1.0"]);
    }

    #[test]
    fn test_parse_metadata_xml_qualifier_zero_digit_run_sort_does_not_panic() {
        // #934 regression guard, at the level the panic actually occurred:
        // parse_metadata_xml's own sort_by call (descending, unlike a plain
        // ascending sort_by) over enough <version> entries to exercise
        // driftsort's merge path. compare_qualifier_tokens used to normalize
        // a zero-digit-run token (the "0" in "0ga") as equal to a missing
        // one while ranking it strictly against an Alpha token, producing
        // "1.0-ga" == "1.0", "1.0" == "1.0-0ga", but "1.0-ga" < "1.0-0ga" —
        // a total-order violation `Vec::sort_by` panics on.
        let versions_xml: String = (0..6)
            .map(|_| {
                "<version>0.0-ga</version><version>0.0</version><version>0.0-0ga</version>\
                 <version>1.0-ga</version><version>1.0</version><version>1.0-0ga</version>"
            })
            .collect();
        let xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<metadata>
  <groupId>com.example</groupId>
  <artifactId>widget</artifactId>
  <versioning>
    <versions>
      {versions_xml}
    </versions>
  </versioning>
</metadata>"#
        );

        let (versions, _release) = parse_metadata_xml(xml.as_bytes()).unwrap();
        assert_eq!(versions.len(), 36);
    }

    /// Minor item: malformed XML must surface as an error, not silently return a truncated
    /// `versions` list — a truncation could itself drop a real, installable version out of
    /// `available`, the exact false-positive class this PR's diagnostic guards against.
    #[test]
    fn test_parse_metadata_xml_malformed_returns_error_instead_of_silent_truncation() {
        let xml = b"<metadata><versioning><versions><version>1.0.0</version></versions></wrong></metadata>";
        let result = parse_metadata_xml(xml);
        assert!(result.is_err());
    }

    /// #1249: `quick_xml`'s `IllFormed::MismatchedEndTag` embeds the raw tag-name text
    /// verbatim in its `Display` output, so a credential-shaped tag name in a malformed
    /// `maven-metadata.xml` response must be redacted before reaching `DepsError::ParseError`,
    /// the same way the `deps-nuget`/`toml_span`/`yaml_rust2` parse-error sites already are
    /// (#1240/#1241/#1243). Mirrors `deps-nuget`'s
    /// `test_parse_mismatched_end_tag_error_redacts_credential`.
    #[test]
    fn test_parse_metadata_xml_mismatched_end_tag_error_redacts_credential() {
        let xml =
            b"<metadata><https://svcacct:ghp_SUPERSECRETTOKEN123@pkg.internal.corp/x ></metadata>";

        let error = parse_metadata_xml(xml).unwrap_err();
        assert_matches!(error, DepsError::ParseError { .. }, "{error:?}");
        let message = error.to_string();

        assert!(!message.contains("ghp_SUPERSECRETTOKEN123"));
        assert!(!message.contains("svcacct"));
        assert!(message.contains("pkg.internal.corp"));
        // Positively proves the redaction branch fired, not just that the credential is
        // absent (mirrors #1240 M5's convention).
        assert!(message.contains("***@"));
    }

    /// #698: a `maven-metadata.xml` flooded with more `<version>` entries than
    /// `MAX_METADATA_VERSIONS` must return `Err`, not a truncated `Ok` list — a silent
    /// truncation here would reintroduce exactly the "real version missing from
    /// `available`" false-positive class this function's own doc explains it returns
    /// `Err` to avoid.
    #[test]
    fn test_parse_metadata_xml_exceeding_version_cap_returns_error() {
        let mut xml = String::from("<metadata><versioning><versions>");
        for i in 0..=deps_core::xml_bounds::MAX_METADATA_VERSIONS {
            xml.push_str(&format!("<version>1.0.{i}</version>"));
        }
        xml.push_str("</versions></versioning></metadata>");
        let result = parse_metadata_xml(xml.as_bytes());
        assert_matches!(
            result,
            Err(DepsError::BudgetExceeded(LookupBudget::Scan)),
            "expected the scan budget error, got {result:?}"
        );
    }

    /// The per-attempt search timeout is the typed time budget, not a cache error.
    #[tokio::test(start_paused = true)]
    async fn test_search_with_retry_timeout_is_a_typed_time_budget_error() {
        let result = search_with_retry(
            || async {
                tokio::time::sleep(Duration::from_secs(60)).await;
                Ok(Bytes::new())
            },
            || None,
        )
        .await;

        assert_matches!(
            result,
            Err(DepsError::BudgetExceeded(LookupBudget::Time)),
            "{result:?}"
        );
    }

    #[test]
    fn test_parse_search_response() {
        let json = r#"{
            "response": {
                "numFound": 2,
                "docs": [
                    {"g": "org.apache.commons", "a": "commons-lang3", "latestVersion": "3.14.0"},
                    {"g": "org.apache.commons", "a": "commons-math3", "latestVersion": "3.6.1"}
                ]
            }
        }"#;

        let results = parse_search_response(json.as_bytes(), 10).unwrap();
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].name, "org.apache.commons:commons-lang3");
        assert_eq!(results[0].latest_version, "3.14.0");
    }

    // #758: the shared JSON-nesting-depth cap, replacing
    // test_parse_search_response_nesting_at_max_depth_accepted/_over_max_depth_rejected.
    deps_core::json_depth_conformance! {
        mod maven_json_depth_conformance;
        parse: |bytes: &[u8]| parse_search_response(bytes, 10);
        wrap: |nested: &str| format!(r#"{{"response": {{"docs": []}}, "extra": {nested}}}"#);
    }

    /// Manual live probe against the real endpoint (#274) — NOT deterministic
    /// regression coverage: `solrsearch`'s live health varies run to run, so this can
    /// pass or fail independently of whether `search_with_retry`'s logic is correct.
    /// Deterministic coverage for the retry/timeout/backoff/stale-fallback mechanics
    /// lives in the `search_with_retry` tests below, which use fakes under
    /// `tokio::time::pause` and don't depend on network health. Run this one manually
    /// via `cargo test -p deps-maven -- --ignored` to sanity-check against the real
    /// endpoint.
    #[tokio::test]
    #[ignore = "requires network access"]
    async fn test_search_real_guava() {
        let cache = Arc::new(HttpCache::new());
        let registry = MavenCentralRegistry::new(cache);
        let results = registry.search("guava", 20).await.unwrap();

        assert!(!results.is_empty());
        assert!(
            results
                .iter()
                .any(|r| r.group_id == "com.google.guava" && r.artifact_id == "guava")
        );
    }

    /// S1 guard rail: a total-failure `search` call (no stale cache to fall back
    /// on) must take longer than `deps-lsp`'s completion deadline, so that deadline's
    /// own timeout fires first and takes its existing skip-fallback path, rather than
    /// `search` finishing fast with an empty/error result the caller cannot
    /// distinguish from "genuinely no results" (see [`SEARCH_ATTEMPT_TIMEOUTS`]'s doc).
    #[cfg(feature = "lsp-responses")]
    #[test]
    fn test_search_attempt_budget_exceeds_completion_search_timeout() {
        let attempts_total: Duration = SEARCH_ATTEMPT_TIMEOUTS.iter().sum();
        let delays_total = SEARCH_RETRY_DELAY * (SEARCH_ATTEMPT_TIMEOUTS.len() as u32 - 1);
        assert!(
            attempts_total + delays_total > deps_core::completion::COMPLETION_SEARCH_TIMEOUT,
            "search's worst-case retry budget must outlast the completion \
             handler's own timeout (#274/S1)"
        );
    }

    /// R4 (code review of #274/S1's guard): the constant-arithmetic assertion in
    /// `test_search_attempt_budget_exceeds_completion_search_timeout` holds even under
    /// a fast-failing retryable error, where the invariant it's meant to guard doesn't
    /// actually apply (see [`SEARCH_ATTEMPT_TIMEOUTS`]'s doc). This test exercises the
    /// actual hang-mode behavior instead: a total-failure `search_with_retry` call (no
    /// stale cache) must not resolve before `COMPLETION_SEARCH_TIMEOUT` elapses.
    #[cfg(feature = "lsp-responses")]
    #[tokio::test(start_paused = true)]
    async fn test_search_with_retry_total_failure_outlasts_completion_search_timeout() {
        let start = tokio::time::Instant::now();
        let result = search_with_retry(
            || async {
                tokio::time::sleep(Duration::from_secs(60)).await;
                Ok(Bytes::new())
            },
            || None,
        )
        .await;

        assert!(result.is_err());
        assert!(
            start.elapsed() >= deps_core::completion::COMPLETION_SEARCH_TIMEOUT,
            "a total-failure call must not resolve before the completion handler's own \
             timeout does (#274/S1), elapsed={:?}",
            start.elapsed()
        );
    }

    /// #282 gap 2: the request URL (which doubles as `HttpCache`'s cache key) must not
    /// vary with the caller's requested `limit`, so a `limit=50` fallback search can
    /// reuse a `limit=20` primary search's cached/stale result for the same query.
    #[test]
    fn test_search_url_is_limit_independent() {
        assert_eq!(
            search_url("commons-lang3"),
            "https://search.maven.org/solrsearch/select?q=commons-lang3&rows=50&wt=json"
        );
    }

    #[test]
    fn test_is_recently_failed_true_within_ttl() {
        let failures = DashMap::new();
        failures.insert("guava".to_string(), tokio::time::Instant::now());
        assert!(is_recently_failed(&failures, "guava"));
    }

    #[test]
    fn test_is_recently_failed_false_for_unknown_query() {
        let failures = DashMap::new();
        assert!(!is_recently_failed(&failures, "guava"));
    }

    /// #282 gap 1: an expired entry must not keep suppressing live attempts forever —
    /// once `RECENT_FAILURE_TTL` has passed, a legitimate retry is allowed again.
    #[tokio::test(start_paused = true)]
    async fn test_is_recently_failed_false_after_ttl_expires() {
        let failures = DashMap::new();
        failures.insert("guava".to_string(), tokio::time::Instant::now());

        tokio::time::advance(RECENT_FAILURE_TTL + Duration::from_millis(1)).await;

        assert!(!is_recently_failed(&failures, "guava"));
    }

    /// #282 gap 1: `record_search_failure` must not let `failures` grow unbounded —
    /// already-expired entries for other queries are pruned on every new failure.
    #[tokio::test(start_paused = true)]
    async fn test_record_search_failure_prunes_expired_entries() {
        let failures = DashMap::new();
        record_search_failure(&failures, "old-query");
        assert_eq!(failures.len(), 1);

        tokio::time::advance(RECENT_FAILURE_TTL + Duration::from_millis(1)).await;
        record_search_failure(&failures, "new-query");

        assert_eq!(failures.len(), 1);
        assert!(failures.contains_key("new-query"));
        assert!(!failures.contains_key("old-query"));
    }

    #[test]
    fn test_record_search_success_clears_failure() {
        let failures = DashMap::new();
        failures.insert("guava".to_string(), tokio::time::Instant::now());

        record_search_success(&failures, "guava");

        assert!(!failures.contains_key("guava"));
    }

    #[test]
    fn test_record_search_success_on_unknown_query_is_a_no_op() {
        let failures = DashMap::new();
        record_search_success(&failures, "guava");
        assert!(failures.is_empty());
    }

    /// #282 gap 1: a query that just failed live short-circuits the next `search`
    /// call for the same query with no network attempt — the returned error names the
    /// suppression explicitly, distinguishing it from a real HTTP/timeout failure.
    #[tokio::test]
    async fn test_search_short_circuits_on_recent_failure() {
        let cache = Arc::new(HttpCache::new());
        let registry = MavenCentralRegistry::new(cache);
        registry
            .recent_search_failures
            .insert("guava".to_string(), tokio::time::Instant::now());

        let err = registry.search("guava", 20).await.unwrap_err();

        assert_matches!(err, DepsError::RecentlyFailed, "got {err:?}");
    }

    /// The typed budget errors stay retry-classified as the untyped cache errors they replaced: the
    /// search retry loop retries a timed-out attempt and a scan overrun alike.
    #[test]
    fn test_budget_overruns_are_retryable() {
        assert!(is_retryable_error(&DepsError::BudgetExceeded(
            LookupBudget::Time
        )));
        assert!(is_retryable_error(&DepsError::BudgetExceeded(
            LookupBudget::Scan
        )));
    }

    /// A suppression sent nothing, so a retry would be suppressed again.
    #[test]
    fn test_recently_failed_suppression_is_not_retried() {
        assert!(!is_retryable_error(&DepsError::RecentlyFailed));
    }

    fn http_status(status: u16) -> DepsError {
        DepsError::HttpStatus {
            url: "https://repo.example/solrsearch".into(),
            status,
        }
    }

    fn registry_error(source: SanitizedRegistryError) -> DepsError {
        DepsError::RegistryError {
            package: RedactedUrl::new("https://repo.example/solrsearch"),
            source,
        }
    }

    #[test]
    fn test_retry_allowlist_http_status_boundaries() {
        assert!(!is_retryable_error(&http_status(404)));
        assert!(!is_retryable_error(&http_status(429)));
        assert!(!is_retryable_error(&http_status(499)));
        assert!(is_retryable_error(&http_status(500)));
        assert!(is_retryable_error(&http_status(503)));
        assert!(is_retryable_error(&http_status(599)));
        assert!(!is_retryable_error(&http_status(600)));
    }

    #[tokio::test]
    async fn test_retry_allowlist_retries_endpoint_transport_failures() {
        let error = registry_error(SanitizedRegistryError::endpoint_failure_for_test().await);
        assert_eq!(error.origin(), ErrorOrigin::Endpoint);
        assert!(is_retryable_error(&error));
    }

    #[test]
    fn test_retry_allowlist_does_not_retry_dns_failures() {
        for failure in [
            ResolutionFailure::NoAddresses,
            ResolutionFailure::LookupFailed,
        ] {
            let error = registry_error(failure.into());
            assert_eq!(error.origin(), ErrorOrigin::Unattributed);
            assert!(!is_retryable_error(&error));
        }
    }

    #[test]
    fn test_retry_allowlist_does_not_retry_an_unparseable_200() {
        let error = parse_search_response(b"<html>proxy error page</html>", 20).unwrap_err();
        assert_matches!(error, DepsError::Json(_));
        assert!(!is_retryable_error(&error));
    }

    #[test]
    fn test_retry_allowlist_does_not_retry_configuration_faults() {
        assert!(!is_retryable_error(&DepsError::Io(std::io::Error::other(
            "misconfigured"
        ))));
    }

    /// Issue #483 M2: an offline block must not poison `recent_search_failures` — unlike a
    /// genuine registry failure, it says nothing about whether `query` itself is broken, and
    /// `RECENT_FAILURE_TTL` would otherwise leave search silently short-circuited for a
    /// while after `network.offline` flips back to `false`.
    #[tokio::test]
    async fn test_search_offline_does_not_poison_recent_failures() {
        let cache = Arc::new(HttpCache::new());
        cache.set_offline(deps_core::NetworkMode::Offline);
        let registry = MavenCentralRegistry::new(cache);

        let err = registry.search("guava", 20).await.unwrap_err();

        assert!(err.is_offline(), "expected Offline, got {err:?}");
        assert!(
            registry.recent_search_failures.is_empty(),
            "an offline block must not be recorded as a search failure"
        );
    }

    /// #282 S1: `parse_search_response` is the sole trim mechanism now that the request
    /// URL always asks for `SEARCH_CACHE_ROWS` regardless of the caller's `limit` — a
    /// caller asking for fewer results than the response contains must still get back
    /// only what it asked for.
    #[test]
    fn test_parse_search_response_trims_to_limit() {
        let json = r#"{
            "response": {
                "numFound": 2,
                "docs": [
                    {"g": "org.apache.commons", "a": "commons-lang3", "latestVersion": "3.14.0"},
                    {"g": "org.apache.commons", "a": "commons-math3", "latestVersion": "3.6.1"}
                ]
            }
        }"#;

        let results = parse_search_response(json.as_bytes(), 1).unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].name, "org.apache.commons:commons-lang3");
    }

    #[tokio::test(start_paused = true)]
    async fn test_search_with_retry_first_attempt_fails_second_succeeds() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let calls = AtomicUsize::new(0);
        let result = search_with_retry(
            || {
                let n = calls.fetch_add(1, Ordering::SeqCst);
                async move {
                    if n == 0 {
                        Err(DepsError::HttpStatus {
                            url: "https://repo.example/solrsearch".into(),
                            status: 503,
                        })
                    } else {
                        Ok(Bytes::from_static(b"ok"))
                    }
                }
            },
            || None,
        )
        .await;

        assert_eq!(result.unwrap(), Bytes::from_static(b"ok"));
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn test_search_with_retry_all_attempts_timeout_no_cache_returns_error() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let calls = AtomicUsize::new(0);
        let result = search_with_retry(
            || {
                calls.fetch_add(1, Ordering::SeqCst);
                async {
                    tokio::time::sleep(Duration::from_secs(60)).await;
                    Ok(Bytes::new())
                }
            },
            || None,
        )
        .await;

        assert!(result.is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    /// #274/S2: a hung live attempt must not prevent a known-good stale cached result
    /// from being served, and it must be served after the *first* failed attempt, not
    /// only once every attempt is exhausted (see `search_with_retry`'s doc for why).
    #[tokio::test(start_paused = true)]
    async fn test_search_with_retry_serves_stale_cache_after_first_timeout() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let calls = AtomicUsize::new(0);
        let result = search_with_retry(
            || {
                calls.fetch_add(1, Ordering::SeqCst);
                async {
                    tokio::time::sleep(Duration::from_secs(60)).await;
                    Ok(Bytes::new())
                }
            },
            || Some(Bytes::from_static(b"stale")),
        )
        .await;

        assert_eq!(result.unwrap(), Bytes::from_static(b"stale"));
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "stale cache should short-circuit after the first failed attempt, not wait \
             for both"
        );
    }

    /// #274/M1: a 4xx (e.g. malformed query, or 429 rate-limiting) must not be retried
    /// immediately — retrying 429 specifically would add to the load suspected of
    /// triggering the rate limit in the first place.
    #[tokio::test]
    async fn test_search_with_retry_4xx_status_is_not_retried() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let calls = AtomicUsize::new(0);
        let result = search_with_retry(
            || {
                calls.fetch_add(1, Ordering::SeqCst);
                async {
                    Err(DepsError::HttpStatus {
                        url: MAVEN_SEARCH_BASE.into(),
                        status: 400,
                    })
                }
            },
            || None,
        )
        .await;

        assert!(result.is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn test_search_with_retry_5xx_status_is_retried() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let calls = AtomicUsize::new(0);
        let result = search_with_retry(
            || {
                let n = calls.fetch_add(1, Ordering::SeqCst);
                async move {
                    if n == 0 {
                        Err(DepsError::HttpStatus {
                            url: MAVEN_SEARCH_BASE.into(),
                            status: 503,
                        })
                    } else {
                        Ok(Bytes::from_static(b"ok"))
                    }
                }
            },
            || None,
        )
        .await;

        assert_eq!(result.unwrap(), Bytes::from_static(b"ok"));
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    // `select_latest_matching`'s contract is "index 0 of a `get_versions`-shaped list
    // is latest" — `get_versions` is what puts the right entry at index 0 (via
    // `move_release_to_front`), not `select_latest_matching` itself. #794 impl-critic
    // minor: index 0 here is the front-loaded `<release>` *prerelease* (the #340 shape —
    // `<release>` names the most recently deployed artifact, not necessarily the newest
    // stable one), so a genuine scan past it to the stable entry at index 1 is required;
    // an override that vacuously returned `Some(0)` regardless of input would fail this
    // (unlike an all-stable fixture, where such a stub is indistinguishable from the real
    // logic).
    deps_core::registry_conformance! {
        mod maven_registry_conformance;
        build: MavenCentralRegistry::new(Arc::new(HttpCache::new()));
        select_latest_matching: {
            versions: vec![
                Box::new(MavenVersion {
                    version: "2.0.0-SNAPSHOT".into(),
                    published_at: None,
                }),
                Box::new(MavenVersion {
                    version: "1.0.0".into(),
                    published_at: None,
                }),
            ];
            req: "*";
            expected_index: 1;
        };
    }

    deps_core::registry_conformance! {
        mod maven_registry_api_conformance;
        ty: MavenCentralRegistry;
    }

    #[test]
    fn test_move_release_to_front_reorders() {
        let mut versions = vec![
            MavenVersion {
                version: "3.4.0".into(),
                published_at: None,
            },
            MavenVersion {
                version: "4.0.0-M1".into(),
                published_at: None,
            },
        ];
        // <release> designates the milestone even though it isn't the "stable-looking"
        // entry — the exact `spring-core` scenario this fix targets.
        move_release_to_front(&mut versions, Some("4.0.0-M1"));
        assert_eq!(versions[0].version, "4.0.0-M1");
        assert_eq!(versions[1].version, "3.4.0");
    }

    #[test]
    fn test_move_release_to_front_already_first_is_a_no_op() {
        let mut versions = vec![
            MavenVersion {
                version: "1.0.0".into(),
                published_at: None,
            },
            MavenVersion {
                version: "0.9.0".into(),
                published_at: None,
            },
        ];
        move_release_to_front(&mut versions, Some("1.0.0"));
        assert_eq!(versions[0].version, "1.0.0");
        assert_eq!(versions[1].version, "0.9.0");
    }

    #[test]
    fn test_move_release_to_front_release_absent_from_list_is_a_no_op() {
        let mut versions = vec![
            MavenVersion {
                version: "1.0.0".into(),
                published_at: None,
            },
            MavenVersion {
                version: "0.9.0".into(),
                published_at: None,
            },
        ];
        move_release_to_front(&mut versions, Some("2.0.0"));
        assert_eq!(versions[0].version, "1.0.0");
        assert_eq!(versions[1].version, "0.9.0");
    }

    #[test]
    fn test_move_release_to_front_no_release_is_a_no_op() {
        let mut versions = vec![MavenVersion {
            version: "1.0.0".into(),
            published_at: None,
        }];
        move_release_to_front(&mut versions, None);
        assert_eq!(versions[0].version, "1.0.0");
    }

    /// S7 regression: an artifact without a `<release>` element used to leave index 0 at
    /// whatever the raw qualifier sort put first, which can be a prerelease.
    #[test]
    fn test_move_release_to_front_no_release_falls_back_to_first_non_prerelease() {
        let mut versions = vec![
            MavenVersion {
                version: "1.5.0-alpha01".into(),
                published_at: None,
            },
            MavenVersion {
                version: "1.4.0".into(),
                published_at: None,
            },
        ];
        move_release_to_front(&mut versions, None);
        assert_eq!(versions[0].version, "1.4.0");
        assert_eq!(versions[1].version, "1.5.0-alpha01");
    }

    #[test]
    fn test_move_release_to_front_no_release_and_all_prerelease_leaves_sorted_top() {
        let mut versions = vec![
            MavenVersion {
                version: "2.0.0-alpha".into(),
                published_at: None,
            },
            MavenVersion {
                version: "1.0.0-beta".into(),
                published_at: None,
            },
        ];
        move_release_to_front(&mut versions, None);
        assert_eq!(versions[0].version, "2.0.0-alpha");
    }

    #[test]
    fn test_pick_wildcard_latest_prefers_release() {
        let versions = vec![
            MavenVersion {
                version: "1.4.0".into(),
                published_at: None,
            },
            MavenVersion {
                version: "1.5.0-M1".into(),
                published_at: None,
            },
        ];
        let picked = pick_wildcard_latest(&versions, Some("1.5.0-M1")).unwrap();
        assert_eq!(picked.version, "1.5.0-M1");
    }

    #[test]
    fn test_pick_wildcard_latest_release_absent_from_list_synthesizes() {
        // The one documented case where pick_wildcard_latest and
        // move_release_to_front/select_latest_matching structurally cannot agree: <release>
        // is still trusted here since this function can return an owned value, but
        // move_release_to_front can only return an index into the existing slice.
        let versions = vec![MavenVersion {
            version: "1.0.0".into(),
            published_at: None,
        }];
        let picked = pick_wildcard_latest(&versions, Some("9.9.9")).unwrap();
        assert_eq!(picked.version, "9.9.9");
    }

    /// #340 residual edge case (found during validation, not the original spec): when
    /// `release` names a prerelease absent from `versions` — the exact shape
    /// `Registry::get_latest_matching`'s only production caller reaches this function
    /// through, since `versions` is always empty there — `pick_wildcard_latest` must not
    /// synthesize a placeholder for it. Doing so would reproduce #340 through this one
    /// narrow corner even after the `select_latest_matching` fix.
    #[test]
    fn test_pick_wildcard_latest_release_prerelease_absent_from_list_returns_none() {
        let versions: Vec<MavenVersion> = vec![];
        let picked = pick_wildcard_latest(&versions, Some("8.0.0.Beta1"));
        assert!(picked.is_none());
    }

    /// Companion to the above: a *stable* `release` absent from `versions` is unaffected
    /// (unlikely to be a real issue in practice — this is the pre-existing, deliberately
    /// documented synthesis behavior for a non-prerelease `<release>` tag).
    #[test]
    fn test_pick_wildcard_latest_release_stable_absent_from_empty_list_still_synthesizes() {
        let versions: Vec<MavenVersion> = vec![];
        let picked = pick_wildcard_latest(&versions, Some("1.2.3")).unwrap();
        assert_eq!(picked.version, "1.2.3");
    }

    #[test]
    fn test_pick_wildcard_latest_no_release_prefers_non_prerelease() {
        let versions = vec![
            MavenVersion {
                version: "2.0.0-alpha".into(),
                published_at: None,
            },
            MavenVersion {
                version: "1.0.0".into(),
                published_at: None,
            },
        ];
        let picked = pick_wildcard_latest(&versions, None).unwrap();
        assert_eq!(picked.version, "1.0.0");
    }

    /// S8: `select_latest_matching` (via `move_release_to_front`) and
    /// `get_latest_matching`'s own wildcard branch (via `pick_wildcard_latest`) must
    /// agree on the same `(versions, release)` fixture when `<release>` names a stable
    /// version or is absent (S3/S7). They deliberately no longer agree when `<release>`
    /// itself names a prerelease *present in `versions`* (#340): `select_latest_matching`
    /// now skips past it to the newest stable version, matching hover's
    /// `is_stable()`-based pick, while `pick_wildcard_latest` still trusts a
    /// `<release>` found in `versions` verbatim — see
    /// `test_select_latest_matching_skips_prerelease_release_tag`. When `<release>` names a
    /// prerelease *absent* from `versions` instead, `pick_wildcard_latest` no longer trusts
    /// it either (see `test_pick_wildcard_latest_release_prerelease_absent_from_list_returns_none`).
    fn assert_select_latest_matching_agrees_with_pick_wildcard_latest(
        versions: Vec<MavenVersion>,
        release: Option<&str>,
    ) {
        use deps_core::{Registry, VersionReq};

        let wildcard_pick = pick_wildcard_latest(&versions, release);

        let mut reordered = versions;
        move_release_to_front(&mut reordered, release);
        let boxed: Vec<Box<dyn deps_core::Version>> = reordered
            .into_iter()
            .map(|v| Box::new(v) as Box<dyn deps_core::Version>)
            .collect();

        let cache = Arc::new(HttpCache::new());
        let registry = MavenCentralRegistry::new(cache);
        let idx = registry
            .select_latest_matching(
                &boxed,
                &VersionReq::new("*"),
                &deps_core::SelectionContext::none(),
            )
            .expect("non-empty list must select an index");

        assert_eq!(
            boxed[idx].version_string().as_str(),
            wildcard_pick
                .expect("fixture always has a pick")
                .version
                .as_str()
        );
    }

    #[test]
    fn test_select_latest_matching_agrees_with_pick_wildcard_latest_release_present_stable() {
        assert_select_latest_matching_agrees_with_pick_wildcard_latest(
            vec![
                MavenVersion {
                    version: "1.5.0-M1".into(),
                    published_at: None,
                },
                MavenVersion {
                    version: "1.4.0".into(),
                    published_at: None,
                },
            ],
            Some("1.4.0"),
        );
    }

    /// #2706, spec 111 section 4.1: a moved release breaks the newest-first premise of VORD-004,
    /// so `latest_satisfying` answers in list order. A change of these answers changes the spec.
    #[test]
    fn test_latest_satisfying_on_a_list_with_a_moved_release() {
        use deps_core::lsp_helpers::{LatestSatisfying, PackageVersions, latest_satisfying};
        use deps_core::{ConcreteVersion, Registry, SelectionContext, Version, VersionReq};

        let mut versions = ["2.0.0", "1.5.0", "1.0.0"]
            .map(|version| MavenVersion {
                version: version.into(),
                published_at: None,
            })
            .to_vec();
        move_release_to_front(&mut versions, Some("1.5.0"));
        let available: Vec<ConcreteVersion> = versions
            .iter()
            .map(|v| ConcreteVersion::new(v.version.as_str()))
            .collect();
        let boxed: Vec<Box<dyn Version>> = versions
            .into_iter()
            .map(|v| Box::new(v) as Box<dyn Version>)
            .collect();
        let latest = MavenCentralRegistry::new(Arc::new(HttpCache::new()))
            .select_latest_matching(&boxed, &VersionReq::new("*"), &SelectionContext::none())
            .expect("non-empty list must select an index");
        assert_eq!(latest, 0);
        let versions = PackageVersions::new(available[latest].clone(), available.into());
        let pick = |requirement: &str, in_use: Option<&str>| {
            latest_satisfying(
                &crate::formatter::MavenFormatter,
                &VersionReq::new(requirement),
                &versions,
                in_use.map(ConcreteVersion::new).as_ref(),
            )
        };
        let listed = |version: &str| LatestSatisfying::Listed(ConcreteVersion::new(version));

        assert_eq!(pick("[1.0.0,)", None), listed("1.5.0"));
        assert_eq!(pick("[1.0.0,)", Some("2.0.0")), listed("1.5.0"));
        assert_eq!(pick("[2.0.0,)", None), listed("2.0.0"));
        assert_eq!(pick("[3.0.0,)", None), LatestSatisfying::NoneListed);
    }

    /// #340: `<release>` names a prerelease (`8.0.0.Beta1`-shaped scenario), but a stable
    /// release also exists in the list. `select_latest_matching`'s wildcard fast path must
    /// skip past the front-loaded prerelease and return the newest stable version instead
    /// of blindly trusting index 0, matching hover's `is_stable()`-based pick (FR-001).
    #[test]
    fn test_select_latest_matching_skips_prerelease_release_tag() {
        use deps_core::{Registry, VersionReq};

        let mut versions = vec![
            MavenVersion {
                version: "1.4.0".into(),
                published_at: None,
            },
            MavenVersion {
                version: "1.5.0-M1".into(),
                published_at: None,
            },
        ];
        // `<release>` names the prerelease, so `move_release_to_front` puts it at index 0 —
        // reproducing the real `maven-metadata.xml` shape this bug was found in.
        move_release_to_front(&mut versions, Some("1.5.0-M1"));
        assert_eq!(versions[0].version, "1.5.0-M1");

        let boxed: Vec<Box<dyn deps_core::Version>> = versions
            .into_iter()
            .map(|v| Box::new(v) as Box<dyn deps_core::Version>)
            .collect();

        let cache = Arc::new(HttpCache::new());
        let registry = MavenCentralRegistry::new(cache);
        let idx = registry
            .select_latest_matching(
                &boxed,
                &VersionReq::new("*"),
                &deps_core::SelectionContext::none(),
            )
            .expect("non-empty list must select an index");

        assert_eq!(boxed[idx].version_string(), "1.4.0");
    }

    /// FR-002: when every version in the list is a prerelease, the wildcard fast path
    /// falls back to the newest version regardless of prerelease status.
    #[test]
    fn test_select_latest_matching_wildcard_all_prerelease_falls_back_to_newest() {
        use deps_core::{Registry, VersionReq};

        let versions: Vec<Box<dyn deps_core::Version>> = vec![
            Box::new(MavenVersion {
                version: "2.0.0-alpha".into(),
                published_at: None,
            }),
            Box::new(MavenVersion {
                version: "1.0.0-beta".into(),
                published_at: None,
            }),
        ];

        let cache = Arc::new(HttpCache::new());
        let registry = MavenCentralRegistry::new(cache);
        let idx = registry
            .select_latest_matching(
                &versions,
                &VersionReq::new("*"),
                &deps_core::SelectionContext::none(),
            )
            .expect("non-empty list must select an index");

        assert_eq!(versions[idx].version_string(), "2.0.0-alpha");
    }

    /// M1: when every version is a prerelease AND `<release>` hoisted an *older*
    /// prerelease to index 0 (`move_release_to_front` trusts `<release>` unconditionally,
    /// independent of whether it's actually the newest deployed artifact), the FR-002
    /// fallback must scan by actual version comparison rather than blindly trusting
    /// index 0 — otherwise a stale/inconsistent `<release>` tag reproduces #340 even in
    /// this all-prerelease branch.
    #[test]
    fn test_select_latest_matching_wildcard_all_prerelease_ignores_stale_release_hoist() {
        use deps_core::{Registry, VersionReq};

        let mut versions = vec![
            MavenVersion {
                version: "2.0.0-beta".into(),
                published_at: None,
            },
            MavenVersion {
                version: "1.0.0-alpha".into(),
                published_at: None,
            },
        ];
        // `<release>` names the OLDER prerelease — `move_release_to_front` hoists it to
        // index 0 regardless, reproducing the real shape a stale/inconsistent
        // `maven-metadata.xml` could produce.
        move_release_to_front(&mut versions, Some("1.0.0-alpha"));
        assert_eq!(versions[0].version, "1.0.0-alpha");

        let boxed: Vec<Box<dyn deps_core::Version>> = versions
            .into_iter()
            .map(|v| Box::new(v) as Box<dyn deps_core::Version>)
            .collect();

        let cache = Arc::new(HttpCache::new());
        let registry = MavenCentralRegistry::new(cache);
        let idx = registry
            .select_latest_matching(
                &boxed,
                &VersionReq::new("*"),
                &deps_core::SelectionContext::none(),
            )
            .expect("non-empty list must select an index");

        assert_eq!(
            boxed[idx].version_string(),
            "2.0.0-beta",
            "must scan for the actual newest prerelease, not trust the release-tag hoist"
        );
    }

    #[test]
    fn test_select_latest_matching_agrees_with_pick_wildcard_latest_release_absent_non_prerelease_exists()
     {
        assert_select_latest_matching_agrees_with_pick_wildcard_latest(
            vec![
                MavenVersion {
                    version: "1.5.0-alpha01".into(),
                    published_at: None,
                },
                MavenVersion {
                    version: "1.4.0".into(),
                    published_at: None,
                },
            ],
            None,
        );
    }

    #[test]
    fn test_select_latest_matching_agrees_with_pick_wildcard_latest_release_absent_only_prereleases()
     {
        assert_select_latest_matching_agrees_with_pick_wildcard_latest(
            vec![
                MavenVersion {
                    version: "2.0.0-alpha".into(),
                    published_at: None,
                },
                MavenVersion {
                    version: "1.0.0-beta".into(),
                    published_at: None,
                },
            ],
            None,
        );
    }

    // --- parse_publish_times: fixtures captured live from repo1.maven.org and
    // plugins.gradle.org on 2026-08-24 (see handoff for the exact `curl` commands) ---

    /// A trimmed excerpt of the real `repo1.maven.org/maven2/org/apache/commons/commons-lang3/`
    /// listing: the `../` parent anchor, several version directories (padded display text +
    /// `title=` attribute, exactly as Maven Central emits), and a couple of sibling file
    /// entries (`maven-metadata.xml.md5` etc.) that carry dates too but are not versions.
    const REPO1_FIXTURE: &str = r#"<pre id="contents">
<a href="../">../</a>
<a href="3.12.0/" title="3.12.0/">3.12.0/</a>                                           2021-02-26 20:40         -
<a href="3.13.0/" title="3.13.0/">3.13.0/</a>                                           2023-07-23 19:44         -
<a href="3.14.0/" title="3.14.0/">3.14.0/</a>                                           2023-11-18 15:03         -
<a href="maven-metadata.xml" title="maven-metadata.xml">maven-metadata.xml</a>                                2025-11-16 12:55       817
<a href="maven-metadata.xml.md5" title="maven-metadata.xml.md5">maven-metadata.xml.md5</a>                            2025-11-16 12:55        32
</pre>"#;

    #[test]
    fn test_parse_publish_times_repo1_fixture() {
        let map = parse_publish_times(REPO1_FIXTURE.as_bytes());

        assert_eq!(
            map.get("3.14.0").copied(),
            PublishTime::parse_rfc3339("2023-11-18T15:03:00Z")
        );
        assert_eq!(
            map.get("3.12.0").copied(),
            PublishTime::parse_rfc3339("2021-02-26T20:40:00Z")
        );
        // The `../` parent anchor never becomes a "version".
        assert!(!map.contains_key(".."));
        assert!(!map.contains_key(""));
        // Sibling file entries (no trailing `/` in their href) are not versions either,
        // even though they carry a date too (M2).
        assert!(!map.contains_key("maven-metadata.xml"));
        assert!(!map.contains_key("maven-metadata.xml.md5"));
    }

    /// Real `plugins.gradle.org/m2/.../spring-boot-gradle-plugin/` shape: one `<pre>` per
    /// anchor, no date column at all. `extract_pre_block` only ever sees the first `<pre>`,
    /// but the outcome is the same either way — no line here carries a date, so nothing
    /// is ever inserted.
    const GRADLE_PLUGIN_PORTAL_FIXTURE: &str = r#"<pre><a href="1.4.2.RELEASE/">1.4.2.RELEASE/</a></pre>
<pre><a href="1.5.0.RELEASE/">1.5.0.RELEASE/</a></pre>"#;

    #[test]
    fn test_parse_publish_times_gradle_plugin_portal_dateless_is_empty() {
        let map = parse_publish_times(GRADLE_PLUGIN_PORTAL_FIXTURE.as_bytes());
        assert!(map.is_empty());
    }

    #[test]
    fn test_parse_publish_times_malformed_date_entry_absent_rest_parsed() {
        let html = r#"<pre id="contents">
<a href="1.0.0/" title="1.0.0/">1.0.0/</a>                                            2011-13-45 99:99         -
<a href="1.0.1/" title="1.0.1/">1.0.1/</a>                                            2011-09-28 16:04         -
</pre>"#;
        let map = parse_publish_times(html.as_bytes());
        assert!(!map.contains_key("1.0.0"));
        assert_eq!(
            map.get("1.0.1").copied(),
            PublishTime::parse_rfc3339("2011-09-28T16:04:00Z")
        );
    }

    #[test]
    fn test_parse_publish_times_no_pre_block_is_empty() {
        let html = r"<html><body>not a listing at all</body></html>";
        let map = parse_publish_times(html.as_bytes());
        assert!(map.is_empty());
    }

    #[test]
    fn test_parse_publish_times_empty_body_is_empty() {
        let map = parse_publish_times(b"");
        assert!(map.is_empty());
    }

    // --- should_fetch_listing (S2: gate on the winning base, not "some base exists") ---

    #[test]
    fn test_should_fetch_listing_maven_central_base() {
        assert!(should_fetch_listing(
            "https://repo1.maven.org/maven2/org/apache/commons/commons-lang3/"
        ));
    }

    #[test]
    fn test_should_fetch_listing_google_maven_base_is_false() {
        assert!(!should_fetch_listing(
            "https://dl.google.com/dl/android/maven2/androidx/core/core/"
        ));
    }

    #[test]
    fn test_should_fetch_listing_gradle_plugin_portal_base_is_false() {
        assert!(!should_fetch_listing(
            "https://plugins.gradle.org/m2/org/example/plugin/"
        ));
    }

    // --- attach_publish_times: version/date pairing edge cases ---

    #[test]
    fn test_attach_publish_times_matches_by_version_string() {
        let mut versions = vec![
            MavenVersion {
                version: "1.0.0".into(),
                published_at: None,
            },
            MavenVersion {
                version: "2.0.0".into(),
                published_at: None,
            },
        ];
        let mut times = HashMap::new();
        times.insert(
            "1.0.0".to_string(),
            PublishTime::parse_rfc3339("2020-01-01T00:00:00Z").unwrap(),
        );
        attach_publish_times(&mut versions, &times);

        assert_eq!(
            versions[0].published_at,
            PublishTime::parse_rfc3339("2020-01-01T00:00:00Z")
        );
        assert_eq!(versions[1].published_at, None);
        // Order is untouched.
        assert_eq!(versions[0].version, "1.0.0");
        assert_eq!(versions[1].version, "2.0.0");
    }

    #[test]
    fn test_attach_publish_times_extra_map_entry_does_not_panic_or_cross_assign() {
        let mut versions = vec![MavenVersion {
            version: "1.0.0".into(),
            published_at: None,
        }];
        let mut times = HashMap::new();
        // A version present in the listing but absent from maven-metadata.xml — must not
        // be assigned to an unrelated entry, and must not panic.
        times.insert(
            "9.9.9-not-in-metadata".to_string(),
            PublishTime::parse_rfc3339("2020-01-01T00:00:00Z").unwrap(),
        );
        attach_publish_times(&mut versions, &times);
        assert_eq!(versions[0].published_at, None);
    }

    #[test]
    fn test_attach_publish_times_empty_map_leaves_all_none() {
        let mut versions = vec![
            MavenVersion {
                version: "1.0.0".into(),
                published_at: None,
            },
            MavenVersion {
                version: "2.0.0".into(),
                published_at: None,
            },
        ];
        attach_publish_times(&mut versions, &HashMap::new());
        assert!(versions.iter().all(|v| v.published_at.is_none()));
    }

    // --- fetch_publish_times: HTTP degradation (mockito) ---

    #[tokio::test]
    async fn test_fetch_publish_times_success_parses_and_attaches() {
        let mut server = mockito::Server::new_async().await;
        let mock = server
            .mock("GET", "/org/example/widget/")
            .with_status(200)
            .with_body(REPO1_FIXTURE)
            .expect(1)
            .create_async()
            .await;

        let registry = MavenCentralRegistry::new(Arc::new(HttpCache::new()));
        let url = format!("{}/org/example/widget/", server.url());
        let times = registry.fetch_publish_times(&url).await;

        assert_eq!(
            times.get("3.14.0").copied(),
            PublishTime::parse_rfc3339("2023-11-18T15:03:00Z")
        );
        mock.assert_async().await;
    }

    #[tokio::test]
    async fn test_fetch_publish_times_404_degrades_to_empty_map() {
        let mut server = mockito::Server::new_async().await;
        server
            .mock("GET", "/org/example/widget/")
            .with_status(404)
            .create_async()
            .await;

        let registry = MavenCentralRegistry::new(Arc::new(HttpCache::new()));
        let url = format!("{}/org/example/widget/", server.url());
        let times = registry.fetch_publish_times(&url).await;

        assert!(times.is_empty());
    }

    #[tokio::test]
    async fn test_fetch_publish_times_500_degrades_to_empty_map() {
        let mut server = mockito::Server::new_async().await;
        server
            .mock("GET", "/org/example/widget/")
            .with_status(500)
            .create_async()
            .await;

        let registry = MavenCentralRegistry::new(Arc::new(HttpCache::new()));
        let url = format!("{}/org/example/widget/", server.url());
        let times = registry.fetch_publish_times(&url).await;

        assert!(times.is_empty());
    }

    // --- fetch_versions: the publish-time listing is fetched only when freshness is on ---

    const WIDGET_METADATA: &str = "<metadata><groupId>org.example</groupId>\
<artifactId>widget</artifactId><versioning><latest>3.14.0</latest><release>3.14.0</release>\
<versions><version>3.14.0</version></versions></versioning></metadata>";

    /// Fetches `widget` through `fetch_versions`, asserting the directory listing is requested
    /// exactly `listing_requests` times.
    async fn widget_versions_via_fetch(
        freshness: deps_core::FreshnessSettings,
        listing_requests: usize,
    ) -> Vec<Box<dyn deps_core::Version>> {
        let mut server = mockito::Server::new_async().await;
        let _metadata = server
            .mock("GET", "/org/example/widget/maven-metadata.xml")
            .with_status(200)
            .with_body(WIDGET_METADATA)
            .create_async()
            .await;
        let listing = server
            .mock("GET", "/org/example/widget/")
            .with_status(200)
            .with_body(REPO1_FIXTURE)
            .expect(listing_requests)
            .create_async()
            .await;
        let registry = MavenCentralRegistry::new(Arc::new(HttpCache::new()))
            .with_central_base_for_test(server.url());
        let name = deps_core::PackageName::new("org.example:widget");
        let versions = deps_core::Registry::fetch_versions(
            &registry,
            deps_core::VersionQuery {
                name: &name,
                source: &deps_core::DependencySource::Registry,
                freshness,
                demand: deps_core::PublishTimeDemand::NotRequired,
                deadline: None,
            },
        )
        .await
        .expect("versions");
        listing.assert_async().await;
        versions
    }

    #[tokio::test]
    async fn test_fetch_versions_with_freshness_enabled_dates_the_versions() {
        let versions = widget_versions_via_fetch(freshness(true), 1).await;

        assert_eq!(
            versions[0].published_at(),
            PublishTime::parse_rfc3339("2023-11-18T15:03:00Z")
        );
    }

    #[tokio::test]
    async fn test_fetch_versions_with_freshness_disabled_makes_no_listing_request() {
        let versions = widget_versions_via_fetch(freshness(false), 0).await;

        assert_eq!(versions[0].published_at(), None);
    }

    // --- #767: fallback-loop log redaction ---

    /// #767: the "listing fetch failed" debug log embedded the raw `base` URL directly
    /// (`url = %base`), leaking a query-string credential the same way #756 S-A's "fetching
    /// fresh" log did in `deps-core::cache` — now redacted via
    /// [`deps_core::net_policy::RedactedUrl`]. Mirrors
    /// `deps_core::cache::tests::errors::test_fetch_and_store_fetching_fresh_log_redacts_query_string_token`'s
    /// pattern.
    #[tokio::test]
    async fn test_fetch_publish_times_failure_log_redacts_url_query_string() {
        let mut server = mockito::Server::new_async().await;
        server
            .mock("GET", "/org/example/widget/")
            .match_query(mockito::Matcher::Any)
            .with_status(500)
            .create_async()
            .await;

        let registry = MavenCentralRegistry::new(Arc::new(HttpCache::new()));
        let url = format!(
            "{}/org/example/widget/?ApiKey=super-secret-value",
            server.url()
        );

        let output =
            deps_core::test_util::capture_tracing_output_async_at(tracing::Level::DEBUG, async {
                registry.fetch_publish_times(&url).await;
            })
            .await;

        assert!(
            !output.contains("super-secret-value"),
            "leaked query-string credential via 'listing fetch failed' debug log: {output:?}"
        );
    }

    // --- get_versions_with: end-to-end gating and degradation on the metadata path ---

    #[tokio::test]
    async fn test_get_versions_with_invalid_name_short_circuits_before_any_request() {
        // No colon in the name => `metadata_urls` returns empty and `get_metadata` never
        // issues a request at all, so this also exercises `get_versions`'s delegation
        // to `get_versions_with(name, freshness(false))` (M1) without needing a network mock.
        let registry = MavenCentralRegistry::new(Arc::new(HttpCache::new()));
        assert!(registry.get_versions("bad-name").await.unwrap().is_empty());
        assert!(
            registry
                .get_versions_with("bad-name", freshness(true))
                .await
                .unwrap()
                .is_empty()
        );
    }

    /// #366: unlike the malformed-pair case above, a coordinate rejected by
    /// `is_safe_maven_coordinate_segment` must surface as `Err`, not `Ok(vec![])` — this is
    /// what lets hover (`registry.get_versions_with(...).ok()?`) return `None` for a
    /// rejected coordinate instead of a broken "package not found" hover section.
    #[tokio::test]
    async fn test_get_versions_dot_segment_artifact_id_returns_err() {
        let registry = MavenCentralRegistry::new(Arc::new(HttpCache::new()));
        let err = registry
            .get_versions("com.example:..")
            .await
            .expect_err("dot-segment artifactId must be rejected");
        assert_matches!(err, DepsError::PackageNotFound { .. });
        assert!(err.is_not_found());
    }

    // --- spec 073: Solr field-query translation for Package-completion prefixes ---

    #[test]
    fn test_solr_query_for_prefix_no_colon_is_unchanged() {
        assert_eq!(solr_query_for_prefix("gua"), "gua");
    }

    #[test]
    fn test_solr_query_for_prefix_one_colon_both_non_empty_translates() {
        assert_eq!(
            solr_query_for_prefix("com.google.guava:gua"),
            "g:com.google.guava AND a:gua*"
        );
    }

    #[test]
    fn test_solr_query_for_prefix_one_colon_empty_artifact_is_group_only() {
        assert_eq!(
            solr_query_for_prefix("com.google.guava:"),
            "g:com.google.guava"
        );
    }

    #[test]
    fn test_solr_query_for_prefix_one_colon_empty_group_falls_back_to_free_text() {
        assert_eq!(solr_query_for_prefix(":gua"), ":gua");
    }

    #[test]
    fn test_solr_query_for_prefix_rejects_lucene_special_char_in_group() {
        assert_eq!(
            solr_query_for_prefix("com.google\".evil:gua"),
            "com.google\".evil:gua"
        );
    }

    #[test]
    fn test_solr_query_for_prefix_rejects_extra_colon_in_artifact() {
        // A second `:` inside the artifact-prefix segment (shouldn't happen given
        // `detect_dsl_context`'s 0-1-colon invariant, but must not be trusted blindly).
        assert_eq!(
            solr_query_for_prefix("com.google.guava:gua:evil"),
            "com.google.guava:gua:evil"
        );
    }

    #[test]
    fn test_solr_query_for_prefix_rejects_wildcard_in_artifact() {
        assert_eq!(
            solr_query_for_prefix("com.google.guava:*"),
            "com.google.guava:*"
        );
    }

    #[test]
    fn test_search_url_encodes_translated_solr_query() {
        let url = search_url("com.google.guava:gua");
        assert!(
            url.contains(&urlencoding::encode("g:com.google.guava AND a:gua*").into_owned()),
            "expected translated Solr field-query in URL, got {url}"
        );
    }

    #[test]
    fn test_search_url_no_colon_prefix_is_byte_for_byte_unchanged_behavior() {
        assert_eq!(search_url("gua"), search_url("gua"));
        let url = search_url("gua");
        assert!(url.contains(&urlencoding::encode("gua").into_owned()));
    }

    // --- NFR-006 live verification (real network, run explicitly with `--ignored`) ---

    /// SC-001/NFR-001: live-verifies the issue's own reproduction — a `group:partial`
    /// completion prefix must return real Maven Central matches, not the pre-fix `HTTP
    /// 400`-downgraded-to-empty result.
    #[tokio::test]
    #[ignore = "requires network access"]
    async fn test_live_search_group_partial_artifact_prefix_returns_real_matches() {
        let registry = MavenCentralRegistry::new(Arc::new(HttpCache::new()));
        let results = registry
            .search("com.google.guava:gua", 20)
            .await
            .expect("live solrsearch request must succeed after the Solr field-query fix");

        assert!(!results.is_empty(), "expected non-empty completion matches");
        assert!(
            results
                .iter()
                .all(|r| r.group_id == "com.google.guava" && r.artifact_id.starts_with("gua")),
            "expected only com.google.guava:gua* matches, got {results:?}"
        );
    }

    #[tokio::test]
    #[ignore = "requires network access"]
    async fn test_live_search_group_only_prefix_returns_real_matches() {
        let registry = MavenCentralRegistry::new(Arc::new(HttpCache::new()));
        let results = registry
            .search("com.google.guava:", 20)
            .await
            .expect("live solrsearch request must succeed for a group-only field-query");

        assert!(!results.is_empty(), "expected non-empty completion matches");
        assert!(
            results.iter().all(|r| r.group_id == "com.google.guava"),
            "expected only com.google.guava:* matches, got {results:?}"
        );
    }

    #[tokio::test]
    #[ignore = "requires network access"]
    async fn test_live_maven_central_attaches_publish_times() {
        let registry = MavenCentralRegistry::new(Arc::new(HttpCache::new()));
        let versions = registry
            .get_versions_with("org.apache.commons:commons-lang3", freshness(true))
            .await
            .unwrap();

        assert!(!versions.is_empty());
        // Maven Central: the listing exists, so at least the most recent releases carry a
        // publish date (some very old/legacy entries may not, but recent ones always do).
        assert!(versions.iter().take(5).any(|v| v.published_at.is_some()));
    }

    #[tokio::test]
    #[ignore = "requires network access"]
    async fn test_live_google_maven_never_attaches_publish_times() {
        let registry = MavenCentralRegistry::new(Arc::new(HttpCache::new()));
        let versions = registry
            .get_versions_with("androidx.core:core", freshness(true))
            .await
            .unwrap();

        assert!(!versions.is_empty());
        // Google Maven's listing 404s by design (§1.3) — the version list itself must be
        // unaffected, exactly as before this feature.
        assert!(versions.iter().all(|v| v.published_at.is_none()));
    }

    #[tokio::test]
    #[ignore = "requires network access"]
    async fn test_live_gradle_plugin_portal_never_attaches_publish_times() {
        let registry = MavenCentralRegistry::for_gradle(Arc::new(HttpCache::new()));
        // The Gradle plugin marker artifact for `com.gradle.develocity` (404s on Maven
        // Central; verified `repo1` 404 / plugin portal 200 on 2026-08-24) — resolves only
        // via the Gradle Plugin Portal fallback.
        let versions = registry
            .get_versions_with(
                "com.gradle.develocity:com.gradle.develocity.gradle.plugin",
                freshness(true),
            )
            .await
            .unwrap();

        assert!(!versions.is_empty());
        assert!(versions.iter().all(|v| v.published_at.is_none()));
    }
}

#[cfg(test)]
mod endpoint_tests {
    use std::sync::Arc;

    use deps_core::{
        DependencySource, EgressTier, HttpCache, PackageName, Registry, RegistryEndpoint,
    };

    use super::{
        GOOGLE_MAVEN_BASE, GRADLE_PLUGIN_PORTAL_BASE, MAVEN_REPO_BASE, MavenCentralRegistry,
    };

    /// The gate keys its breaker on `endpoint_for`, so a coordinate must get the endpoint of
    /// the repositories `get_metadata` tries for it: Google Maven alone for a Google group,
    /// Central then the Plugin Portal for a Gradle plugin marker, Central alone otherwise, and
    /// nothing for a name without a group.
    #[test]
    fn endpoint_for_follows_the_metadata_routing() {
        let registry = MavenCentralRegistry::new(Arc::new(HttpCache::new()));
        let endpoint = |name: &str| {
            registry.endpoint_for(&PackageName::new(name), &DependencySource::Registry)
        };

        let google = endpoint("androidx.core:core-ktx");
        let central = endpoint("org.apache.commons:commons-lang3");

        assert_eq!(
            google,
            RegistryEndpoint::from_base_str(GOOGLE_MAVEN_BASE, EgressTier::Baseline)
        );
        assert_eq!(
            central,
            RegistryEndpoint::from_base_str(MAVEN_REPO_BASE, EgressTier::Baseline)
        );
        let marker = PackageName::new("a.b:a.b.gradle.plugin");
        assert_eq!(
            registry.endpoint_for(&marker, &DependencySource::Registry),
            central
        );
        assert_eq!(
            MavenCentralRegistry::for_gradle(Arc::new(HttpCache::new()))
                .endpoint_for(&marker, &DependencySource::Registry),
            RegistryEndpoint::chain_from_strs([
                (MAVEN_REPO_BASE, EgressTier::Baseline),
                (GRADLE_PLUGIN_PORTAL_BASE, EgressTier::Baseline),
            ])
        );
        assert_ne!(google, central);
        assert_eq!(endpoint("com.google.firebase:firebase-auth"), google);
        assert_eq!(endpoint("com.google.guava:guava"), central);
        assert_eq!(endpoint("no-separator"), RegistryEndpoint::Unresolved);
    }
}
