//! JSR registry client and the scheme-dispatching Deno registry facade (D3).
//!
//! A Deno `imports` map mixes two registries in one file: `jsr:` specifiers resolve
//! against the JSR API (this module's [`JsrRegistry`]), and `npm:` specifiers reuse the
//! existing [`deps_npm::NpmRegistry`] unchanged. [`DenoRegistry`] is the single
//! `deps_core::Registry` implementation the ecosystem exposes; every method splits the
//! scheme off the incoming (already scheme-qualified, per D2) [`PackageName`] and
//! delegates to whichever half owns it.

use crate::specifier::{Scheme, is_dot_prefixed, split_scheme, split_scoped};
use crate::types::{DenoMetadata, JsrPackage, JsrVersion};
use deps_core::{
    DependencySource, DepsError, EgressTier, HttpCache, Metadata, PackageName, Registry,
    RegistryEndpoint, Result, Version, VersionReq, lsp_helpers::warn_rejected_value,
    not_found_or as core_not_found_or,
};
use deps_npm::NpmRegistry;
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::Arc;

const JSR_BASE: &str = "https://jsr.io";
const JSR_API_BASE: &str = "https://api.jsr.io";

/// Default registry base URLs this crate fetches from.
///
/// Pinned by the `deps-engine` `persist_hosts` test against the disk-cache host allow-list, so a
/// new default host cannot silently miss (or wrongly gain) persistence (#2140).
#[doc(hidden)]
pub const DEFAULT_REGISTRY_BASES: &[&str] = &[JSR_BASE, JSR_API_BASE];

/// Display name for the JSR registry used in not-found error messages.
pub const REGISTRY: &str = "jsr";

/// Returns the URL for a JSR package's page on jsr.io.
///
/// Display link only, never fetched by this process — unlike `meta_json_url` (a fetch
/// sink), so it is deliberately not gated against a `.`/`..` scope or name segment (see
/// [`deps_core::is_dot_segment`]'s doc for the fetch-sink-vs-display-link scope split, #379).
/// `DenoFormatter::package_url` (the sole caller) already rejects a malformed/unscoped `jsr:`
/// specifier before reaching here (#378/#380 follow-up); this function itself is unchanged.
#[must_use]
pub fn jsr_package_url(scope: &str, name: &str) -> String {
    format!(
        "{JSR_BASE}/@{}/{}",
        urlencoding::encode(scope),
        urlencoding::encode(name)
    )
}

fn meta_json_url(base: &str, scope: &str, name: &str) -> String {
    format!(
        "{base}/@{}/{}/meta.json",
        urlencoding::encode(scope),
        urlencoding::encode(name)
    )
}

/// Builds the `api.jsr.io` per-version endpoint URL (issue #660) — `base` is
/// [`JsrRegistry`]'s `api_base`, not `base` (the `jsr.io` package-page/`meta.json`
/// host `meta_json_url` targets).
fn version_url(api_base: &str, scope: &str, name: &str, version: &str) -> String {
    format!(
        "{api_base}/scopes/{}/packages/{}/versions/{}",
        urlencoding::encode(scope),
        urlencoding::encode(name),
        urlencoding::encode(version)
    )
}

/// The subset of `api.jsr.io`'s per-version response this client needs (issue #660).
#[derive(Deserialize)]
struct VersionResponse {
    #[serde(default)]
    license: Option<String>,
}

fn parse_version_license(data: &[u8]) -> Vec<String> {
    let Ok(response) = deps_core::parse_json_checked::<VersionResponse>(data) else {
        return Vec::new();
    };
    response
        .license
        .filter(|l| !l.is_empty())
        .map_or_default(|l| vec![l])
}

/// Upper bound on how many results [`JsrRegistry::search`] fetches from the wire before
/// reordering/truncating to the caller's requested `limit`, for a scope-qualified query
/// (N1). Bounds the request even if `limit` itself is large; JSR's search API returns
/// `total` (well beyond this) but a scope-qualified completion query never needs more than
/// a small over-fetch to find the exact-scope match within.
const MAX_SCOPE_SEARCH_OVERFETCH: usize = 40;

/// Splits a scope-qualified search query (`"@scope/pkg-prefix"`) into `(scope,
/// pkg_prefix)`. `pkg_prefix` may be empty if the caller hasn't typed a package-name
/// character yet (`"@std/"`). Returns `None` for an unscoped query (no leading `@`) or one
/// with no `/` yet (`"@std"` — still typing the scope, nothing to split on).
fn split_scope_query(query: &str) -> Option<(&str, &str)> {
    let after_at = query.strip_prefix('@')?;
    after_at.split_once('/')
}

/// Extracts the scope portion of a [`JsrPackage`]'s already scheme-qualified `name`
/// (`"jsr:@scope/pkg"`), or `""` if the name is unexpectedly not in that shape.
fn package_scope(pkg: &JsrPackage) -> &str {
    pkg.name
        .as_str()
        .strip_prefix("jsr:@")
        .and_then(|s| s.split_once('/'))
        .map_or("", |(scope, _)| scope)
}

/// Converts a 404 response into `DepsError::PackageNotFound`, passing through any other
/// error unchanged. Mirrors `deps-npm`'s `not_found_or` (`deps-npm/src/registry.rs`).
fn not_found_or(err: DepsError, full_name: &str) -> DepsError {
    core_not_found_or(err, full_name, REGISTRY, &[])
}

/// Builds the error for a scheme-qualified name that could not be routed: an unknown or
/// missing scheme reaching a fetch method, or a scheme-qualified name with nothing after
/// it (`"npm:"`) — the latter is not merely defensive:
/// [`partial_name_range`](crate::specifier::partial_name_range) (#310) deliberately treats
/// a bare `"npm:"`/`"jsr:"` as a completion-eligible in-progress
/// dependency name while the user is mid-keystroke, so `rest.is_empty()` reaches this
/// facade's `npm:` arm in normal use (M2) and must be rejected here rather than turned
/// into a GET against the bare npm registry base URL.
fn unroutable(name: &PackageName) -> DepsError {
    DepsError::not_found_locally(name.as_str(), "deno")
}

/// Extracts the bare npm package name from an `npm:`-scheme [`PackageName`]'s
/// scheme-stripped `rest`, shared by every `Registry` method that delegates to
/// [`DenoRegistry`]'s `npm` half — factored out so the `rest.is_empty()` guard (#310, see
/// [`unroutable`]'s doc) can't be applied to some of those methods and missed on others.
fn npm_bare_name(name: &PackageName, rest: &str) -> Result<PackageName> {
    if rest.is_empty() {
        return Err(unroutable(name));
    }
    Ok(PackageName::new(rest))
}

/// Where a Deno package name is fetched from. The single dispatch decision shared by every
/// `Registry` method and [`Registry::endpoint_for`], so they cannot drift apart.
enum DenoRoute<'a> {
    Jsr { scope: &'a str, pkg: &'a str },
    Npm { bare: PackageName },
}

/// Routes a scheme-qualified `name`, or fails as [`unroutable`] does for a name no registry
/// can serve (no scheme, a bare `npm:`, a `jsr:` name without a scope).
fn route(name: &PackageName) -> Result<DenoRoute<'_>> {
    match split_scheme(name.as_str()) {
        Some((Scheme::Jsr, rest)) => {
            let (scope, pkg) = split_scoped(rest).ok_or_else(|| unroutable(name))?;
            Ok(DenoRoute::Jsr { scope, pkg })
        }
        Some((Scheme::Npm, rest)) => Ok(DenoRoute::Npm {
            bare: npm_bare_name(name, rest)?,
        }),
        None => Err(unroutable(name)),
    }
}

/// One JSR package version entry inside `meta.json`'s `versions` object.
#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct MetaVersionEntry {
    #[serde(default)]
    yanked: bool,
    #[serde(default)]
    created_at: Option<String>,
}

/// The subset of `https://jsr.io/@{scope}/{pkg}/meta.json` this client needs.
#[derive(Deserialize)]
struct MetaJson {
    versions: HashMap<String, MetaVersionEntry>,
}

/// One search result inside `https://api.jsr.io/packages?query=`'s `items` array.
#[derive(Deserialize)]
struct SearchItem {
    scope: String,
    name: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(rename = "latestVersion", default)]
    latest_version: Option<String>,
    #[serde(rename = "githubRepository", default)]
    github_repository: Option<GithubRepository>,
}

#[derive(Deserialize)]
struct GithubRepository {
    owner: String,
    name: String,
}

#[derive(Deserialize)]
struct SearchResponse {
    items: Vec<SearchItem>,
}

/// Client for the JSR registry (`jsr.io` for package metadata, `api.jsr.io` for search).
///
/// Both endpoints are keyless (live-verified 2026-08-24) and are fetched through the
/// shared `HttpCache`, so no TTL tuning is needed (NFR-001): JSR sends a strong `ETag`,
/// and `HttpCache` revalidates via `If-None-Match` on every call regardless of the
/// `Cache-Control: no-cache, no-store` header JSR also sends.
#[derive(Clone)]
pub struct JsrRegistry {
    cache: Arc<HttpCache>,
    base: String,
    api_base: String,
    /// The endpoint [`Self::endpoint`] reports, computed on first use (the fingerprint hashes
    /// URL text, which the gate would otherwise redo for every lookup).
    endpoint: deps_core::CachedEndpoint,
}

impl JsrRegistry {
    /// Creates a new JSR registry client with the given HTTP cache.
    #[must_use]
    pub fn new(cache: Arc<HttpCache>) -> Self {
        Self::with_bases(cache, JSR_BASE.to_string(), JSR_API_BASE.to_string())
    }

    fn with_bases(cache: Arc<HttpCache>, base: String, api_base: String) -> Self {
        Self {
            cache,
            base,
            api_base,
            endpoint: deps_core::CachedEndpoint::default(),
        }
    }

    /// The network path `meta.json` lookups travel.
    fn endpoint(&self) -> RegistryEndpoint {
        self.endpoint
            .get_or_compute(|| RegistryEndpoint::from_base_str(&self.base, EgressTier::Baseline))
    }

    /// Fetches all versions of `@{scope}/{name}` from `meta.json`.
    ///
    /// Returns versions sorted newest-first (per `Registry::get_versions`' contract) —
    /// `meta.json`'s `versions` is a JSON *object*, and `serde_json` does not preserve
    /// insertion order here (`preserve_order` is enabled only for `deps-composer`), so an
    /// explicit semver-descending sort is required (C2).
    ///
    /// `published_at` is populated directly from this same response's per-version
    /// `createdAt` field — no extra request, unlike npm (D10).
    ///
    /// # Errors
    ///
    /// Returns an error if the HTTP request fails, the response is not valid UTF-8/JSON,
    /// or the package does not exist (mapped to `DepsError::PackageNotFound`). Also
    /// returns `DepsError::PackageNotFound` up front, before any request is made, if
    /// `scope` or `name` starts with `.` (S-L1) — such a segment would otherwise let
    /// `url::Url::parse` normalize the request path away from the intended
    /// `/@scope/name/meta.json` shape.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use deps_deno::registry::JsrRegistry;
    /// # use deps_core::HttpCache;
    /// # use std::sync::Arc;
    /// # #[tokio::main]
    /// # async fn main() {
    /// let cache = Arc::new(HttpCache::new());
    /// let registry = JsrRegistry::new(cache);
    ///
    /// let versions = registry.get_versions("std", "fs").await.unwrap();
    /// assert!(!versions.is_empty());
    /// # }
    /// ```
    #[tracing::instrument(skip_all, fields(package = tracing::field::Empty), level = "debug")]
    pub async fn get_versions(&self, scope: &str, name: &str) -> Result<Vec<JsrVersion>> {
        let full_name = format!("@{scope}/{name}");
        tracing::Span::current().record(
            "package",
            tracing::field::display(deps_core::net_policy::redact_declaration_key(&full_name)),
        );
        // S-L1: a dot-prefixed segment must be rejected before it ever reaches
        // `meta_json_url` — `url::Url::parse` decodes percent-encoding before dot-segment
        // normalization, so encoding alone cannot prevent `..`/`.` from collapsing the
        // path away from the intended `/@scope/name` shape. This is the single choke point
        // for every `JsrRegistry::get_versions` caller (`DenoRegistry::get_versions`,
        // `get_versions_with`, `get_latest_matching`).
        if is_dot_prefixed(scope) || is_dot_prefixed(name) {
            warn_rejected_value("is_dot_prefixed", "jsr meta.json request URL", &full_name);
            return Err(DepsError::not_found_locally(&full_name, REGISTRY));
        }
        let url = meta_json_url(&self.base, scope, name);
        let data = self
            .cache
            .get_cached(&url)
            .await
            .map_err(|e| not_found_or(e, &full_name))?;
        parse_meta_json(&data)
    }

    /// Fetches `@{scope}/{name}@{version}`'s SPDX license identifier from JSR's
    /// per-version API (issue #660, spec 010 plan §1 — live-verified 2026-09-08 against
    /// `@std/fs@1.0.24`: `GET /scopes/{scope}/packages/{name}/versions/{version}`
    /// returns a top-level `license` string, e.g. `"MIT"` — unlike [`Self::get_versions`]'s
    /// `meta.json`, which carries no license field at all).
    ///
    /// Returns an empty `Vec` (never an error) on any fetch failure, a missing/empty
    /// `license` field, or a dot-prefixed `scope`/`name`/`version` segment — graceful
    /// degradation (NFR-003), since this is a best-effort secondary signal, not core
    /// version data.
    #[tracing::instrument(
        skip_all,
        fields(
            scope = %deps_core::net_policy::redact_declaration_key(scope),
            package = %deps_core::net_policy::redact_declaration_key(name),
            version = ?version
        ),
        level = "debug"
    )]
    pub async fn get_license(&self, scope: &str, name: &str, version: &str) -> Vec<String> {
        if is_dot_prefixed(scope) || is_dot_prefixed(name) || is_dot_prefixed(version) {
            return Vec::new();
        }
        let url = version_url(&self.api_base, scope, name, version);
        match self.cache.get_cached(&url).await {
            Ok(data) => parse_version_license(&data),
            Err(e) => {
                tracing::debug!(
                    scope = %deps_core::net_policy::redact_declaration_key(scope),
                    name = %deps_core::net_policy::redact_declaration_key(name),
                    version,
                    error = %e,
                    "jsr version license fetch failed"
                );
                Vec::new()
            }
        }
    }

    /// Searches JSR for packages matching `query`.
    ///
    /// If `query` is scope-qualified (`"@scope/pkg-prefix"`), the scope is split off
    /// *before* hitting the wire and only the package-name portion is sent as the search
    /// text (N1): JSR's search API ranks purely by text relevance and ignores the scope
    /// portion of a scoped query entirely — live-verified 2026-08-24, `query=@std/fs`
    /// buries the exact `std/fs` match 17th of 20 results, and a `scope=` query parameter
    /// is accepted but has no effect on ranking. Results are then reordered so an exact
    /// scope match sorts first (a stable sort, so JSR's own relevance ranking is preserved
    /// within each group), restoring the ordering a caller completing a scoped specifier —
    /// the common case for JSR — actually needs.
    ///
    /// # Errors
    ///
    /// Returns an error if the HTTP request fails or the response is not valid JSON.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use deps_deno::registry::JsrRegistry;
    /// # use deps_core::HttpCache;
    /// # use std::sync::Arc;
    /// # #[tokio::main]
    /// # async fn main() {
    /// let cache = Arc::new(HttpCache::new());
    /// let registry = JsrRegistry::new(cache);
    ///
    /// let results = registry.search("fs", 10).await.unwrap();
    /// assert!(!results.is_empty());
    /// # }
    /// ```
    #[tracing::instrument(skip_all, fields(query = %deps_core::net_policy::url_for_tracing(query)), level = "debug")]
    pub async fn search(&self, query: &str, limit: usize) -> Result<Vec<JsrPackage>> {
        let Some((scope, pkg_prefix)) = split_scope_query(query) else {
            return self.fetch_search(query, limit).await;
        };

        // No package-name text typed yet (`"@std/"`): search on the scope itself instead
        // of an empty string.
        let text_query = if pkg_prefix.is_empty() {
            scope
        } else {
            pkg_prefix
        };
        // R1: `usize::clamp(min, max)` panics if `min > max`, which a plain
        // `.clamp(limit, MAX_SCOPE_SEARCH_OVERFETCH)` would do for any `limit` above the
        // cap. `.min(MAX_SCOPE_SEARCH_OVERFETCH.max(limit))` can never invert: the upper
        // bound passed to `min` is itself widened to `limit` whenever `limit` exceeds the
        // cap, so this degrades to "no overfetch, just use `limit`" instead of panicking.
        let fetch_limit = limit
            .saturating_mul(4)
            .min(MAX_SCOPE_SEARCH_OVERFETCH.max(limit));

        let mut results = self.fetch_search(text_query, fetch_limit).await?;
        results.sort_by_key(|p| !package_scope(p).eq_ignore_ascii_case(scope));
        results.truncate(limit);
        Ok(results)
    }

    /// Issues the raw `api.jsr.io/packages?query=` request with no scope-aware
    /// post-processing. Used directly for an unscoped query, and as the underlying fetch
    /// for [`Self::search`]'s scope-qualified path.
    #[tracing::instrument(skip_all, fields(query = %deps_core::net_policy::url_for_tracing(query)), level = "debug")]
    async fn fetch_search(&self, query: &str, limit: usize) -> Result<Vec<JsrPackage>> {
        let url = format!(
            "{}/packages?query={}&limit={}",
            self.api_base,
            urlencoding::encode(query),
            limit
        );
        let data = self.cache.get_cached(&url).await?;
        parse_search_response(&data)
    }
}

/// Parses `meta.json`'s `versions` object into a newest-first `Vec<JsrVersion>` (C2).
fn parse_meta_json(data: &[u8]) -> Result<Vec<JsrVersion>> {
    let meta: MetaJson = deps_core::parse_json_checked(data)?;

    let mut versions_with_parsed: Vec<(JsrVersion, node_semver::Version)> = meta
        .versions
        .into_iter()
        .filter_map(|(version, entry)| {
            let parsed = node_semver::Version::parse(&version).ok()?;
            let published_at = entry
                .created_at
                .as_deref()
                .and_then(deps_core::PublishTime::parse_rfc3339);
            Some((
                JsrVersion {
                    version: version.into(),
                    yanked: entry.yanked,
                    published_at,
                },
                parsed,
            ))
        })
        .collect();

    versions_with_parsed.sort_unstable_by(|a, b| b.1.cmp(&a.1));
    Ok(versions_with_parsed.into_iter().map(|(v, _)| v).collect())
}

/// Parses `api.jsr.io/packages`'s search response into `JsrPackage`s, each already
/// scheme-qualified as `"jsr:@scope/name"` (D3).
fn parse_search_response(data: &[u8]) -> Result<Vec<JsrPackage>> {
    let response: SearchResponse = deps_core::parse_json_checked(data)?;

    Ok(response
        .items
        .into_iter()
        .map(|item| {
            let repository = item
                .github_repository
                .map(|repo| format!("https://github.com/{}/{}", repo.owner, repo.name));
            let description = item.description.filter(|d| !d.is_empty());
            JsrPackage {
                name: PackageName::new(format!("jsr:@{}/{}", item.scope, item.name)),
                description,
                repository,
                documentation: None,
                latest_version: item.latest_version.unwrap_or_default().into(),
            }
        })
        .collect())
}

/// The `deps_core::Registry` implementation for Deno manifests (D3).
///
/// A dispatching facade holding a [`JsrRegistry`] plus a [`deps_npm::NpmRegistry`],
/// routed by the scheme carried inside every incoming [`PackageName`].
pub struct DenoRegistry {
    jsr: JsrRegistry,
    npm: NpmRegistry,
}

impl DenoRegistry {
    /// Creates a new Deno registry facade, building both halves from the same
    /// `Arc<HttpCache>` (M1) and a private `NpmRegistry` instance.
    ///
    /// This dedupes plain cached GETs — the abbreviated packument `get_versions` fetches,
    /// and the JSR endpoints — between `package.json` and `deno.json` for the same npm
    /// package. It does **not** dedupe the *separate* full-packument fetch npm's own
    /// freshness path (`fetch_publish_times`) issues when `freshness.is_enabled()`: that path
    /// deliberately bypasses `HttpCache`'s entry map (`deps-npm/src/registry.rs`) and is
    /// memoized in a per-`NpmRegistry`-instance `DashMap`, and this constructor builds its
    /// own private `NpmRegistry` rather than sharing `NpmEcosystem`'s — so with freshness
    /// on, that one extra request is still duplicated for a package appearing in both
    /// manifests. Use [`Self::with_npm`] instead to avoid this (N4/#312).
    #[must_use]
    pub fn new(cache: Arc<HttpCache>) -> Self {
        Self::with_npm(Arc::clone(&cache), NpmRegistry::new(cache))
    }

    /// Creates a new Deno registry facade sharing an existing [`NpmRegistry`] instance for
    /// its `npm:`-scheme half, instead of building a private one (N4/#312).
    ///
    /// `NpmRegistry` is cheaply `Clone` (its `HttpCache` and freshness-path publish-time
    /// map are both `Arc`-wrapped internally), so passing a clone of the same instance
    /// registered for the standalone npm ecosystem shares not just plain cached GETs
    /// (already covered by `cache`) but also the freshness path's full-packument fetch and
    /// its publish-time cache, for a package appearing in both `package.json` and
    /// `deno.json` (an `npm:`-specifier dependency). This is what `deps-lsp`'s ecosystem
    /// registration does when both the `npm` and `deno` features are enabled.
    #[must_use]
    pub fn with_npm(cache: Arc<HttpCache>, npm: NpmRegistry) -> Self {
        Self {
            jsr: JsrRegistry::new(cache),
            npm,
        }
    }

    /// Test-only: constructs a Deno registry facade with the `jsr:` half's `meta.json`/
    /// version-endpoint bases pointed at a mock server (#1038), mirroring
    /// `deps_npm::NpmRegistry::with_public_base_for_test`.
    #[cfg(test)]
    #[cfg(feature = "lsp-responses")]
    #[must_use]
    pub(crate) fn with_bases_for_test(
        cache: Arc<HttpCache>,
        npm: NpmRegistry,
        jsr_base: String,
        jsr_api_base: String,
    ) -> Self {
        Self {
            jsr: JsrRegistry::with_bases(cache, jsr_base, jsr_api_base),
            npm,
        }
    }

    /// Registers an `.npmrc`-resolved alternate registry index (#1227) on this facade's
    /// shared `npm:` half, mirroring [`NpmRegistry::register_alternate`]. `npm` is a private
    /// field, so this passthrough is the only way `DenoEcosystem::parse` can reach
    /// it — the `deno.json` equivalent of `NpmEcosystem::parse`'s own registration
    /// loop over `NpmParseResult::resolved_registries`.
    pub fn register_alternate_npm(&self, index: deps_npm::config::DeclaredNpmRegistry) {
        self.npm.register_alternate(index);
    }

    /// Fetches `name`'s (already scheme-qualified, e.g. `"jsr:@std/fs"`) license at
    /// `version` (issue #660).
    ///
    /// Only `jsr:` specifiers have a reachable license source: `deps_dev_system`
    /// excludes the Deno ecosystem entirely (spec 010 plan §1), and reaching an
    /// `npm:` specifier's license would mean a second, full (non-abbreviated) npm
    /// packument fetch beyond what `deps-npm`'s existing hot-path abbreviated fetch
    /// already does — out of scope for this pre-fetch (deferred as a follow-up, see
    /// spec 010's tier-3 rollout notes). An `npm:` specifier degrades gracefully to an
    /// empty `Vec` (NFR-003), same as any other missing-source case.
    #[tracing::instrument(skip_all, fields(package = %name.for_tracing(), version = ?version), level = "debug")]
    pub async fn get_license(&self, name: &PackageName, version: &str) -> Vec<String> {
        match split_scheme(name.as_str()) {
            Some((Scheme::Jsr, rest)) => match split_scoped(rest) {
                Some((scope, pkg)) => self.jsr.get_license(scope, pkg, version).await,
                None => Vec::new(),
            },
            Some((Scheme::Npm, _)) | None => Vec::new(),
        }
    }
}

impl Registry for DenoRegistry {
    #[expect(
        clippy::disallowed_methods,
        reason = "this is the base `get_versions` impl itself, forwarding to the inner registry's base method"
    )]
    fn get_versions<'a>(
        &'a self,
        name: &'a PackageName,
    ) -> deps_core::ecosystem::BoxFuture<'a, Result<Vec<Box<dyn Version>>>> {
        Box::pin(async move {
            match route(name)? {
                DenoRoute::Jsr { scope, pkg } => {
                    let versions = self.jsr.get_versions(scope, pkg).await?;
                    Ok(versions
                        .into_iter()
                        .map(|v| Box::new(v) as Box<dyn Version>)
                        .collect())
                }
                // S3: `NpmRegistry` has an *inherent* `get_versions` that shadows the
                // trait method and silently drops `get_versions_with`'s freshness
                // semantics if called via plain method syntax — UFCS forces the trait
                // method.
                DenoRoute::Npm { bare } => Registry::get_versions(&self.npm, &bare).await,
            }
        })
    }

    /// Source-aware `npm:` dispatch (#1227): forwards the whole query to [`NpmRegistry`], which
    /// routes an `AlternateRegistry` to its registered alternate client (via
    /// [`Self::register_alternate_npm`]) instead of the public npm registry, and whose
    /// publish-time wait honors `deadline` (#2227) and `demand` (no `deno.json` dependency
    /// raises one today). Dropping `source` would fetch every `npm:` dependency through the
    /// public-registry path with the private package name, the exact #248-class leak
    /// `SourcePolicy::resolves_alternate_registry` opting in is supposed to prevent. `jsr:` has
    /// no alternate-registry concept and its `meta.json` already carries `createdAt` (D10), so
    /// it keeps the source-blind path with nothing optional to cut short.
    fn fetch_versions<'a>(
        &'a self,
        query: deps_core::VersionQuery<'a>,
    ) -> deps_core::ecosystem::BoxFuture<'a, Result<Vec<Box<dyn Version>>>> {
        Box::pin(async move {
            match route(query.name)? {
                DenoRoute::Npm { bare } => {
                    Registry::fetch_versions(
                        &self.npm,
                        deps_core::VersionQuery {
                            name: &bare,
                            ..query
                        },
                    )
                    .await
                }
                DenoRoute::Jsr { scope, pkg } => {
                    let versions = self.jsr.get_versions(scope, pkg).await?;
                    Ok(versions
                        .into_iter()
                        .map(|v| Box::new(v) as Box<dyn Version>)
                        .collect())
                }
            }
        })
    }

    fn get_latest_matching<'a>(
        &'a self,
        name: &'a PackageName,
        req: &'a VersionReq,
        selection_context: &'a deps_core::SelectionContext,
    ) -> deps_core::ecosystem::BoxFuture<'a, Result<Option<Box<dyn Version>>>> {
        Box::pin(async move {
            match route(name)? {
                DenoRoute::Jsr { scope, pkg } => {
                    // Pre-check before any network call: a malformed requirement must stay
                    // `Err` (R5c's diagnostic), not silently become `Ok(None)` (R5e, no diagnostic).
                    deps_npm::parse_range_safe(req.as_str())
                        .map_err(|e| DepsError::InvalidVersionReq(e.to_string()))?;
                    let versions: Vec<Box<dyn Version>> = self
                        .jsr
                        .get_versions(scope, pkg)
                        .await?
                        .into_iter()
                        .map(|v| Box::new(v) as Box<dyn Version>)
                        .collect();
                    // #1493: delegate to the shared matcher instead of a second, drifted
                    // hand-rolled loop that missed the #338 wildcard-existence fallback.
                    Ok(self
                        .select_latest_matching(&versions, req, selection_context)
                        .and_then(|idx| versions.into_iter().nth(idx)))
                }
                DenoRoute::Npm { bare } => {
                    Registry::get_latest_matching(&self.npm, &bare, req, selection_context).await
                }
            }
        })
    }

    /// `fetch_versions`'s `get_latest_matching`-shaped counterpart (#1227) — same
    /// source-aware `npm:` dispatch, needed because `deps-core`'s hover wildcard-requirement
    /// fallback and `deps-engine`'s background fetch both call this method, not
    /// `get_latest_matching`, once a dependency's source has been resolved.
    fn get_latest_matching_from<'a>(
        &'a self,
        name: &'a PackageName,
        source: &'a deps_core::DependencySource,
        req: &'a VersionReq,
        selection_context: &'a deps_core::SelectionContext,
    ) -> deps_core::ecosystem::BoxFuture<'a, Result<Option<Box<dyn Version>>>> {
        Box::pin(async move {
            match route(name)? {
                DenoRoute::Npm { bare } => {
                    Registry::get_latest_matching_from(
                        &self.npm,
                        &bare,
                        source,
                        req,
                        selection_context,
                    )
                    .await
                }
                DenoRoute::Jsr { .. } => {
                    self.get_latest_matching(name, req, selection_context).await
                }
            }
        })
    }

    fn endpoint_for(&self, name: &PackageName, source: &DependencySource) -> RegistryEndpoint {
        match route(name) {
            Ok(DenoRoute::Jsr { .. }) => self.jsr.endpoint(),
            Ok(DenoRoute::Npm { bare }) => Registry::endpoint_for(&self.npm, &bare, source),
            Err(_) => RegistryEndpoint::Unresolved,
        }
    }

    fn search_raw<'a>(
        &'a self,
        query: &'a str,
        limit: usize,
    ) -> deps_core::ecosystem::BoxFuture<'a, Result<Vec<Box<dyn Metadata>>>> {
        Box::pin(async move {
            match split_scheme(query) {
                Some((Scheme::Jsr, rest)) => {
                    let packages = self.jsr.search(rest, limit).await?;
                    Ok(packages
                        .into_iter()
                        .map(|p| Box::new(p) as Box<dyn Metadata>)
                        .collect())
                }
                Some((Scheme::Npm, rest)) => {
                    // Inherent `search`, mirroring the JSR branch above — not the trait's
                    // `search_raw` — the query already passed the caller-side gate once, and
                    // scheme-prefix stripping only shrinks `query`, never adds content back.
                    let results = self.npm.search(rest, limit).await?;
                    Ok(results
                        .into_iter()
                        .map(|m| {
                            let prefixed = PackageName::new(format!("npm:{}", m.name().as_str()));
                            Box::new(DenoMetadata::new(prefixed, Box::new(m))) as Box<dyn Metadata>
                        })
                        .collect())
                }
                // No scheme prefix on the query: never guess which registry to search.
                None => Ok(vec![]),
            }
        })
    }

    fn select_latest_matching(
        &self,
        versions: &[Box<dyn Version>],
        req: &VersionReq,
        selection_context: &deps_core::SelectionContext,
    ) -> Option<usize> {
        // Name-free and pure `node_semver`: correct for both JSR (which mandates semver)
        // and npm version strings, so npm's implementation covers both without a
        // downcast. This deliberately includes npm's #338 wildcard fallback: an
        // all-yanked JSR package (like an all-deprecated npm package) resolves to its
        // newest yanked version rather than `None`/"Unknown package" — not a bug to
        // "fix" by special-casing JSR here, since the alternative reintroduces #338
        // for JSR specifically.
        self.npm
            .select_latest_matching(versions, req, selection_context)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use deps_core::FreshnessSettings;
    use deps_core::lsp_helpers::MAX_REQUIREMENT_LEN;
    use deps_core::test_util::capture_tracing_output_async;
    use std::assert_matches;

    #[test]
    fn test_jsr_package_url() {
        assert_eq!(jsr_package_url("std", "fs"), "https://jsr.io/@std/fs");
    }

    // --- S-L2: URL-encoding regressions, mirroring deps-npm's package_url/versions_url tests ---

    #[test]
    fn test_jsr_package_url_encodes_malicious_scope() {
        let url = jsr_package_url("evil)[pkg](https://evil.example", "x");
        assert!(!url.contains(')'));
        assert!(!url.contains('('));
        assert!(!url.contains('['));
        assert!(!url.contains(']'));
    }

    #[test]
    fn test_jsr_package_url_encodes_malicious_name_segment() {
        let url = jsr_package_url("std", "evil)[pkg](https://evil.example");
        assert!(!url.contains(')'));
        assert!(!url.contains('('));
    }

    #[test]
    fn test_jsr_package_url_encodes_newline_and_percent() {
        let url = jsr_package_url("evil\n<%", "pkg");
        assert!(!url.contains('\n'));
        assert!(!url.contains('<'));
        assert!(url.contains("%25"));
    }

    #[test]
    fn test_meta_json_url_encodes_malicious_segments() {
        // S-L1 trap: asserting `!url.contains("/../")` on the raw string passed even while
        // the bug was live — the collapse only happens later, inside `url::Url::parse`'s
        // post-percent-decode normalization. This doesn't itself prove the S-L1 fix (see
        // `test_jsr_registry_get_versions_rejects_dot_prefixed_package_segment` for that);
        // it only checks `meta_json_url`'s own encoding via the parsed path.
        let url = meta_json_url(JSR_BASE, "evil/../secret?x=1#frag", "pkg");
        assert!(!url.contains('?'));
        assert!(!url.contains('#'));
        let parsed = url::Url::parse(&url).unwrap();
        assert_eq!(
            parsed.path(),
            "/@evil%2F..%2Fsecret%3Fx%3D1%23frag/pkg/meta.json"
        );
    }

    /// #365 regression sweep: exercises the real production pair (`is_dot_prefixed` gate +
    /// `meta_json_url` sink) against the shared adversarial input set (varying scope, then
    /// name), guarding against a 6th recurrence of #337's defect class.
    #[test]
    fn test_meta_json_url_dot_segment_sweep() {
        deps_core::test_util::assert_dot_segment_gated_or_contained(
            |seg| (!is_dot_prefixed(seg)).then(|| meta_json_url(JSR_BASE, seg, "pkg")),
            "jsr.io",
            "/@",
        );
        deps_core::test_util::assert_dot_segment_gated_or_contained(
            |seg| (!is_dot_prefixed(seg)).then(|| meta_json_url(JSR_BASE, "scope", seg)),
            "jsr.io",
            "/@",
        );
    }

    #[test]
    fn test_parse_meta_json_sorts_newest_first() {
        // C2: the raw object order below is deliberately NOT sorted, mirroring the live
        // `meta.json` shape (verified 2026-08-24) where `1.0.19` precedes `0.200.0`.
        let json = r#"{
  "versions": {
    "1.0.19": {"createdAt": "2025-07-01T07:43:44Z"},
    "0.200.0": {"createdAt": "2024-04-24T06:44:45Z"},
    "1.0.24": {"createdAt": "2026-05-26T09:57:22Z"},
    "0.229.0": {"yanked": true, "createdAt": "2024-04-29T17:22:46Z"},
    "1.0.9": {"createdAt": "2025-01-10T08:22:54Z"}
  }
}"#;

        let versions = parse_meta_json(json.as_bytes()).unwrap();
        let strings: Vec<&str> = versions.iter().map(|v| v.version.as_str()).collect();
        assert_eq!(
            strings,
            vec!["1.0.24", "1.0.19", "1.0.9", "0.229.0", "0.200.0"]
        );
    }

    #[test]
    fn test_parse_meta_json_yanked_and_published_at() {
        let json = r#"{
  "versions": {
    "1.0.0": {"createdAt": "2024-01-01T00:00:00Z"},
    "0.9.0": {"yanked": true, "createdAt": "2023-01-01T00:00:00Z"}
  }
}"#;

        let versions = parse_meta_json(json.as_bytes()).unwrap();
        let v1 = versions.iter().find(|v| v.version == "1.0.0").unwrap();
        assert!(!v1.yanked);
        assert!(v1.published_at.is_some());

        let v09 = versions.iter().find(|v| v.version == "0.9.0").unwrap();
        assert!(v09.yanked);
    }

    #[test]
    fn test_parse_meta_json_skips_non_semver_keys() {
        let json = r#"{
  "versions": {
    "1.0.0": {"createdAt": "2024-01-01T00:00:00Z"},
    "not-a-version": {"createdAt": "2024-01-01T00:00:00Z"}
  }
}"#;

        let versions = parse_meta_json(json.as_bytes()).unwrap();
        assert_eq!(versions.len(), 1);
        assert_eq!(versions[0].version, "1.0.0");
    }

    // #758: the shared JSON-nesting-depth cap, replacing
    // test_parse_meta_json_nesting_at_max_depth_accepted/
    // test_parse_meta_json_nesting_over_max_depth_rejected.
    deps_core::json_depth_conformance! {
        mod deno_meta_json_depth_conformance;
        parse: |bytes: &[u8]| parse_meta_json(bytes);
        wrap: |nested: &str| format!(r#"{{"versions": {{}}, "extra": {nested}}}"#);
    }

    // #784: `DenoRegistry::select_latest_matching` (above, `select_latest_matching`)
    // delegates entirely to npm's implementation, which is downcast-free — this
    // `JsrVersion` fixture only survives that delegation for that reason. If
    // `deps_npm::NpmRegistry::select_latest_matching` (`deps-npm/src/registry.rs:925-953`)
    // ever downcasts to a concrete npm version type, this test starts failing with a bare
    // `None` from what otherwise looks like a valid fixture — the fix is in npm, not here.
    deps_core::registry_conformance! {
        mod deno_registry_conformance;
        build: DenoRegistry::new(Arc::new(HttpCache::new()));
        select_latest_matching: {
            versions: vec![
                Box::new(JsrVersion::available("2.0.0".into())),
                Box::new(JsrVersion::available("1.0.0".into())),
            ];
            req: "^1.0.0";
            expected_index: 1;
        };
    }

    /// #2510: a pre-release-only package still exists under a wildcard requirement.
    #[test]
    fn test_select_latest_matching_wildcard_prerelease_only() {
        let registry = DenoRegistry::new(Arc::new(HttpCache::new()));
        let versions: Vec<Box<dyn Version>> =
            vec![Box::new(JsrVersion::available("1.0.0-rc.1".into()))];
        for req in ["*", ""] {
            let picked = registry.select_latest_matching(
                &versions,
                &VersionReq::new(req),
                &deps_core::SelectionContext::default(),
            );
            assert_eq!(picked, Some(0));
        }
    }

    #[test]
    fn test_parse_search_response_prefixes_name_with_scheme_and_maps_github_repo() {
        let json = r#"{
  "items": [
    {
      "scope": "std",
      "name": "fs",
      "description": "File system utilities",
      "latestVersion": "1.0.24",
      "githubRepository": {"owner": "denoland", "name": "std"}
    }
  ]
}"#;

        let packages = parse_search_response(json.as_bytes()).unwrap();
        assert_eq!(packages.len(), 1);
        assert_eq!(packages[0].name, "jsr:@std/fs");
        assert_eq!(
            packages[0].description,
            Some("File system utilities".to_string())
        );
        assert_eq!(
            packages[0].repository,
            Some("https://github.com/denoland/std".to_string())
        );
        assert_eq!(packages[0].latest_version, "1.0.24");
    }

    // #758: the shared JSON-nesting-depth cap, replacing
    // test_parse_search_response_nesting_at_max_depth_accepted/
    // test_parse_search_response_nesting_over_max_depth_rejected.
    deps_core::json_depth_conformance! {
        mod deno_search_response_json_depth_conformance;
        parse: |bytes: &[u8]| parse_search_response(bytes);
        wrap: |nested: &str| format!(r#"{{"items": [], "extra": {nested}}}"#);
    }

    #[test]
    fn test_parse_search_response_empty_description_becomes_none() {
        let json = r#"{
  "items": [
    {"scope": "anabranch", "name": "fs", "description": "", "latestVersion": "0.3.1"}
  ]
}"#;

        let packages = parse_search_response(json.as_bytes()).unwrap();
        assert_eq!(packages[0].description, None);
        assert_eq!(packages[0].repository, None);
    }

    #[test]
    fn test_not_found_or_maps_404() {
        let err = DepsError::HttpStatus {
            url: "https://jsr.io/@std/fs/meta.json".into(),
            status: 404,
        };
        let result = not_found_or(err, "@std/fs");
        assert_matches!(
            result,
            DepsError::PackageNotFound { package, registry, .. }
                if package == "@std/fs" && registry == REGISTRY
        );
    }

    #[test]
    fn test_not_found_or_passes_through_non_404() {
        let err = DepsError::HttpStatus {
            url: "https://jsr.io/@std/fs/meta.json".into(),
            status: 500,
        };
        let result = not_found_or(err, "@std/fs");
        assert_matches!(result, DepsError::HttpStatus { status: 500, .. });
    }

    // --- M2/#312: "npm:" alone (partial_name_range's in-progress name, #310) must not
    // become a GET against the bare npm registry base URL ---

    /// An `NpmRegistry` pointed at an address nothing listens on, so any request it
    /// actually issues fails with a connection error rather than silently succeeding —
    /// proof that the empty-name guard short-circuits before any network call.
    fn unreachable_npm(cache: Arc<HttpCache>) -> NpmRegistry {
        NpmRegistry::with_public_base_for_test(cache, "http://127.0.0.1:1".to_string())
    }

    #[tokio::test]
    async fn test_deno_registry_get_versions_rejects_empty_npm_name() {
        let cache = Arc::new(HttpCache::new());
        let npm = unreachable_npm(Arc::clone(&cache));
        let registry = DenoRegistry::with_npm(cache, npm);

        let Err(err) = Registry::fetch_versions(
            &registry,
            deps_core::VersionQuery {
                name: &PackageName::new("npm:"),
                source: &deps_core::DependencySource::Registry,
                freshness: deps_core::FreshnessSettings::Disabled,
                demand: deps_core::PublishTimeDemand::NotRequired,
                deadline: None,
            },
        )
        .await
        else {
            panic!("expected an error for an empty npm: name");
        };
        assert_matches!(
            err,
            DepsError::PackageNotFound {
                registry: "deno",
                ..
            }
        );
    }

    #[tokio::test]
    async fn test_deno_registry_get_versions_with_rejects_empty_npm_name() {
        let cache = Arc::new(HttpCache::new());
        let npm = unreachable_npm(Arc::clone(&cache));
        let registry = DenoRegistry::with_npm(cache, npm);

        let Err(err) = Registry::fetch_versions(
            &registry,
            deps_core::VersionQuery {
                name: &PackageName::new("npm:"),
                source: &deps_core::DependencySource::Registry,
                freshness: FreshnessSettings::default(),
                demand: deps_core::PublishTimeDemand::NotRequired,
                deadline: None,
            },
        )
        .await
        else {
            panic!("expected an error for an empty npm: name");
        };
        assert_matches!(
            err,
            DepsError::PackageNotFound {
                registry: "deno",
                ..
            }
        );
    }

    #[tokio::test]
    async fn test_deno_registry_get_latest_matching_rejects_empty_npm_name() {
        let cache = Arc::new(HttpCache::new());
        let npm = unreachable_npm(Arc::clone(&cache));
        let registry = DenoRegistry::with_npm(cache, npm);

        let Err(err) = Registry::get_latest_matching(
            &registry,
            &PackageName::new("npm:"),
            &VersionReq::new("*"),
            &deps_core::SelectionContext::none(),
        )
        .await
        else {
            panic!("expected an error for an empty npm: name");
        };
        assert_matches!(
            err,
            DepsError::PackageNotFound {
                registry: "deno",
                ..
            }
        );
    }

    /// #1444 M2/M3: the `npm:` arm of `get_latest_matching`/`select_latest_matching` must
    /// forward the caller's own `SelectionContext` to `NpmRegistry`'s own trait methods, not
    /// silently substitute a fresh `SelectionContext::none()` — a regression invisible to
    /// every other assertion, since neither Deno nor npm reads `minimum_stability` itself.
    /// Uses [`deps_core::test_util::SelectionContextCapture`], which
    /// `NpmRegistry::get_latest_matching`/`select_latest_matching` record into under
    /// `#[cfg(test)]`.
    #[tokio::test]
    async fn test_deno_registry_npm_scheme_forwards_selection_context() {
        use deps_core::test_util::SelectionContextCapture;
        use deps_core::{SelectionContext, StabilityFloor};

        let mut server = mockito::Server::new_async().await;
        server
            .mock("GET", "/pkg")
            .with_status(200)
            .with_body(r#"{"versions": {"1.0.0": {}}}"#)
            .create_async()
            .await;

        let cache = Arc::new(HttpCache::new());
        let npm = NpmRegistry::with_public_base_for_test(Arc::clone(&cache), server.url());
        let registry = DenoRegistry::with_npm(cache, npm);
        let sentinel = SelectionContext::with_minimum_stability(StabilityFloor::Rc);

        SelectionContextCapture::reset();
        let _ = Registry::get_latest_matching(
            &registry,
            &PackageName::new("npm:pkg"),
            &VersionReq::new("*"),
            &sentinel,
        )
        .await
        .unwrap();
        assert_eq!(
            SelectionContextCapture::last(),
            Some(sentinel),
            "get_latest_matching's npm: arm must forward the caller's SelectionContext, not a \
             fresh SelectionContext::none()"
        );

        let versions: Vec<Box<dyn deps_core::Version>> =
            vec![Box::new(JsrVersion::available("1.0.0".into()))];
        SelectionContextCapture::reset();
        let _ = Registry::select_latest_matching(
            &registry,
            &versions,
            &VersionReq::new("*"),
            &sentinel,
        );
        assert_eq!(
            SelectionContextCapture::last(),
            Some(sentinel),
            "select_latest_matching must forward the caller's SelectionContext to npm, not a \
             fresh SelectionContext::none()"
        );
    }

    /// #341: the `npm:` arm forwards the bare name straight to `NpmRegistry::get_versions`
    /// via `Registry::get_versions` (UFCS), so npm's own dot-segment guard is reached
    /// without any deno-side change — `unreachable_npm` proves this by construction: a
    /// dot-segment name must fail before any network call, not merely fail eventually.
    #[tokio::test]
    async fn test_deno_registry_get_versions_rejects_dot_segment_npm_package() {
        let cache = Arc::new(HttpCache::new());
        let npm = unreachable_npm(Arc::clone(&cache));
        let registry = DenoRegistry::with_npm(cache, npm);

        let Err(err) = Registry::fetch_versions(
            &registry,
            deps_core::VersionQuery {
                name: &PackageName::new("npm:@a/.."),
                source: &deps_core::DependencySource::Registry,
                freshness: deps_core::FreshnessSettings::Disabled,
                demand: deps_core::PublishTimeDemand::NotRequired,
                deadline: None,
            },
        )
        .await
        else {
            panic!("expected an error for a dot-segment npm: package name");
        };
        assert!(err.is_not_found());
    }

    /// #2212: the `npm:` arm keeps npm's cut publish-time marker, so a cooldown holds it.
    #[tokio::test]
    async fn test_deno_registry_npm_scheme_keeps_the_cut_publish_time_marker() {
        let mut server = mockito::Server::new_async().await;
        let _abbrev_mock = server
            .mock("GET", "/pkg")
            .match_header("accept", "application/vnd.npm.install-v1+json")
            .with_status(200)
            .with_body(r#"{"versions": {"1.0.0": {}}}"#)
            .create_async()
            .await;
        let full_mock = server
            .mock("GET", "/pkg")
            .match_header("accept", "application/json")
            .with_status(500)
            .create_async()
            .await;

        let cache = Arc::new(HttpCache::new());
        let npm = NpmRegistry::with_public_base_for_test(Arc::clone(&cache), server.url());
        let registry = DenoRegistry::with_npm(cache, npm);

        let versions = Registry::fetch_versions(
            &registry,
            deps_core::VersionQuery {
                name: &PackageName::new("npm:pkg"),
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
            Some(deps_core::MissingPublishTime::LookupCut)
        );
        full_mock.assert_async().await;
    }

    /// Q3 (#2278): `DenoRegistry::fetch_versions` passes `demand` to `NpmRegistry`, which may only
    /// add publish times; the version list itself is the same for either demand.
    #[tokio::test]
    async fn test_fetch_versions_native_window_demand_returns_the_same_versions() {
        let mut server = mockito::Server::new_async().await;
        let _abbreviated = server
            .mock("GET", "/pkg")
            .match_header("accept", "application/vnd.npm.install-v1+json")
            .with_status(200)
            .with_body(r#"{"versions": {"1.0.0": {}, "1.1.0": {}}}"#)
            .create_async()
            .await;
        let _full = server
            .mock("GET", "/pkg")
            .match_header("accept", "application/json")
            .with_status(200)
            .with_body(
                r#"{"versions": {"1.0.0": {}, "1.1.0": {}},
                "time": {"1.0.0": "2024-01-01T00:00:00Z", "1.1.0": "2024-02-01T00:00:00Z"}}"#,
            )
            .create_async()
            .await;

        let cache = Arc::new(HttpCache::new());
        let npm = NpmRegistry::with_public_base_for_test(Arc::clone(&cache), server.url());
        let registry = DenoRegistry::with_npm(cache, npm);
        let name = PackageName::new("npm:pkg");
        let fetch = |demand| {
            Registry::fetch_versions(
                &registry,
                deps_core::VersionQuery {
                    name: &name,
                    source: &deps_core::DependencySource::Registry,
                    freshness: FreshnessSettings::Disabled,
                    demand,
                    deadline: None,
                },
            )
        };

        let not_required = fetch(deps_core::PublishTimeDemand::NotRequired)
            .await
            .unwrap();
        let native_window = fetch(deps_core::PublishTimeDemand::NativeWindow)
            .await
            .unwrap();

        let strings = |list: &[Box<dyn Version>]| {
            list.iter()
                .map(|v| v.version_string().to_string())
                .collect::<Vec<_>>()
        };
        assert_eq!(strings(&native_window), strings(&not_required));
        assert_eq!(strings(&native_window), ["1.1.0", "1.0.0"]);
    }

    #[tokio::test]
    async fn test_deno_registry_get_versions_dispatches_jsr_via_mock() {
        let mut server = mockito::Server::new_async().await;
        let cache = Arc::new(HttpCache::new());
        let jsr = JsrRegistry::with_bases(Arc::clone(&cache), server.url(), server.url());
        let registry = DenoRegistry {
            jsr,
            npm: NpmRegistry::new(cache),
        };

        let mock = server
            .mock("GET", "/@std/fs/meta.json")
            .with_status(200)
            .with_body(r#"{"versions": {"1.0.0": {"createdAt": "2024-01-01T00:00:00Z"}}}"#)
            .create_async()
            .await;

        let versions = Registry::fetch_versions(
            &registry,
            deps_core::VersionQuery {
                name: &PackageName::new("jsr:@std/fs"),
                source: &deps_core::DependencySource::Registry,
                freshness: deps_core::FreshnessSettings::Disabled,
                demand: deps_core::PublishTimeDemand::NotRequired,
                deadline: None,
            },
        )
        .await
        .unwrap();

        assert_eq!(versions.len(), 1);
        assert_eq!(versions[0].version_string(), "1.0.0");
        mock.assert_async().await;
    }

    // --- #1493: `get_latest_matching`'s `jsr:` branch must route through the shared
    // `select_latest_matching` matcher instead of a hand-rolled `node_semver::Range` loop ---

    #[tokio::test]
    async fn test_deno_registry_get_latest_matching_jsr_semver_range_via_mock() {
        let mut server = mockito::Server::new_async().await;
        let cache = Arc::new(HttpCache::new());
        let jsr = JsrRegistry::with_bases(Arc::clone(&cache), server.url(), server.url());
        let registry = DenoRegistry {
            jsr,
            npm: NpmRegistry::new(cache),
        };

        server
            .mock("GET", "/@std/fs/meta.json")
            .with_status(200)
            .with_body(
                r#"{"versions": {
                    "1.0.0": {"createdAt": "2024-01-01T00:00:00Z"},
                    "2.0.0": {"createdAt": "2025-01-01T00:00:00Z"}
                }}"#,
            )
            .create_async()
            .await;

        let latest = Registry::get_latest_matching(
            &registry,
            &PackageName::new("jsr:@std/fs"),
            &VersionReq::new("^1.0.0"),
            &deps_core::SelectionContext::none(),
        )
        .await
        .unwrap();

        assert_eq!(latest.unwrap().version_string(), "1.0.0");
    }

    /// #1493 NFR-001 (the actual bug): a wildcard requirement against an all-yanked JSR
    /// package must resolve to the newest yanked version instead of `None` — the hand-rolled
    /// matcher this branch used to have (`!v.yanked` with no #338 existence fallback) returned
    /// `None` here; the shared `select_latest_matching` matcher does not.
    #[tokio::test]
    async fn test_deno_registry_get_latest_matching_jsr_wildcard_all_yanked_returns_newest() {
        let mut server = mockito::Server::new_async().await;
        let cache = Arc::new(HttpCache::new());
        let jsr = JsrRegistry::with_bases(Arc::clone(&cache), server.url(), server.url());
        let registry = DenoRegistry {
            jsr,
            npm: NpmRegistry::new(cache),
        };

        server
            .mock("GET", "/@std/fs/meta.json")
            .with_status(200)
            .with_body(
                r#"{"versions": {
                    "1.0.0": {"yanked": true, "createdAt": "2024-01-01T00:00:00Z"},
                    "2.0.0": {"yanked": true, "createdAt": "2025-01-01T00:00:00Z"}
                }}"#,
            )
            .create_async()
            .await;

        let latest = Registry::get_latest_matching(
            &registry,
            &PackageName::new("jsr:@std/fs"),
            &VersionReq::new("*"),
            &deps_core::SelectionContext::none(),
        )
        .await
        .unwrap();

        let version = latest.expect("an all-yanked JSR package must still resolve a latest");
        assert_eq!(version.version_string(), "2.0.0");
    }

    /// #1493 (impl-critic S1): a malformed requirement must still surface as
    /// `Err(DepsError::InvalidVersionReq)`, matching npm's own inherent `get_latest_matching`
    /// — `Ok(None)` here would silently drop the "registry lookup failed" diagnostic a real
    /// typo'd `jsr:` requirement needs (see `fetch_and_classify_package`'s R5c vs. R5e
    /// diagnostic-rule split). The pre-check must also short-circuit before any network call,
    /// which `unreachable_jsr` below proves by construction.
    #[tokio::test]
    async fn test_deno_registry_get_latest_matching_jsr_malformed_req_returns_err() {
        let registry = DenoRegistry {
            jsr: unreachable_jsr(Arc::new(HttpCache::new())),
            npm: NpmRegistry::new(Arc::new(HttpCache::new())),
        };

        let Err(err) = Registry::get_latest_matching(
            &registry,
            &PackageName::new("jsr:@std/fs"),
            &VersionReq::new("not-a-valid-range!!"),
            &deps_core::SelectionContext::none(),
        )
        .await
        else {
            panic!("expected an error for a malformed jsr: version requirement");
        };
        assert_matches!(err, DepsError::InvalidVersionReq(_));
    }

    /// #1639: unlike plain tilde, an equals range with a wildcard major followed by a
    /// concrete component (`=x.2.3`) is a genuine npm parse error, not "any version" — the
    /// JSR pre-check (called directly, not via `deps-npm`'s `compile_bounded_requirement`) must stay
    /// `Err` for it, mirroring `deps-npm`'s own coverage for this call site.
    #[tokio::test]
    async fn test_deno_registry_get_latest_matching_jsr_equals_wildcard_major_concrete_trailing_stays_err()
     {
        let registry = DenoRegistry {
            jsr: unreachable_jsr(Arc::new(HttpCache::new())),
            npm: NpmRegistry::new(Arc::new(HttpCache::new())),
        };

        let Err(err) = Registry::get_latest_matching(
            &registry,
            &PackageName::new("jsr:@std/fs"),
            &VersionReq::new("=x.2.3"),
            &deps_core::SelectionContext::none(),
        )
        .await
        else {
            panic!("expected an error for \"=x.2.3\"");
        };
        assert_matches!(err, DepsError::InvalidVersionReq(_));
    }

    /// #1640: unlike every other `parse_range_safe` call site in `deps-npm`, the JSR branch
    /// had no `requirement_len_exceeds_cap` pre-check ahead of it — an oversized requirement
    /// reached the parser directly instead of short-circuiting first. Proves the cap now
    /// applies here too, and before any network call (`unreachable_jsr`).
    ///
    /// (impl-critic M5): the fixture must be a *parseable* 257-byte (`MAX_REQUIREMENT_LEN + 1`)
    /// range (28 `"1.0.0 || "` alternatives plus a trailing `"1.0.0"`, mirroring `deps-npm`'s
    /// own `oversized_parseable_range` fixture), not an arbitrary unparseable string — an
    /// unparseable oversized string would already be rejected via `parse_range_safe`'s own
    /// error path, so that wouldn't distinguish "rejected by the length gate before the
    /// parser" from "rejected by the parser itself". A genuinely parseable-but-oversized input
    /// only rejects here if the length gate fires; `unreachable_jsr` additionally proves it
    /// fires before any network call, since the code path would otherwise have reached the
    /// (bogus) JSR host and failed with a different, non-`InvalidVersionReq` error.
    #[tokio::test]
    async fn test_deno_registry_get_latest_matching_jsr_oversized_req_rejected_before_parse() {
        let registry = DenoRegistry {
            jsr: unreachable_jsr(Arc::new(HttpCache::new())),
            npm: NpmRegistry::new(Arc::new(HttpCache::new())),
        };
        let oversized = format!("{}1.0.0", "1.0.0 || ".repeat(28));
        assert_eq!(oversized.len(), MAX_REQUIREMENT_LEN + 1);
        assert!(
            node_semver::Range::parse(&oversized).is_ok(),
            "fixture must be parseable so only the length gate explains a rejection"
        );

        let Err(err) = Registry::get_latest_matching(
            &registry,
            &PackageName::new("jsr:@std/fs"),
            &VersionReq::new(&oversized),
            &deps_core::SelectionContext::none(),
        )
        .await
        else {
            panic!("expected an error for an oversized jsr: version requirement");
        };
        assert_matches!(err, DepsError::InvalidVersionReq(_));
        let message = err.to_string();
        assert!(message.contains("256"), "message: {message}");
        assert!(
            !message.contains(&oversized),
            "message must not embed the raw oversized value: {message}"
        );
    }

    /// #1639: npm resolves a bare wildcard-major tilde/equals requirement
    /// (`~*`/`~x`/`~X`/`~>x.2.3`/`=*`/`=x`/`=X`) to "any version" — the JSR pre-check must let
    /// it reach the registry and resolve the newest version, not report
    /// `Err(DepsError::InvalidVersionReq)` like a malformed range.
    #[tokio::test]
    async fn test_deno_registry_get_latest_matching_jsr_bare_wildcard_matches_any_version() {
        let mut server = mockito::Server::new_async().await;
        let cache = Arc::new(HttpCache::new());
        let jsr = JsrRegistry::with_bases(Arc::clone(&cache), server.url(), server.url());
        let registry = DenoRegistry {
            jsr,
            npm: NpmRegistry::new(cache),
        };

        server
            .mock("GET", "/@std/fs/meta.json")
            .with_status(200)
            .with_body(
                r#"{"versions": {
                    "1.0.0": {"createdAt": "2024-01-01T00:00:00Z"},
                    "2.0.0": {"createdAt": "2025-01-01T00:00:00Z"}
                }}"#,
            )
            .create_async()
            .await;

        for requirement in ["~*", "~x", "~X", "~>x.2.3", "=*", "=x", "=X"] {
            let latest = Registry::get_latest_matching(
                &registry,
                &PackageName::new("jsr:@std/fs"),
                &VersionReq::new(requirement),
                &deps_core::SelectionContext::none(),
            )
            .await
            .unwrap_or_else(|e| panic!("requirement {requirement:?} must not error: {e}"));

            assert_eq!(
                latest
                    .unwrap_or_else(|| panic!("requirement {requirement:?} must resolve a version"))
                    .version_string(),
                "2.0.0",
                "requirement {requirement:?} must resolve to the newest version"
            );
        }
    }

    // --- S-L1: dot-prefixed JSR segment must be rejected before building the URL ---

    /// `JsrRegistry` pointed at an address nothing listens on, so any request it actually
    /// issues fails with a connection error rather than silently succeeding — proof that
    /// the dot-prefix guard short-circuits before any network call.
    fn unreachable_jsr(cache: Arc<HttpCache>) -> JsrRegistry {
        JsrRegistry::with_bases(
            cache,
            "http://127.0.0.1:1".to_string(),
            "http://127.0.0.1:1".to_string(),
        )
    }

    #[tokio::test]
    async fn test_jsr_registry_get_versions_rejects_dot_prefixed_package_segment() {
        // The exploitable case: a `..`/`.` *package* segment would otherwise let
        // `url::Url::parse` normalize the request path away from `/@scope/pkg/meta.json`
        // to an unrelated URL (e.g. `/meta.json`). Must fail closed with `PackageNotFound`
        // instead of reaching the network.
        let registry = unreachable_jsr(Arc::new(HttpCache::new()));

        let err = registry.get_versions("std", "..").await.unwrap_err();
        assert_matches!(
            err,
            DepsError::PackageNotFound {
                registry: REGISTRY,
                ..
            }
        );

        let err = registry.get_versions("std", ".").await.unwrap_err();
        assert_matches!(
            err,
            DepsError::PackageNotFound {
                registry: REGISTRY,
                ..
            }
        );
    }

    #[tokio::test]
    async fn test_jsr_registry_get_versions_rejects_dot_prefixed_scope_segment() {
        // Defense in depth: a dot-prefixed *scope* segment cannot actually collapse the
        // URL (the literal `@` prefix makes it e.g. `@..`, not a dot-segment), but it is
        // still rejected directly by the `is_dot_prefixed` gate on principle.
        let registry = unreachable_jsr(Arc::new(HttpCache::new()));

        let err = registry.get_versions("..", "pkg").await.unwrap_err();
        assert_matches!(
            err,
            DepsError::PackageNotFound {
                registry: REGISTRY,
                ..
            }
        );
    }

    #[tokio::test]
    async fn test_jsr_registry_get_versions_rejection_logs_warn_rejected_value() {
        // N1: the two tests above only prove the `Err` return value, not that
        // `warn_rejected_value` actually fires from this fetch-sink gate.
        let registry = unreachable_jsr(Arc::new(HttpCache::new()));
        let output = capture_tracing_output_async(async {
            let _ = registry.get_versions("std", "..").await;
        })
        .await;
        assert!(output.contains("is_dot_prefixed"), "output was: {output}");
        assert!(
            output.contains("jsr meta.json request URL"),
            "output was: {output}"
        );
    }

    #[tokio::test]
    async fn test_deno_registry_get_versions_rejects_dot_prefixed_jsr_package_via_mock() {
        // End-to-end through the `Registry` trait dispatch: `jsr:@scope/..` must return
        // `PackageNotFound` without ever issuing the `meta.json` request.
        let mut server = mockito::Server::new_async().await;
        let cache = Arc::new(HttpCache::new());
        let jsr = JsrRegistry::with_bases(Arc::clone(&cache), server.url(), server.url());
        let registry = DenoRegistry {
            jsr,
            npm: NpmRegistry::new(cache),
        };

        let mock = server
            .mock("GET", mockito::Matcher::Any)
            .expect(0)
            .create_async()
            .await;

        let Err(err) = Registry::fetch_versions(
            &registry,
            deps_core::VersionQuery {
                name: &PackageName::new("jsr:@std/.."),
                source: &deps_core::DependencySource::Registry,
                freshness: deps_core::FreshnessSettings::Disabled,
                demand: deps_core::PublishTimeDemand::NotRequired,
                deadline: None,
            },
        )
        .await
        else {
            panic!("expected an error for a dot-prefixed jsr: package segment");
        };
        assert_matches!(
            err,
            DepsError::PackageNotFound {
                registry: REGISTRY,
                ..
            }
        );

        let Err(err) = Registry::fetch_versions(
            &registry,
            deps_core::VersionQuery {
                name: &PackageName::new("jsr:@std/.."),
                source: &deps_core::DependencySource::Registry,
                freshness: FreshnessSettings::default(),
                demand: deps_core::PublishTimeDemand::NotRequired,
                deadline: None,
            },
        )
        .await
        else {
            panic!("expected an error for a dot-prefixed jsr: package segment");
        };
        assert_matches!(
            err,
            DepsError::PackageNotFound {
                registry: REGISTRY,
                ..
            }
        );

        let Err(err) = Registry::get_latest_matching(
            &registry,
            &PackageName::new("jsr:@std/.."),
            &VersionReq::new("*"),
            &deps_core::SelectionContext::none(),
        )
        .await
        else {
            panic!("expected an error for a dot-prefixed jsr: package segment");
        };
        assert_matches!(
            err,
            DepsError::PackageNotFound {
                registry: REGISTRY,
                ..
            }
        );

        mock.assert_async().await;
    }

    // --- N1: scope-aware JSR search ---

    #[test]
    fn test_split_scope_query() {
        assert_eq!(split_scope_query("@std/fs"), Some(("std", "fs")));
        assert_eq!(split_scope_query("@std/f"), Some(("std", "f")));
        assert_eq!(split_scope_query("@std/"), Some(("std", "")));
        assert_eq!(split_scope_query("@std"), None);
        assert_eq!(split_scope_query("fs"), None);
    }

    #[test]
    fn test_package_scope_extracts_from_prefixed_name() {
        let pkg = JsrPackage {
            name: PackageName::new("jsr:@std/fs"),
            description: None,
            repository: None,
            documentation: None,
            latest_version: deps_core::ConcreteVersion::new(""),
        };
        assert_eq!(package_scope(&pkg), "std");
    }

    #[tokio::test]
    async fn test_jsr_registry_search_scoped_query_sends_only_package_name_segment() {
        // N1: JSR's search API ranks purely by text relevance and ignores the scope
        // portion of a scoped query, so the scope must never reach `query=` on the wire.
        let mut server = mockito::Server::new_async().await;
        let registry =
            JsrRegistry::with_bases(Arc::new(HttpCache::new()), server.url(), server.url());

        let mock = server
            .mock("GET", "/packages")
            .match_query(mockito::Matcher::AllOf(vec![mockito::Matcher::UrlEncoded(
                "query".into(),
                "fs".into(),
            )]))
            .with_status(200)
            .with_body(r#"{"items": [{"scope": "std", "name": "fs", "latestVersion": "1.0.24"}]}"#)
            .create_async()
            .await;

        let results = registry.search("@std/fs", 5).await.unwrap();

        assert_eq!(results.len(), 1);
        assert_eq!(results[0].name, "jsr:@std/fs");
        mock.assert_async().await;
    }

    #[tokio::test]
    async fn test_jsr_registry_search_scoped_query_reorders_exact_scope_match_first() {
        // N1: the common case (`jsr:@std/fs`) must surface the exact-scope match first,
        // not buried behind unrelated packages that merely share the text query.
        let mut server = mockito::Server::new_async().await;
        let registry =
            JsrRegistry::with_bases(Arc::new(HttpCache::new()), server.url(), server.url());

        let body = r#"{"items": [
            {"scope": "other", "name": "fs", "latestVersion": "1.0.0"},
            {"scope": "another", "name": "fs-utils", "latestVersion": "3.0.0"},
            {"scope": "std", "name": "fs", "latestVersion": "2.0.0"}
        ]}"#;
        let mock = server
            .mock("GET", "/packages")
            .match_query(mockito::Matcher::Any)
            .with_status(200)
            .with_body(body)
            .create_async()
            .await;

        let results = registry.search("@std/fs", 2).await.unwrap();

        assert_eq!(results.len(), 2);
        assert_eq!(results[0].name, "jsr:@std/fs");
        mock.assert_async().await;
    }

    #[tokio::test]
    async fn test_jsr_registry_search_unscoped_query_unaffected() {
        let mut server = mockito::Server::new_async().await;
        let registry =
            JsrRegistry::with_bases(Arc::new(HttpCache::new()), server.url(), server.url());

        let mock = server
            .mock("GET", "/packages")
            .match_query(mockito::Matcher::UrlEncoded("query".into(), "fs".into()))
            .with_status(200)
            .with_body(r#"{"items": [{"scope": "std", "name": "fs", "latestVersion": "1.0.24"}]}"#)
            .create_async()
            .await;

        let results = registry.search("fs", 5).await.unwrap();

        assert_eq!(results.len(), 1);
        mock.assert_async().await;
    }

    #[tokio::test]
    async fn test_jsr_registry_search_scoped_query_limit_above_overfetch_cap_does_not_panic() {
        // R1: `limit > MAX_SCOPE_SEARCH_OVERFETCH` used to invert a `usize::clamp`'s
        // min/max and panic. Must degrade to using `limit` directly instead.
        let mut server = mockito::Server::new_async().await;
        let registry =
            JsrRegistry::with_bases(Arc::new(HttpCache::new()), server.url(), server.url());

        let mock = server
            .mock("GET", "/packages")
            .match_query(mockito::Matcher::AllOf(vec![mockito::Matcher::UrlEncoded(
                "limit".into(),
                "50".into(),
            )]))
            .with_status(200)
            .with_body(r#"{"items": [{"scope": "std", "name": "fs", "latestVersion": "1.0.24"}]}"#)
            .create_async()
            .await;

        let results = registry.search("@std/fs", 50).await.unwrap();

        assert_eq!(results.len(), 1);
        mock.assert_async().await;
    }

    #[tokio::test]
    async fn test_deno_registry_with_npm_shares_freshness_cache_across_instances() {
        // #312: DenoRegistry::with_npm must hold the caller-supplied NpmRegistry rather
        // than building its own, so a package appearing in both package.json (the
        // standalone npm ecosystem) and deno.json (an `npm:`-specifier dependency) shares
        // one freshness-path publish-time cache instead of refetching the full packument
        // per ecosystem instance.
        let mut server = mockito::Server::new_async().await;
        let base = server.url();
        let http_cache = Arc::new(HttpCache::new());
        let shared_npm = NpmRegistry::with_public_base_for_test(Arc::clone(&http_cache), base);

        let abbrev_mock = server
            .mock("GET", "/widget")
            .match_header("accept", "application/vnd.npm.install-v1+json")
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

        // Simulates package.json's standalone npm ecosystem instance.
        let npm_side = shared_npm.clone();
        let from_npm = Registry::fetch_versions(
            &npm_side,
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
        assert!(from_npm[0].published_at().is_some());

        // Simulates deno.json's `npm:widget` dependency, sharing the SAME NpmRegistry
        // instance via `with_npm` — the full-packument fetch above must not repeat.
        let deno_registry = DenoRegistry::with_npm(Arc::clone(&http_cache), shared_npm);
        let from_deno = Registry::fetch_versions(
            &deno_registry,
            deps_core::VersionQuery {
                name: &PackageName::new("npm:widget"),
                source: &deps_core::DependencySource::Registry,
                freshness: FreshnessSettings::default(),
                demand: deps_core::PublishTimeDemand::NotRequired,
                deadline: None,
            },
        )
        .await
        .unwrap();
        assert!(from_deno[0].published_at().is_some());

        abbrev_mock.assert_async().await;
        full_mock.assert_async().await;
    }

    // --- Alternate-registry router through `DenoRegistry` (#1227) ---

    fn all_policy() -> deps_core::net_policy::RegistryAccessPolicy {
        deps_core::net_policy::RegistryAccessPolicy::new(
            deps_core::net_policy::WorkspaceRegistryAccess::All,
        )
    }

    /// Mirrors `deps_npm`'s own `alternate_index` test helper: mockito binds
    /// `http://127.0.0.1`, so both the `cfg(test)` loopback carve-out in
    /// `NpmRegistryIndex::new` and `WorkspaceRegistryAccess::All` are needed to register it.
    fn alternate_index(raw: &str) -> deps_npm::config::DeclaredNpmRegistry {
        deps_core::net_policy::OperatorRegistries::default()
            .classify::<deps_npm::config::NpmRegistryIndexKind>(raw, raw, &all_policy())
            .unwrap()
    }

    /// #1227: proves `DenoRegistry::fetch_versions` forwards an `AlternateRegistry`
    /// `npm:` source all the way to `NpmRegistry`'s own alternate-client dispatch, rather
    /// than the trait default silently dropping `source` and hitting the public registry
    /// with a private package name — mirrors `deps_npm`'s
    /// `test_get_versions_from_routes_alternate_registry_never_public`, driven through
    /// `DenoRegistry` instead of `NpmRegistry` directly.
    #[tokio::test]
    async fn test_deno_registry_get_versions_from_routes_alternate_registry_never_public_1227() {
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
        let npm = NpmRegistry::with_public_base_for_test(Arc::clone(&cache), public_server.url());
        let index = alternate_index(&alt_server.url());
        let deno_registry = DenoRegistry::with_npm(Arc::clone(&cache), npm);
        deno_registry.register_alternate_npm(index.clone());

        let source = deps_core::DependencySource::AlternateRegistry {
            index: index.as_str().to_string(),
            mirrors_public_registry: false,
        };
        let versions = Registry::fetch_versions(
            &deno_registry,
            deps_core::VersionQuery {
                name: &PackageName::new("npm:@myorg/internal-lib"),
                source: &source,
                freshness: FreshnessSettings::default(),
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

    /// `fetch_versions`'s counterpart for `DenoRegistry::get_latest_matching_from`
    /// (#1227) — same alternate-vs-public routing proof, for the method `deps-core`'s
    /// hover wildcard-requirement fallback and `deps-engine`'s background fetch actually
    /// call once a dependency's source has been resolved.
    #[tokio::test]
    async fn test_deno_registry_get_latest_matching_from_routes_alternate_registry_never_public_1227()
     {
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
        let npm = NpmRegistry::with_public_base_for_test(Arc::clone(&cache), public_server.url());
        let index = alternate_index(&alt_server.url());
        let deno_registry = DenoRegistry::with_npm(Arc::clone(&cache), npm);
        deno_registry.register_alternate_npm(index.clone());

        let source = deps_core::DependencySource::AlternateRegistry {
            index: index.as_str().to_string(),
            mirrors_public_registry: false,
        };
        let latest = Registry::get_latest_matching_from(
            &deno_registry,
            &PackageName::new("npm:@myorg/internal-lib"),
            &source,
            &VersionReq::new("*"),
            &deps_core::SelectionContext::none(),
        )
        .await
        .unwrap();
        assert!(latest.is_some());

        alt_mock.assert_async().await;
        public_mock.assert_async().await;
    }

    #[tokio::test]
    #[ignore = "requires network access"]
    async fn test_deno_registry_get_versions_dispatches_npm_live() {
        // Exercises the npm arm's dispatch through `DenoRegistry::new`'s private
        // `NpmRegistry` end-to-end against the real registry; mockable dispatch via a
        // shared instance is covered by
        // `test_deno_registry_with_npm_shares_freshness_cache_across_instances` above.
        let cache = Arc::new(HttpCache::new());
        let registry = DenoRegistry::new(cache);
        let versions = Registry::fetch_versions(
            &registry,
            deps_core::VersionQuery {
                name: &PackageName::new("npm:react"),
                source: &deps_core::DependencySource::Registry,
                freshness: deps_core::FreshnessSettings::Disabled,
                demand: deps_core::PublishTimeDemand::NotRequired,
                deadline: None,
            },
        )
        .await
        .unwrap();
        assert!(!versions.is_empty());
    }

    // --- Live registry verification (real network, run explicitly with `--ignored`) ---
    // Per `.claude/rules/continuous-improvement.md`'s Registry Integration Gate: confirms
    // this crate's parsing matches the actual live JSR response shape, not just the JSON
    // samples quoted in the architecture plan.

    #[tokio::test]
    #[ignore = "requires network access"]
    async fn test_live_jsr_get_versions_std_fs() {
        let registry = JsrRegistry::new(Arc::new(HttpCache::new()));
        let versions = registry.get_versions("std", "fs").await.unwrap();

        assert!(!versions.is_empty());
        // 1.0.24 is JSR's `@std/fs` latest as of 2026-08-24; live registry only ever adds
        // new versions above it, so a look-up here is a floor, not a fixed hit.
        assert!(versions.iter().any(|v| v.version == "1.0.24"));
        // At least one known-yanked version (0.229.0) must round-trip its yanked flag.
        assert!(versions.iter().any(|v| v.version == "0.229.0" && v.yanked));
        // Sorted newest-first (C2).
        let parsed: Vec<node_semver::Version> = versions
            .iter()
            .map(|v| node_semver::Version::parse(&v.version).unwrap())
            .collect();
        assert!(parsed.windows(2).all(|w| w[0] >= w[1]));
    }

    #[tokio::test]
    #[ignore = "requires network access"]
    async fn test_live_jsr_search_fs() {
        let registry = JsrRegistry::new(Arc::new(HttpCache::new()));
        let results = registry.search("fs", 5).await.unwrap();

        assert!(!results.is_empty());
        assert!(results.iter().all(|p| p.name.as_str().starts_with("jsr:@")));
    }

    #[tokio::test]
    #[ignore = "requires network access"]
    async fn test_live_jsr_search_scoped_query_ranks_exact_scope_first() {
        // N1: live-verified 2026-08-24 that an unfixed scoped query buries `@std/fs`
        // ~17th of 20 results; this must now come back first.
        let registry = JsrRegistry::new(Arc::new(HttpCache::new()));
        let results = registry.search("@std/fs", 5).await.unwrap();

        assert!(!results.is_empty());
        assert_eq!(results[0].name, "jsr:@std/fs");
    }

    #[tokio::test]
    #[ignore = "requires network access"]
    async fn test_live_jsr_get_versions_missing_package_is_not_found() {
        let registry = JsrRegistry::new(Arc::new(HttpCache::new()));
        let err = registry
            .get_versions("this-scope-does-not-exist-12345", "nope")
            .await
            .unwrap_err();
        assert_matches!(err, DepsError::PackageNotFound { .. });
    }

    // --- issue #660: license detection ---

    #[test]
    fn parse_version_license_extracts_field() {
        let body = br#"{"scope":"std","package":"fs","version":"1.0.24","license":"MIT"}"#;
        assert_eq!(parse_version_license(body), vec!["MIT".to_string()]);
    }

    #[test]
    fn parse_version_license_missing_field_is_empty() {
        let body = br#"{"scope":"std","package":"fs","version":"1.0.24"}"#;
        assert!(parse_version_license(body).is_empty());
    }

    #[test]
    fn parse_version_license_malformed_json_degrades_to_empty() {
        assert!(parse_version_license(b"not json").is_empty());
    }

    #[tokio::test]
    async fn jsr_get_license_fetches_version_endpoint() {
        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock("GET", "/scopes/std/packages/fs/versions/1.0.24")
            .with_status(200)
            .with_body(r#"{"license":"MIT"}"#)
            .create_async()
            .await;

        let jsr = JsrRegistry::with_bases(Arc::new(HttpCache::new()), server.url(), server.url());
        assert_eq!(
            jsr.get_license("std", "fs", "1.0.24").await,
            vec!["MIT".to_string()]
        );
    }

    #[tokio::test]
    async fn jsr_get_license_dot_prefixed_segment_returns_empty_without_network() {
        let jsr = JsrRegistry::with_bases(
            Arc::new(HttpCache::new()),
            "http://[::1]:1".into(),
            "http://[::1]:1".into(),
        );
        assert!(jsr.get_license("..", "fs", "1.0.0").await.is_empty());
    }

    #[tokio::test]
    async fn jsr_get_license_fetch_failure_degrades_to_empty() {
        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock("GET", "/scopes/std/packages/missing/versions/1.0.0")
            .with_status(404)
            .create_async()
            .await;

        let jsr = JsrRegistry::with_bases(Arc::new(HttpCache::new()), server.url(), server.url());
        assert!(jsr.get_license("std", "missing", "1.0.0").await.is_empty());
    }

    #[tokio::test]
    async fn deno_registry_get_license_dispatches_jsr_specifier() {
        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock("GET", "/scopes/std/packages/fs/versions/1.0.24")
            .with_status(200)
            .with_body(r#"{"license":"MIT"}"#)
            .create_async()
            .await;

        let cache = Arc::new(HttpCache::new());
        let registry = DenoRegistry {
            jsr: JsrRegistry::with_bases(Arc::clone(&cache), server.url(), server.url()),
            npm: NpmRegistry::new(cache),
        };
        let license = registry
            .get_license(&PackageName::new("jsr:@std/fs"), "1.0.24")
            .await;
        assert_eq!(license, vec!["MIT".to_string()]);
    }

    #[tokio::test]
    async fn deno_registry_get_license_npm_specifier_is_empty_without_network() {
        let cache = Arc::new(HttpCache::new());
        let registry = DenoRegistry {
            jsr: JsrRegistry::with_bases(
                Arc::clone(&cache),
                "http://[::1]:1".into(),
                "http://[::1]:1".into(),
            ),
            npm: NpmRegistry::new(cache),
        };
        let license = registry
            .get_license(&PackageName::new("npm:react"), "18.0.0")
            .await;
        assert!(license.is_empty());
    }
}

#[cfg(test)]
mod endpoint_tests {
    use std::sync::Arc;

    use deps_core::{
        DependencySource, EgressTier, HttpCache, PackageName, Registry, RegistryEndpoint,
    };
    use deps_npm::NpmRegistry;

    use super::DenoRegistry;

    /// The gate keys its breaker on `endpoint_for`, so a name must get the endpoint of the
    /// registry `fetch_versions` dispatches it to: `jsr:` to JSR, `npm:` to whatever npm's
    /// own route gives the bare name, and an unroutable name to none.
    #[test]
    fn endpoint_for_follows_the_scheme_dispatch() {
        let cache = Arc::new(HttpCache::new());
        let npm = NpmRegistry::new(Arc::clone(&cache));
        let registry = DenoRegistry::with_npm(cache, npm.clone());
        let source = DependencySource::Registry;
        let endpoint = |name: &str| registry.endpoint_for(&PackageName::new(name), &source);

        let jsr = endpoint("jsr:@std/fs");
        let npm_endpoint = endpoint("npm:react");

        assert_eq!(
            jsr,
            RegistryEndpoint::from_base_str("https://jsr.io", EgressTier::Baseline)
        );
        assert_eq!(
            npm_endpoint,
            npm.endpoint_for(&PackageName::new("react"), &source)
        );
        assert_ne!(jsr, npm_endpoint);
        assert_eq!(endpoint("react"), RegistryEndpoint::Unresolved);
        assert_eq!(endpoint("npm:"), RegistryEndpoint::Unresolved);
    }
}
