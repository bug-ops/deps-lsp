//! GitLab REST API client — fetches repository tags (`project:` includes) and project
//! releases (`component:` includes) from a per-call, per-instance host.
//!
//! Parallel to, but not derived from, `deps_core::github::GithubTagsClient`: GitLab
//! references may target a self-hosted instance (NFR-008), so the host is a per-call
//! argument rather than a compile-time constant — the one structural difference driving
//! every choice below.

use bytes::Bytes;
use dashmap::{DashMap, DashSet};
use deps_core::EgressTier;
use deps_core::RegistryEndpoint;
use deps_core::cache::{
    BodyLimit, CredentialHeader, HttpCache, PageRole, RequestAuth, RevalidationFailure,
};
use deps_core::error::{DepsError, RateLimitEvidence, Result};
use deps_core::github::RepoPath;
use deps_core::lsp_helpers::{COMPARE_BODY_LIMIT, CommitSha, ProbeRef};
use deps_core::rate_limit::{ProbeCredential, QuotaHeaders, QuotaMeter};
use serde::Deserialize;
use std::sync::Arc;

use crate::host::GitlabHost;
use crate::token::TokenBinding;

/// Maximum number of pages fetched per (host, project, endpoint) combination.
///
/// Mirrors `deps_core::github::MAX_TAG_PAGES`'s role — a safety ceiling, not the
/// correctness mechanism (`deps_core::pagination::page_has_more` already stops as soon as a
/// page comes back partial). Kept at the same value since GitLab's `order_by=version`
/// ordering (§4.2) does not have GitHub's lexicographic-ordering hazard that justified a
/// generously high cap there, but there is no reason to pick a materially different number.
pub const MAX_GITLAB_PAGES: u32 = 30;

/// Fixed message for a GitLab rate-limit/auth-rejection error, regardless of
/// [`RateLimitEvidence`] — the message itself never varies with confidence for this
/// ecosystem (unlike GitHub's, see `deps_core::github::github_rate_limit_error`'s two
/// distinct messages).
const GITLAB_RATE_LIMIT_MESSAGE: &str = "GitLab API rate limit exceeded or authentication required. Set \
     GITLAB_TOKEN to a GitLab Personal/Project Access Token to increase the \
     limit and access private projects. If the instance is self-hosted, also set \
     GITLAB_TOKEN_HOST to its hostname.";

/// The actionable error returned when a request hits GitLab's rate limit, or a 401/403
/// with no `GITLAB_TOKEN` configured (spec FR-014).
///
/// A single `fn(RateLimitEvidence)` (#1480 item 8), not the two separate
/// `gitlab_rate_limit_error`/`gitlab_rate_limit_error_verified` constructors this replaced —
/// see [`deps_core::rate_limit::RateLimitGate::evidence`] for the matching gate-side
/// projection every call site now uses instead of its own `if gate.verified() { .. } else
/// { .. }` branch.
///
/// `crate::registry::GitlabCiRegistry::map_error`/`fetch_route` use this instead of passing
/// a `deps_core::cache`-classified error through with its registry-neutral message, so a
/// confirmed rate limit still gets GitLab's `GITLAB_TOKEN` remedy rather than a strictly less
/// helpful generic message than the unverified guess gives (#1295 critic N2).
#[must_use]
pub fn gitlab_rate_limit_error(verified: RateLimitEvidence) -> DepsError {
    // `DepsError::rate_limited`, not a struct literal: `RateLimited` is `#[non_exhaustive]`.
    DepsError::rate_limited(GITLAB_RATE_LIMIT_MESSAGE, verified)
}

/// GitLab tags API response item (`GET /projects/:id/repository/tags`).
///
/// Output-only, like its siblings [`GitlabRelease`]/[`GitlabCommit`] below: constructed by
/// this crate's own `serde` deserialization, never by external code — no constructor is
/// provided.
#[non_exhaustive]
#[derive(Debug, Default, Deserialize)]
pub struct GitlabTag {
    /// The tag name (e.g. `"v1.2.3"`).
    pub name: String,
    /// The tagged commit.
    #[serde(default)]
    pub commit: GitlabCommit,
}

/// GitLab releases API response item (`GET /projects/:id/releases`).
#[non_exhaustive]
#[derive(Debug, Default, Deserialize)]
pub struct GitlabRelease {
    /// The release's associated tag name.
    pub tag_name: String,
    /// The tagged commit.
    #[serde(default)]
    pub commit: GitlabCommit,
    /// When the release was published, if GitLab reports it.
    #[serde(default)]
    pub released_at: Option<String>,
}

/// The `commit` object nested in a [`GitlabTag`]/[`GitlabRelease`].
#[non_exhaustive]
#[derive(Debug, Default, Deserialize)]
pub struct GitlabCommit {
    /// The full commit SHA the tag/release points at.
    #[serde(default)]
    pub id: String,
}

/// GitLab API error response.
#[derive(Deserialize)]
struct GitlabErrorResponse {
    #[serde(default)]
    message: Option<serde_json::Value>,
    #[serde(default)]
    error: Option<String>,
}

/// Parses a single GitLab tags API response page.
///
/// # Errors
///
/// Returns [`DepsError::ParseError`] when `data` parses as a GitLab error object.
pub fn parse_tags_page(data: &[u8]) -> Result<Vec<GitlabTag>> {
    parse_gitlab_page(data)
}

/// Parses a single GitLab releases API response page.
///
/// # Errors
///
/// Returns [`DepsError::ParseError`] when `data` parses as a GitLab error object.
pub fn parse_releases_page(data: &[u8]) -> Result<Vec<GitlabRelease>> {
    parse_gitlab_page(data)
}

fn parse_gitlab_page<T: serde::de::DeserializeOwned>(data: &[u8]) -> Result<Vec<T>> {
    match deps_core::parser::parse_json_checked(data) {
        Ok(items) => Ok(items),
        Err(_) => {
            if let Ok(err) = deps_core::parser::parse_json_checked::<GitlabErrorResponse>(data) {
                let text = err
                    .message
                    .map(|v| v.to_string())
                    .or(err.error)
                    .unwrap_or_default();
                Err(DepsError::parse_error("GitLab API response", &text))
            } else {
                Ok(vec![])
            }
        }
    }
}

/// The transport tier a GitLab host is reached through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GitlabTransport {
    /// `gitlab.com` or the environment-bound token host: baseline trusted-origin tier.
    OperatorTrusted,
    /// Any other host: guarded pinned tier, never a credential.
    WorkspaceDeclared,
}

impl GitlabTransport {
    const fn egress(self) -> EgressTier {
        match self {
            Self::OperatorTrusted => EgressTier::Baseline,
            Self::WorkspaceDeclared => EgressTier::Guarded,
        }
    }
}

/// Client for fetching repository tags and project releases from a per-call GitLab
/// instance host.
#[derive(Clone)]
pub struct GitlabApiClient {
    cache: Arc<HttpCache>,
    token: TokenBinding,
    /// Origins already known (H3, #466 review) to reject `order_by=version` with a `400`
    /// — a pre-16.0 self-hosted instance. Memoized per host so the degradation is
    /// discovered once, not rediscovered (and repaid with a wasted round trip) on every
    /// page of every subsequent fetch against that host.
    degraded_order_by_hosts: Arc<DashSet<String>>,
    /// One rate-limit meter per origin, fed by every live response from that origin.
    quota_meters: Arc<DashMap<String, Arc<QuotaMeter>>>,
    /// The `page_role` of every request, in order: loopback hosts are not persistable, so the
    /// declared role is otherwise unobservable from this crate (#2245).
    #[cfg(test)]
    declared_page_roles: Arc<std::sync::Mutex<Vec<Option<PageRole>>>>,
}

/// The first commit of a `merge_base` request.
///
/// Typed so the only texts that reach the URL are a validated commit SHA and the fixed `HEAD`
/// literal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MergeBaseRef<'a> {
    /// The default branch's HEAD, spelled `HEAD`.
    DefaultBranchHead,
    /// A specific commit.
    Commit(&'a CommitSha),
}

impl std::fmt::Display for MergeBaseRef<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DefaultBranchHead => f.write_str("HEAD"),
            Self::Commit(sha) => f.write_str(sha.as_str()),
        }
    }
}

/// The merge-base commit of a `merge_base` response, or `None` when the body is not a commit
/// object with a valid `id`.
///
/// # Examples
///
/// ```
/// use deps_gitlab_ci::client::parse_merge_base;
///
/// let id = "a".repeat(40);
/// let body = format!(r#"{{"id":"{id}","short_id":"aaaaaaaa"}}"#);
/// assert_eq!(parse_merge_base(body.as_bytes()).unwrap().as_str(), id);
/// assert!(parse_merge_base(b"{}").is_none());
/// ```
#[must_use]
pub fn parse_merge_base(body: &[u8]) -> Option<CommitSha> {
    #[derive(Deserialize)]
    struct Wire<'a> {
        id: &'a str,
    }
    let wire: Wire<'_> = serde_json::from_slice(body).ok()?;
    CommitSha::parse(wire.id)
}

impl GitlabApiClient {
    /// Creates a new client backed by `cache`.
    ///
    /// Reads `GITLAB_TOKEN` from the environment for authenticated requests, sent as the
    /// `PRIVATE-TOKEN` header only to `gitlab.com` or to the host named by the
    /// `GITLAB_TOKEN_HOST` environment variable — never to a host taken from LSP settings.
    #[must_use]
    pub fn new(cache: Arc<HttpCache>) -> Self {
        let token = TokenBinding::from_env();
        if let Some(origin) = token.bound_origin() {
            tracing::info!(%origin, "GITLAB_TOKEN detected, sending it only to this GitLab origin");
        }
        Self {
            cache,
            token,
            degraded_order_by_hosts: Arc::new(DashSet::new()),
            quota_meters: Arc::new(DashMap::new()),
            #[cfg(test)]
            declared_page_roles: Arc::default(),
        }
    }

    /// Whether requests to `origin` carry `GITLAB_TOKEN`: only the env-bound origin does.
    #[must_use]
    pub fn sends_token_to(&self, origin: &str) -> bool {
        self.token.token_for_origin(origin).is_some()
    }

    /// Creates a client with `token` bound directly, bypassing the environment — for tests
    /// that need a deterministic token without mutating `std::env` (which is `unsafe` since
    /// Rust 2024 and forbidden workspace-wide).
    #[cfg(test)]
    #[must_use]
    pub(crate) fn for_test(cache: Arc<HttpCache>, token: TokenBinding) -> Self {
        Self {
            cache,
            token,
            degraded_order_by_hosts: Arc::new(DashSet::new()),
            quota_meters: Arc::new(DashMap::new()),
            declared_page_roles: Arc::default(),
        }
    }

    /// The meter every live response from `host` feeds (`RateLimit-Remaining`/`-Reset`).
    ///
    /// A self-hosted instance without those headers leaves it empty, which hands probe
    /// governance to the token bucket and the gate alone.
    #[must_use]
    pub fn quota_meter(&self, host: &GitlabHost) -> Arc<QuotaMeter> {
        Arc::clone(
            self.quota_meters
                .entry(host.origin().to_string())
                .or_insert_with(|| Arc::new(QuotaMeter::new(QuotaHeaders::GitLab)))
                .value(),
        )
    }

    /// Which probe parameters apply to `host`: a token is sent only to the bound origin.
    #[must_use]
    pub fn probe_credential(&self, host: &GitlabHost) -> ProbeCredential {
        if self.sends_token_to(host.origin()) {
            ProbeCredential::Token
        } else {
            ProbeCredential::Anonymous
        }
    }

    /// Asks whether `project_path` on `host` has a branch named `git_ref`:
    /// `GET /api/v4/projects/:id/repository/branches/:ref`.
    ///
    /// The ref is a [`ProbeRef`] and is percent-encoded again as a path segment. A `404` is
    /// [`DepsError::HttpStatus`] and means no such branch.
    ///
    /// # Errors
    ///
    /// Propagates the underlying HTTP/cache error unchanged.
    pub async fn fetch_branch(
        &self,
        host: &GitlabHost,
        project_path: &str,
        git_ref: &ProbeRef,
    ) -> Result<Bytes> {
        let enc = urlencoding::encode(project_path);
        let url = format!(
            "{}/api/v4/projects/{enc}/repository/branches/{}",
            host.origin(),
            git_ref.as_path_segment()
        );
        self.fetch_pinned_with(
            host,
            &url,
            COMPARE_BODY_LIMIT,
            RevalidationFailure::Fail,
            None,
        )
        .await
    }

    /// Asks whether `project_path` on `host` has the file `path` at `git_ref`:
    /// `GET /api/v4/projects/:id/repository/files/:file_path?ref=:ref`.
    ///
    /// A `404` is [`DepsError::HttpStatus`] and means no such file at that ref.
    ///
    /// # Errors
    ///
    /// Propagates the underlying HTTP/cache error unchanged;
    /// [`DepsError::ResponseTooLarge`] for a file past [`COMPARE_BODY_LIMIT`].
    pub async fn fetch_file_at_ref(
        &self,
        host: &GitlabHost,
        project_path: &str,
        path: &RepoPath,
        git_ref: &ProbeRef,
    ) -> Result<Bytes> {
        let url = format!(
            "{}/api/v4/projects/{}/repository/files/{}?ref={}",
            host.origin(),
            urlencoding::encode(project_path),
            urlencoding::encode(path.as_str()),
            git_ref.as_path_segment()
        );
        self.fetch_pinned_with(
            host,
            &url,
            COMPARE_BODY_LIMIT,
            RevalidationFailure::Fail,
            None,
        )
        .await
    }

    /// Asks for the merge base of `first` and `pin`:
    /// `GET /api/v4/projects/:id/repository/merge_base?refs[]=first&refs[]=pin`.
    ///
    /// Both commits are typed, so no written text reaches the URL. Read the result with
    /// [`parse_merge_base`].
    ///
    /// # Errors
    ///
    /// Propagates the underlying HTTP/cache error unchanged.
    pub async fn fetch_merge_base(
        &self,
        host: &GitlabHost,
        project_path: &str,
        first: MergeBaseRef<'_>,
        pin: &CommitSha,
    ) -> Result<Bytes> {
        let enc = urlencoding::encode(project_path);
        let url = format!(
            "{}/api/v4/projects/{enc}/repository/merge_base?refs%5B%5D={first}&refs%5B%5D={pin}",
            host.origin()
        );
        self.fetch_pinned_with(
            host,
            &url,
            COMPARE_BODY_LIMIT,
            RevalidationFailure::Fail,
            None,
        )
        .await
    }

    /// Fetches one page of `host`'s repository-tags API for `project_path`.
    ///
    /// Requests `order_by=version&sort=desc` (GitLab 16.0+) — `updated` ordering sorts by
    /// *commit* date, so a backport tag cut from an old commit can fall past the page cap
    /// (the same class of hazard `deps_core::github::MAX_TAG_PAGES`'s doc documents for
    /// GitHub's lexicographic ordering). An older self-hosted instance answers an unknown
    /// `order_by` with `400`; on such a `400`, for **any** page, this retries once with no
    /// `order_by` parameter, logs the degradation at `debug`, and memoizes `host`'s origin in
    /// `degraded_order_by_hosts` (H3, #466 review) so every later page of this fetch —
    /// and every subsequent fetch against the same host — skips straight to the fallback URL
    /// instead of re-discovering (and repaying the round trip for) the same `400`.
    ///
    /// # Errors
    ///
    /// Propagates the underlying HTTP/cache error unchanged.
    pub async fn fetch_tags_page(
        &self,
        host: &GitlabHost,
        project_path: &str,
        page: u32,
    ) -> Result<Bytes> {
        let enc = urlencoding::encode(project_path);
        let fallback_url = format!(
            "{}/api/v4/projects/{enc}/repository/tags?per_page=100&page={page}",
            host.origin()
        );
        if self.degraded_order_by_hosts.contains(host.origin()) {
            return self.fetch_listing_page(host, &fallback_url).await;
        }
        let url = format!(
            "{}/api/v4/projects/{enc}/repository/tags?per_page=100&page={page}&order_by=version&sort=desc",
            host.origin()
        );
        match self.fetch_listing_page(host, &url).await {
            Err(DepsError::HttpStatus { status: 400, .. }) => {
                tracing::debug!(
                    host = host.host(),
                    page,
                    "GitLab instance rejected order_by=version; retrying without it and \
                     memoizing the degradation for this host"
                );
                self.degraded_order_by_hosts
                    .insert(host.origin().to_string());
                self.fetch_listing_page(host, &fallback_url).await
            }
            other => other,
        }
    }

    /// Fetches one page of `host`'s project-releases API for `project_path`.
    ///
    /// No `order_by=version` here (GitLab's `/releases` has none) — its default ordering
    /// is release-date descending, which is fine: `releases_to_versions` (this crate's own
    /// releases-to-versions conversion step) re-sorts the parsed list newest-first by parsed
    /// semver itself, and [`crate::component::resolve_component_pin`]'s FR-007 ladder
    /// likewise selects by parsed semver rather than trusting fetch order — neither pass
    /// depends on API ordering, and catalogs are small.
    ///
    /// # Errors
    ///
    /// Propagates the underlying HTTP/cache error unchanged.
    pub async fn fetch_releases_page(
        &self,
        host: &GitlabHost,
        project_path: &str,
        page: u32,
    ) -> Result<Bytes> {
        let enc = urlencoding::encode(project_path);
        let url = format!(
            "{}/api/v4/projects/{enc}/releases?per_page=100&page={page}",
            host.origin()
        );
        self.fetch_listing_page(host, &url).await
    }

    /// Fetches one page of a listing, which the disk tier may keep, through the origin-pinned
    /// transport [`Self::route_for`] picks, attaching `PRIVATE-TOKEN` only when `host` is the
    /// env-bound token host.
    async fn fetch_listing_page(&self, host: &GitlabHost, url: &str) -> Result<Bytes> {
        self.fetch_pinned_with(
            host,
            url,
            BodyLimit::DEFAULT,
            RevalidationFailure::ServeStale,
            Some(PageRole::ListingPage),
        )
        .await
    }

    /// Fetches `url` with an explicit body cap, revalidation policy and listing role. Every live
    /// response feeds `host`'s [`QuotaMeter`], whichever transport tier carried it.
    async fn fetch_pinned_with(
        &self,
        host: &GitlabHost,
        url: &str,
        limit: BodyLimit,
        on_revalidation_failure: RevalidationFailure,
        page_role: Option<PageRole>,
    ) -> Result<Bytes> {
        #[cfg(test)]
        self.declared_page_roles
            .lock()
            .expect("test recorder lock is never poisoned")
            .push(page_role);
        let prefix = host.trusted_prefix();
        let meter = self.quota_meter(host);
        let response = match self.route_for(host) {
            GitlabTransport::OperatorTrusted => {
                let auth = self
                    .token
                    .token_for(host)
                    .map_or(RequestAuth::ANONYMOUS, |t| {
                        RequestAuth::credential(
                            CredentialHeader::GitlabPrivateToken(t.as_redacted()),
                            prefix,
                        )
                    })
                    .with_quota_meter(&meter);
                match page_role {
                    Some(role) => {
                        self.cache
                            .get_cached_trusted_origin_paged(
                                url,
                                prefix,
                                auth,
                                on_revalidation_failure,
                                limit,
                                role,
                            )
                            .await?
                    }
                    None => {
                        self.cache
                            .get_cached_trusted_origin_limited(
                                url,
                                prefix,
                                auth,
                                None,
                                on_revalidation_failure,
                                limit,
                            )
                            .await?
                    }
                }
            }
            GitlabTransport::WorkspaceDeclared => {
                self.cache
                    .get_cached_pinned_limited(
                        url,
                        prefix,
                        RequestAuth::ANONYMOUS.with_quota_meter(&meter),
                        None,
                        on_revalidation_failure,
                        limit,
                    )
                    .await?
            }
        };
        Ok(response.body)
    }

    /// The network path every request to `host` travels: its trusted prefix through the egress
    /// of the transport tier `route_for` picks.
    #[must_use]
    pub fn endpoint(&self, host: &GitlabHost) -> RegistryEndpoint {
        RegistryEndpoint::base(
            host.trusted_prefix().as_url(),
            self.route_for(host).egress(),
        )
    }

    /// Which transport tier `host` is fetched through.
    ///
    /// `gitlab.com` and the `GITLAB_TOKEN_HOST`-bound host come from the operator's own
    /// environment, so they use the baseline trusted-origin tier (system proxy, never-a-registry
    /// floor); every other host is workspace-declared and uses the guarded pinned tier without a
    /// credential.
    fn route_for(&self, host: &GitlabHost) -> GitlabTransport {
        if *host == GitlabHost::gitlab_com() || self.token.bound_host() == Some(host) {
            GitlabTransport::OperatorTrusted
        } else {
            GitlabTransport::WorkspaceDeclared
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;

    // --- route_for ---

    fn host(raw: &str) -> GitlabHost {
        GitlabHost::parse_trusted(raw).unwrap()
    }

    #[test]
    fn test_route_for_table() {
        let cache = Arc::new(HttpCache::new());
        let bound = GitlabApiClient::for_test(
            Arc::clone(&cache),
            TokenBinding::from_values(
                Some(deps_core::secret::ApiToken::new("t".to_string())),
                Some("gitlab.corp"),
            ),
        );
        let unbound = GitlabApiClient::for_test(cache, TokenBinding::Absent);

        assert_eq!(
            unbound.route_for(&host("gitlab.com")),
            GitlabTransport::OperatorTrusted
        );
        assert_eq!(
            bound.route_for(&host("gitlab.com")),
            GitlabTransport::OperatorTrusted
        );
        assert_eq!(
            bound.route_for(&host("gitlab.corp")),
            GitlabTransport::OperatorTrusted
        );
        assert_eq!(
            bound.route_for(&host("gitlab.other")),
            GitlabTransport::WorkspaceDeclared
        );
        assert_eq!(
            unbound.route_for(&host("gitlab.corp")),
            GitlabTransport::WorkspaceDeclared
        );
    }

    // --- parse_tags_page / parse_releases_page ---

    #[test]
    fn test_parse_tags_page_happy_path() {
        let sha = "a".repeat(40);
        let json = format!(r#"[{{"name":"v1.0.0","commit":{{"id":"{sha}"}}}}]"#);
        let tags = parse_tags_page(json.as_bytes()).unwrap();
        assert_eq!(tags.len(), 1);
        assert_eq!(tags[0].name, "v1.0.0");
        assert_eq!(tags[0].commit.id, sha);
    }

    #[test]
    fn test_parse_releases_page_happy_path() {
        let sha = "a".repeat(40);
        let json = format!(
            r#"[{{"tag_name":"1.0.0","commit":{{"id":"{sha}"}},"released_at":"2026-01-02T08:56:05Z"}}]"#
        );
        let releases = parse_releases_page(json.as_bytes()).unwrap();
        assert_eq!(releases.len(), 1);
        assert_eq!(releases[0].tag_name, "1.0.0");
        assert_eq!(
            releases[0].released_at.as_deref(),
            Some("2026-01-02T08:56:05Z")
        );
    }

    #[test]
    fn test_parse_gitlab_page_error_object_returns_error() {
        let json = r#"{"message":"404 Project Not Found"}"#;
        let result: Result<Vec<GitlabTag>> = parse_gitlab_page(json.as_bytes());
        assert!(result.is_err());
        assert_matches!(result.unwrap_err(), DepsError::ParseError { .. });
    }

    #[test]
    fn test_parse_gitlab_page_invalid_json_returns_empty() {
        let result: Result<Vec<GitlabTag>> = parse_gitlab_page(b"not json");
        assert!(result.unwrap().is_empty());
    }

    #[test]
    fn test_parse_gitlab_page_missing_commit_defaults() {
        let json = r#"[{"name":"1.0.0"}]"#;
        let tags = parse_tags_page(json.as_bytes()).unwrap();
        assert_eq!(tags[0].commit.id, "");
    }

    // --- GitlabApiClient: token presence and host targeting ---

    #[tokio::test]
    async fn test_client_for_test_no_token_by_default_in_unit_tests() {
        // `GITLAB_TOKEN` should not be relied upon in unit tests; this only asserts the
        // constructor is usable without one.
        let client = GitlabApiClient::new(Arc::new(HttpCache::new()));
        let _ = client.sends_token_to(crate::host::GITLAB_COM_ORIGIN);
    }

    #[tokio::test]
    async fn test_fetch_tags_page_wire_and_pagination() {
        let mut server = mockito::Server::new_async().await;
        let mock = server
            .mock("GET", "/api/v4/projects/org%2Fproj/repository/tags")
            .match_query(mockito::Matcher::AllOf(vec![
                mockito::Matcher::UrlEncoded("order_by".into(), "version".into()),
                mockito::Matcher::UrlEncoded("sort".into(), "desc".into()),
                mockito::Matcher::UrlEncoded("page".into(), "1".into()),
            ]))
            .with_status(200)
            .with_body(r#"[{"name":"1.0.0","commit":{"id":"a"}}]"#)
            .create_async()
            .await;

        let cache = Arc::new(HttpCache::new());
        let client = GitlabApiClient::new(Arc::clone(&cache));

        let data = client
            .fetch_tags_page(&test_host_for(&server.url()), "org/proj", 1)
            .await
            .unwrap();
        let tags = parse_tags_page(&data).unwrap();
        assert_eq!(tags.len(), 1);
        mock.assert_async().await;
    }

    /// Builds a [`GitlabHost`] pointed at a `mockito` server, bypassing
    /// [`GitlabHost::parse`]'s https-only gate (tests need `http://127.0.0.1:PORT`).
    fn test_host_for(base_url: &str) -> GitlabHost {
        GitlabHost::for_test(base_url)
    }

    #[tokio::test]
    async fn test_fetch_tags_page_order_by_400_retries_without_it() {
        let mut server = mockito::Server::new_async().await;
        // Anchored/substring regexes disambiguate the two requests without a `Matcher::Not`
        // (not available in this mockito version): the first request's query contains
        // `order_by=version` as a substring; the retry's query is *exactly*
        // `per_page=100&page=1`.
        let _reject = server
            .mock("GET", "/api/v4/projects/org%2Fproj/repository/tags")
            .match_query(mockito::Matcher::Regex("order_by=version".into()))
            .with_status(400)
            .create_async()
            .await;
        let fallback = server
            .mock("GET", "/api/v4/projects/org%2Fproj/repository/tags")
            .match_query(mockito::Matcher::Regex("^per_page=100&page=1$".into()))
            .with_status(200)
            .with_body(r#"[{"name":"1.0.0","commit":{"id":"a"}}]"#)
            .create_async()
            .await;

        let client = GitlabApiClient::new(Arc::new(HttpCache::new()));
        let data = client
            .fetch_tags_page(&test_host_for(&server.url()), "org/proj", 1)
            .await
            .unwrap();
        assert_eq!(parse_tags_page(&data).unwrap().len(), 1);
        fallback.assert_async().await;
    }

    #[tokio::test]
    async fn test_fetch_releases_page_wire() {
        let mut server = mockito::Server::new_async().await;
        let mock = server
            .mock("GET", "/api/v4/projects/org%2Fproj/releases")
            .match_query(mockito::Matcher::UrlEncoded("page".into(), "1".into()))
            .with_status(200)
            .with_body(r#"[{"tag_name":"1.0.0","commit":{"id":"a"}}]"#)
            .create_async()
            .await;

        let client = GitlabApiClient::new(Arc::new(HttpCache::new()));
        let data = client
            .fetch_releases_page(&test_host_for(&server.url()), "org/proj", 1)
            .await
            .unwrap();
        assert_eq!(parse_releases_page(&data).unwrap().len(), 1);
        mock.assert_async().await;
    }

    #[tokio::test]
    async fn test_listing_requests_declare_the_listing_page_role() {
        let mut server = mockito::Server::new_async().await;
        let _tags = server
            .mock("GET", "/api/v4/projects/org%2Fproj/repository/tags")
            .match_query(mockito::Matcher::Any)
            .with_status(200)
            .with_body("[]")
            .create_async()
            .await;
        let _releases = server
            .mock("GET", "/api/v4/projects/org%2Fproj/releases")
            .match_query(mockito::Matcher::Any)
            .with_status(200)
            .with_body("[]")
            .create_async()
            .await;

        let client = GitlabApiClient::new(Arc::new(HttpCache::new()));
        let host = test_host_for(&server.url());
        client.fetch_tags_page(&host, "org/proj", 1).await.unwrap();
        client
            .fetch_releases_page(&host, "org/proj", 1)
            .await
            .unwrap();

        let roles = client.declared_page_roles.lock().unwrap().clone();
        assert_eq!(roles, vec![Some(PageRole::ListingPage); 2]);
    }

    // --- Token-host containment (spec FR-005a/§9.2 regression, security-relevant) ---

    #[tokio::test]
    async fn test_private_token_present_for_bound_token_host() {
        let mut server = mockito::Server::new_async().await;
        let mock = server
            .mock("GET", "/api/v4/projects/org%2Fproj/repository/tags")
            .match_query(mockito::Matcher::Any)
            .match_header("private-token", "test-gitlab-token")
            .with_status(200)
            .with_body("[]")
            .create_async()
            .await;

        let host = test_host_for(&server.url());
        let client = GitlabApiClient::for_test(
            Arc::new(HttpCache::new()),
            TokenBinding::for_test("test-gitlab-token", host.origin()),
        );
        client.fetch_tags_page(&host, "org/proj", 1).await.unwrap();
        mock.assert_async().await;
    }

    /// The token host is fetched on the baseline trusted-origin tier, where a confirmed rate
    /// limit on a credentialed revalidation still evicts the entry (#1295) instead of serving
    /// the stale body.
    #[tokio::test]
    async fn test_credentialed_gitlab_entry_is_evicted_on_a_confirmed_rate_limit() {
        let mut server = mockito::Server::new_async().await;
        let _warm = server
            .mock("GET", "/api/v4/projects/org%2Fproj/repository/tags")
            .match_query(mockito::Matcher::Any)
            .with_status(200)
            .with_header("etag", "\"abc\"")
            .with_body("[]")
            .create_async()
            .await;
        let host = test_host_for(&server.url());
        let cache = Arc::new(HttpCache::new());
        let client = GitlabApiClient::for_test(
            Arc::clone(&cache),
            TokenBinding::for_test("test-gitlab-token", host.origin()),
        );
        client.fetch_tags_page(&host, "org/proj", 1).await.unwrap();
        assert_eq!(cache.len(), 1);
        server.reset();
        let _limited = server
            .mock("GET", "/api/v4/projects/org%2Fproj/repository/tags")
            .match_query(mockito::Matcher::Any)
            .with_status(403)
            .with_header("x-ratelimit-remaining", "0")
            .create_async()
            .await;

        let result = client.fetch_tags_page(&host, "org/proj", 1).await;

        assert!(result.is_err(), "the stale body must not be served");
        assert_eq!(cache.len(), 0);
    }

    #[tokio::test]
    async fn test_private_token_absent_for_non_bound_host() {
        let mut server = mockito::Server::new_async().await;
        let mock = server
            .mock("GET", "/api/v4/projects/org%2Fproj/repository/tags")
            .match_query(mockito::Matcher::Any)
            .match_header("private-token", mockito::Matcher::Missing)
            .with_status(200)
            .with_body("[]")
            .create_async()
            .await;

        let host = test_host_for(&server.url());
        let client = GitlabApiClient::for_test(
            Arc::new(HttpCache::new()),
            TokenBinding::for_test("test-gitlab-token", "https://gitlab.other-instance.example"),
        );
        client.fetch_tags_page(&host, "org/proj", 1).await.unwrap();
        mock.assert_async().await;
    }

    /// Regression for #1790: with the token bound to `gitlab.com` (no `GITLAB_TOKEN_HOST`), a
    /// request to a settings-supplied host carries no `PRIVATE-TOKEN`.
    #[tokio::test]
    async fn test_private_token_absent_for_settings_supplied_host() {
        let mut server = mockito::Server::new_async().await;
        let mock = server
            .mock("GET", "/api/v4/projects/org%2Fproj/repository/tags")
            .match_query(mockito::Matcher::Any)
            .match_header("private-token", mockito::Matcher::Missing)
            .with_status(200)
            .with_body("[]")
            .create_async()
            .await;

        let host = test_host_for(&server.url());
        let client = GitlabApiClient::for_test(
            Arc::new(HttpCache::new()),
            TokenBinding::for_test("test-gitlab-token", crate::host::GITLAB_COM_ORIGIN),
        );
        client.fetch_tags_page(&host, "org/proj", 1).await.unwrap();
        mock.assert_async().await;
    }
}
