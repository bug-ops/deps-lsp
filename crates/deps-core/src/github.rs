//! Shared GitHub tags-API client, used by every ecosystem that resolves package versions
//! from GitHub repository tags rather than a dedicated package registry (`deps-swift`,
//! `deps-github-actions`).
//!
//! Each ecosystem crate layers its own extras on top of [`GithubTagsClient`] —
//! `deps-swift` adds GitHub Releases publish-date enrichment, `deps-github-actions` adds a
//! rate-limit cooldown gate, in-flight request coalescing, and a tag<->SHA cross-reference.
//! Only the pieces that were byte-for-byte identical between the two — constants,
//! owner/repo validation, auth-header setup, the tags-pagination loop, and page parsing —
//! live here, so the two crates cannot silently diverge on this shared behavior (#472).

use crate::error::{DepsError, RateLimitEvidence, Result};
use crate::freshness::PublishTime;
use crate::lsp_helpers::{
    COMPARE_BODY_LIMIT, CommitSha, ProbeRef, TagOrder, is_dot_segment, warn_rejected_value,
};
use crate::rate_limit::{ProbeCredential, QuotaHeaders, QuotaMeter};
use bytes::Bytes;
use dashmap::DashMap;
use serde::Deserialize;
use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::EcosystemId;
use crate::cache::{
    BodyLimit, CredentialHeader, HttpCache, PageRole, RateLimitRevocation, RequestAuth,
    RevalidationFailure,
};
use crate::net_policy::TrustedPrefix;

/// Base URL for the GitHub REST API.
pub const GITHUB_API: &str = "https://api.github.com";

/// Environment variable naming a test-only GitHub API base URL override.
///
/// Honored only when the `test-util` feature is enabled; non-dev production builds always use
/// [`GITHUB_API`].
#[cfg(any(test, feature = "test-util"))]
pub const GITHUB_BASE_URL_ENV: &str = "DEPS_GITHUB_BASE_URL";

/// Maximum number of `tags` pages fetched per repository (100 tags/page).
///
/// This is a **safety ceiling, not the correctness mechanism** — the loop already stops as
/// soon as a page comes back with fewer than 100 entries ([`page_has_more`]), which is
/// GitHub's documented signal that no further page exists. Every real repository
/// terminates via that signal well before this bound is reached.
///
/// The bound exists only to protect against a pathological repo with an unbounded number
/// of tags. It must stay high enough that it never truncates a real repository's tag
/// list, because GitHub returns tags in **lexicographic, not semver, order** — verified
/// live on `firebase/firebase-ios-sdk` (1131 tags): page 1 is headed by `v8.15.0` (a
/// `v`-prefixed tag lexicographically outranks unprefixed ones), pages 2-9 are entirely
/// unrelated subproject tags with zero semver-parseable entries, and the real
/// `11.x`/`12.x` releases only appear around pages 10-11. A low page cap silently drops
/// those newer tags out of the result entirely — no amount of sorting the *fetched*
/// subset fixes that, since the highest real versions were never fetched at all.
pub const MAX_TAG_PAGES: u32 = 30;

// [`paginate_tags`]'s page-fetch concurrency lives in
// [`crate::pagination::paginate_pages`]'s internal `CONCURRENCY` constant, which this
// crate's tags pagination delegates to.

/// Whether `host` is GitHub's own hostname (case-insensitive, `www.` accepted).
///
/// A credential-bearing fetch-URL gate shared by every ecosystem that maps a repository URL
/// onto a GitHub `owner/repo` identity (`deps-swift`, `deps-github-actions`' pre-commit
/// parser), so they cannot drift on what counts as GitHub. A plain suffix match would accept
/// attacker-owned hosts like `github.com.evil.com`; callers must pass the fully-parsed host
/// component, never a raw URL string.
///
/// # Examples
///
/// ```
/// use deps_core::github::is_github_host;
///
/// assert!(is_github_host("GitHub.com"));
/// assert!(is_github_host("www.github.com"));
/// assert!(!is_github_host("github.com.evil.com"));
/// ```
#[must_use]
pub fn is_github_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("github.com") || host.eq_ignore_ascii_case("www.github.com")
}

/// Whether `name` matches the `owner/repo` GitHub identifier shape every GitHub-tags-backed
/// ecosystem accepts.
///
/// Accepts `[a-zA-Z0-9._-]+/[a-zA-Z0-9._-]+`, with neither segment being exactly `.`/`..`
/// (see [`is_dot_segment`]).
///
/// Shared by each ecosystem's `registry::validate_owner_repo` (a credential-bearing
/// fetch-URL gate) and its formatter's display-URL gate, so the two predicates cannot drift
/// out of sync on what counts as a valid identity.
///
/// # Examples
///
/// ```
/// use deps_core::github::is_valid_github_identity;
///
/// assert!(is_valid_github_identity("actions/checkout"));
/// assert!(!is_valid_github_identity("not-a-valid-identifier"));
/// assert!(!is_valid_github_identity("owner/.."));
/// ```
#[must_use]
pub fn is_valid_github_identity(name: &str) -> bool {
    let Some((owner, repo)) = name.split_once('/') else {
        return false;
    };
    if owner.is_empty() || repo.is_empty() || repo.contains('/') {
        return false;
    }
    let charset_ok = |s: &str| {
        s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    };
    charset_ok(owner) && charset_ok(repo) && !is_dot_segment(owner) && !is_dot_segment(repo)
}

/// Validates that `name` is a valid `owner/repo` GitHub identifier before it reaches a
/// `{api_base}/repos/{name}/...` fetch as a bare path segment.
///
/// The charset regex alone allows `.`, so a repo half of exactly `..` would otherwise
/// retarget the request one path segment up (`{api_base}/repos/{owner}/../releases` ->
/// `{api_base}/repos/releases`, #357) — [`is_valid_github_identity`] closes that gap via
/// [`is_dot_segment`].
///
/// # Errors
///
/// Returns [`DepsError::InvalidOwnerRepo`] when `name` is not a valid `owner/repo` identifier.
pub fn validate_owner_repo(name: &str) -> Result<()> {
    if is_valid_github_identity(name) {
        return Ok(());
    }
    if let Some((owner, repo)) = name.split_once('/')
        && (is_dot_segment(owner) || is_dot_segment(repo))
    {
        warn_rejected_value("is_dot_segment", "GitHub owner/repo request URL", name);
    }
    Err(DepsError::InvalidOwnerRepo(name.into()))
}

/// Message for a *confirmed* rate limit (`verified: RateLimitEvidence::Confirmed`, #1295): the response itself
/// confirmed exhaustion (`X-RateLimit-Remaining: 0` or `Retry-After` — see
/// `crate::cache::errors::confirmed_rate_limit_exhaustion`).
const GITHUB_RATE_LIMIT_MESSAGE_VERIFIED: &str = "GitHub API rate limit exceeded. Set GITHUB_TOKEN to increase the limit \
     (5000 req/h). Run: export GITHUB_TOKEN=$(gh auth token)";

/// Message for an *inferred* rate limit (`verified: RateLimitEvidence::Inferred`, #1295): a 403 with no token and
/// no corroborating response evidence — usually the rate limit, but not confirmed. Distinct
/// text from [`GITHUB_RATE_LIMIT_MESSAGE_VERIFIED`] (critic S2) so a human triaging a real
/// regression — e.g. via `safe_tracing_summary`'s `"rate-limited-unverified"` label, or this
/// message reaching a diagnostic — has something to distinguish it by, instead of an
/// unverified guess rendering byte-identical to a confirmed exhaustion.
const GITHUB_RATE_LIMIT_MESSAGE_UNVERIFIED: &str = "GitHub API request forbidden (403) with no GITHUB_TOKEN configured. This is usually the \
     unauthenticated rate limit (60 req/h), but could also be an access-restricted repository \
     or an abuse-detection false positive. Set GITHUB_TOKEN to rule out the rate limit and \
     increase the limit (5000 req/h). Run: export GITHUB_TOKEN=$(gh auth token)";

/// The actionable error returned when a request hits GitHub's rate limit.
///
/// Either a 403 inferred from status and the absence of a token alone
/// (`verified: RateLimitEvidence::Inferred`), or one `crate::cache` already confirmed via
/// response evidence (`verified: RateLimitEvidence::Confirmed`, #1295).
///
/// A single `fn(RateLimitEvidence)` (#1480 item 8), not the two separate
/// `github_rate_limit_error`/`github_rate_limit_error_verified` constructors this replaced:
/// the only difference between the two was which message/`verified` pair to use, so every
/// caller had to duplicate an `if verified { .. } else { .. }` branch — see
/// [`crate::rate_limit::RateLimitGate::evidence`] for the matching gate-side projection.
///
/// `pub`, not `pub(crate)`: needed both by [`classify_tags_fetch_error`] (this crate) and by
/// `deps_github_actions::registry::GithubActionsRegistry`'s rate-limit-gate short-circuit
/// (critic S3), which must replay the same verified state a gate was tripped with rather than
/// always reporting an unverified guess.
///
/// # Examples
///
/// ```
/// use deps_core::RateLimitEvidence;
/// use deps_core::github::github_rate_limit_error;
///
/// let err = github_rate_limit_error(RateLimitEvidence::Confirmed);
/// assert!(err.to_string().contains("GITHUB_TOKEN"));
/// ```
#[must_use]
pub fn github_rate_limit_error(verified: RateLimitEvidence) -> DepsError {
    let message = match verified {
        RateLimitEvidence::Confirmed => GITHUB_RATE_LIMIT_MESSAGE_VERIFIED,
        RateLimitEvidence::Inferred => GITHUB_RATE_LIMIT_MESSAGE_UNVERIFIED,
    };
    DepsError::RateLimited {
        message: message.into(),
        verified,
        // No live response at this canned, inference-only construction site (#1295 N1) —
        // also called from `deps-github-actions`'s gate-replay path, which has no live
        // response at all either.
        source_status: None,
    }
}

/// Classifies a GitHub tags-API fetch error into the shape every GitHub-tags-backed
/// ecosystem's `get_versions` returns.
///
/// So `deps-swift` and `deps-github-actions` cannot silently diverge on it (#472-style DRY,
/// surfaced by #1295): an already-verified [`DepsError::RateLimited`] from `crate::cache`'s
/// registry-neutral header-evidence check (critic S1 — that check has no GitHub-specific
/// wording, since it runs for every ecosystem) gets GitHub's specific remedy swapped in via
/// [`github_rate_limit_error`], a 403 with no `has_token` evidence maps to the same
/// constructor with `RateLimitEvidence::Inferred`, a 404 maps to
/// [`DepsError::PackageNotFound`], and everything else passes through unchanged.
///
/// A caller that needs a side effect when the result is a rate limit (e.g.
/// `deps-github-actions`'s local cooldown gate) should check the *returned* error's shape
/// with `matches!(.., DepsError::RateLimited { .. })` rather than re-deriving the 403/404
/// classification itself.
///
/// # Examples
///
/// ```
/// # use std::assert_matches;
/// use deps_core::DepsError;
/// use deps_core::github::classify_tags_fetch_error;
///
/// let not_found = DepsError::HttpStatus {
///     url: "https://api.github.com/repos/owner/repo/tags".into(),
///     status: 404,
/// };
/// let classified = classify_tags_fetch_error(not_found, "owner/repo", "GitHub", true);
/// assert_matches!(classified, DepsError::PackageNotFound { .. });
/// ```
#[must_use]
pub fn classify_tags_fetch_error(
    e: DepsError,
    name: &str,
    registry: &'static str,
    has_token: bool,
) -> DepsError {
    match &e {
        DepsError::RateLimited {
            verified: RateLimitEvidence::Confirmed,
            ..
        } => github_rate_limit_error(RateLimitEvidence::Confirmed),
        DepsError::HttpStatus { status: 403, .. } if !has_token => {
            github_rate_limit_error(RateLimitEvidence::Inferred)
        }
        DepsError::HttpStatus { status: 404, .. } => crate::not_found_or(e, name, registry, &[]),
        _ => e,
    }
}

/// Shared cache, auth-header, and API-base state for a GitHub-tags-backed registry client.
///
/// Callers embed this alongside their own ecosystem-specific state (caches, coalescing
/// locks, cross-reference indexes) rather than re-deriving token/header handling
/// themselves.
#[derive(Clone)]
pub struct GithubTagsClient {
    cache: Arc<HttpCache>,
    auth_token: Option<crate::secret::AuthorizationValue>,
    has_token: bool,
    api_base: String,
    /// `{api_base}/`, precomputed once so [`Self::fetch_authenticated`] never re-`format!`s
    /// it per request; the trailing slash is load-bearing (see that method's docs).
    trusted_origin: TrustedPrefix,
    /// The endpoint [`Self::endpoint`] reports, computed on first use (the fingerprint hashes
    /// URL text, which the gate would otherwise redo for every lookup).
    endpoint: crate::CachedEndpoint,
    /// Fed by every live response of this client, tag-index and probe alike.
    quota: Arc<QuotaMeter>,
}

/// `{base}/` as a [`TrustedPrefix`]; the trailing slash is load-bearing (see
/// [`GithubTagsClient::fetch_authenticated`]).
fn api_prefix(base: &str) -> TrustedPrefix {
    #[expect(
        clippy::expect_used,
        reason = "`GITHUB_API` is a constant https URL and test bases are mock-server URLs"
    )]
    TrustedPrefix::parse(&format!("{base}/")).expect("GitHub API base is a valid URL")
}

/// Whether `url` targets a loopback IP literal (`127.0.0.0/8` or `[::1]`).
#[cfg(any(test, feature = "test-util"))]
fn is_loopback_ip_literal(url: &url::Url) -> bool {
    match url.host() {
        Some(url::Host::Ipv4(v4)) => v4.is_loopback(),
        Some(url::Host::Ipv6(v6)) => v6.is_loopback(),
        Some(url::Host::Domain(_)) | None => false,
    }
}

/// Resolves the GitHub API base URL and whether `GITHUB_TOKEN` may be attached.
///
/// Falls back to `(GITHUB_API.to_string(), true)` when [`GITHUB_BASE_URL_ENV`] is unset, empty,
/// or invalid (emitting a `tracing::warn!` with [`RedactedUrl`](crate::redact::RedactedUrl) on
/// invalid non-empty values). Accepts `https://` URLs whose host is permitted by
/// [`crate::net_policy::classify_host`] (or a loopback IP literal), or `http://` targeting a
/// loopback IP literal, with no userinfo, query, or fragment. `allow_token` is `true` only for
/// [`GITHUB_API`] or loopback overrides (`{http,https}://{127.0.0.1,[::1]}`).
#[cfg(any(test, feature = "test-util"))]
fn resolve_api_base(env: &dyn crate::net_policy::EnvSource) -> (String, bool) {
    let default = || (GITHUB_API.to_string(), true);
    let Some(raw) = env.var_os(GITHUB_BASE_URL_ENV) else {
        return default();
    };
    let Ok(raw) = raw.into_string() else {
        tracing::warn!(
            env = GITHUB_BASE_URL_ENV,
            "ignoring non-Unicode DEPS_GITHUB_BASE_URL; falling back to default GitHub API"
        );
        return default();
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return default();
    }
    let redacted = || crate::redact::RedactedUrl::new(trimmed);
    let Ok(url) = url::Url::parse(trimmed) else {
        tracing::warn!(
            env = GITHUB_BASE_URL_ENV,
            url = %redacted(),
            "ignoring unparseable DEPS_GITHUB_BASE_URL; falling back to default GitHub API"
        );
        return default();
    };
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || !url.has_host()
        || url.cannot_be_a_base()
    {
        tracing::warn!(
            env = GITHUB_BASE_URL_ENV,
            url = %redacted(),
            "ignoring DEPS_GITHUB_BASE_URL with forbidden URL components or missing host; falling back to default GitHub API"
        );
        return default();
    }
    let loopback = is_loopback_ip_literal(&url);
    let allow_token = match url.scheme() {
        "https" => {
            if !loopback && crate::net_policy::classify_host(&url).never_a_registry() {
                tracing::warn!(
                    env = GITHUB_BASE_URL_ENV,
                    url = %redacted(),
                    "ignoring DEPS_GITHUB_BASE_URL targeting blocked host; falling back to default GitHub API"
                );
                return default();
            }
            loopback
        }
        "http" if loopback => true,
        _ => {
            tracing::warn!(
                env = GITHUB_BASE_URL_ENV,
                url = %redacted(),
                "ignoring DEPS_GITHUB_BASE_URL with unsupported scheme or non-loopback http; falling back to default GitHub API"
            );
            return default();
        }
    };
    let base = url.as_str().trim_end_matches('/').to_owned();
    (base, allow_token)
}

impl GithubTagsClient {
    /// Creates a new client backed by `cache`.
    ///
    /// Reads `GITHUB_TOKEN` from the environment for authenticated requests (5000 req/h vs
    /// 60 req/h unauthenticated).
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::HttpCache;
    /// use deps_core::github::GithubTagsClient;
    /// use std::sync::Arc;
    ///
    /// let client = GithubTagsClient::new(Arc::new(HttpCache::new()));
    /// assert_eq!(client.api_base(), deps_core::github::GITHUB_API);
    /// ```
    #[must_use]
    pub fn new(cache: Arc<HttpCache>) -> Self {
        #[cfg(feature = "test-util")]
        let (api_base, allow_token) = resolve_api_base(&crate::net_policy::ProcessEnv);
        #[cfg(not(feature = "test-util"))]
        let (api_base, allow_token) = (GITHUB_API.to_string(), true);

        let token = allow_token
            .then(|| crate::secret::token_from_env("GITHUB_TOKEN"))
            .flatten();
        let has_token = token.is_some();
        let auth_token = token.map(|token| {
            tracing::info!("GITHUB_TOKEN detected, using authenticated GitHub API requests");
            crate::secret::bearer_auth_header(&crate::secret::Redacted::new(String::clone(&token)))
        });

        Self {
            cache,
            auth_token,
            has_token,
            trusted_origin: api_prefix(&api_base),
            api_base,
            endpoint: crate::CachedEndpoint::default(),
            quota: Arc::new(QuotaMeter::new(QuotaHeaders::GitHub)),
        }
    }

    /// Creates a client with `has_token`/`api_base` set directly, bypassing the
    /// environment.
    ///
    /// For `mockito`-backed tests that need deterministic behavior regardless of the
    /// ambient `GITHUB_TOKEN` (CI runners often inject one automatically) and a
    /// request URL pointed at a mock server instead of the real GitHub API.
    #[cfg(any(test, feature = "test-util"))]
    #[must_use]
    pub fn for_test(cache: Arc<HttpCache>, api_base: impl Into<String>, has_token: bool) -> Self {
        let auth_token = has_token.then(|| {
            crate::secret::bearer_auth_header(&crate::secret::Redacted::new(
                "test-token".to_string(),
            ))
        });
        let api_base = api_base.into();
        Self {
            cache,
            auth_token,
            has_token,
            trusted_origin: api_prefix(&api_base),
            api_base,
            endpoint: crate::CachedEndpoint::default(),
            quota: Arc::new(QuotaMeter::new(QuotaHeaders::GitHub)),
        }
    }

    /// Whether a `GITHUB_TOKEN` was present at construction.
    #[must_use]
    pub const fn has_token(&self) -> bool {
        self.has_token
    }

    /// The API base URL requests are built against (`GITHUB_API` in production, or a
    /// mock server URL in tests).
    #[must_use]
    pub fn api_base(&self) -> &str {
        &self.api_base
    }

    /// The network path every fetch of this client travels: [`Self::api_base`] through the
    /// baseline egress, since all requests use the trusted-origin pinned path.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::{HttpCache, RegistryEndpoint};
    /// use deps_core::github::GithubTagsClient;
    /// use std::sync::Arc;
    ///
    /// let client = GithubTagsClient::new(Arc::new(HttpCache::new()));
    /// assert_ne!(client.endpoint(), RegistryEndpoint::Unresolved);
    /// ```
    #[must_use]
    pub fn endpoint(&self) -> crate::RegistryEndpoint {
        self.endpoint.get_or_compute(|| {
            crate::RegistryEndpoint::from_base_str(&self.api_base, crate::EgressTier::Baseline)
        })
    }

    /// The request auth for each call: the bearer credential, or anonymous when no token is set.
    ///
    /// `pub(crate)` rather than `pub`: ecosystem crates needing an authenticated GitHub
    /// request go through [`Self::fetch_authenticated`] instead, which applies these headers
    /// internally.
    #[must_use]
    pub(crate) fn auth(&self) -> RequestAuth<'_> {
        self.auth_token
            .as_ref()
            .map_or(RequestAuth::ANONYMOUS, |token| {
                RequestAuth::credential(
                    CredentialHeader::Authorization(token),
                    &self.trusted_origin,
                )
                .with_rate_limit(RateLimitRevocation::Throttles)
            })
            .with_quota_meter(&self.quota)
    }

    /// The meter every live response of this client feeds, for the [`ProbeAllowance`] that
    /// guards optional probes against the same host.
    ///
    /// [`ProbeAllowance`]: crate::rate_limit::ProbeAllowance
    #[must_use]
    pub const fn quota_meter(&self) -> &Arc<QuotaMeter> {
        &self.quota
    }

    /// Which [`ProbeCredential`] parameters apply to probes against this client's host.
    #[must_use]
    pub const fn probe_credential(&self) -> ProbeCredential {
        if self.has_token {
            ProbeCredential::Token
        } else {
            ProbeCredential::Anonymous
        }
    }

    /// The shared HTTP cache this client fetches through.
    ///
    /// Exposed for ecosystem-specific endpoints beyond the tags API that don't carry a
    /// credential (e.g. parsing a response this client already fetched) — anything that
    /// needs this client's `Authorization` header should go through
    /// [`GithubTagsClient::fetch_authenticated`] instead of rebuilding the header list here.
    #[must_use]
    pub const fn cache(&self) -> &Arc<HttpCache> {
        &self.cache
    }

    /// Fetches `url` with this client's auth headers, pinning every redirect hop to
    /// [`Self::api_base`].
    ///
    /// The single entry point for an authenticated request against the GitHub API: every
    /// caller needing this client's `Authorization` header — the tags API
    /// ([`Self::fetch_tags_page`]), `deps-swift`'s release-dates and search endpoints —
    /// goes through here rather than combining [`Self::cache`] and `auth()`
    /// itself, so the origin pin can't be forgotten at a new call site.
    ///
    /// Fetches through [`HttpCache::get_cached_trusted_origin`] rather than
    /// [`HttpCache::get_cached_with_headers`], pinning every redirect hop to `api_base` so
    /// the `Authorization` header can never follow a cross-origin redirect off the GitHub
    /// API — defense-in-depth alongside reqwest's own default header-stripping on
    /// cross-origin redirects.
    ///
    /// `url` must itself be under `api_base` — this only pins *redirects*, not the initial
    /// request, so a caller building `url` from a different base (e.g. a hardcoded
    /// production constant instead of [`Self::api_base`]) both escapes the pin and, in
    /// tests, silently bypasses the mock server this client was built with.
    ///
    /// # Errors
    ///
    /// Propagates the underlying HTTP/cache error unchanged.
    #[tracing::instrument(
        skip(self),
        fields(url = %crate::redact::RedactedUrl::new(url))
    )]
    pub async fn fetch_authenticated(&self, url: &str) -> Result<Bytes> {
        self.cache
            .get_cached_trusted_origin(url, &self.trusted_origin, self.auth(), None)
            .await
    }

    /// Fetches one page of the GitHub tags API for `name` (`owner/repo`), authenticated
    /// with this client's headers.
    ///
    /// Centralizes the `{api_base}/repos/{name}/tags?per_page=100&page={page}` URL so
    /// callers never re-derive it (#472 critic S2) — every caller still supplies its own
    /// error mapping (rate-limit/not-found translation) via `map_err` on the result.
    ///
    /// # Errors
    ///
    /// Propagates the underlying HTTP/cache error unchanged.
    #[tracing::instrument(
        skip(self),
        fields(name = %crate::redact::redact_declaration_key(name), page = page)
    )]
    pub async fn fetch_tags_page(&self, name: &str, page: u32) -> Result<Bytes> {
        let url = format!(
            "{}/repos/{name}/tags?per_page=100&page={page}",
            self.api_base
        );
        self.cache
            .get_cached_trusted_origin_paged(
                &url,
                &self.trusted_origin,
                self.auth(),
                RevalidationFailure::ServeStale,
                BodyLimit::DEFAULT,
                PageRole::ListingPage,
            )
            .await
            .map(|response| response.body)
    }

    /// Asks whether `name` (`owner/repo`, already validated) has a branch called `git_ref`:
    /// `GET {api_base}/repos/{name}/git/ref/heads/{git_ref}`.
    ///
    /// Takes a [`ProbeRef`], whose constructor admits only a plain ref charset, and
    /// percent-encodes it as a path segment on top, so no manifest text can retarget the
    /// token-bearing request. A `200` is a branch; a `404` surfaces as
    /// [`DepsError::HttpStatus`] with status 404 and means no such branch. A failed
    /// revalidation fails the call instead of serving a stored `200`, so a rate limit or a
    /// server error can never be recorded as an existing branch.
    ///
    /// # Errors
    ///
    /// Propagates the underlying HTTP/cache error unchanged.
    #[tracing::instrument(
        skip(self),
        fields(name = %crate::redact::redact_declaration_key(name))
    )]
    pub async fn fetch_branch_ref(&self, name: &str, git_ref: &ProbeRef) -> Result<Bytes> {
        let url = format!(
            "{}/repos/{name}/git/ref/heads/{}",
            self.api_base,
            git_ref.as_path_segment()
        );
        self.cache
            .get_cached_trusted_origin_limited(
                &url,
                &self.trusted_origin,
                self.auth(),
                None,
                RevalidationFailure::Fail,
                COMPARE_BODY_LIMIT,
            )
            .await
            .map(|response| response.body)
    }

    /// Asks whether `path` exists in `name` (`owner/repo`, already validated) at `git_ref`:
    /// `GET {api_base}/repos/{name}/contents/{path}?ref={git_ref}`.
    ///
    /// A `200` means the path exists; a `404` surfaces as [`DepsError::HttpStatus`]. A failed
    /// revalidation fails the call instead of serving a stored answer.
    ///
    /// # Errors
    ///
    /// Propagates the underlying HTTP/cache error unchanged;
    /// [`DepsError::ResponseTooLarge`] for a listing past [`COMPARE_BODY_LIMIT`].
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # async fn run() -> deps_core::error::Result<()> {
    /// use deps_core::HttpCache;
    /// use deps_core::github::{GithubTagsClient, RepoPath};
    /// use deps_core::lsp_helpers::ProbeRef;
    /// use std::sync::Arc;
    ///
    /// let client = GithubTagsClient::new(Arc::new(HttpCache::new()));
    /// let path = RepoPath::parse(".github/workflows/ci.yml").expect("safe path");
    /// let tag = ProbeRef::parse("v2.0.0").expect("tag-shaped");
    /// client.fetch_path_at_ref("owner/repo", &path, &tag).await?;
    /// # Ok(())
    /// # }
    /// ```
    #[tracing::instrument(
        skip(self, path),
        fields(name = %crate::redact::redact_declaration_key(name))
    )]
    pub async fn fetch_path_at_ref(
        &self,
        name: &str,
        path: &RepoPath,
        git_ref: &ProbeRef,
    ) -> Result<Bytes> {
        let url = format!(
            "{}/repos/{name}/contents/{}?ref={}",
            self.api_base,
            path.as_str(),
            git_ref.as_path_segment()
        );
        self.cache
            .get_cached_trusted_origin_limited(
                &url,
                &self.trusted_origin,
                self.auth(),
                None,
                RevalidationFailure::Fail,
                COMPARE_BODY_LIMIT,
            )
            .await
            .map(|response| response.body)
    }

    /// Compares `base...head` in `name` (`owner/repo`, already validated) and returns the
    /// summary response:
    /// `GET {api_base}/repos/{name}/compare/{base}...{head}?per_page=1&page=2`.
    ///
    /// `page=2` with `per_page=1` makes the forge omit the `files` list, which shrinks the answer
    /// from about 220 KB to about 13 KB; the body is capped at [`COMPARE_BODY_LIMIT`], and an
    /// overflow is [`DepsError::ResponseTooLarge`]. Both commits are typed, so no written text
    /// reaches the URL. A failed revalidation fails the call instead of serving a stale
    /// answer. Read the result with [`CompareSummary::parse`](crate::lsp_helpers::CompareSummary::parse).
    ///
    /// # Errors
    ///
    /// Propagates the underlying HTTP/cache error unchanged: `404` for an unknown commit or an
    /// inaccessible repository, [`DepsError::ResponseTooLarge`] past the limit.
    #[tracing::instrument(
        skip(self, base, head),
        fields(name = %crate::redact::redact_declaration_key(name))
    )]
    pub async fn fetch_compare(
        &self,
        name: &str,
        base: CompareBase<'_>,
        head: &CommitSha,
    ) -> Result<Bytes> {
        let url = format!(
            "{}/repos/{name}/compare/{base}...{head}?per_page=1&page=2",
            self.api_base
        );
        self.cache
            .get_cached_trusted_origin_paged(
                &url,
                &self.trusted_origin,
                self.auth(),
                RevalidationFailure::Fail,
                COMPARE_BODY_LIMIT,
                PageRole::Standalone,
            )
            .await
            .map(|response| response.body)
    }
}

/// A repository-relative file or directory path that is safe to put in a request URL.
///
/// Built from manifest text, so only plain segments (`[A-Za-z0-9._-]`, never `.`/`..`) are
/// accepted: nothing written in a manifest can retarget a token-bearing request.
///
/// # Examples
///
/// ```
/// use deps_core::github::RepoPath;
///
/// assert!(RepoPath::parse(".github/workflows/ci.yml").is_some());
/// assert!(RepoPath::parse("../secrets").is_none());
/// assert!(RepoPath::parse("a?ref=b").is_none());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RepoPath(String);

impl RepoPath {
    /// `None` for an empty, overlong or unsafe path.
    #[must_use]
    pub fn parse(written: &str) -> Option<Self> {
        let safe = |segment: &str| {
            !segment.is_empty()
                && !is_dot_segment(segment)
                && segment
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        };
        (written.len() <= MAX_REPO_PATH_BYTES && written.split('/').all(safe))
            .then(|| Self(written.to_string()))
    }

    /// The path as written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

const MAX_REPO_PATH_BYTES: usize = 512;

/// The base commit of a compare request.
///
/// Typed so the only texts that reach the URL are a validated commit SHA and the fixed `HEAD`
/// literal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompareBase<'a> {
    /// The default branch's HEAD, spelled `HEAD`.
    DefaultBranchHead,
    /// A specific commit.
    Commit(&'a CommitSha),
}

impl std::fmt::Display for CompareBase<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DefaultBranchHead => f.write_str("HEAD"),
            Self::Commit(sha) => f.write_str(sha.as_str()),
        }
    }
}

/// GitHub tags API response item.
///
/// Output-only: constructed by this crate's own `serde` deserialization, never by external
/// code — no constructor is provided.
#[non_exhaustive]
#[derive(Debug, Default, Deserialize)]
pub struct GithubTag {
    /// The tag name (e.g. `"v1.2.3"`).
    pub name: String,
    /// The tagged commit. Defaults when the field is absent so fixtures that omit it (or
    /// omit `commit.sha` within it) still deserialize — callers that need the SHA (e.g.
    /// `deps-github-actions`, for SHA-pin resolution) validate it themselves.
    #[serde(default)]
    pub commit: GithubTagCommit,
}

/// The `commit` object nested in a [`GithubTag`].
///
/// Output-only: constructed by this crate's own `serde` deserialization, never by external
/// code — no constructor is provided.
#[non_exhaustive]
#[derive(Debug, Default, Deserialize)]
pub struct GithubTagCommit {
    /// The full commit SHA the tag points at.
    #[serde(default)]
    pub sha: String,
    /// The commit's API URL (`https://api.github.com/repos/{owner}/{repo}/commits/{sha}`), whose
    /// `owner/repo` carries the repository's canonical casing. Empty when absent.
    #[serde(default)]
    pub url: String,
}

/// A GitHub `owner/repo` in the canonical casing GitHub reports for the repository.
///
/// GitHub resolves repository names case-insensitively, but OSV.dev's `GitHub Actions`
/// package names are exact-case, so a `uses:` value written in another casing only matches
/// advisories once mapped to this spelling. Constructible only from a GitHub API URL the
/// server itself returned, never from user-written text.
///
/// # Examples
///
/// ```
/// use deps_core::github::CanonicalRepoName;
///
/// let name = CanonicalRepoName::from_commit_url(
///     "https://api.github.com/repos/Azure/setup-kubectl/commits/0123abcd",
/// )
/// .unwrap();
/// assert_eq!(name.as_str(), "Azure/setup-kubectl");
/// assert!(CanonicalRepoName::from_commit_url("").is_none());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CanonicalRepoName(String);

impl CanonicalRepoName {
    /// Extracts the repository from a `.../repos/{owner}/{repo}/commits/{sha}` API URL.
    ///
    /// Returns `None` when `url` has no such shape or the `owner/repo` fails
    /// [`validate_owner_repo`].
    #[must_use]
    pub fn from_commit_url(url: &str) -> Option<Self> {
        let (_, tail) = url.split_once("/repos/")?;
        let mut segments = tail.split('/');
        let (owner, repo) = (segments.next()?, segments.next()?);
        if segments.next()? != "commits" {
            return None;
        }
        let name = format!("{owner}/{repo}");
        validate_owner_repo(&name).ok()?;
        Some(Self(name))
    }

    /// The `owner/repo` string in canonical casing.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// GitHub API error response (rate limit, not found, etc.).
#[derive(Deserialize)]
struct GithubErrorResponse {
    message: String,
}

/// Returns `true` when a fetched page came back full (`per_page=100` entries), meaning a
/// subsequent page may exist and should be fetched too. A page with fewer entries is
/// necessarily the last one.
pub use crate::pagination::page_has_more;

/// Logs a warning when tag pagination for `name` stops at [`MAX_TAG_PAGES`] while GitHub
/// still had more pages available (`page_has_more(page_len)`).
///
/// A thin, GitHub-specific wrapper over [`crate::pagination::warn_if_pagination_truncated`]
/// (provider `"GitHub"`, cap [`MAX_TAG_PAGES`]), kept so every call site shares the same
/// pagination-truncation shape instead of re-deriving it (#472/GitLab-CI-plan §4.4). `ecosystem`
/// names the caller (e.g. [`EcosystemId::Swift`], [`EcosystemId::GithubActions`]) in the
/// warning text and tracing field.
pub fn warn_if_pagination_truncated(
    ecosystem: EcosystemId,
    name: &str,
    page: u32,
    page_len: usize,
) {
    crate::pagination::warn_if_pagination_truncated(
        "GitHub",
        ecosystem,
        "tags",
        name,
        page,
        page_len,
        MAX_TAG_PAGES,
    );
}

/// Drives the GitHub tags pagination loop: page 1 alone, then subsequent pages in batches
/// of up to `CONCURRENCY` pages.
///
/// Page 1 is always fetched by itself before any batching starts, for two reasons: most
/// repos fit in one page, so this keeps the common case at exactly the one request it took
/// before this function gained concurrency; and an error on page 1 (bad auth, tripped rate
/// limit, unknown repo) is now surfaced from a single request instead of fanning a doomed
/// request out to `CONCURRENCY` pages at once.
///
/// Once page 1 is confirmed full, pages 2+ are fetched in batches of `CONCURRENCY`,
/// stopping once a partial/empty page is seen or [`MAX_TAG_PAGES`] is reached. Pages within
/// a batch are fetched concurrently, but always processed in page order — the pages
/// dispatched *after* the batch's partial page are simply discarded once found, not
/// avoided, since by the time a batch's first result comes back the rest of that batch's
/// requests are already in flight and cannot be un-sent. This bounds, but does not
/// eliminate, extra requests: at most `CONCURRENCY - 1` pages beyond a repo's true last page
/// may be fetched and discarded, only when that last page doesn't land on a batch boundary.
/// `deps-github-actions`'s tag-to-SHA index dedups "first tag wins" on page order, so
/// out-of-order processing (not just fetching) would change which tag is picked as
/// canonical for a shared SHA — hence ordered `buffered`, not `buffer_unordered`.
///
/// Returns the tags as [`Paginated`](crate::pagination::Paginated) so callers can tell a
/// complete list from one cut off at [`MAX_TAG_PAGES`]
/// ([`ListCoverage::Truncated`](crate::pagination::ListCoverage::Truncated)); only a
/// `Complete` list proves that a tag or SHA does not exist.
///
/// `ecosystem` is forwarded to [`warn_if_pagination_truncated`] to name the caller in the
/// truncation warning. Extracted so ecosystem crates' tests can inject a fake `fetch_page`
/// and exercise the real loop — including that warning's call site — without a live
/// GitHub API.
///
/// # Errors
///
/// Propagates the first error seen among `fetch_page`'s results (page 1's own error, or the
/// first in page order within a batch — any other in-flight futures in that batch are
/// dropped), or the error from [`parse_tags_page`] when a page's body is a GitHub error
/// object.
pub async fn paginate_tags<F, Fut>(
    ecosystem: EcosystemId,
    name: &str,
    fetch_page: F,
) -> Result<crate::pagination::Paginated<GithubTag>>
where
    F: FnMut(u32) -> Fut,
    Fut: Future<Output = Result<Bytes>>,
{
    crate::pagination::paginate_pages(
        "GitHub",
        ecosystem,
        "tags",
        name,
        MAX_TAG_PAGES,
        fetch_page,
        // Not redundant despite clippy's suggestion: `parse_tags_page` takes `&[u8]`, and
        // `paginate_pages`'s `P` bound is `FnMut(&Bytes) -> _` — passing the bare function
        // item fails to unify (deref coercion applies inside a closure body, not across a
        // bare function-item's own argument type).
        |data| parse_tags_page(data),
    )
    .await
}

/// Parses a single GitHub tags API response page into raw tag entries.
///
/// GitHub returns an error object instead of an array when rate-limited or on other
/// errors. Detect this and return a descriptive error; a body that is neither a tags array
/// nor a recognizable error object is treated as an empty page.
///
/// # Errors
///
/// Returns [`DepsError::ParseError`] when `data` parses as a GitHub error object.
pub fn parse_tags_page(data: &[u8]) -> Result<Vec<GithubTag>> {
    match crate::parser::parse_json_checked(data) {
        Ok(tags) => Ok(tags),
        Err(_) => {
            if let Ok(err) = crate::parser::parse_json_checked::<GithubErrorResponse>(data) {
                Err(DepsError::parse_error("GitHub tags response", &err.message))
            } else {
                Ok(vec![])
            }
        }
    }
}

/// Strips a leading `v`/`V` tag prefix.
///
/// Shared by every ecosystem that joins a GitHub Release's `tag_name` against a
/// tags-API-derived version — a divergent strip between the two would silently drop a
/// release's publish date for the affected tag (#223). Both cases are real GitHub tag
/// conventions (`v2.62.0`, `V2.62.0`); stripping only lowercase `v` would leave `V2.62.0`
/// unparseable as semver, silently dropping a real, installable tag.
///
/// # Examples
///
/// ```
/// use deps_core::github::normalize_tag;
///
/// assert_eq!(normalize_tag("v1.2.3"), "1.2.3");
/// assert_eq!(normalize_tag("V1.2.3"), "1.2.3");
/// assert_eq!(normalize_tag("1.2.3"), "1.2.3");
/// ```
#[must_use]
pub fn normalize_tag(name: &str) -> &str {
    name.strip_prefix(['v', 'V']).unwrap_or(name)
}

/// Converts a raw git-tags-datasource response into a newest-first, semver-filtered list.
///
/// Shared by every ecosystem that resolves versions from git tags (GitHub Actions, GitLab
/// CI, Swift) — `tags` may be accumulated across pages.
///
/// `name` extracts the raw tag/release name from each item; `build` receives the item, its
/// [`normalize_tag`]-stripped name, and the already-parsed [`semver::Version`], and returns
/// the ecosystem's own version type — or `None` to drop the entry (e.g. GitHub Actions and
/// GitLab CI drop a tag whose commit SHA is not [`crate::lsp_helpers::is_full_sha`]-shaped,
/// security S-3; Swift never drops one, since it tracks no SHA at all).
///
/// Filtering (`build`) runs **before** deduping by normalized name, first-`build`-success
/// wins — not the other way around. A prior per-ecosystem implementation deduped first,
/// which meant a bad-SHA `v1.0.0` (rejected by `build`, so it should never win) could still
/// consume the dedup slot ahead of a later, SHA-valid `1.0.0` for the same normalized
/// version, hiding it from the result entirely (issue #1480 item 1).
///
/// # Examples
///
/// ```
/// use deps_core::github::{parse_tags_page, semver_tags_newest_first};
///
/// let json = br#"[{"name": "v1.0.0"}, {"name": "v2.0.0"}]"#;
/// let tags = parse_tags_page(json).unwrap();
/// let versions = semver_tags_newest_first(
///     tags,
///     |t| t.name.as_str(),
///     |tag, _normalized, _parsed| Some(tag.name),
/// );
/// assert_eq!(versions, vec!["v2.0.0".to_string(), "v1.0.0".to_string()]);
/// ```
pub fn semver_tags_newest_first<S, T>(
    tags: impl IntoIterator<Item = S>,
    name: impl Fn(&S) -> &str,
    mut build: impl FnMut(S, &str, &semver::Version) -> Option<T>,
) -> Vec<T> {
    let mut built: Vec<(T, semver::Version, String)> = Vec::new();
    for tag in tags {
        let normalized = normalize_tag(name(&tag)).to_string();
        let Ok(parsed) = semver::Version::parse(&normalized) else {
            continue;
        };
        if let Some(item) = build(tag, &normalized, &parsed) {
            built.push((item, parsed, normalized));
        }
    }
    let mut seen = std::collections::HashSet::new();
    built.retain(|(_, _, normalized)| seen.insert(normalized.clone()));
    // Same release order as `compare_tags` (`alpha.3-1` between `alpha.3` and `alpha.4`); the full
    // semver order only breaks ties, so build-metadata twins keep their order.
    built.sort_by_cached_key(|(_, parsed, _)| {
        std::cmp::Reverse((TagOrder::new(parsed.clone()), parsed.clone()))
    });
    built.into_iter().map(|(item, _, _)| item).collect()
}

/// TTL for a successful `/releases` memo entry (§3.1 of #223's plan). Chosen so a newly
/// published release surfaces within a coffee break while keeping the per-package cost at 4
/// requests/hour worst case.
const RELEASE_DATES_TTL: Duration = Duration::from_mins(15);

/// TTL for a memo entry recording a *failed* `/releases` fetch (network error, rate limit,
/// unparseable body). Deliberately distinct and much shorter than [`RELEASE_DATES_TTL`]:
/// caching a failure for the full positive TTL would black out a package's dates for 15
/// minutes after one transient error, while not caching it at all would let a rate-limit
/// storm or a non-GitHub identity re-fire the request on every keystroke (#223 M5).
const RELEASE_DATES_ERROR_TTL: Duration = Duration::from_secs(90);

/// Per-request timeout for the `/releases` fetch inside [`ReleaseDatesCache::fetch`].
///
/// `fetch` is meant to run concurrently with a tags fetch under `tokio::join!`, which
/// otherwise has no timeout of its own beyond [`HttpCache`]'s generic client timeout — a
/// slow or hanging release-dates response must not hold up hover/completion or eat into
/// their latency budget. Elapsing this timeout is treated the same as any other fetch
/// failure: an empty map, memoized under [`RELEASE_DATES_ERROR_TTL`], never propagated.
const RELEASE_DATES_FETCH_TIMEOUT: Duration = Duration::from_secs(2);

/// Maximum number of packages held in a [`ReleaseDatesCache`] at once. Comfortably above the
/// distinct-package count of any realistic workspace while bounding the memo at a few
/// hundred KB (#223 M7).
const MAX_RELEASE_DATES_MEMO_ENTRIES: usize = 256;

/// One memoized `/releases` lookup for a single package.
///
/// A release's publish time is immutable once published, so a stale entry can only ever
/// *lack* a very recent release — never report a wrong date. The TTL therefore governs how
/// quickly a brand-new release acquires a date, not correctness.
struct ReleaseDatesEntry {
    fetched_at: Instant,
    dates: Arc<HashMap<String, PublishTime>>,
    /// TTL for *this* entry — [`RELEASE_DATES_TTL`] on success, the much shorter
    /// [`RELEASE_DATES_ERROR_TTL`] on failure. Carried per entry rather than derived at read
    /// time so one expiry check covers both outcomes, and an empty-but-successful fetch (a
    /// repo with genuinely no releases) is never mistaken for a failure (#223 M5).
    ttl: Duration,
}

/// Evicts entries from `map` when it is already at [`MAX_RELEASE_DATES_MEMO_ENTRIES`], ahead
/// of an insert that would otherwise grow it further: first every entry expired against its
/// own `ttl`, then — only if that freed nothing — the single oldest entry by `fetched_at`.
/// The O(n) scan runs only on an insert that finds the map full (#223 M7).
fn evict_release_dates_if_full(map: &DashMap<String, ReleaseDatesEntry>) {
    crate::cache_policy::evict_expired_then_oldest(
        map,
        MAX_RELEASE_DATES_MEMO_ENTRIES,
        |e| e.fetched_at,
        |e| e.ttl,
    );
}

/// GitHub releases API response item.
#[derive(Deserialize)]
struct GithubRelease {
    tag_name: String,
    published_at: Option<String>,
    #[serde(default)]
    draft: bool,
}

/// Parses a GitHub `/releases` page into a normalized-tag -> publish-time map.
///
/// Returns `None` for malformed JSON, an unexpected shape, or a GitHub error object — a
/// genuine *parse failure*, distinct from `Some(HashMap::new())`, which means the page
/// parsed successfully and the repo simply has no (non-draft, dated) releases. The caller
/// relies on this distinction to memoize a parse failure under the short
/// [`RELEASE_DATES_ERROR_TTL`] rather than the positive [`RELEASE_DATES_TTL`] (#223 S3) —
/// release dates are still strictly best-effort overall, since neither case ever propagates
/// an error out of [`ReleaseDatesCache::fetch`]. Skips draft releases and releases with no
/// `published_at`; a prerelease is deliberately *kept* — it is still a real, dated release
/// and its tag should still get a publish date. GitHub returns releases in `created_at`
/// descending order, so `entry(..).or_insert(..)` keeps the *first* (newest) release seen
/// for a given normalized tag — the deterministic collision policy for the rare case of two
/// releases pointing at the same tag (#223 M2).
fn parse_releases_page(data: &[u8]) -> Option<HashMap<String, PublishTime>> {
    let releases: Vec<GithubRelease> = crate::parser::parse_json_checked(data).ok()?;
    let mut dates = HashMap::new();
    for release in releases {
        if release.draft {
            continue;
        }
        let Some(published) = release
            .published_at
            .as_deref()
            .and_then(PublishTime::parse_rfc3339)
        else {
            continue;
        };
        dates
            .entry(normalize_tag(&release.tag_name).to_string())
            .or_insert(published);
    }
    Some(dates)
}

/// Classifies a `/releases` fetch outcome into the `(dates, ttl)` pair to memoize.
///
/// `None` represents an elapsed [`RELEASE_DATES_FETCH_TIMEOUT`] (the outer
/// `tokio::time::timeout::Elapsed` collapsed via `.ok()` at the call site, since it carries
/// no useful data of its own). Every failure path — timeout, HTTP/network error, or a
/// response that parses as JSON but isn't a valid `/releases` page — gets the short
/// [`RELEASE_DATES_ERROR_TTL`]; only a successfully parsed page (which may itself be an
/// empty map, for a repo with no releases) gets the positive [`RELEASE_DATES_TTL`] (#223
/// S3). Extracted as a pure function so the TTL decision itself — not just the memo's
/// read-side retention behavior — is directly unit-testable without a live fetch or a real
/// `Elapsed`.
fn classify_release_fetch(
    outcome: Option<Result<Bytes>>,
) -> (HashMap<String, PublishTime>, Duration) {
    match outcome {
        Some(Ok(data)) => match parse_releases_page(&data) {
            Some(dates) => (dates, RELEASE_DATES_TTL),
            None => (HashMap::new(), RELEASE_DATES_ERROR_TTL),
        },
        Some(Err(_)) | None => (HashMap::new(), RELEASE_DATES_ERROR_TTL),
    }
}

/// Memoized, best-effort GitHub Releases publish-date cache.
///
/// Shared by every ecosystem that resolves package versions from GitHub tags but wants to
/// enrich them with a release's `published_at` (`deps-swift`, `deps-github-actions`).
/// Fetching `/releases` is a *second*, separate request from the tags fetch that produces
/// the version list itself — [`Self::fetch`] is meant to run concurrently with that tags
/// fetch (e.g. via `tokio::join!`) and is infallible by construction, so it can never
/// perturb the tags fetch's error propagation. A caller joins the returned map onto its own
/// already-fetched, ecosystem-specific version list by [`normalize_tag`]ing each version's
/// tag text (#223).
///
/// One cache may safely be shared across [`Self::fetch`] calls passing different
/// [`GithubTagsClient`]s (e.g. a caller that swaps in a mock client under test): entries are
/// keyed on `(client.api_base(), name)`, not `name` alone, so a hit fetched via one origin's
/// client can never serve a read for another origin (#486 critic M1).
#[derive(Default)]
pub struct ReleaseDatesCache {
    dates: DashMap<String, ReleaseDatesEntry>,
    /// Set once the first skipped release-date enrichment (no `GITHUB_TOKEN`) has been
    /// logged, so the informational message fires at most once per cache instance rather
    /// than once per hover/completion/document-open (#223). A process running more than
    /// one cache (e.g. `deps-swift` and `deps-github-actions` each own one) logs it once
    /// per cache, not once globally.
    enrichment_skip_logged: AtomicBool,
}

impl ReleaseDatesCache {
    /// Creates an empty cache.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::github::ReleaseDatesCache;
    ///
    /// let _cache = ReleaseDatesCache::new();
    /// ```
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Fetches the newest ~100 GitHub Releases for `name` (`owner/repo`) via `github`, and
    /// returns a normalized-tag -> publish-time map, memoized behind a per-package TTL.
    ///
    /// Best-effort by construction (#223): a malformed identity or a validation failure
    /// returns an empty map with **zero requests**; a missing `GITHUB_TOKEN` returns an
    /// empty map (logged once per cache instance, naming `ecosystem`) with zero requests; any
    /// live-fetch error (network, rate limit, unparseable body, or exceeding the fetch
    /// timeout) returns an empty map, memoized under the short error TTL rather than the
    /// positive success TTL. Never propagates an error — a caller running this under
    /// `tokio::join!` alongside a tags fetch must not have that fetch perturbed by a
    /// release-dates failure.
    ///
    /// Runs its own [`validate_owner_repo`] guard, independent of any validation the tags
    /// fetch performs: under a `tokio::join!` that guard may not run first, and this method
    /// interpolates `name` into an `api.github.com` path of its own (#223 M6).
    ///
    /// # Examples
    ///
    /// A malformed identity is rejected before any request is built — deterministic and
    /// network-free, so it doubles as a runnable example:
    ///
    /// ```
    /// use deps_core::EcosystemId;
    /// use deps_core::HttpCache;
    /// use deps_core::github::{GithubTagsClient, ReleaseDatesCache};
    /// use std::sync::Arc;
    ///
    /// # #[tokio::main]
    /// # async fn main() {
    /// let cache = ReleaseDatesCache::new();
    /// let github = GithubTagsClient::new(Arc::new(HttpCache::new()));
    /// let dates = cache
    ///     .fetch(&github, "not-a-valid-owner-repo", EcosystemId::Swift)
    ///     .await;
    /// assert!(dates.is_empty());
    /// # }
    /// ```
    #[tracing::instrument(
        skip(self, github),
        fields(name = %crate::redact::redact_declaration_key(name), %ecosystem)
    )]
    pub async fn fetch(
        &self,
        github: &GithubTagsClient,
        name: &str,
        ecosystem: EcosystemId,
    ) -> Arc<HashMap<String, PublishTime>> {
        if validate_owner_repo(name).is_err() {
            return Arc::new(HashMap::new());
        }

        // Keyed on `(api_base, name)`, not `name` alone: a cache shared across clients
        // pointed at different origins (mock server, GitHub Enterprise) must not let a hit
        // from one origin serve another's read (#486 M1). `\0` cannot occur in either half.
        let key = format!("{}\0{name}", github.api_base());

        let now = Instant::now();
        if let Some(entry) = self.dates.get(&key)
            && now.duration_since(entry.fetched_at) < entry.ttl
        {
            return Arc::clone(&entry.dates);
        }

        if !github.has_token() {
            if !self.enrichment_skip_logged.swap(true, Ordering::Relaxed) {
                tracing::info!(
                    "GITHUB_TOKEN not set — {ecosystem} release dates are unavailable; hover \
                     and completion will omit publish ages. Run: export GITHUB_TOKEN=$(gh auth token)"
                );
            }
            return Arc::new(HashMap::new());
        }

        let url = format!("{}/repos/{name}/releases?per_page=100", github.api_base());
        let fetch_result = tokio::time::timeout(
            RELEASE_DATES_FETCH_TIMEOUT,
            github.fetch_authenticated(&url),
        )
        .await;
        match &fetch_result {
            // #756: never interpolate `e`'s `Display` — see `DepsError::safe_tracing_summary`.
            // Same invariant as `cache/`/`osv/mod.rs`, kept uniform even though GitHub auth
            // flows via header (currently safe) rather than the URL.
            Ok(Err(e)) => {
                let (status, cause) = e.safe_tracing_summary();
                tracing::debug!(
                    package = %crate::redact::redact_declaration_key(name),
                    status = ?status,
                    cause,
                    "release dates fetch failed"
                );
            }
            Err(_) => tracing::debug!(
                package = %crate::redact::redact_declaration_key(name),
                "release dates fetch timed out"
            ),
            Ok(Ok(_)) => {}
        }
        let (dates, ttl) = classify_release_fetch(fetch_result.ok());
        let dates = Arc::new(dates);

        // Refreshing an already-present key (the common case: this package's own entry just
        // expired) doesn't grow the map, so evicting ahead of it would drop an unrelated
        // live entry for no reason.
        if !self.dates.contains_key(&key) {
            evict_release_dates_if_full(&self.dates);
        }
        self.dates.insert(
            key,
            ReleaseDatesEntry {
                fetched_at: now,
                dates: Arc::clone(&dates),
                ttl,
            },
        );
        dates
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lsp_helpers::{CompareStatus, CompareSummary};
    #[cfg(feature = "test-util")]
    use crate::test_util::{capture_tracing_output, capture_tracing_output_async};
    use std::assert_matches;

    // --- semver_tags_newest_first ---

    fn newest_first(names: &[&str]) -> Vec<String> {
        semver_tags_newest_first(names.iter().copied(), |n| n, |n, _, _| Some(n.to_string()))
    }

    /// #2288: a `-N` revision pre-release sits between its base and the next identifier.
    #[test]
    fn test_semver_tags_newest_first_orders_revision_prerelease_like_compare_tags() {
        let names = [
            "v4.0.0-alpha.4",
            "v4.0.0-alpha.3",
            "v4.0.0-alpha.8",
            "v4.0.0-alpha.3-1",
            "v4.0.0-alpha.6",
            "v4.0.0-alpha.5",
            "v4.0.0-alpha.7",
        ];
        assert_eq!(
            newest_first(&names),
            [
                "v4.0.0-alpha.8",
                "v4.0.0-alpha.7",
                "v4.0.0-alpha.6",
                "v4.0.0-alpha.5",
                "v4.0.0-alpha.4",
                "v4.0.0-alpha.3-1",
                "v4.0.0-alpha.3",
            ]
        );
    }

    /// Without `-N` revisions the order is exactly `semver::Version`'s.
    #[test]
    fn test_semver_tags_newest_first_matches_semver_order_without_revisions() {
        let names = [
            "v1.0.0",
            "v1.0.0-rc.1",
            "v1.0.0-rc.10",
            "v1.0.0-rc.2",
            "v1.0.0-beta",
            "v1.0.0-alpha.beta",
            "v1.0.0+b",
            "v1.0.0+a",
            "v2.0.0",
            "v0.9.9",
            "v1.10.0",
            "v1.2.0",
            "v1.0.0-01x",
        ];
        let mut expected: Vec<semver::Version> = names
            .iter()
            .map(|n| semver::Version::parse(normalize_tag(n)).unwrap())
            .collect();
        expected.sort_by(|a, b| b.cmp(a));
        let expected: Vec<String> = expected.iter().map(|v| format!("v{v}")).collect();
        assert_eq!(newest_first(&names), expected);
    }

    #[test]
    fn test_semver_tags_newest_first_sorts_descending() {
        let tags = parse_tags_page(br#"[{"name": "1.0.0"}, {"name": "2.0.0"}]"#).unwrap();
        let versions = semver_tags_newest_first(tags, |t| t.name.as_str(), |t, _, _| Some(t.name));
        assert_eq!(versions, vec!["2.0.0".to_string(), "1.0.0".to_string()]);
    }

    #[test]
    fn test_semver_tags_newest_first_skips_non_semver() {
        let tags = parse_tags_page(br#"[{"name": "not-semver"}]"#).unwrap();
        let versions = semver_tags_newest_first(tags, |t| t.name.as_str(), |t, _, _| Some(t.name));
        assert!(versions.is_empty());
    }

    /// #1480 item 1: `build`'s rejection must run *before* the dedupe pass — a bad entry
    /// (here, `build` returning `None` to simulate a filter like an invalid SHA) must not
    /// consume the dedup slot ahead of a later, valid entry for the same normalized version.
    #[test]
    fn test_semver_tags_newest_first_rejected_entry_does_not_hide_later_valid_one() {
        let tags = parse_tags_page(br#"[{"name": "v1.0.0"}, {"name": "1.0.0"}]"#).unwrap();
        let versions = semver_tags_newest_first(
            tags,
            |t| t.name.as_str(),
            |t, _normalized, _parsed| (t.name != "v1.0.0").then_some(t.name),
        );
        assert_eq!(versions, vec!["1.0.0".to_string()]);
    }

    #[test]
    fn test_semver_tags_newest_first_dedupes_by_normalized_name_first_build_wins() {
        let tags = parse_tags_page(br#"[{"name": "v1.0.0"}, {"name": "1.0.0"}]"#).unwrap();
        let versions = semver_tags_newest_first(tags, |t| t.name.as_str(), |t, _, _| Some(t.name));
        assert_eq!(versions, vec!["v1.0.0".to_string()]);
    }

    // --- is_valid_github_identity / validate_owner_repo ---

    #[test]
    fn test_is_valid_github_identity_accepts_owner_repo() {
        assert!(is_valid_github_identity("actions/checkout"));
        assert!(is_valid_github_identity("org.name/repo_name-v2"));
    }

    #[test]
    fn test_is_valid_github_identity_rejects_malformed() {
        assert!(!is_valid_github_identity("no-slash"));
        assert!(!is_valid_github_identity(""));
        assert!(!is_valid_github_identity("owner/repo/extra"));
        assert!(!is_valid_github_identity("owner/ repo"));
        assert!(!is_valid_github_identity("../../etc/passwd"));
    }

    #[test]
    fn test_is_valid_github_identity_rejects_dot_segment() {
        assert!(!is_valid_github_identity("owner/.."));
        assert!(!is_valid_github_identity("owner/."));
        assert!(!is_valid_github_identity("../repo"));
        assert!(!is_valid_github_identity("./repo"));
    }

    #[test]
    fn test_validate_owner_repo_invalid_format_message() {
        let err = validate_owner_repo("no-slash").unwrap_err();
        assert_matches!(err, DepsError::InvalidOwnerRepo(_));
        assert_eq!(err.to_string(), "invalid owner/repo format: 'no-slash'");
    }

    #[test]
    fn test_validate_owner_repo_valid() {
        assert!(validate_owner_repo("apple/swift-nio").is_ok());
        assert!(validate_owner_repo("actions/checkout").is_ok());
        assert!(validate_owner_repo("org.name/repo_name-v2").is_ok());
    }

    #[test]
    fn test_validate_owner_repo_invalid() {
        assert!(validate_owner_repo("no-slash").is_err());
        assert!(validate_owner_repo("../../etc/passwd").is_err());
        assert!(validate_owner_repo("owner/repo/extra").is_err());
        assert!(validate_owner_repo("owner/ repo").is_err());
        assert!(validate_owner_repo("").is_err());
    }

    #[test]
    fn test_validate_owner_repo_rejects_dot_segment_repo() {
        // Regression for #357: the charset regex alone allows `.`, so a repo half of
        // exactly `..` previously passed — retargeting the request one path segment up.
        assert!(validate_owner_repo("owner/..").is_err());
        assert!(validate_owner_repo("owner/.").is_err());
    }

    #[test]
    fn test_validate_owner_repo_rejects_dot_segment_owner() {
        assert!(validate_owner_repo("../repo").is_err());
        assert!(validate_owner_repo("./repo").is_err());
    }

    /// Code-review finding #2 (post-critic-review sweep, #1209): the invalid-format rejection
    /// message embedded the raw `name` directly into `DepsError::InvalidOwnerRepo`'s `Display` text —
    /// reachable through the same `error = %e` fields already redacted at the `package` level
    /// for every caller this PR instrumented (`deps-swift`, `deps-github-actions`).
    #[test]
    fn test_validate_owner_repo_invalid_format_message_redacts_credential_shaped_input() {
        let err = validate_owner_repo("user:hunter2@evil.example").unwrap_err();
        assert!(
            !err.to_string().contains("hunter2"),
            "error message leaked a credential-shaped owner/repo value: {err}"
        );
    }

    // --- page_has_more / warn_if_pagination_truncated ---

    #[cfg(feature = "test-util")]
    #[test]
    fn test_pagination_warns_when_truncated_at_cap() {
        let output = capture_tracing_output(|| {
            warn_if_pagination_truncated(EcosystemId::Swift, "owner/repo", MAX_TAG_PAGES, 100);
        });
        assert!(output.contains("owner/repo"), "output was: {output}");
        assert!(output.contains("swift"), "output was: {output}");
        assert!(output.contains("cap"), "output was: {output}");
    }

    #[cfg(feature = "test-util")]
    #[test]
    fn test_pagination_silent_when_under_cap() {
        let output = capture_tracing_output(|| {
            warn_if_pagination_truncated(EcosystemId::Swift, "owner/repo", MAX_TAG_PAGES - 1, 100);
        });
        assert!(output.is_empty(), "output was: {output}");
    }

    #[cfg(feature = "test-util")]
    #[test]
    fn test_pagination_silent_when_last_page_at_cap_is_partial() {
        let output = capture_tracing_output(|| {
            warn_if_pagination_truncated(EcosystemId::Swift, "owner/repo", MAX_TAG_PAGES, 42);
        });
        assert!(output.is_empty(), "output was: {output}");
    }

    /// Builds a JSON tags page with `count` uniquely named entries.
    fn tags_page_json(count: usize) -> Bytes {
        let entries: Vec<String> = (0..count)
            .map(|i| format!(r#"{{"name":"tag{i}"}}"#))
            .collect();
        Bytes::from(format!("[{}]", entries.join(",")))
    }

    #[tokio::test]
    async fn test_paginate_tags_single_page_repo_fetches_exactly_once() {
        use std::sync::atomic::{AtomicU32, Ordering};

        let calls = AtomicU32::new(0);
        let result = paginate_tags(EcosystemId::Swift, "owner/repo", |page| {
            calls.fetch_add(1, Ordering::SeqCst);
            async move {
                match page {
                    1 => Ok(tags_page_json(42)),
                    _ => panic!("page {page} must not be fetched: page 1 is fetched alone and is already partial"),
                }
            }
        })
        .await
        .unwrap();

        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "the common single-page-repo case must not pay for batching"
        );
        assert_eq!(result.items.len(), 42);
        assert_eq!(result.coverage, crate::pagination::ListCoverage::Complete);
    }

    #[cfg(feature = "test-util")]
    #[tokio::test]
    async fn test_paginate_tags_stops_after_partial_page() {
        use std::sync::atomic::{AtomicU32, Ordering};

        // Page 2 is the true last page, but it falls inside the first batch dispatched after
        // page 1 (pages 2-6, CONCURRENCY=5), so pages 3-6 are already in flight and get
        // fetched too, then discarded — the documented bounded overfetch tradeoff of batched
        // concurrency. Page 7+ must never be dispatched.
        let calls = AtomicU32::new(0);
        let mut tags = Vec::new();
        let output = capture_tracing_output_async(async {
            let result = paginate_tags(EcosystemId::Swift, "owner/repo", |page| {
                calls.fetch_add(1, Ordering::SeqCst);
                async move {
                    match page {
                        1 => Ok(tags_page_json(100)),
                        2 => Ok(tags_page_json(42)),
                        3..=6 => Ok(tags_page_json(0)),
                        _ => panic!(
                            "page {page} must not be fetched outside the batch containing the partial page"
                        ),
                    }
                }
            })
            .await
            .unwrap();
            assert_eq!(result.coverage, crate::pagination::ListCoverage::Complete);
            tags = result.items;
        })
        .await;

        assert_eq!(
            calls.load(Ordering::SeqCst),
            6,
            "page 1 fetched alone, then the whole batch containing partial page 2 (2-6)"
        );
        assert_eq!(
            tags.len(),
            142,
            "only tags through the true last page (2) are kept, despite pages 3-6 being fetched"
        );
        assert!(
            output.is_empty(),
            "must not warn below the page cap: {output}"
        );
    }

    #[tokio::test]
    async fn test_paginate_tags_preserves_page_order_despite_inverted_completion() {
        /// Builds a JSON tags page with `count` entries named `{prefix}-{i}`, so the
        /// origin page of each output tag is identifiable.
        fn named_page(prefix: &str, count: usize) -> Bytes {
            let entries: Vec<String> = (0..count)
                .map(|i| format!(r#"{{"name":"{prefix}-{i}"}}"#))
                .collect();
            Bytes::from(format!("[{}]", entries.join(",")))
        }

        // Pages 2-5 resolve slowest-first (page 2 waits longest); page 6 resolves instantly.
        // If `paginate_tags` used `buffer_unordered` instead of ordered `buffered`, output
        // would follow completion order (6,5,4,3,2) instead of page order — `deps-github-
        // actions`'s tag-to-SHA "first tag wins" dedup depends on the latter.
        let result = paginate_tags(EcosystemId::Swift, "owner/repo", |page| async move {
            match page {
                1 => Ok(named_page("page1", 100)),
                2 => {
                    tokio::time::sleep(Duration::from_millis(40)).await;
                    Ok(named_page("page2", 100))
                }
                3 => {
                    tokio::time::sleep(Duration::from_millis(30)).await;
                    Ok(named_page("page3", 100))
                }
                4 => {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    Ok(named_page("page4", 100))
                }
                5 => {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    Ok(named_page("page5", 100))
                }
                6 => Ok(named_page("page6", 1)),
                _ => panic!("page {page} must not be fetched"),
            }
        })
        .await
        .unwrap();

        assert_eq!(result.items.len(), 501);
        for (expected_prefix, start, len) in [
            ("page1", 0, 100),
            ("page2", 100, 100),
            ("page3", 200, 100),
            ("page4", 300, 100),
            ("page5", 400, 100),
            ("page6", 500, 1),
        ] {
            for i in 0..len {
                assert!(
                    result.items[start + i].name.starts_with(expected_prefix),
                    "expected {expected_prefix} at index {}, got {}",
                    start + i,
                    result.items[start + i].name
                );
            }
        }
    }

    #[tokio::test]
    async fn test_paginate_tags_mid_batch_error_propagates_as_that_pages_error() {
        // Page 4 errors while pages 5-6 (later in page order, but faster to resolve) are
        // still in flight. The error returned must be page 4's own, not silently swapped
        // for a sibling's outcome or swallowed into an `Ok` with a truncated result.
        let err = paginate_tags(EcosystemId::Swift, "owner/repo", |page| async move {
            match page {
                1..=3 => Ok(tags_page_json(100)),
                4 => Err(DepsError::Io(std::io::Error::other("boom from page 4"))),
                5..=6 => {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    Ok(tags_page_json(100))
                }
                _ => panic!("page {page} must not be fetched"),
            }
        })
        .await
        .unwrap_err();

        assert!(
            err.to_string().contains("boom from page 4"),
            "must propagate page 4's own error, got: {err}"
        );
    }

    #[cfg(feature = "test-util")]
    #[tokio::test]
    async fn test_paginate_tags_warns_when_cap_reached_with_full_last_page() {
        use std::sync::atomic::{AtomicU32, Ordering};

        let calls = AtomicU32::new(0);
        let output = capture_tracing_output_async(async {
            let result = paginate_tags(EcosystemId::Swift, "owner/repo", |_page| {
                calls.fetch_add(1, Ordering::SeqCst);
                async move { Ok(tags_page_json(100)) }
            })
            .await
            .unwrap();
            assert_eq!(result.items.len(), 100 * MAX_TAG_PAGES as usize);
            assert_eq!(result.coverage, crate::pagination::ListCoverage::Truncated);
        })
        .await;

        assert_eq!(calls.load(Ordering::SeqCst), MAX_TAG_PAGES);
        assert!(output.contains("owner/repo"), "output was: {output}");
        assert!(output.contains("cap"), "output was: {output}");
    }

    // --- parse_tags_page ---

    #[test]
    fn test_parse_tags_page_returns_raw_tags() {
        let json = r#"[{"name": "v1.0.0"}, {"name": "not-semver"}]"#;
        let tags = parse_tags_page(json.as_bytes()).unwrap();
        assert_eq!(tags.len(), 2);
        assert_eq!(tags[0].name, "v1.0.0");
    }

    #[test]
    fn test_parse_tags_page_missing_commit_defaults() {
        // The GitHub Actions caller needs `commit.sha`; the Swift caller ignores it
        // entirely. Both must deserialize a page whose entries omit `commit` outright.
        let json = r#"[{"name": "1.0.0"}]"#;
        let tags = parse_tags_page(json.as_bytes()).unwrap();
        assert_eq!(tags.len(), 1);
        assert_eq!(tags[0].commit.sha, "");
    }

    #[test]
    fn test_parse_tags_page_invalid_json_returns_empty() {
        let result = parse_tags_page(b"not json").unwrap();
        assert!(result.is_empty());
    }

    #[test]
    fn test_parse_tags_page_github_rate_limit_returns_error() {
        let json = r#"{"message":"API rate limit exceeded for 1.2.3.4."}"#;
        let result = parse_tags_page(json.as_bytes());
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("rate limit"));
    }

    // --- classify_tags_fetch_error (#1295) ---

    /// Critic S1/S2: an already-verified `RateLimited` from `crate::cache`'s registry-neutral
    /// check gets the GitHub-specific remedy swapped in, keeping
    /// `verified: RateLimitEvidence::Confirmed` — and the resulting message is distinct from
    /// the unverified one (S2).
    #[test]
    fn test_classify_tags_fetch_error_enriches_verified_rate_limit_with_github_hint() {
        let generic = DepsError::RateLimited {
            message: "registry rate limit exceeded (confirmed by the response)".into(),
            verified: RateLimitEvidence::Confirmed,
            source_status: Some(403),
        };
        let classified = classify_tags_fetch_error(generic, "owner/repo", "GitHub", false);
        match classified {
            DepsError::RateLimited {
                message, verified, ..
            } => {
                assert_eq!(verified, RateLimitEvidence::Confirmed);
                assert!(message.contains("GITHUB_TOKEN"));
                assert_ne!(message, GITHUB_RATE_LIMIT_MESSAGE_UNVERIFIED);
            }
            other => panic!("expected RateLimited, got {other:?}"),
        }
    }

    #[test]
    fn test_classify_tags_fetch_error_unverified_403_no_token() {
        let e = DepsError::HttpStatus {
            url: "https://api.github.com/repos/owner/repo/tags".into(),
            status: 403,
        };
        let classified = classify_tags_fetch_error(e, "owner/repo", "GitHub", false);
        assert_matches!(
            classified,
            DepsError::RateLimited {
                verified: RateLimitEvidence::Inferred,
                ..
            }
        );
    }

    #[test]
    fn test_classify_tags_fetch_error_tokened_403_passes_through_unchanged() {
        let e = DepsError::HttpStatus {
            url: "https://api.github.com/repos/owner/repo/tags".into(),
            status: 403,
        };
        let classified = classify_tags_fetch_error(e, "owner/repo", "GitHub", true);
        assert_matches!(classified, DepsError::HttpStatus { status: 403, .. });
    }

    // --- GithubTagsClient ---

    #[test]
    fn test_github_tags_client_for_test_sets_token_header() {
        let client = GithubTagsClient::for_test(Arc::new(HttpCache::new()), "http://example", true);
        assert!(client.has_token());
        assert_eq!(client.api_base(), "http://example");
        assert_matches!(client.auth(), RequestAuth::Credential { .. });
    }

    #[test]
    fn test_github_tags_client_for_test_no_token_has_no_headers() {
        let client =
            GithubTagsClient::for_test(Arc::new(HttpCache::new()), "http://example", false);
        assert!(!client.has_token());
        assert_matches!(
            client.auth(),
            RequestAuth::Anonymous {
                partition: None,
                ..
            }
        );
    }

    // --- ApiToken redaction (bare-type coverage lives in `crate::secret`'s own tests) ---

    #[test]
    fn test_api_token_debug_redacts_when_embedded_in_request_auth() {
        // Guards against a future `#[derive(Debug)]` on `GithubTagsClient` (or a struct
        // embedding it) accidentally printing a raw `GITHUB_TOKEN` value: exercises the
        // auth shape `GithubTagsClient::auth` hands to the cache, not just a bare
        // `ApiToken`.
        let token = crate::secret::bearer_auth_header(&crate::secret::Redacted::new(
            "super-secret-value".to_string(),
        ));
        let prefix = TrustedPrefix::parse("https://api.github.com/").unwrap();
        let auth = RequestAuth::credential(CredentialHeader::Authorization(&token), &prefix);
        let debug_output = format!("{auth:?}");
        assert!(
            !debug_output.contains("super-secret-value"),
            "{debug_output}"
        );
        assert!(
            debug_output.contains("AuthorizationValue(Bearer, ***)"),
            "{debug_output}"
        );
    }

    // --- fetch_authenticated: wire-level behavior ---

    #[tokio::test]
    async fn test_fetch_authenticated_sends_token_on_the_wire() {
        let mut server = mockito::Server::new_async().await;
        let mock = server
            .mock("GET", "/repos/owner/repo/tags?per_page=100&page=1")
            .match_header("authorization", "Bearer test-token")
            .with_status(200)
            .with_body("[]")
            .create_async()
            .await;

        let client = GithubTagsClient::for_test(Arc::new(HttpCache::new()), server.url(), true);
        client.fetch_tags_page("owner/repo", 1).await.unwrap();

        mock.assert_async().await;
    }

    #[tokio::test]
    async fn test_fetch_branch_ref_requests_the_encoded_heads_ref_with_the_token() {
        let mut server = mockito::Server::new_async().await;
        let mock = server
            .mock("GET", "/repos/owner/repo/git/ref/heads/v1%2B2")
            .match_header("authorization", "Bearer test-token")
            .with_status(200)
            .with_body("{}")
            .create_async()
            .await;

        let client = GithubTagsClient::for_test(Arc::new(HttpCache::new()), server.url(), true);
        let git_ref = ProbeRef::parse("v1+2").unwrap();
        client
            .fetch_branch_ref("owner/repo", &git_ref)
            .await
            .unwrap();

        mock.assert_async().await;
    }

    /// A stored `200` must not survive a failed revalidation: it would be recorded as an
    /// authoritative `Exists`.
    #[tokio::test]
    async fn test_fetch_branch_ref_failed_revalidation_is_an_error_not_a_stale_200() {
        let mut server = mockito::Server::new_async().await;
        let first = server
            .mock("GET", "/repos/owner/repo/git/ref/heads/v1")
            .with_status(200)
            .with_header("etag", "\"b1\"")
            .with_body("{}")
            .create_async()
            .await;
        let client = GithubTagsClient::for_test(Arc::new(HttpCache::new()), server.url(), false);
        let git_ref = ProbeRef::parse("v1").unwrap();
        client
            .fetch_branch_ref("owner/repo", &git_ref)
            .await
            .unwrap();
        first.remove_async().await;

        for status in [403, 404, 500] {
            let _again = server
                .mock("GET", "/repos/owner/repo/git/ref/heads/v1")
                .with_status(status)
                .create_async()
                .await;
            let result = client.fetch_branch_ref("owner/repo", &git_ref).await;
            assert!(result.is_err(), "{status} must not serve the stored 200");
        }
    }

    #[tokio::test]
    async fn test_fetch_branch_ref_404_is_an_http_status_error() {
        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock("GET", "/repos/owner/repo/git/ref/heads/v40")
            .with_status(404)
            .create_async()
            .await;

        let client = GithubTagsClient::for_test(Arc::new(HttpCache::new()), server.url(), false);
        let git_ref = ProbeRef::parse("v40").unwrap();
        let err = client
            .fetch_branch_ref("owner/repo", &git_ref)
            .await
            .unwrap_err();
        assert_matches!(err, DepsError::HttpStatus { status: 404, .. }, "{err:?}");
    }

    #[tokio::test]
    async fn test_fetch_compare_builds_the_summary_url_and_caps_the_body() {
        let latest = CommitSha::parse(&"a".repeat(40)).unwrap();
        let pin = CommitSha::parse(&"b".repeat(40)).unwrap();
        let mut server = mockito::Server::new_async().await;
        let path = format!("/repos/owner/repo/compare/{latest}...{pin}");
        let ok = server
            .mock("GET", path.as_str())
            .match_query(mockito::Matcher::UrlEncoded("page".into(), "2".into()))
            .match_query(mockito::Matcher::UrlEncoded("per_page".into(), "1".into()))
            .with_status(200)
            .with_body(r#"{"status":"ahead","ahead_by":3}"#)
            .create_async()
            .await;
        let head_path = format!("/repos/owner/repo/compare/HEAD...{pin}");
        let _huge = server
            .mock("GET", head_path.as_str())
            .match_query(mockito::Matcher::Any)
            .with_status(200)
            .with_body(vec![b'x'; COMPARE_BODY_LIMIT.bytes() + 1])
            .create_async()
            .await;

        let client = GithubTagsClient::for_test(Arc::new(HttpCache::new()), server.url(), false);
        let body = client
            .fetch_compare("owner/repo", CompareBase::Commit(&latest), &pin)
            .await
            .unwrap();
        ok.assert_async().await;
        assert_eq!(
            CompareSummary::parse(&body).unwrap().status,
            CompareStatus::Ahead
        );

        let err = client
            .fetch_compare("owner/repo", CompareBase::DefaultBranchHead, &pin)
            .await
            .unwrap_err();
        assert_matches!(err, DepsError::ResponseTooLarge { .. }, "{err:?}");
    }

    #[tokio::test]
    async fn test_client_responses_feed_its_quota_meter_only_when_live() {
        let reset = (std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 3600)
            .to_string();
        let mut server = mockito::Server::new_async().await;
        let _m = server
            .mock("GET", "/repos/owner/repo/tags?per_page=100&page=1")
            .with_status(200)
            .with_header("x-ratelimit-remaining", "41")
            .with_header("x-ratelimit-reset", &reset)
            .with_body("[]")
            .create_async()
            .await;

        let client = GithubTagsClient::for_test(Arc::new(HttpCache::new()), server.url(), false);
        assert!(client.quota_meter().current().is_none());
        client.fetch_tags_page("owner/repo", 1).await.unwrap();
        assert_eq!(client.quota_meter().current().unwrap().remaining, 41);
        assert_eq!(client.probe_credential(), ProbeCredential::Anonymous);
    }

    #[tokio::test]
    async fn test_fetch_authenticated_blocks_cross_origin_redirect() {
        // Two separate `mockito::Server` instances bind to distinct ports, so a 302 from
        // one to the other is a genuine cross-origin redirect the trusted-origin pin must
        // stop (mirrors `cache::tests::redirect::test_get_cached_trusted_origin_stops_cross_origin_redirect`).
        let mut trusted_server = mockito::Server::new_async().await;
        let mut other_server = mockito::Server::new_async().await;

        let escape_target = format!("{}/stolen", other_server.url());
        let _redirect = trusted_server
            .mock("GET", "/repos/owner/repo/tags?per_page=100&page=1")
            .with_status(302)
            .with_header("location", &escape_target)
            .create_async()
            .await;
        let escape = other_server
            .mock("GET", "/stolen")
            .with_status(200)
            .with_body("must not be returned")
            .expect(0)
            .create_async()
            .await;

        let client =
            GithubTagsClient::for_test(Arc::new(HttpCache::new()), trusted_server.url(), true);
        let result = client.fetch_tags_page("owner/repo", 1).await;

        // Extract only the status code rather than formatting `result` itself: the error
        // carries no sensitive data, but CodeQL's cleartext-logging check flags any format
        // of a value derived from a call chain that touched the client's auth headers.
        let status = match result {
            Err(DepsError::HttpStatus { status, .. }) => Some(status),
            _ => None,
        };
        assert_eq!(
            status,
            Some(302),
            "expected the cross-origin redirect to be stopped"
        );
        escape.assert_async().await;
    }

    // --- normalize_tag ---

    #[test]
    fn test_normalize_tag_strips_lowercase_v() {
        assert_eq!(normalize_tag("v1.2.3"), "1.2.3");
    }

    #[test]
    fn test_normalize_tag_strips_uppercase_v() {
        assert_eq!(normalize_tag("V1.2.3"), "1.2.3");
    }

    #[test]
    fn test_normalize_tag_no_prefix_unchanged() {
        assert_eq!(normalize_tag("1.2.3"), "1.2.3");
    }

    // --- parse_releases_page ---

    #[test]
    fn test_parse_releases_page_happy_path() {
        let json = br#"[
            {"tag_name": "2.0.0", "published_at": "2026-01-02T08:56:05Z", "draft": false},
            {"tag_name": "1.0.0", "published_at": "2025-06-01T00:00:00Z", "draft": false}
        ]"#;
        let dates = parse_releases_page(json).unwrap();
        assert_eq!(dates.len(), 2);
        assert!(dates.contains_key("2.0.0"));
        assert!(dates.contains_key("1.0.0"));
    }

    #[test]
    fn test_parse_releases_page_skips_draft() {
        let json = br#"[
            {"tag_name": "2.0.0", "published_at": "2026-01-02T08:56:05Z", "draft": true},
            {"tag_name": "1.0.0", "published_at": "2025-06-01T00:00:00Z", "draft": false}
        ]"#;
        let dates = parse_releases_page(json).unwrap();
        assert_eq!(dates.len(), 1);
        assert!(!dates.contains_key("2.0.0"));
        assert!(dates.contains_key("1.0.0"));
    }

    #[test]
    fn test_parse_releases_page_skips_null_published_at() {
        let json = br#"[
            {"tag_name": "2.0.0", "published_at": null, "draft": false}
        ]"#;
        let dates = parse_releases_page(json).unwrap();
        assert!(dates.is_empty());
    }

    #[test]
    fn test_parse_releases_page_v_prefix_joins_tag() {
        let json =
            br#"[{"tag_name": "V1.2.3", "published_at": "2026-01-02T08:56:05Z", "draft": false}]"#;
        let dates = parse_releases_page(json).unwrap();
        assert!(dates.contains_key("1.2.3"));
        assert!(!dates.contains_key("V1.2.3"));
    }

    #[test]
    fn test_parse_releases_page_empty_array_is_a_successful_zero_release_page() {
        // A repo with genuinely no releases must parse as `Some(empty)`, not `None` — the
        // caller relies on this to pick the positive TTL, not the error TTL (#223 S3).
        let dates = parse_releases_page(b"[]");
        assert_eq!(dates, Some(HashMap::new()));
    }

    #[test]
    fn test_parse_releases_page_malformed_json_returns_none() {
        assert_eq!(parse_releases_page(b"not json"), None);
    }

    #[test]
    fn test_parse_releases_page_github_error_object_returns_none() {
        let json = br#"{"message":"API rate limit exceeded for 1.2.3.4."}"#;
        assert_eq!(parse_releases_page(json), None);
    }

    #[test]
    fn test_parse_releases_page_duplicate_normalized_keys_first_wins() {
        // GitHub returns releases in `created_at` desc order, so the first entry in the
        // array is the newest; a second release pointing at the same normalized tag must
        // not overwrite it (#223 M2).
        let json = br#"[
            {"tag_name": "v1.0.0", "published_at": "2026-06-01T00:00:00Z", "draft": false},
            {"tag_name": "1.0.0", "published_at": "2025-01-01T00:00:00Z", "draft": false}
        ]"#;
        let dates = parse_releases_page(json).unwrap();
        assert_eq!(dates.len(), 1);
        assert_eq!(
            dates.get("1.0.0").copied(),
            PublishTime::parse_rfc3339("2026-06-01T00:00:00Z")
        );
    }

    // --- classify_release_fetch (the memo's write-side TTL decision, #223 S3) ---

    #[test]
    fn test_classify_release_fetch_success_gets_positive_ttl() {
        let json =
            br#"[{"tag_name": "1.0.0", "published_at": "2026-01-02T08:56:05Z", "draft": false}]"#;
        let (dates, ttl) = classify_release_fetch(Some(Ok(Bytes::from_static(json))));
        assert_eq!(dates.len(), 1);
        assert_eq!(ttl, RELEASE_DATES_TTL);
    }

    #[test]
    fn test_classify_release_fetch_empty_but_valid_page_gets_positive_ttl() {
        let (dates, ttl) = classify_release_fetch(Some(Ok(Bytes::from_static(b"[]"))));
        assert!(dates.is_empty());
        assert_eq!(ttl, RELEASE_DATES_TTL);
    }

    #[test]
    fn test_classify_release_fetch_unparseable_body_gets_error_ttl() {
        let (dates, ttl) = classify_release_fetch(Some(Ok(Bytes::from_static(b"not json"))));
        assert!(dates.is_empty());
        assert_eq!(ttl, RELEASE_DATES_ERROR_TTL);
    }

    #[test]
    fn test_classify_release_fetch_http_error_gets_error_ttl() {
        let (dates, ttl) =
            classify_release_fetch(Some(Err(DepsError::Io(std::io::Error::other("boom")))));
        assert!(dates.is_empty());
        assert_eq!(ttl, RELEASE_DATES_ERROR_TTL);
    }

    #[test]
    fn test_classify_release_fetch_timeout_gets_error_ttl() {
        let (dates, ttl) = classify_release_fetch(None);
        assert!(dates.is_empty());
        assert_eq!(ttl, RELEASE_DATES_ERROR_TTL);
    }

    // --- evict_release_dates_if_full ---

    fn entry_at(secs_ago: u64, ttl: Duration) -> ReleaseDatesEntry {
        ReleaseDatesEntry {
            fetched_at: Instant::now()
                .checked_sub(Duration::from_secs(secs_ago))
                .unwrap(),
            dates: Arc::new(HashMap::new()),
            ttl,
        }
    }

    #[test]
    fn test_evict_release_dates_if_full_noop_under_cap() {
        let map = DashMap::new();
        map.insert("a/a".to_string(), entry_at(0, RELEASE_DATES_TTL));
        evict_release_dates_if_full(&map);
        assert_eq!(map.len(), 1);
    }

    #[test]
    fn test_evict_release_dates_if_full_drops_expired_entries_first() {
        let map = DashMap::new();
        for i in 0..MAX_RELEASE_DATES_MEMO_ENTRIES {
            // Every entry expired against its own (error) TTL.
            map.insert(
                format!("owner/repo{i}"),
                entry_at(1000, RELEASE_DATES_ERROR_TTL),
            );
        }
        assert_eq!(map.len(), MAX_RELEASE_DATES_MEMO_ENTRIES);
        evict_release_dates_if_full(&map);
        assert!(
            map.is_empty(),
            "all entries were expired and must be dropped"
        );
    }

    #[test]
    fn test_evict_release_dates_if_full_drops_oldest_when_none_expired() {
        let map = DashMap::new();
        for i in 0..MAX_RELEASE_DATES_MEMO_ENTRIES {
            // All alive (well within TTL), but with distinct ages so one is oldest.
            map.insert(
                format!("owner/repo{i}"),
                entry_at(i as u64, RELEASE_DATES_TTL),
            );
        }
        assert_eq!(map.len(), MAX_RELEASE_DATES_MEMO_ENTRIES);
        evict_release_dates_if_full(&map);
        assert_eq!(
            map.len(),
            MAX_RELEASE_DATES_MEMO_ENTRIES - 1,
            "exactly one entry (the oldest) must be evicted"
        );
        // The oldest entry (largest secs_ago == MAX_RELEASE_DATES_MEMO_ENTRIES - 1) must be
        // gone.
        assert!(!map.contains_key(&format!("owner/repo{}", MAX_RELEASE_DATES_MEMO_ENTRIES - 1)));
        // The newest entry must survive.
        assert!(map.contains_key("owner/repo0"));
    }

    // --- ReleaseDatesCache::fetch: memo behavior ---

    /// Builds a [`GithubTagsClient`] with `has_token` pinned to `false`, independent of the
    /// ambient `GITHUB_TOKEN` environment variable (CI runners, e.g. GitHub Actions, often
    /// inject one automatically), so these tests stay deterministic and never attempt a real
    /// network request.
    fn untokened_client() -> GithubTagsClient {
        GithubTagsClient::for_test(Arc::new(HttpCache::new()), GITHUB_API, false)
    }

    #[tokio::test]
    async fn test_fetch_validate_owner_repo_rejection_issues_zero_requests() {
        let cache = ReleaseDatesCache::new();
        let github = untokened_client();
        let dates = cache
            .fetch(&github, "../../etc/passwd", EcosystemId::Swift)
            .await;
        assert!(dates.is_empty());
        // Nothing stored: a validation failure is cheaper to re-check than to memoize
        // (#223 M6), and this also proves no fetch-and-store path ran.
        assert!(cache.dates.is_empty());
    }

    #[cfg(feature = "test-util")]
    #[tokio::test]
    async fn test_fetch_positive_ttl_hit_returns_memoized_value_without_refetch() {
        let cache = ReleaseDatesCache::new();
        let github = untokened_client();
        // has_token is false, so any code path that falls through to a live fetch would
        // both return an *empty* map and log the skip message — this fixture (a non-empty,
        // synthetic dataset a real GitHub call could never produce) is only observable if
        // the positive-TTL memo-hit branch returned early.
        let published = PublishTime::parse_rfc3339("2026-01-02T08:56:05Z").unwrap();
        cache.dates.insert(
            format!("{GITHUB_API}\0owner/repo"),
            ReleaseDatesEntry {
                fetched_at: Instant::now().checked_sub(Duration::from_secs(60)).unwrap(),
                dates: Arc::new(HashMap::from([("9.9.9".to_string(), published)])),
                ttl: RELEASE_DATES_TTL,
            },
        );

        let output = capture_tracing_output_async(async {
            let dates = cache.fetch(&github, "owner/repo", EcosystemId::Swift).await;
            assert_eq!(dates.get("9.9.9").copied(), Some(published));
        })
        .await;
        assert!(
            output.is_empty(),
            "memo hit must not log the token-gate skip: {output}"
        );
    }

    #[cfg(feature = "test-util")]
    #[tokio::test]
    async fn test_fetch_empty_but_successful_fetch_retained_under_positive_ttl() {
        let cache = ReleaseDatesCache::new();
        let github = untokened_client();
        // An empty dates map stored under the *positive* TTL (simulating a repo with
        // genuinely no releases) must be trusted as-is, not treated as if it had failed and
        // needed a retry within the (much shorter) error TTL.
        cache.dates.insert(
            format!("{GITHUB_API}\0owner/repo"),
            ReleaseDatesEntry {
                fetched_at: Instant::now().checked_sub(Duration::from_secs(60)).unwrap(),
                dates: Arc::new(HashMap::new()),
                ttl: RELEASE_DATES_TTL,
            },
        );

        let output = capture_tracing_output_async(async {
            let dates = cache.fetch(&github, "owner/repo", EcosystemId::Swift).await;
            assert!(dates.is_empty());
        })
        .await;
        assert!(
            output.is_empty(),
            "an empty-but-successful entry within its positive TTL must not refetch: {output}"
        );
    }

    #[cfg(feature = "test-util")]
    #[tokio::test]
    async fn test_fetch_unexpired_error_ttl_entry_is_memo_hit() {
        let cache = ReleaseDatesCache::new();
        let github = untokened_client();
        // A failure recorded under the (short) error TTL, 60s ago, is still within that 90s
        // window: it must be honored as a memo hit, not treated as expired.
        cache.dates.insert(
            format!("{GITHUB_API}\0owner/repo"),
            ReleaseDatesEntry {
                fetched_at: Instant::now().checked_sub(Duration::from_secs(60)).unwrap(),
                dates: Arc::new(HashMap::new()),
                ttl: RELEASE_DATES_ERROR_TTL,
            },
        );

        let output = capture_tracing_output_async(async {
            let dates = cache.fetch(&github, "owner/repo", EcosystemId::Swift).await;
            assert!(dates.is_empty());
        })
        .await;
        assert!(
            output.is_empty(),
            "an unexpired error-TTL entry must not refetch: {output}"
        );
    }

    #[cfg(feature = "test-util")]
    #[tokio::test]
    async fn test_fetch_expired_error_ttl_entry_falls_through_to_token_gate() {
        let cache = ReleaseDatesCache::new();
        let github = untokened_client();
        // 100s ago exceeds RELEASE_DATES_ERROR_TTL (90s): the entry must be treated as
        // expired and a refetch attempted. `has_token` is false, so the refetch resolves
        // locally (no network) via the token-gate skip, which logs.
        cache.dates.insert(
            format!("{GITHUB_API}\0owner/repo"),
            ReleaseDatesEntry {
                fetched_at: Instant::now()
                    .checked_sub(Duration::from_secs(100))
                    .unwrap(),
                dates: Arc::new(HashMap::new()),
                ttl: RELEASE_DATES_ERROR_TTL,
            },
        );

        let output = capture_tracing_output_async(async {
            let dates = cache.fetch(&github, "owner/repo", EcosystemId::Swift).await;
            assert!(dates.is_empty());
        })
        .await;
        assert!(
            output.contains("GITHUB_TOKEN not set"),
            "expiry must trigger a refetch attempt: {output}"
        );
    }

    #[cfg(feature = "test-util")]
    #[tokio::test]
    async fn test_fetch_token_gate_skip_logs_once_per_cache_and_names_ecosystem() {
        let cache = ReleaseDatesCache::new();
        let github = untokened_client();

        let output = capture_tracing_output_async(async {
            let _ = cache
                .fetch(&github, "owner/repo-a", EcosystemId::Swift)
                .await;
            let _ = cache
                .fetch(&github, "owner/repo-b", EcosystemId::Swift)
                .await;
        })
        .await;

        assert_eq!(
            output.matches("GITHUB_TOKEN not set").count(),
            1,
            "the skip message must fire at most once per cache instance: {output}"
        );
        assert!(
            output.contains("swift release dates are unavailable"),
            "{output}"
        );
    }

    #[test]
    fn test_error_ttl_is_shorter_than_positive_ttl() {
        assert!(RELEASE_DATES_ERROR_TTL < RELEASE_DATES_TTL);
    }

    #[cfg(feature = "test-util")]
    #[tokio::test]
    async fn test_fetch_does_not_serve_a_hit_seeded_under_a_different_api_base() {
        // #486 critic M1: the cache is keyed on `(api_base, name)`, not `name` alone, so two
        // `GithubTagsClient`s pointed at different origins sharing one cache (a mock server
        // beside the real API, or a future GitHub Enterprise base) cannot cross-serve a hit.
        let cache = ReleaseDatesCache::new();
        let published = PublishTime::parse_rfc3339("2026-01-02T08:56:05Z").unwrap();
        cache.dates.insert(
            format!("{GITHUB_API}\0owner/repo"),
            ReleaseDatesEntry {
                fetched_at: Instant::now().checked_sub(Duration::from_secs(60)).unwrap(),
                dates: Arc::new(HashMap::from([("9.9.9".to_string(), published)])),
                ttl: RELEASE_DATES_TTL,
            },
        );

        // A client pointed at a different origin, but the same `owner/repo`, must not see
        // the entry seeded under `GITHUB_API` above — it falls through to the (untokened)
        // fetch path instead, observable via the token-gate skip log.
        let other_origin_client =
            GithubTagsClient::for_test(Arc::new(HttpCache::new()), "http://127.0.0.1:1", false);
        let output = capture_tracing_output_async(async {
            let dates = cache
                .fetch(&other_origin_client, "owner/repo", EcosystemId::Swift)
                .await;
            assert!(dates.is_empty());
        })
        .await;
        assert!(
            output.contains("GITHUB_TOKEN not set"),
            "a different api_base must miss the memo and fall through: {output}"
        );
    }

    #[test]
    fn canonical_repo_name_from_commit_url_extracts_owner_repo_casing() {
        let name = CanonicalRepoName::from_commit_url(
            "https://api.github.com/repos/Azure/setup-kubectl/commits/0123abcd",
        )
        .expect("well-formed commit url");
        assert_eq!(name.as_str(), "Azure/setup-kubectl");
    }

    #[test]
    fn canonical_repo_name_ignores_trailing_segments_after_commits() {
        let name = CanonicalRepoName::from_commit_url(
            "https://api.github.com/repos/Azure/setup-kubectl/commits/abc/extra",
        )
        .expect("owner/repo/commits prefix is what identifies the repository");
        assert_eq!(name.as_str(), "Azure/setup-kubectl");
        let bare = CanonicalRepoName::from_commit_url("https://api.github.com/repos/o/r/commits")
            .expect("the sha is not needed to identify the repository");
        assert_eq!(bare.as_str(), "o/r");
    }

    #[test]
    fn canonical_repo_name_rejects_malformed_commit_urls() {
        for url in [
            "",
            "https://api.github.com/repos/Azure",
            "https://api.github.com/repos/Azure/setup-kubectl",
            "https://api.github.com/repos/Azure/setup-kubectl/tags/abc",
            "https://api.github.com/repos/../setup-kubectl/commits/abc",
            "https://api.github.com/repos/Az ure/setup-kubectl/commits/abc",
            "https://api.github.com/repos//r/commits/x",
            "https://api.github.com/repos/o//commits/x",
        ] {
            assert!(CanonicalRepoName::from_commit_url(url).is_none(), "{url}");
        }
    }

    // --- resolve_api_base (#2507) ---

    #[test]
    fn resolve_api_base_defaults_when_unset_or_blank() {
        use crate::net_policy::MapEnv;

        assert_eq!(
            resolve_api_base(&MapEnv::new()),
            (GITHUB_API.to_string(), true)
        );
        assert_eq!(
            resolve_api_base(&MapEnv::new().with_var(GITHUB_BASE_URL_ENV, "")),
            (GITHUB_API.to_string(), true)
        );
        assert_eq!(
            resolve_api_base(&MapEnv::new().with_var(GITHUB_BASE_URL_ENV, "   \t  ")),
            (GITHUB_API.to_string(), true)
        );
    }

    #[test]
    fn resolve_api_base_accepts_loopback_http_and_https_with_token() {
        use crate::net_policy::MapEnv;

        for (raw, expected) in [
            ("http://127.0.0.1:8080/", "http://127.0.0.1:8080"),
            (
                "  http://127.0.0.1:9000/api/v3/// ",
                "http://127.0.0.1:9000/api/v3",
            ),
            ("https://127.0.0.1:8443/", "https://127.0.0.1:8443"),
            ("http://[::1]:8080/", "http://[::1]:8080"),
            ("https://[::1]:8443/v3/", "https://[::1]:8443/v3"),
        ] {
            let env = MapEnv::new().with_var(GITHUB_BASE_URL_ENV, raw);
            assert_eq!(
                resolve_api_base(&env),
                (expected.to_string(), true),
                "raw={raw}"
            );
        }
    }

    #[test]
    fn resolve_api_base_withholds_token_for_non_loopback_https_override() {
        use crate::net_policy::MapEnv;

        let env = MapEnv::new().with_var(GITHUB_BASE_URL_ENV, "https://ghe.example.com/api/v3/");
        assert_eq!(
            resolve_api_base(&env),
            ("https://ghe.example.com/api/v3".to_string(), false)
        );
    }

    #[test]
    fn resolve_api_base_rejects_invalid_and_blocked_urls() {
        use crate::net_policy::MapEnv;

        for invalid in [
            "http://example.com",
            "http://localhost:8080",
            "https://localhost:8080",
            "ftp://127.0.0.1:8080",
            "https://user:secret@api.github.com",
            "https://169.254.169.254/",
            "https://api.github.com/?q=1",
            "https://api.github.com/#frag",
            "not a url",
        ] {
            let env = MapEnv::new().with_var(GITHUB_BASE_URL_ENV, invalid);
            assert_eq!(
                resolve_api_base(&env),
                (GITHUB_API.to_string(), true),
                "expected fallback for {invalid}"
            );
        }
    }

    #[cfg(feature = "test-util")]
    #[test]
    fn resolve_api_base_warns_with_redacted_url_on_invalid_input() {
        use crate::net_policy::MapEnv;

        let env =
            MapEnv::new().with_var(GITHUB_BASE_URL_ENV, "https://user:hunter2@127.0.0.1:8080/");
        let output = capture_tracing_output(|| {
            let resolved = resolve_api_base(&env);
            assert_eq!(resolved, (GITHUB_API.to_string(), true));
        });
        assert!(output.contains("DEPS_GITHUB_BASE_URL"), "{output}");
        assert!(
            !output.contains("hunter2"),
            "secret must be redacted: {output}"
        );
    }
}
