use thiserror::Error;

use crate::net_policy::{BlockedHost, BlockingPolicy};
use crate::package::InvalidPackageName;
use crate::redact::{RedactedName, RedactedUrl};

/// Whether a [`DepsError::RateLimited`] classification is backed by explicit server evidence
/// or merely inferred from a status code and request context alone (#1295).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateLimitEvidence {
    /// Backed by explicit server evidence, e.g. a confirmed `X-RateLimit-Remaining: 0`
    /// response header (checked in `crate::cache`).
    Confirmed,
    /// Inferred from a status code and request context alone — could be an
    /// abuse-detection false positive, a secondary rate limit, or an access-restricted repo.
    Inferred,
}

/// Reconstructs the "{status} {reason}" text `reqwest::StatusCode`'s `Display`
/// produces, since `HttpStatus` stores a bare `u16` for structural matching
/// and loses the canonical reason phrase otherwise.
///
/// `url` is already a [`RedactedUrl`] (#789: `HttpStatus::url`'s field type itself makes the
/// raw value unreachable, so there is nothing left to redact here) — this is the only place
/// `HttpStatus`'s `Display` text is built.
fn http_status_message(status: u16, url: &RedactedUrl) -> String {
    let reason = reqwest::StatusCode::from_u16(status)
        .ok()
        .and_then(|s| s.canonical_reason());
    reason.map_or_else(
        || format!("HTTP {status} for {url}"),
        |reason| format!("HTTP {status} {reason} for {url}"),
    )
}

/// Builds [`DepsError::RegistryError`]'s `Display` text from its already-[`RedactedUrl`]
/// `package` field (#767, #789).
///
/// [`DepsError::RegistryError`]'s `package` field is documented as a package name, but
/// several `deps-core::cache` call sites populate it with a URL instead, so it is stored as
/// [`RedactedUrl`] rather than a plain `String` — a no-op for an actual package name
/// (including an npm-scoped one like `@types/node`, which an earlier revision of this
/// function mangled into `***@types/node` before
/// [`crate::redact::redact_userinfo`]'s empty-userinfo false positive was fixed at the
/// root — #767 M1/code-review follow-up). `source`'s own `Display` can no longer re-embed the
/// raw URL either: [`SanitizedRegistryError`]'s only constructor strips it unconditionally.
fn registry_error_message(package: &RedactedUrl, source: &SanitizedRegistryError) -> String {
    format!("registry request failed for {package}: {source}")
}

/// Builds [`DepsError::ResponseTooLarge`]'s `Display` text from its already-[`RedactedUrl`]
/// `url` field (#767, #789).
fn response_too_large_message(url: &RedactedUrl, limit: usize) -> String {
    format!("response body for {url} exceeds {limit} byte limit")
}

/// Builds [`DepsError::Offline`]'s `Display` text from its already-[`RedactedUrl`] `url`
/// field (#767, #789).
fn offline_message(url: &RedactedUrl) -> String {
    format!("offline: request to {url} was blocked by network.offline")
}

/// Wraps a `reqwest::Error` with its embedded request URL stripped, for storage in
/// [`DepsError::RegistryError`]'s `source` field.
///
/// `reqwest::Error`'s own `Display` appends `" for url (...)"` when the underlying error
/// carries a URL — `reqwest::Error::without_url()` strips this, but relying on every
/// `RegistryError`-construction site to remember to call it is exactly the discipline gap
/// this type closes (issue #789, see [`RedactedUrl`]'s own docs for the same problem on the
/// URL-string side). The only constructor (`From<reqwest::Error>`) applies `.without_url()`
/// unconditionally, so a raw URL can never reach `DepsError`'s `Display`/`Debug` through
/// `{source}` forwarding, even when a future call site forgets.
///
/// **`self.0`'s own `source` chain is never exposed**, through either `Debug` or
/// [`std::error::Error::source`] — this is deliberate, not an oversight. `.without_url()`
/// only clears the *outer* error's own `url` field; `reqwest`'s `source` field is
/// independent of it, and that source is not always a URL-free `hyper`/`io` error: reqwest
/// 0.13.4's redirect policy (`src/redirect.rs`, the `https_only` check in
/// `TowerPolicy::redirect`) rejects an `http://` redirect target by building
/// `crate::error::redirect(crate::error::url_bad_scheme(next_url.clone()), next_url)` — the
/// *inner* `url_bad_scheme(...)` error is itself a full `reqwest::Error` with `next_url`
/// populated via `.with_url(...)`, nested as the *outer* error's `source`. That inner `url`
/// is a field `.without_url()` on the outer error never touches, and `reqwest::Error`'s own
/// derived-style `Debug` impl recursively prints `source`'s `Debug` (including that inner
/// `url`) — so both a manual `.source()` walk and `{:?}` on the raw `reqwest::Error` can leak
/// it. Since `reqwest` exposes no `source_mut()`-style API to reach in and strip that nested
/// URL, this type treats itself as a leaf node instead: its [`std::error::Error::source`]
/// impl always returns `None`, and `Debug` is hand-written to forward to the (already-safe)
/// `Display` text rather than to `self.0`'s own `Debug`.
///
/// **Precision note on what is actually verified today**: this project's own client
/// configuration never calls `reqwest::ClientBuilder::https_only` (`grep -rn '\.https_only('
/// crates/` finds no hits), so the nested-URL shape above cannot currently occur through this
/// crate's own request paths — the regression test below instead exercises a genuinely
/// populated source chain via a real connection-refused (io-level) failure, which is what
/// this project's client config can actually produce, and confirms it is discarded. The
/// `https_only`/redirect mechanism itself is read directly from `reqwest` 0.13.4's pinned
/// source (`redirect.rs`), not reproduced live here (doing so would need a TLS test harness
/// this project does not otherwise have). `source()` returning `None` unconditionally — not
/// only when a URL-bearing nested error is possible — is what makes this correct regardless:
/// if a future change enables `https_only` on a shared client, this type's contract does not
/// need re-auditing.
///
/// # Examples
///
/// ```
/// use deps_core::error::SanitizedRegistryError;
///
/// // A builder-only `reqwest::Error` never carries a URL in the first place, so this
/// // demonstrates the wrapper's `Display`/`Debug` forwarding without needing a real request.
/// let raw = reqwest::Client::new().get("not a url").build().unwrap_err();
/// let sanitized: SanitizedRegistryError = raw.into();
/// assert!(!sanitized.to_string().is_empty());
/// ```
pub struct SanitizedRegistryError(Inner);

enum Inner {
    Transport(reqwest::Error),
    Resolution(ResolutionFailure),
}

/// Why the DNS preflight that guards a proxied request could not resolve the target host.
///
/// Carried by [`SanitizedRegistryError`] so a preflight failure is classified like the
/// transport failure the send path would have produced, instead of an untyped cache error.
///
/// # Examples
///
/// ```
/// use deps_core::error::{ResolutionFailure, SanitizedRegistryError};
///
/// let error = SanitizedRegistryError::from(ResolutionFailure::NoAddresses);
/// assert_eq!(error.resolution_failure(), Some(ResolutionFailure::NoAddresses));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ResolutionFailure {
    /// The resolver answered with zero addresses for the host.
    #[error("DNS preflight resolved no addresses")]
    NoAddresses,
    /// The host name was unusable or the resolver failed outright.
    #[error("DNS preflight lookup failed")]
    LookupFailed,
}

impl SanitizedRegistryError {
    /// A real [`ErrorOrigin::Endpoint`] transport failure (connection refused on a closed
    /// loopback port), for tests of code that classifies errors by origin.
    #[cfg(any(test, feature = "test-util"))]
    #[must_use]
    #[expect(
        clippy::expect_used,
        reason = "test-only constructor: a setup failure must abort the test"
    )]
    pub async fn endpoint_failure_for_test() -> Self {
        let port = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback");
            listener.local_addr().expect("local addr").port()
        };
        reqwest::Client::new()
            .get(format!("http://127.0.0.1:{port}/"))
            .send()
            .await
            .expect_err("nothing listens on the closed port")
            .into()
    }

    /// The preflight resolution failure this error wraps, or `None` for a transport error.
    #[must_use]
    pub const fn resolution_failure(&self) -> Option<ResolutionFailure> {
        match &self.0 {
            Inner::Resolution(failure) => Some(*failure),
            Inner::Transport(_) => None,
        }
    }

    /// Whether this failure says anything about the registry endpoint.
    ///
    /// A DNS-preflight failure and a request that could not even be built are local, so they
    /// are [`ErrorOrigin::Unattributed`]; any other transport error (connect, timeout, TLS,
    /// body) is [`ErrorOrigin::Endpoint`].
    #[must_use]
    pub fn origin(&self) -> ErrorOrigin {
        match &self.0 {
            Inner::Resolution(_) => ErrorOrigin::Unattributed,
            Inner::Transport(error) if error.is_builder() => ErrorOrigin::Unattributed,
            Inner::Transport(_) => ErrorOrigin::Endpoint,
        }
    }
}

/// Where a [`DepsError`] was produced, which decides whether it counts as evidence about the
/// registry endpoint it was fetched from.
///
/// # Examples
///
/// ```
/// use deps_core::DepsError;
/// use deps_core::error::ErrorOrigin;
///
/// let status = DepsError::HttpStatus { url: "https://registry.example/x".into(), status: 503 };
/// assert_eq!(status.origin(), ErrorOrigin::Endpoint);
/// assert_eq!(DepsError::RecentlyFailed.origin(), ErrorOrigin::Unattributed);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorOrigin {
    /// The endpoint produced or caused the error: a response was received, or the transport to
    /// it failed.
    Endpoint,
    /// The error was raised locally (policy, parsing, cache, configuration) or cannot be tied
    /// to the endpoint. It neither vouches for the endpoint nor accuses it.
    Unattributed,
}

impl ErrorOrigin {
    /// Combines two origins observed for one logical lookup: any endpoint involvement wins.
    pub(crate) const fn merge(self, other: Self) -> Self {
        match (self, other) {
            (Self::Unattributed, Self::Unattributed) => Self::Unattributed,
            (Self::Endpoint, _) | (_, Self::Endpoint) => Self::Endpoint,
        }
    }
}

impl From<reqwest::Error> for SanitizedRegistryError {
    fn from(error: reqwest::Error) -> Self {
        Self(Inner::Transport(error.without_url()))
    }
}

impl From<ResolutionFailure> for SanitizedRegistryError {
    fn from(failure: ResolutionFailure) -> Self {
        Self(Inner::Resolution(failure))
    }
}

impl std::fmt::Display for SanitizedRegistryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.0 {
            Inner::Transport(error) => std::fmt::Display::fmt(error, f),
            Inner::Resolution(failure) => std::fmt::Display::fmt(failure, f),
        }
    }
}

impl std::fmt::Debug for SanitizedRegistryError {
    /// Hand-written, not derived: forwards to `Display` (safe — `reqwest::Error`'s own
    /// `Display` never recurses into its `source`'s text) instead of `self.0`'s own `Debug`,
    /// which does recurse into `source` and would reopen the nested-URL leak this type's own
    /// docs describe.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SanitizedRegistryError({self})")
    }
}

impl std::error::Error for SanitizedRegistryError {
    /// Always `None` — see this type's own docs for why the wrapped error's source chain is
    /// never safe to expose, even via this trait's usual chain-walking contract.
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        None
    }
}

/// Why a manifest or lockfile failed to parse, carried on [`DepsError::ParseError`].
///
/// Lets the language server tell the user the cause (for instance an over-nested TOML file)
/// without matching on error text.
///
/// # Examples
///
/// ```
/// use deps_core::ParseFailureKind;
///
/// assert_ne!(ParseFailureKind::Malformed, ParseFailureKind::NestingTooDeep);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseFailureKind {
    /// The content is not valid for its format.
    Malformed,
    /// The content nests deeper than the parser guard allows.
    NestingTooDeep,
}

/// Core error types for deps-lsp.
///
/// Extended from Phase 1 to support multiple ecosystems (Cargo, npm, PyPI).
/// All errors provide structured error handling with source error tracking.
///
/// # Examples
///
/// ```
/// use deps_core::error::{DepsError, Result};
///
/// fn parse_file(content: &str, file_type: &str) -> Result<()> {
///     // Parsing errors are automatically wrapped
///     if content.is_empty() {
///         return Err(DepsError::parse_error(
///             file_type,
///             &std::io::Error::new(std::io::ErrorKind::InvalidData, "empty content"),
///         ));
///     }
///     Ok(())
/// }
/// ```
#[non_exhaustive]
#[derive(Error)]
pub enum DepsError {
    /// A manifest or lockfile failed to parse.
    ///
    /// `#[non_exhaustive]` on the variant itself (#1250, mirrors [`Self::RateLimited`]'s
    /// precedent): the only way to construct this from outside `deps-core` is
    /// [`Self::parse_error`], which always routes `source` through
    /// [`crate::redact::parse_error_source`] — closing the recurring gap (#1240, #1243,
    /// #1249) where a new call site hand-built this variant with an unredacted source.
    ///
    /// An external crate cannot build this variant as a struct literal — this fails to
    /// compile with E0639 (`#[non_exhaustive]` variant constructed outside its defining
    /// crate), not for some unrelated reason:
    ///
    /// ```compile_fail
    /// use deps_core::DepsError;
    ///
    /// let _ = DepsError::ParseError {
    ///     file_type: "Cargo.toml".into(),
    ///     source: Box::new(std::io::Error::other("bad")),
    /// };
    /// ```
    #[error("failed to parse {file_type}: {source}")]
    #[non_exhaustive]
    ParseError {
        /// Ecosystem/file kind being parsed (e.g. `"Cargo.toml"`), for the error message.
        file_type: String,
        /// Why the parse failed, so a client-facing diagnostic can branch without matching text.
        kind: ParseFailureKind,
        /// The underlying parser error.
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },

    /// A registry HTTP request failed at the transport layer.
    #[error("{}", registry_error_message(package, source))]
    RegistryError {
        /// Name of the package the request was for — or, at several `deps-core::cache` call
        /// sites, the request URL instead (see [`RedactedUrl`]'s own docs). Redaction is safe
        /// to apply unconditionally: a genuine URL is redacted for real, and a genuine package
        /// name is left alone unless it happens to contain a `:` or a non-leading `@` (a
        /// leading `@`, e.g. an npm-scoped name like `@types/node`, is left untouched), in
        /// which case it is redacted the same way a credential-bearing value would be (e.g. a
        /// Maven/Gradle `group:artifact` coordinate becomes `group:***`) — a cosmetic false
        /// positive, never a correctness issue, since no current call site populates this
        /// field with a coordinate (only `cache/` does, always with a URL).
        package: RedactedUrl,
        /// The underlying `reqwest` error, with its embedded request URL stripped.
        #[source]
        source: SanitizedRegistryError,
    },

    /// A request URL was not `https`, refused at the egress chokepoint before any send. A
    /// configuration fault that no retry resolves, so it is [`FetchFailure::Actionable`] with a
    /// fixed, URL-free message.
    ///
    /// Only a configured or operator-declared URL can reach that check: URLs a registry supplies
    /// (service-index resources, pagination links) are vetted by their ecosystem first, so this
    /// never blames the user for a registry's own bad data.
    ///
    /// `#[non_exhaustive]` on the variant itself: only `deps-core`'s cache builds it.
    #[error("URL must use HTTPS: {url}")]
    #[non_exhaustive]
    InsecureScheme {
        /// The request URL, stored redacted.
        url: RedactedUrl,
    },

    /// A bounded lookup gave up on its own budget before the registry finished answering.
    #[error("{0}")]
    BudgetExceeded(LookupBudget),

    /// A repeated lookup was skipped because an identical one failed moments ago, sparing the
    /// registry a duplicate live attempt.
    #[error("an identical lookup failed recently; skipping the duplicate live attempt")]
    RecentlyFailed,

    /// A registry request was rejected for exceeding a rate limit. Unlike other variants,
    /// `message` is a pre-vetted, IP-free, actionable hint safe to surface verbatim in a
    /// per-dependency diagnostic (see [`Self::fetch_failure`]) — never build one from a raw
    /// registry error body, which can embed the caller's public IP (`github.rs:332-346`).
    ///
    /// `#[non_exhaustive]` on the variant itself (#1295 critic M1, added alongside `verified`):
    /// a future field addition to this variant specifically should not need to be a breaking
    /// change again — unlike the enum-level `#[non_exhaustive]` above, which only blocks an
    /// exhaustive top-level `match` on [`DepsError`], not an exhaustive struct-literal pattern
    /// on this one variant's own fields.
    #[error("{message}")]
    #[non_exhaustive]
    RateLimited {
        /// Pre-vetted, IP-free message safe to surface verbatim in a diagnostic.
        message: String,
        /// Whether this classification is backed by explicit server evidence (e.g. a
        /// confirmed `X-RateLimit-Remaining: 0` response header, checked in
        /// `crate::cache`) rather than merely inferred from a status code and request
        /// context alone (#1295). An unauthenticated GitHub 403 with no such evidence —
        /// which could be an abuse-detection false positive, a secondary rate limit, or an
        /// access-restricted repo — still gets classified as `RateLimited` for its actionable
        /// hint, but with `verified: RateLimitEvidence::Inferred`, so a caller like
        /// `test_util::unwrap_or_skip_github_rate_limit` can tell a confirmed exhaustion apart
        /// from an assumed one instead of silently treating both as the same expected case.
        verified: RateLimitEvidence,
        /// The HTTP status this classification was built from, when known (#1295 critic N1).
        /// `Some(403)`/`Some(429)` for a `crate::cache`-classified confirmed rate limit —
        /// `None` for a canned, inference-only construction (e.g.
        /// `crate::github::github_rate_limit_error`) that never saw a live response. Exists
        /// so a caller like the authenticated pinned-tier cache-eviction guard (FR-015/
        /// NFR-004, `crate::cache`) can restrict itself to a genuine 401/403
        /// credential-rejection signal without also matching a 429 (mere throttling, not a
        /// credential-revocation signal) that happens to also classify as `RateLimited`.
        source_status: Option<u16>,
    },

    /// A package name was not found on the given registry.
    ///
    /// `#[non_exhaustive]` on the variant itself (#1854): from outside `deps-core` the
    /// constructors are [`Self::not_found_locally`] (never vouches for the endpoint) and
    /// [`crate::not_found_or`] (which yields [`ErrorOrigin::Endpoint`] from a received HTTP
    /// status). Misuse-resistant, not sealed: an `HttpStatus` literal is still constructible, so
    /// feeding `not_found_or` a status that was not received would mislabel the origin.
    #[error("{package} not found on {registry}")]
    #[non_exhaustive]
    PackageNotFound {
        /// Name of the package that was looked up — stored redacted (#1209): the raw value
        /// is unreachable from this field's type.
        package: RedactedName,
        /// Name of the registry that reported the package as missing.
        registry: &'static str,
        /// Whether a registry response produced this error or it was decided locally.
        origin: ErrorOrigin,
    },

    /// A configured index that stands in for a public registry has no entry for a package,
    /// which does not say the package does not exist.
    #[error("{registry} has no entry for {package}")]
    IndexEntryMissing {
        /// Name of the package that was looked up, stored redacted.
        package: RedactedName,
        /// Name of the index asked.
        registry: &'static str,
    },

    /// A registry HTTP request returned a non-success status code.
    #[error("{}", http_status_message(*status, url))]
    HttpStatus {
        /// URL that was requested — stored redacted (#789): the raw value is unreachable
        /// from this field's type.
        url: RedactedUrl,
        /// HTTP status code returned.
        status: u16,
    },

    /// A registry answered `403` with an object store's `AccessDenied` error document (the
    /// S3 body an object-store backed index serves for a key it does not hold, e.g. the
    /// PyTorch wheel index), as opposed to any other `403`.
    ///
    /// Built only by the [`HttpCache`](crate::HttpCache) live-fetch path, which reads at most
    /// 1 KiB of a `403` body to tell the two apart. Everything else treats it exactly like
    /// [`Self::HttpStatus`] with `status: 403`; a registry client may read it as "this index
    /// does not carry the package".
    ///
    /// `#[non_exhaustive]` on the variant itself: only `deps-core`'s cache builds it, since a
    /// registry client changes control flow on it. Read the status through
    /// [`Self::http_status`] so both `403` variants are seen.
    #[error("HTTP 403 Forbidden for {url} (object store AccessDenied)")]
    #[non_exhaustive]
    ObjectStoreAccessDenied {
        /// URL that was requested — stored redacted.
        url: RedactedUrl,
    },

    /// A registry's response body failed to deserialize as JSON.
    #[error("failed to parse {registry} response for {package}: {source}")]
    ApiResponse {
        /// Name of the package whose response failed to parse — stored redacted (#1209): the
        /// raw value is unreachable from this field's type.
        package: RedactedName,
        /// Name of the registry the response came from.
        registry: &'static str,
        /// The underlying JSON deserialization error.
        #[source]
        source: serde_json::Error,
    },

    /// A response body exceeded the configured size cap and was rejected before full download.
    #[error("{}", response_too_large_message(url, *limit))]
    ResponseTooLarge {
        /// URL the oversized response came from — stored redacted (#789): the raw value is
        /// unreachable from this field's type.
        url: RedactedUrl,
        /// The size cap, in bytes, that was exceeded.
        limit: usize,
    },

    /// A malformed version-requirement string, for any ecosystem.
    ///
    /// Previously also carried `deps-go`'s malformed-module-path rejections (#399 deferred
    /// that split); those now use [`Self::InvalidPackageName`] instead (#1514) — a module path
    /// is a package identifier, not a version requirement, and consumers that only expect
    /// version-requirement text (e.g. `GoFormatter::validate_package_name`) previously needed
    /// a documented `unreachable!()` arm to rule the version-requirement shape back out.
    #[error("invalid version requirement: {0}")]
    InvalidVersionReq(String),

    /// A registry request's target package/module name failed a structural validation gate
    /// (e.g. empty, oversized, or containing a `.`/`..` path segment) — distinct from
    /// [`Self::InvalidVersionReq`], which is for a malformed version-requirement string, not a
    /// malformed name. `deps-go`'s `validate_module_path` is the first caller (#1514).
    ///
    /// # Examples
    ///
    /// ```
    /// # use std::assert_matches;
    /// use deps_core::{DepsError, InvalidPackageName};
    ///
    /// let err: DepsError = InvalidPackageName::new("module path is empty").into();
    /// assert_matches!(err, DepsError::InvalidPackageName(_));
    /// ```
    #[error("invalid package name: {0}")]
    InvalidPackageName(#[from] InvalidPackageName),

    /// A filesystem I/O operation failed.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// A JSON parsing operation failed outside of a registry response context.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// The manifest file's ecosystem could not be determined from any registered router.
    #[error("unsupported ecosystem: {0}")]
    UnsupportedEcosystem(UnsupportedSubject),

    /// More than one ecosystem's routing rules matched the same manifest path.
    #[error("ambiguous ecosystem detection for file: {0}")]
    AmbiguousEcosystem(String),

    /// A URI supplied by the client or a manifest could not be parsed.
    #[error("invalid URI: {0}")]
    InvalidUri(RedactedUrl),

    /// An `owner/repo` identifier that must not become part of a request URL.
    #[error("invalid owner/repo format: '{0}'")]
    InvalidOwnerRepo(RedactedName),

    /// Returned by `deps_core::cache::HttpCache`'s 4 send sites (issue #483) when
    /// `network.offline` is set, instead of attempting the request. `url` is the request
    /// that was blocked, for diagnostic/logging purposes.
    #[error("{}", offline_message(url))]
    Offline {
        /// The request URL that was blocked — stored redacted (#789): the raw value is
        /// unreachable from this field's type.
        url: RedactedUrl,
    },

    /// A multi-hop alternate/private-index chain's resolution was halted because a hop
    /// returned a genuine transport error (5xx, timeout, connection failure) rather than a
    /// clean "not found" — the chain deliberately does not fall through to a further, less
    /// trusted hop in this case (`deps_pypi`'s FR-005(c)/NFR-003(3), #513). Carries no
    /// arbitrary error text — mirrors [`Self::RateLimited`]'s pre-vetted-message precedent
    /// (see [`Self::fetch_failure`]'s security-load-bearing invariant) — so its
    /// classification there can safely be [`FetchFailure::Actionable`] with a fixed, safe
    /// message, surfacing this case in hover/diagnostics instead of only a `tracing::warn!`.
    #[error(
        "index chain resolution halted by a transport error on one hop — not falling back \
         to a less-trusted index"
    )]
    ChainResolutionHalted,

    /// A registry's paginated release list (`Link: rel="next"`) could not be followed to its
    /// end, so what was fetched is discarded rather than reported as the full list.
    /// Carries no response text, so [`Self::fetch_failure`] can classify it as
    /// [`FetchFailure::Actionable`] with a fixed message.
    #[error("{package} on {registry}: {reason}")]
    PaginatedListIncomplete {
        /// Package whose release list was paginated — stored redacted (#1209).
        package: RedactedName,
        /// Name of the registry that paginated the list.
        registry: &'static str,
        /// Why following the pages stopped.
        reason: PaginationStop,
    },

    /// The registry host resolved, at connect time, to an address class the active policy
    /// refuses to connect to (DNS rebinding or a name that points at an internal address).
    /// Built only by `crate::cache`; carries no address, so [`Self::fetch_failure`] can classify
    /// it as [`FetchFailure::Actionable`] with a fixed message.
    #[error("registry host of {url} resolves to a {} address, blocked by network policy", block.class())]
    #[non_exhaustive]
    HostBlockedByPolicy {
        /// The request URL, stored redacted.
        url: RedactedUrl,
        /// The blocked resolved address: its class and the rule that refused it.
        block: BlockedHost,
    },

    /// A credentialed request targeted a URL outside the credential's trusted prefix, so the
    /// credential was withheld (it would otherwise travel to a host the caller never trusted
    /// with it). Built only by `crate::cache`; a configuration fault, so it is
    /// [`FetchFailure::Actionable`] (with a fixed, URL-free message) and halts a multi-hop chain.
    #[error("refusing to send a credential to {url} outside its trusted prefix")]
    #[non_exhaustive]
    CredentialOutsideTrustedPrefix {
        /// The request URL, stored redacted.
        url: RedactedUrl,
    },
}

/// What no registered ecosystem handles ([`DepsError::UnsupportedEcosystem`]).
///
/// Both payloads are redacted on construction, so neither `Display` nor `Debug` can leak a
/// credential embedded in a client-supplied value.
///
/// # Examples
///
/// ```
/// use deps_core::error::UnsupportedSubject;
///
/// let subject = UnsupportedSubject::Document("file://user:hunter2@host/x.toml".into());
/// assert!(!subject.to_string().contains("hunter2"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnsupportedSubject {
    /// A string that names no [`EcosystemId`](crate::EcosystemId).
    Id(RedactedName),
    /// A document URI that no routing rule claims.
    Document(RedactedUrl),
}

impl std::fmt::Display for UnsupportedSubject {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Id(id) => id.fmt(f),
            Self::Document(uri) => uri.fmt(f),
        }
    }
}

/// Which budget a bounded lookup exceeded ([`DepsError::BudgetExceeded`]).
///
/// # Examples
///
/// ```
/// use deps_core::error::LookupBudget;
///
/// assert_eq!(
///     LookupBudget::Time.to_string(),
///     "registry did not answer within the time budget"
/// );
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LookupBudget {
    /// The registry did not answer within the lookup's time budget.
    Time,
    /// The response exceeded the bounded scan the parser allows itself.
    Scan,
}

impl std::fmt::Display for LookupBudget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Time => "registry did not answer within the time budget",
            Self::Scan => "registry response exceeded the version scan budget",
        })
    }
}

/// Why following a registry's paginated release list stopped before its last page.
///
/// # Examples
///
/// ```
/// use deps_core::error::PaginationStop;
///
/// assert_eq!(
///     PaginationStop::PageCap.to_string(),
///     "registry release list exceeds the page limit"
/// );
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaginationStop {
    /// The page limit was reached while a `rel="next"` link was still present.
    PageCap,
    /// A `rel="next"` link was missing, ambiguous, cyclic, or pointed outside the registry.
    InvalidNextLink,
    /// Fetching all pages did not finish within the overall time budget.
    TimeBudget,
    /// No complete, consistent release list is available: the registry cannot be asked and no
    /// earlier full list exists to serve in its place.
    NoConsistentSnapshot,
}

impl std::fmt::Display for PaginationStop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::PageCap => "registry release list exceeds the page limit",
            Self::InvalidNextLink => "registry returned an unusable next-page link",
            Self::TimeBudget => "registry release list took too long to fetch",
            Self::NoConsistentSnapshot => "no consistent registry release list is available",
        })
    }
}

/// Hand-written, not derived: originally because a derived `Debug` would have printed
/// `HttpStatus.url`, `Offline.url`, `ResponseTooLarge.url`, and `RegistryError.package` raw
/// and unredacted (#767 code-review follow-up) — any `tracing::warn!(?err, ...)`/`{err:?}`
/// call site, a common and arguably more idiomatic alternative to `%err`, would have bypassed
/// the hand-written `Display` text entirely and reintroduced the raw URL/query string. Since
/// #789, those four fields are typed [`RedactedUrl`] directly, so a derived `Debug` would
/// actually be safe too (each field's own `Debug` already forwards to redacted text) — this
/// impl is kept hand-written anyway as defense-in-depth against a future field-type
/// regression, not because it is still load-bearing on its own. Every field is still shown
/// (this is not a summary).
impl std::fmt::Debug for DepsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ParseError {
                file_type,
                kind,
                source,
            } => f
                .debug_struct("ParseError")
                .field("file_type", file_type)
                .field("kind", kind)
                .field("source", source)
                .finish(),
            Self::RegistryError { package, source } => f
                .debug_struct("RegistryError")
                .field("package", package)
                .field("source", source)
                .finish(),
            Self::InsecureScheme { url } => {
                f.debug_struct("InsecureScheme").field("url", url).finish()
            }
            Self::BudgetExceeded(budget) => f.debug_tuple("BudgetExceeded").field(budget).finish(),
            Self::RecentlyFailed => f.write_str("RecentlyFailed"),
            Self::RateLimited {
                message,
                verified,
                source_status,
            } => f
                .debug_struct("RateLimited")
                .field("message", message)
                .field("verified", verified)
                .field("source_status", source_status)
                .finish(),
            Self::PackageNotFound {
                package,
                registry,
                origin,
            } => f
                .debug_struct("PackageNotFound")
                .field("package", package)
                .field("registry", registry)
                .field("origin", origin)
                .finish(),
            Self::IndexEntryMissing { package, registry } => f
                .debug_struct("IndexEntryMissing")
                .field("package", package)
                .field("registry", registry)
                .finish(),
            Self::HttpStatus { url, status } => f
                .debug_struct("HttpStatus")
                .field("url", url)
                .field("status", status)
                .finish(),
            Self::ObjectStoreAccessDenied { url } => f
                .debug_struct("ObjectStoreAccessDenied")
                .field("url", url)
                .finish(),
            Self::ApiResponse {
                package,
                registry,
                source,
            } => f
                .debug_struct("ApiResponse")
                .field("package", package)
                .field("registry", registry)
                .field("source", source)
                .finish(),
            Self::ResponseTooLarge { url, limit } => f
                .debug_struct("ResponseTooLarge")
                .field("url", url)
                .field("limit", limit)
                .finish(),
            Self::InvalidVersionReq(req) => f.debug_tuple("InvalidVersionReq").field(req).finish(),
            Self::InvalidPackageName(err) => {
                f.debug_tuple("InvalidPackageName").field(err).finish()
            }
            Self::Io(source) => f.debug_tuple("Io").field(source).finish(),
            Self::Json(source) => f.debug_tuple("Json").field(source).finish(),
            Self::UnsupportedEcosystem(subject) => f
                .debug_tuple("UnsupportedEcosystem")
                .field(subject)
                .finish(),
            Self::AmbiguousEcosystem(path) => {
                f.debug_tuple("AmbiguousEcosystem").field(path).finish()
            }
            Self::InvalidUri(url) => f.debug_tuple("InvalidUri").field(url).finish(),
            Self::InvalidOwnerRepo(name) => f.debug_tuple("InvalidOwnerRepo").field(name).finish(),
            Self::Offline { url } => f.debug_struct("Offline").field("url", url).finish(),
            Self::ChainResolutionHalted => f.write_str("ChainResolutionHalted"),
            Self::PaginatedListIncomplete {
                package,
                registry,
                reason,
            } => f
                .debug_struct("PaginatedListIncomplete")
                .field("package", package)
                .field("registry", registry)
                .field("reason", reason)
                .finish(),
            Self::HostBlockedByPolicy { url, block } => f
                .debug_struct("HostBlockedByPolicy")
                .field("url", url)
                .field("block", block)
                .finish(),
            Self::CredentialOutsideTrustedPrefix { url } => f
                .debug_struct("CredentialOutsideTrustedPrefix")
                .field("url", url)
                .finish(),
        }
    }
}

impl DepsError {
    /// The status of a non-success registry response: [`Self::HttpStatus`]'s own, or `403` for
    /// [`Self::ObjectStoreAccessDenied`].
    ///
    /// `None` for every other variant, including [`Self::RateLimited`]: throttling is not an
    /// answer about the requested resource, so it must not be read as its status.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::DepsError;
    ///
    /// let error = DepsError::HttpStatus { url: "https://example.com/a".into(), status: 404 };
    /// assert_eq!(error.http_status(), Some(404));
    /// assert_eq!(DepsError::RecentlyFailed.http_status(), None);
    /// ```
    #[must_use]
    pub const fn http_status(&self) -> Option<u16> {
        match self {
            Self::HttpStatus { status, .. } => Some(*status),
            Self::ObjectStoreAccessDenied { .. } => Some(403),
            _ => None,
        }
    }

    /// Constructs a [`Self::RateLimited`] error.
    ///
    /// The only way to build this `#[non_exhaustive]` variant from outside this crate (#1295
    /// critic M1: `#[non_exhaustive]` on the variant blocks a downstream crate's struct
    /// literal, not just an exhaustive match) — an ecosystem crate with its own rate-limit
    /// classification distinct from `crate::github`'s (e.g. `deps-gitlab-ci`) uses this
    /// instead. `message` must be a pre-vetted, IP-free, actionable hint (see the variant's own
    /// doc); `verified` should be [`RateLimitEvidence::Confirmed`] only when the caller has
    /// confirmed genuine exhaustion from explicit server evidence, not merely inferred it.
    ///
    /// # Examples
    ///
    /// ```
    /// # use std::assert_matches;
    /// use deps_core::{DepsError, RateLimitEvidence};
    ///
    /// let err = DepsError::rate_limited("set MY_TOKEN to increase the limit", RateLimitEvidence::Inferred);
    /// assert_matches!(err, DepsError::RateLimited { verified: RateLimitEvidence::Inferred, .. });
    /// ```
    #[must_use]
    pub fn rate_limited(message: impl Into<String>, verified: RateLimitEvidence) -> Self {
        Self::RateLimited {
            message: message.into(),
            verified,
            // No live response is available at this generic construction site — only
            // `crate::cache`'s own confirmed-evidence classification knows a real status
            // (#1295 critic N1).
            source_status: None,
        }
    }

    /// Constructs a [`Self::ParseError`], routing `source` through
    /// [`crate::redact::parse_error_source`] so a credential-shaped parser error can never
    /// reach `Debug`/`Display` unredacted (#1250).
    ///
    /// The only way to build this `#[non_exhaustive]` variant from outside this crate —
    /// mirrors [`Self::rate_limited`]'s precedent exactly.
    ///
    /// # Examples
    ///
    /// ```
    /// # use std::assert_matches;
    /// use deps_core::DepsError;
    ///
    /// let err = DepsError::parse_error("Cargo.toml", &"duplicate key: `serde`");
    /// assert_matches!(err, DepsError::ParseError { .. });
    /// ```
    #[must_use]
    pub fn parse_error(file_type: impl Into<String>, source: &dyn std::fmt::Display) -> Self {
        Self::parse_error_of_kind(file_type, ParseFailureKind::Malformed, source)
    }

    /// Like [`Self::parse_error`], recording why parsing failed as a [`ParseFailureKind`].
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::{DepsError, ParseFailureKind};
    ///
    /// let err = DepsError::parse_error_of_kind(
    ///     "Cargo.toml",
    ///     ParseFailureKind::NestingTooDeep,
    ///     &"nesting depth 65 exceeds maximum of 64",
    /// );
    /// assert_eq!(err.parse_failure_kind(), Some(ParseFailureKind::NestingTooDeep));
    /// ```
    #[must_use]
    pub fn parse_error_of_kind(
        file_type: impl Into<String>,
        kind: ParseFailureKind,
        source: &dyn std::fmt::Display,
    ) -> Self {
        Self::ParseError {
            file_type: file_type.into(),
            kind,
            source: crate::redact::parse_error_source(source),
        }
    }

    /// The [`ParseFailureKind`] when this is a [`Self::ParseError`], `None` for any other error.
    #[must_use]
    pub const fn parse_failure_kind(&self) -> Option<ParseFailureKind> {
        match self {
            Self::ParseError { kind, .. } => Some(*kind),
            _ => None,
        }
    }

    /// Constructs a [`Self::PackageNotFound`] decided locally (a rejected name, a missing
    /// route, an unregistered alternate), which is [`ErrorOrigin::Unattributed`]: it neither
    /// vouches for the registry endpoint nor accuses it (#1854).
    ///
    /// A not-found that a registry actually answered is built only by
    /// [`crate::not_found_or`], so a remote 404 is the one way to get
    /// [`ErrorOrigin::Endpoint`].
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::DepsError;
    /// use deps_core::error::ErrorOrigin;
    ///
    /// let error = DepsError::not_found_locally("left-pad", "npm");
    /// assert!(error.is_not_found());
    /// assert_eq!(error.origin(), ErrorOrigin::Unattributed);
    /// ```
    #[must_use]
    pub fn not_found_locally(package: &str, registry: &'static str) -> Self {
        Self::PackageNotFound {
            package: package.into(),
            registry,
            origin: ErrorOrigin::Unattributed,
        }
    }

    /// Constructs a [`Self::PackageNotFound`] from a registry's own not-found response.
    /// Crate-private so [`ErrorOrigin::Endpoint`] stays reachable only through a response.
    pub(crate) fn not_found_at_endpoint(package: &str, registry: &'static str) -> Self {
        Self::PackageNotFound {
            package: package.into(),
            registry,
            origin: ErrorOrigin::Endpoint,
        }
    }

    /// Returns `true` when this error means the registry was successfully asked and
    /// answered "this package doesn't exist", as opposed to the registry not having
    /// been answerable at all (network failure, timeout, malformed response, 5xx).
    ///
    /// Distinguishing the two matters for diagnostics (#267): a genuine not-found is
    /// evidence the package name is wrong, while any other error is evidence only that
    /// this particular request failed — reporting the latter as "Unknown package" would
    /// mislabel a transient registry outage as a nonexistent dependency. Covers
    /// [`DepsError::PackageNotFound`] (the ecosystems that map a 404 to it explicitly:
    /// npm, PyPI, Go, Swift) and a bare [`DepsError::HttpStatus`] with `status == 404`
    /// (the ecosystems that propagate the raw HTTP status instead: Cargo, Maven, Gradle,
    /// Bundler, Dart, Composer, NuGet).
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::DepsError;
    ///
    /// let not_found = DepsError::not_found_locally("left-pad", "npm");
    /// assert!(not_found.is_not_found());
    ///
    /// let http_404 = DepsError::HttpStatus {
    ///     url: "https://crates.io/api/v1/crates/left-pad".into(),
    ///     status: 404,
    /// };
    /// assert!(http_404.is_not_found());
    ///
    /// let outage = DepsError::HttpStatus {
    ///     url: "https://crates.io/api/v1/crates/serde".into(),
    ///     status: 503,
    /// };
    /// assert!(!outage.is_not_found());
    ///
    /// let skipped = DepsError::RecentlyFailed;
    /// assert!(!skipped.is_not_found());
    /// ```
    #[must_use]
    pub const fn is_not_found(&self) -> bool {
        matches!(
            self,
            Self::PackageNotFound { .. } | Self::HttpStatus { status: 404, .. }
        )
    }

    /// Classifies this error for the per-dependency "registry lookup failed" diagnostic
    /// (#478), distinguishing a failure with a safe, actionable hint to show the user from
    /// one whose raw text must never reach a diagnostic.
    ///
    /// **Security-load-bearing invariant**: [`FetchFailure::Actionable`] is produced only from
    /// a fixed, pre-vetted, IP-free message — never by calling `.to_string()`/`Display` on an
    /// arbitrary `DepsError` to build one, since a raw `HttpStatus` or `RegistryError` body can
    /// embed the caller's public IP (`github.rs:332-346`, exercised by the `github` crate's
    /// `test_parse_tags_page_github_rate_limit_returns_error`).
    ///
    /// **Exhaustive by design, no wildcard arm** (#1244 — the same bug class already fixed
    /// twice for `CompletionContext` (#793, #819) and designed against for `EcosystemId`
    /// (#118)): every current and future [`DepsError`] variant must be listed explicitly, so a
    /// new variant that should carry [`FetchFailure::Actionable`] guidance cannot silently fall
    /// through to [`FetchFailure::Transient`] just by being added after this match was written.
    /// `#[non_exhaustive]` on this enum does not block an exhaustive match here, since this
    /// method is defined in the same crate that declares the enum.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::error::{DepsError, FetchFailure};
    /// use deps_core::RateLimitEvidence;
    ///
    /// let rate_limited = DepsError::rate_limited("set GITHUB_TOKEN", RateLimitEvidence::Confirmed);
    /// assert_eq!(
    ///     rate_limited.fetch_failure(),
    ///     FetchFailure::Actionable("set GITHUB_TOKEN".into())
    /// );
    ///
    /// let other = DepsError::RecentlyFailed;
    /// assert_eq!(other.fetch_failure(), FetchFailure::Transient);
    /// ```
    #[must_use]
    pub fn fetch_failure(&self) -> FetchFailure {
        match self {
            // `verified` does not change the classification: even an unverified rate-limit
            // guess still carries a safe, actionable hint worth showing (#1295).
            Self::RateLimited { message, .. } => FetchFailure::Actionable(message.clone()),
            // Fixed, pre-vetted message — see `Self::ChainResolutionHalted`'s own doc for why
            // this is safe to build as `Actionable` the same way `RateLimited` is.
            Self::ChainResolutionHalted => FetchFailure::Actionable(
                "index unreachable — resolution halted, not falling back to a less-trusted \
                 index"
                    .to_string(),
            ),
            Self::PaginatedListIncomplete { reason, .. } => {
                FetchFailure::Actionable(format!("{reason}; not showing a partial list"))
            }
            Self::HostBlockedByPolicy { block, .. } => {
                let class = block.class();
                FetchFailure::Actionable(match block.policy() {
                    BlockingPolicy::Floor => format!(
                        "registry host resolves to a {class} address, which is never a registry \
                         under any policy"
                    ),
                    BlockingPolicy::WorkspaceRegistries(_) => format!(
                        "registry host resolves to a {class} address, blocked by \
                         registries.workspace_registries policy{}",
                        block.hint_suffix()
                    ),
                })
            }
            Self::InsecureScheme { .. } => {
                FetchFailure::Actionable("registry URL must use https".to_string())
            }
            Self::IndexEntryMissing { .. } => FetchFailure::Actionable(
                "the configured index has no entry for this package, so it was not checked"
                    .to_string(),
            ),
            // A configuration fault that no retry resolves, so it must not read as a transient
            // lookup failure (and must not let a last-good fallback paper over it). The
            // message is fixed: the request URL is never interpolated (#1841).
            Self::CredentialOutsideTrustedPrefix { .. } => FetchFailure::Actionable(
                "credential withheld: the registry URL is outside the credential's trusted prefix"
                    .to_string(),
            ),
            // Deliberately `Transient`, not `Actionable` (#1295 critic S5, reverted from an
            // earlier `Actionable` attempt): `lsp_helpers::diagnostics` already suppresses
            // every per-dependency fetch-failure message while `versions.offline` is set,
            // rendering a single file-level notice instead
            // (`test_generate_diagnostics_from_cache_offline_suppresses_per_dependency_warning`)
            // — an `Actionable` message here would be unreachable in the normal case and would
            // reintroduce exactly the per-dependency duplication that test forbids if it ever
            // did render (a config-flip race between fetch and render). #1244 only asks for
            // exhaustiveness, not a behavior change here.
            Self::Offline { .. }
            | Self::ParseError { .. }
            | Self::RegistryError { .. }
            | Self::BudgetExceeded(_)
            | Self::RecentlyFailed
            | Self::PackageNotFound { .. }
            | Self::HttpStatus { .. }
            | Self::ObjectStoreAccessDenied { .. }
            | Self::ApiResponse { .. }
            | Self::ResponseTooLarge { .. }
            | Self::InvalidVersionReq(_)
            | Self::InvalidPackageName(_)
            | Self::Io(_)
            | Self::Json(_)
            | Self::UnsupportedEcosystem(_)
            | Self::AmbiguousEcosystem(_)
            | Self::InvalidUri(_)
            | Self::InvalidOwnerRepo(_) => FetchFailure::Transient,
        }
    }

    /// Returns `true` when this error means a request was blocked by `network.offline`
    /// (issue #483), as opposed to any other network or registry failure.
    ///
    /// Used by `deps_maven::registry` to skip poisoning its negative-search-failure
    /// cache with an offline block, so toggling `network.offline` back to `false` takes
    /// effect immediately instead of being masked by `RECENT_FAILURE_TTL`.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::DepsError;
    ///
    /// let offline = DepsError::Offline { url: "https://crates.io/".into() };
    /// assert!(offline.is_offline());
    ///
    /// let other = DepsError::RecentlyFailed;
    /// assert!(!other.is_offline());
    /// ```
    #[must_use]
    pub const fn is_offline(&self) -> bool {
        matches!(self, Self::Offline { .. })
    }

    /// Collapses a failed hop of a multi-hop index chain into the error that halts the chain.
    ///
    /// A [`Self::HostBlockedByPolicy`] is kept as is, so its actionable message survives; every
    /// other error becomes [`Self::ChainResolutionHalted`]. Only for non-not-found errors:
    /// callers must handle [`Self::is_not_found`] before halting.
    ///
    /// # Examples
    ///
    /// ```
    /// # use std::assert_matches;
    /// use deps_core::DepsError;
    ///
    /// let halted = DepsError::RecentlyFailed.into_chain_halt();
    /// assert_matches!(halted, DepsError::ChainResolutionHalted);
    /// ```
    #[must_use]
    pub fn into_chain_halt(self) -> Self {
        match self {
            Self::HostBlockedByPolicy { .. } => self,
            Self::ParseError { .. }
            | Self::RegistryError { .. }
            | Self::InsecureScheme { .. }
            | Self::BudgetExceeded(_)
            | Self::RecentlyFailed
            | Self::RateLimited { .. }
            | Self::PackageNotFound { .. }
            | Self::IndexEntryMissing { .. }
            | Self::HttpStatus { .. }
            | Self::ObjectStoreAccessDenied { .. }
            | Self::ApiResponse { .. }
            | Self::ResponseTooLarge { .. }
            | Self::InvalidVersionReq(_)
            | Self::InvalidPackageName(_)
            | Self::Io(_)
            | Self::Json(_)
            | Self::UnsupportedEcosystem(_)
            | Self::AmbiguousEcosystem(_)
            | Self::InvalidUri(_)
            | Self::InvalidOwnerRepo(_)
            | Self::CredentialOutsideTrustedPrefix { .. }
            | Self::Offline { .. }
            | Self::ChainResolutionHalted
            | Self::PaginatedListIncomplete { .. } => Self::ChainResolutionHalted,
        }
    }

    /// A URL-free summary of this error, safe to attach to a `tracing` field or log line at
    /// an outbound-request chokepoint. [`Self::HttpStatus`], [`Self::Offline`],
    /// [`Self::ResponseTooLarge`], and [`Self::RegistryError`]'s own `Display` now redact
    /// their URL via [`RedactedUrl`] (#767, #789), but this summary deliberately still never
    /// derives from `self`'s `Display`/`Debug`: a future variant added here should not be
    /// able to reintroduce a leak just by being included in a `{self}` interpolation.
    /// [`Self::RegistryError`]'s wrapped [`SanitizedRegistryError`] can no longer re-embed
    /// the raw URL through its own `Display` either way, since its only constructor strips
    /// it unconditionally.
    ///
    /// Returns the HTTP status code when this is [`Self::HttpStatus`], plus a coarse,
    /// URL-free cause discriminant for every variant — so a routine transport
    /// failure/timeout still carries some triage signal instead of collapsing to `status =
    /// None` with nothing else.
    ///
    /// **Exhaustive by design, no wildcard arm** (#1244 — see [`Self::fetch_failure`]'s doc for
    /// why): kept in lockstep with that method so the two classifiers cannot silently drift
    /// apart on which variants they know about.
    #[must_use]
    pub(crate) const fn safe_tracing_summary(&self) -> (Option<u16>, &'static str) {
        match self {
            Self::HttpStatus { status, .. } => (Some(*status), "http-status"),
            Self::ObjectStoreAccessDenied { .. } => (Some(403), "object-store-access-denied"),
            Self::RegistryError { .. } => (None, "transport"),
            Self::InsecureScheme { .. } => (None, "insecure-scheme"),
            Self::BudgetExceeded(_) => (None, "budget-exceeded"),
            Self::RecentlyFailed => (None, "recently-failed"),
            Self::Offline { .. } => (None, "offline"),
            Self::ResponseTooLarge { .. } => (None, "response-too-large"),
            // Split by `verified` (#1295 critic S2): a human triaging logs can tell a
            // confirmed rate limit apart from an unverified guess at this label alone,
            // without needing to also inspect the message text.
            Self::RateLimited {
                verified: RateLimitEvidence::Confirmed,
                ..
            } => (None, "rate-limited"),
            Self::RateLimited {
                verified: RateLimitEvidence::Inferred,
                ..
            } => (None, "rate-limited-unverified"),
            Self::ApiResponse { .. } => (None, "api-response"),
            Self::PackageNotFound { .. } => (None, "not-found"),
            Self::IndexEntryMissing { .. } => (None, "index-entry-missing"),
            Self::ParseError { .. } => (None, "parse-error"),
            Self::InvalidVersionReq(_) => (None, "invalid-version-req"),
            Self::InvalidPackageName(_) => (None, "invalid-package-name"),
            Self::Io(_) => (None, "io"),
            Self::Json(_) => (None, "json"),
            Self::UnsupportedEcosystem(_) => (None, "unsupported-ecosystem"),
            Self::AmbiguousEcosystem(_) => (None, "ambiguous-ecosystem"),
            Self::InvalidUri(_) => (None, "invalid-uri"),
            Self::InvalidOwnerRepo(_) => (None, "invalid-owner-repo"),
            Self::ChainResolutionHalted => (None, "chain-resolution-halted"),
            Self::PaginatedListIncomplete { .. } => (None, "paginated-list-incomplete"),
            Self::HostBlockedByPolicy { .. } => (None, "host-blocked-by-policy"),
            Self::CredentialOutsideTrustedPrefix { .. } => (None, "credential-scope"),
        }
    }

    /// Whether this error is evidence about the registry endpoint that was fetched from.
    ///
    /// [`Self::RateLimited`] uses `source_status` as a proxy for provenance: a confirmed 429
    /// rebuilt without a status (GitLab) reads as [`ErrorOrigin::Unattributed`], which only
    /// shifts the verdict toward inconclusive. [`Self::PackageNotFound`] carries its own origin:
    /// [`ErrorOrigin::Endpoint`] only when built from a registry response.
    ///
    /// **Exhaustive by design, no wildcard arm** (#1244 — see [`Self::fetch_failure`]).
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::DepsError;
    /// use deps_core::error::ErrorOrigin;
    ///
    /// let halted = DepsError::ChainResolutionHalted;
    /// assert_eq!(halted.origin(), ErrorOrigin::Endpoint);
    /// ```
    #[must_use]
    pub fn origin(&self) -> ErrorOrigin {
        match self {
            Self::PackageNotFound { origin, .. } => *origin,
            Self::HttpStatus { .. }
            | Self::ObjectStoreAccessDenied { .. }
            | Self::ApiResponse { .. }
            | Self::ResponseTooLarge { .. }
            | Self::IndexEntryMissing { .. }
            | Self::ChainResolutionHalted
            | Self::RateLimited {
                source_status: Some(_),
                ..
            }
            | Self::PaginatedListIncomplete {
                reason:
                    PaginationStop::PageCap
                    | PaginationStop::InvalidNextLink
                    | PaginationStop::TimeBudget,
                ..
            } => ErrorOrigin::Endpoint,
            Self::RegistryError { source, .. } => source.origin(),
            Self::RateLimited {
                source_status: None,
                ..
            }
            | Self::PaginatedListIncomplete {
                reason: PaginationStop::NoConsistentSnapshot,
                ..
            }
            | Self::ParseError { .. }
            | Self::InsecureScheme { .. }
            | Self::BudgetExceeded(_)
            | Self::RecentlyFailed
            | Self::InvalidVersionReq(_)
            | Self::InvalidPackageName(_)
            | Self::Io(_)
            | Self::Json(_)
            | Self::UnsupportedEcosystem(_)
            | Self::AmbiguousEcosystem(_)
            | Self::InvalidUri(_)
            | Self::InvalidOwnerRepo(_)
            | Self::Offline { .. }
            | Self::HostBlockedByPolicy { .. }
            | Self::CredentialOutsideTrustedPrefix { .. } => ErrorOrigin::Unattributed,
        }
    }
}

/// Outcome of a registry fetch attempt for one dependency, as recorded in
/// `DocumentState::signals.outcomes` (`deps-lsp`) and rendered by
/// [`crate::lsp_helpers::generate_diagnostics_from_cache`] (#478).
///
/// Replaces a bare `HashSet<PackageName>` membership check so the per-dependency diagnostic
/// can distinguish a failure with a safe, user-actionable hint from an opaque one, without
/// ever threading raw, potentially IP-bearing error text into the diagnostic (see
/// [`DepsError::fetch_failure`]).
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FetchFailure {
    /// The fetch failed with a pre-vetted, safe-to-display hint — produced from
    /// [`DepsError::RateLimited`], [`DepsError::ChainResolutionHalted`],
    /// [`DepsError::PaginatedListIncomplete`], [`DepsError::HostBlockedByPolicy`] or
    /// [`DepsError::CredentialOutsideTrustedPrefix`] (see
    /// [`DepsError::fetch_failure`] for the exhaustive, deliberately-chosen list of which
    /// variants produce this versus [`Self::Transient`]).
    Actionable(String),
    /// The fetch failed for a reason with no safe user-facing detail to show — the
    /// diagnostic falls back to a generic "lookup failed" message.
    Transient,
    /// The dependency was never actually queried (e.g. a name/source collision detected
    /// before the fetch, see `deps-lsp`'s `dedup_dependencies_by_source`) — renders the
    /// same generic "lookup failed" message as [`Self::Transient`], since the absence of
    /// an attempt is not evidence the package doesn't exist.
    NotAttempted,
}

impl FetchFailure {
    /// Whether a registry request was actually sent and failed.
    ///
    /// `false` only for [`Self::NotAttempted`] placeholders (forced-refetch resets, collided
    /// names), which say nothing about the registry and must not surface for dependencies
    /// that already have a lock-file version.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::error::FetchFailure;
    ///
    /// assert!(FetchFailure::Transient.was_attempted());
    /// assert!(!FetchFailure::NotAttempted.was_attempted());
    /// ```
    #[must_use]
    pub const fn was_attempted(&self) -> bool {
        match self {
            Self::Actionable(_) | Self::Transient => true,
            Self::NotAttempted => false,
        }
    }
}

/// Convenience type alias for `Result<T, DepsError>`.
///
/// This is the standard `Result` type used throughout the deps-lsp codebase.
/// It simplifies function signatures by defaulting the error type to `DepsError`.
///
/// # Examples
///
/// ```
/// use deps_core::error::Result;
///
/// fn get_version(name: &str) -> Result<String> {
///     if name.is_empty() {
///         return Err(deps_core::error::DepsError::parse_error("name", &"empty name"));
///     }
///     Ok("1.0.0".into())
/// }
/// ```
pub type Result<T> = std::result::Result<T, DepsError>;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net_policy::{HostClass, WorkspaceRegistryAccess};
    use std::assert_matches;
    use std::error::Error as StdError;

    /// #2488: both `403` shapes report the same status.
    #[test]
    fn object_store_access_denied_reports_status_403() {
        let denied = DepsError::ObjectStoreAccessDenied {
            url: "https://example.com/simple/pkg/".into(),
        };
        let forbidden = DepsError::HttpStatus {
            url: "https://example.com/simple/pkg/".into(),
            status: 403,
        };

        assert_eq!(denied.http_status(), Some(403));
        assert_eq!(forbidden.http_status(), Some(403));
    }

    #[test]
    fn test_error_display() {
        let error = DepsError::Io(std::io::Error::other("test error"));
        assert_eq!(error.to_string(), "I/O error: test error");
    }

    /// #789: `SanitizedRegistryError`'s own `Display` must never re-embed the request URL,
    /// even when the wrapped `reqwest::Error` genuinely carries one — a builder-only error
    /// like `Client::get("not a url").build().unwrap_err()` never populates `.url()`, so this
    /// needs a real transport-level failure (connection refused on a closed loopback port) to
    /// actually exercise the strip, mirroring `deps_core::cache`'s own
    /// `test_registry_error_source_redacts_url_on_real_transport_error`.
    #[tokio::test]
    async fn test_sanitized_registry_error_strips_url_on_real_transport_error() {
        let port = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap().port()
        };
        let url = format!("http://127.0.0.1:{port}/pkg?token=super-secret-value");

        let reqwest_err = reqwest::Client::new().get(&url).send().await.unwrap_err();
        assert!(
            reqwest_err.url().is_some(),
            "test setup invariant: the underlying reqwest::Error must carry a URL"
        );

        let sanitized: SanitizedRegistryError = reqwest_err.into();
        assert!(
            !sanitized.to_string().contains("super-secret-value"),
            "sanitized: {sanitized}"
        );
        assert!(
            !format!("{sanitized:?}").contains("super-secret-value"),
            "sanitized debug: {sanitized:?}"
        );
    }

    /// #789 S2: `SanitizedRegistryError` must treat itself as a leaf node for source-chaining
    /// purposes — `reqwest`'s redirect policy can nest a *second* `reqwest::Error` (with its
    /// own populated `url` field) as the outer error's `source` (see the type's own docs for
    /// the exact `https_only`/redirect code path), which `.without_url()` on the outer error
    /// alone does not touch. This proves the wrapper discards a real, populated source chain
    /// (not merely that one never existed): the wrapped transport error genuinely has
    /// `.source().is_some()` for a real connection-refused failure, yet
    /// `SanitizedRegistryError`'s own `source()` is unconditionally `None`.
    #[tokio::test]
    async fn test_sanitized_registry_error_source_is_always_none() {
        let port = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap().port()
        };
        let url = format!("http://127.0.0.1:{port}/pkg?token=super-secret-value");

        let reqwest_err = reqwest::Client::new().get(&url).send().await.unwrap_err();
        let sanitized: SanitizedRegistryError = reqwest_err.into();
        let Inner::Transport(raw) = &sanitized.0 else {
            panic!("a reqwest error converts to the transport case");
        };
        assert!(
            raw.source().is_some(),
            "test setup invariant: a connection-refused error must have a populated source chain"
        );
        assert!(
            StdError::source(&sanitized).is_none(),
            "SanitizedRegistryError::source() must always be None"
        );
    }

    /// #756 code-review finding: `safe_tracing_summary` must never derive its output from
    /// `self`'s own `Display`/`Debug` (both embed the raw, unredacted request URL for several
    /// variants) — pinning the exact `(status, cause)` pairs for every variant a `HttpCache`/
    /// `OsvClient` call site can actually produce, so a routine transport failure still
    /// carries triage signal (`cause`) instead of collapsing to `(None, "other")`.
    ///
    /// #1295 critic M2: genuinely exhaustive now, matching the method's own no-wildcard-arm
    /// match — every `DepsError` variant gets its own assertion, not a handful of spot checks,
    /// so a typo'd or missing label can't ship silently.
    #[test]
    fn test_safe_tracing_summary_covers_every_reachable_variant() {
        assert_eq!(
            DepsError::HttpStatus {
                url: "https://example.com/pkg?token=secret".into(),
                status: 503,
            }
            .safe_tracing_summary(),
            (Some(503), "http-status")
        );
        assert_eq!(
            DepsError::RegistryError {
                package: "https://example.com/pkg?token=secret".into(),
                source: reqwest::Client::new()
                    .get("not a url")
                    .build()
                    .unwrap_err()
                    .into(),
            }
            .safe_tracing_summary(),
            (None, "transport")
        );
        assert_eq!(
            DepsError::Offline {
                url: "https://example.com/pkg?token=secret".into(),
            }
            .safe_tracing_summary(),
            (None, "offline")
        );
        assert_eq!(
            DepsError::ResponseTooLarge {
                url: "https://example.com/pkg?token=secret".into(),
                limit: 1024,
            }
            .safe_tracing_summary(),
            (None, "response-too-large")
        );
        assert_eq!(
            DepsError::RateLimited {
                message: "set GITHUB_TOKEN".into(),
                verified: RateLimitEvidence::Confirmed,
                source_status: Some(403),
            }
            .safe_tracing_summary(),
            (None, "rate-limited")
        );
        assert_eq!(
            DepsError::RateLimited {
                message: "set GITHUB_TOKEN".into(),
                verified: RateLimitEvidence::Inferred,
                source_status: None,
            }
            .safe_tracing_summary(),
            (None, "rate-limited-unverified")
        );
        assert_eq!(
            DepsError::ApiResponse {
                package: "flask".into(),
                registry: "PyPI",
                source: serde_json::from_str::<serde_json::Value>("{invalid}").unwrap_err(),
            }
            .safe_tracing_summary(),
            (None, "api-response")
        );
        assert_eq!(
            DepsError::not_found_locally("flask", "PyPI").safe_tracing_summary(),
            (None, "not-found")
        );
        assert_eq!(
            DepsError::ParseError {
                file_type: "Cargo.toml".into(),
                kind: ParseFailureKind::Malformed,
                source: Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, "bad")),
            }
            .safe_tracing_summary(),
            (None, "parse-error")
        );
        assert_eq!(
            DepsError::InvalidVersionReq("bad range".into()).safe_tracing_summary(),
            (None, "invalid-version-req")
        );
        assert_eq!(
            DepsError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "not found"
            ))
            .safe_tracing_summary(),
            (None, "io")
        );
        assert_eq!(
            DepsError::Json(serde_json::from_str::<serde_json::Value>("{bad}").unwrap_err())
                .safe_tracing_summary(),
            (None, "json")
        );
        assert_eq!(
            DepsError::UnsupportedEcosystem(UnsupportedSubject::Id("unknown".into()))
                .safe_tracing_summary(),
            (None, "unsupported-ecosystem")
        );
        assert_eq!(
            DepsError::AmbiguousEcosystem("file.txt".into()).safe_tracing_summary(),
            (None, "ambiguous-ecosystem")
        );
        assert_eq!(
            DepsError::InvalidUri("not a uri".into()).safe_tracing_summary(),
            (None, "invalid-uri")
        );
        assert_eq!(
            DepsError::InvalidOwnerRepo("x".into()).safe_tracing_summary(),
            (None, "invalid-owner-repo")
        );
        assert_eq!(
            DepsError::ChainResolutionHalted.safe_tracing_summary(),
            (None, "chain-resolution-halted")
        );
    }

    /// A `(status, cause)` pair must never itself carry the URL — the whole point of this
    /// method — even when the source error's own `Display` would have.
    #[test]
    fn test_safe_tracing_summary_output_never_contains_the_url() {
        let error = DepsError::HttpStatus {
            url: "https://npm.internal/pkg?token=super-secret-value".into(),
            status: 503,
        };
        let (status, cause) = error.safe_tracing_summary();
        assert_eq!(status, Some(503));
        assert!(!cause.contains("super-secret-value"));
        assert!(!cause.contains("npm.internal"));
    }

    #[test]
    fn test_response_too_large() {
        let error = DepsError::ResponseTooLarge {
            url: "https://example.com/data".into(),
            limit: 32 * 1024 * 1024,
        };
        assert_eq!(
            error.to_string(),
            "response body for https://example.com/data exceeds 33554432 byte limit"
        );
    }

    /// #767: `HttpStatus`'s `Display` is surfaced verbatim through `window/showMessage`
    /// (`deps-lsp`'s fetch-failure toast), so a query-string credential (e.g. an `.npmrc`
    /// `?_authToken=...` value after `${VAR}` expansion) must never reach it.
    #[test]
    fn test_http_status_display_redacts_query_string() {
        let error = DepsError::HttpStatus {
            url: "https://npm.internal/pkg?_authToken=super-secret-value".into(),
            status: 503,
        };
        let message = error.to_string();
        assert!(
            !message.contains("super-secret-value"),
            "message: {message}"
        );
        assert_eq!(
            message,
            "HTTP 503 Service Unavailable for https://npm.internal/pkg"
        );
    }

    /// #767 companion for [`DepsError::RegistryError`], whose `package` field is frequently
    /// populated with a raw URL rather than a package name (`deps-core::cache`'s
    /// `read_body_capped`/`get_cached_with_headers_via`/`post_json`/`get_cached_bytes`).
    #[test]
    fn test_registry_error_display_redacts_query_string() {
        let error = DepsError::RegistryError {
            package: "https://npm.internal/pkg?_authToken=super-secret-value".into(),
            source: reqwest::Client::new()
                .get("not a url")
                .build()
                .unwrap_err()
                .into(),
        };
        let message = error.to_string();
        assert!(
            !message.contains("super-secret-value"),
            "message: {message}"
        );
        assert!(message.starts_with("registry request failed for https://npm.internal/pkg:"));
    }

    /// #767 M1: `RegistryError::package` is documented as a package name, and an npm-scoped
    /// name (leading `@`, no scheme) must never be mangled by the URL redaction meant for
    /// call sites that populate this field with a URL instead — reproduced false positive:
    /// `url_for_tracing`'s unparseable-URL fallback previously misread `@types/node` as
    /// `user@host`-shaped userinfo and rendered `***@types/node`.
    #[test]
    fn test_registry_error_display_does_not_mangle_scoped_package_name() {
        let error = DepsError::RegistryError {
            package: "@types/node".into(),
            source: reqwest::Client::new()
                .get("not a url")
                .build()
                .unwrap_err()
                .into(),
        };
        let message = error.to_string();
        assert!(
            message.starts_with("registry request failed for @types/node:"),
            "message: {message}"
        );
    }

    /// #767: `Offline`'s `Display` also embeds the blocked request URL — same redaction
    /// applies.
    #[test]
    fn test_offline_display_redacts_query_string() {
        let error = DepsError::Offline {
            url: "https://npm.internal/pkg?_authToken=super-secret-value".into(),
        };
        let message = error.to_string();
        assert!(
            !message.contains("super-secret-value"),
            "message: {message}"
        );
    }

    /// #767: `ResponseTooLarge`'s `Display` also embeds the source URL — same redaction
    /// applies.
    #[test]
    fn test_response_too_large_display_redacts_query_string() {
        let error = DepsError::ResponseTooLarge {
            url: "https://npm.internal/pkg?_authToken=super-secret-value".into(),
            limit: 1024,
        };
        let message = error.to_string();
        assert!(
            !message.contains("super-secret-value"),
            "message: {message}"
        );
    }

    /// Code-review follow-up on #767: `DepsError` derives `Debug` no longer — a derived
    /// impl would print `HttpStatus.url`/`Offline.url`/`ResponseTooLarge.url`/
    /// `RegistryError.package` raw, so any `tracing::warn!(?err, ...)`/`{err:?}` call site
    /// (a common, arguably more idiomatic alternative to `%err`) would bypass every
    /// hand-written `Display` redaction above and reintroduce the leak. Covers all four
    /// URL-shaped variants via `{:?}`.
    #[test]
    fn test_debug_redacts_query_string_for_every_url_bearing_variant() {
        let credential_bearing = [
            DepsError::HttpStatus {
                url: "https://npm.internal/pkg?_authToken=super-secret-value".into(),
                status: 503,
            },
            DepsError::Offline {
                url: "https://npm.internal/pkg?_authToken=super-secret-value".into(),
            },
            DepsError::ResponseTooLarge {
                url: "https://npm.internal/pkg?_authToken=super-secret-value".into(),
                limit: 1024,
            },
            DepsError::RegistryError {
                package: "https://npm.internal/pkg?_authToken=super-secret-value".into(),
                source: reqwest::Client::new()
                    .get("not a url")
                    .build()
                    .unwrap_err()
                    .into(),
            },
        ];
        for error in credential_bearing {
            let debug = format!("{error:?}");
            assert!(
                !debug.contains("super-secret-value"),
                "Debug leaked the credential for {error}: {debug}"
            );
        }
    }

    /// #789 S1 regression: destructuring `HttpStatus.url` directly (bypassing `Display`/
    /// `Debug` entirely) must still yield only redacted text — the field's type itself
    /// (`RedactedUrl`, not `String`) is what makes this true, not any redaction step at the
    /// access site. There is no way to get the raw string back out even via direct field
    /// access, because nothing raw was ever stored in the field to begin with.
    #[test]
    fn test_http_status_url_field_is_redacted_even_via_direct_destructure() {
        let error = DepsError::HttpStatus {
            url: RedactedUrl::new("https://npm.internal/pkg?_authToken=super-secret-value"),
            status: 401,
        };
        let DepsError::HttpStatus { url, .. } = error else {
            unreachable!()
        };
        assert_eq!(url.to_string(), "https://npm.internal/pkg");
        assert!(!url.to_string().contains("super-secret-value"));
    }

    /// `Debug` must still show every field for the ordinary, non-URL-bearing variants —
    /// this is a redaction fix, not a summary, so field values unrelated to a URL must
    /// come through unchanged.
    #[test]
    fn test_debug_still_shows_non_url_fields() {
        let error = DepsError::not_found_locally("left-pad", "npm");
        let debug = format!("{error:?}");
        assert!(debug.contains("left-pad"), "debug: {debug}");
        assert!(debug.contains("npm"), "debug: {debug}");
    }

    #[test]
    fn test_invalid_version_req() {
        let error = DepsError::InvalidVersionReq("invalid".into());
        assert_eq!(error.to_string(), "invalid version requirement: invalid");
    }

    #[test]
    fn test_parse_error() {
        let io_err = std::io::Error::new(std::io::ErrorKind::InvalidData, "bad data");
        let error = DepsError::ParseError {
            file_type: "Cargo.toml".into(),
            kind: ParseFailureKind::Malformed,
            source: Box::new(io_err),
        };
        assert!(error.to_string().contains("failed to parse Cargo.toml"));
    }

    #[test]
    fn test_io_error_conversion() {
        let io_err = std::io::Error::new(std::io::ErrorKind::NotFound, "file not found");
        let error: DepsError = io_err.into();
        assert!(error.to_string().contains("I/O error"));
    }

    #[test]
    fn test_unsupported_ecosystem() {
        let error = DepsError::UnsupportedEcosystem(UnsupportedSubject::Id("unknown".into()));
        assert_eq!(error.to_string(), "unsupported ecosystem: unknown");
    }

    #[test]
    fn test_ambiguous_ecosystem() {
        let error = DepsError::AmbiguousEcosystem("file.txt".into());
        assert_eq!(
            error.to_string(),
            "ambiguous ecosystem detection for file: file.txt"
        );
    }

    #[test]
    fn test_invalid_uri() {
        let error = DepsError::InvalidUri("http://example.com".into());
        assert_eq!(error.to_string(), "invalid URI: http://example.com");
    }

    #[test]
    fn test_typed_uri_payloads_redact_credentials_in_display_and_debug() {
        let raw = "https://user:hunter2@host.example/x?token=hunter2";
        for error in [
            DepsError::InvalidUri(raw.into()),
            DepsError::InvalidOwnerRepo(raw.into()),
            DepsError::UnsupportedEcosystem(UnsupportedSubject::Document(raw.into())),
            DepsError::UnsupportedEcosystem(UnsupportedSubject::Id(raw.into())),
        ] {
            let rendered = format!("{error} {error:?}");
            assert!(!rendered.contains("hunter2"), "leaked: {rendered}");
        }
    }

    #[test]
    fn test_offline_error_display_and_predicate() {
        let error = DepsError::Offline {
            url: "https://crates.io/api/v1/crates/serde".into(),
        };
        assert!(error.to_string().contains("offline"));
        assert!(error.is_offline());
        assert!(!error.is_not_found());

        let other = DepsError::Io(std::io::Error::other("boom"));
        assert!(!other.is_offline());
    }

    #[test]
    fn test_package_not_found() {
        let error = DepsError::not_found_locally("flask", "PyPI");
        assert_eq!(error.to_string(), "flask not found on PyPI");
    }

    /// #1209: `PackageNotFound.package` is redacted at construction (via [`RedactedName`]),
    /// so a credential embedded in a manifest's name-shaped field (e.g. Maven property
    /// interpolation producing `group:artifact:secret@host`) must never reach this variant's
    /// `Display`/`Debug` — the sink a server log or an LSP client toast (`window/showMessage`)
    /// reads verbatim.
    #[test]
    fn test_package_not_found_display_redacts_credential_shaped_name() {
        let error = DepsError::not_found_locally(
            "com.example:deploy:AUDITSENTINEL0000@git.internal.corp",
            "Maven Central",
        );
        assert!(
            !error.to_string().contains("AUDITSENTINEL0000"),
            "Display leaked a credential-shaped package name: {error}"
        );
        assert!(
            !format!("{error:?}").contains("AUDITSENTINEL0000"),
            "Debug leaked a credential-shaped package name: {error:?}"
        );
        assert!(error.to_string().contains("git.internal.corp"));
    }

    /// Same sink, `ApiResponse` variant (#1209).
    #[test]
    fn test_api_response_display_redacts_credential_shaped_name() {
        let json_err = serde_json::from_str::<serde_json::Value>("{invalid}").unwrap_err();
        let error = DepsError::ApiResponse {
            package: "com.example:deploy:AUDITSENTINEL0000@git.internal.corp".into(),
            registry: "Maven Central",
            source: json_err,
        };
        assert!(
            !error.to_string().contains("AUDITSENTINEL0000"),
            "Display leaked a credential-shaped package name: {error}"
        );
        assert!(
            !format!("{error:?}").contains("AUDITSENTINEL0000"),
            "Debug leaked a credential-shaped package name: {error:?}"
        );
    }

    #[test]
    fn test_http_status_with_known_reason() {
        let error = DepsError::HttpStatus {
            url: "https://example.com/data".into(),
            status: 404,
        };
        assert_eq!(
            error.to_string(),
            "HTTP 404 Not Found for https://example.com/data"
        );
    }

    #[test]
    fn test_http_status_with_unknown_code() {
        let error = DepsError::HttpStatus {
            url: "https://example.com/data".into(),
            status: 599,
        };
        assert_eq!(error.to_string(), "HTTP 599 for https://example.com/data");
    }

    #[test]
    fn test_api_response_error() {
        let json_err = serde_json::from_str::<serde_json::Value>("{invalid}").unwrap_err();
        let error = DepsError::ApiResponse {
            package: "flask".into(),
            registry: "PyPI",
            source: json_err,
        };
        assert!(
            error
                .to_string()
                .starts_with("failed to parse PyPI response for flask:")
        );
    }

    #[test]
    fn paginated_list_incomplete_is_actionable_with_fixed_message() {
        let incomplete = |reason| DepsError::PaginatedListIncomplete {
            package: "acme.networking".into(),
            registry: "Swift package registry",
            reason,
        };
        assert_eq!(
            incomplete(PaginationStop::PageCap).fetch_failure(),
            FetchFailure::Actionable(
                "registry release list exceeds the page limit; not showing a partial list".into()
            )
        );
        let err = incomplete(PaginationStop::InvalidNextLink);
        assert_eq!(
            err.fetch_failure(),
            FetchFailure::Actionable(
                "registry returned an unusable next-page link; not showing a partial list".into()
            )
        );
        assert_eq!(
            err.safe_tracing_summary(),
            (None, "paginated-list-incomplete")
        );
    }

    #[test]
    fn typed_variants_that_replaced_cache_error_classify_per_variant() {
        let insecure = DepsError::InsecureScheme {
            url: "http://example.com/pkg?token=secret".into(),
        };
        assert_eq!(
            insecure.fetch_failure(),
            FetchFailure::Actionable("registry URL must use https".into())
        );
        assert_eq!(insecure.origin(), ErrorOrigin::Unattributed);
        assert_eq!(insecure.safe_tracing_summary(), (None, "insecure-scheme"));
        assert_matches!(insecure.into_chain_halt(), DepsError::ChainResolutionHalted);

        let transient = [
            (
                DepsError::BudgetExceeded(LookupBudget::Time),
                "budget-exceeded",
            ),
            (
                DepsError::BudgetExceeded(LookupBudget::Scan),
                "budget-exceeded",
            ),
            (DepsError::RecentlyFailed, "recently-failed"),
        ];
        for (error, label) in transient {
            assert_eq!(error.fetch_failure(), FetchFailure::Transient, "{error:?}");
            assert_eq!(error.origin(), ErrorOrigin::Unattributed, "{error:?}");
            assert_eq!(error.safe_tracing_summary(), (None, label), "{error:?}");
        }
    }

    #[test]
    fn host_blocked_by_policy_message_distinguishes_never_a_registry_from_gated() {
        let blocked = |class| DepsError::HostBlockedByPolicy {
            url: "https://10.0.0.5.nip.io/api?token=secret".into(),
            block: BlockedHost::new(class, WorkspaceRegistryAccess::PublicOnly),
        };
        assert_eq!(
            blocked(HostClass::PrivateV4).fetch_failure(),
            FetchFailure::Actionable(format!(
                "registry host resolves to a private (RFC1918) address, blocked by \
                     registries.workspace_registries policy{}",
                BlockedHost::new(HostClass::PrivateV4, WorkspaceRegistryAccess::PublicOnly)
                    .hint_suffix()
            ))
        );
        let at_off = DepsError::HostBlockedByPolicy {
            url: "https://corp.example/".into(),
            block: BlockedHost::new(HostClass::PrivateV4, WorkspaceRegistryAccess::Off),
        };
        assert!(
            !format!("{:?}", at_off.fetch_failure()).contains("DEPS_LSP_PRIVATE_REGISTRY_HOSTS"),
            "the allowlist cannot help at level Off"
        );
        assert_eq!(
            blocked(HostClass::Loopback).fetch_failure(),
            FetchFailure::Actionable(
                "registry host resolves to a loopback address, which is never a registry \
                 under any policy"
                    .into()
            )
        );
        let err = blocked(HostClass::Cgnat);
        assert_eq!(err.safe_tracing_summary(), (None, "host-blocked-by-policy"));
        assert!(!err.is_not_found());
        assert!(!err.to_string().contains("secret"), "{err}");
        assert!(!format!("{err:?}").contains("secret"), "{err:?}");
    }

    #[test]
    fn credential_outside_trusted_prefix_is_actionable_halts_chain_and_redacts_url() {
        let err = DepsError::CredentialOutsideTrustedPrefix {
            url: "https://elsewhere.test/api?token=secret".into(),
        };
        assert_eq!(
            err.to_string(),
            format!(
                "refusing to send a credential to {} outside its trusted prefix",
                RedactedUrl::new("https://elsewhere.test/api?token=secret")
            )
        );
        let FetchFailure::Actionable(hint) = err.fetch_failure() else {
            panic!("a credential outside its trusted prefix is a configuration fault");
        };
        assert!(
            !hint.contains("elsewhere.test") && !hint.contains("secret"),
            "{hint}"
        );
        assert_eq!(err.safe_tracing_summary(), (None, "credential-scope"));
        assert!(!err.is_not_found());
        assert!(!format!("{err} {err:?}").contains("secret"));
        assert_matches!(err.into_chain_halt(), DepsError::ChainResolutionHalted);
    }

    #[test]
    fn into_chain_halt_keeps_policy_block_and_halts_everything_else() {
        let blocked = DepsError::HostBlockedByPolicy {
            url: "https://corp.example/".into(),
            block: BlockedHost::new(HostClass::PrivateV4, WorkspaceRegistryAccess::PublicOnly),
        };
        assert_matches!(
            blocked.into_chain_halt(),
            DepsError::HostBlockedByPolicy { .. }
        );
        assert_matches!(
            DepsError::Io(std::io::Error::other("x")).into_chain_halt(),
            DepsError::ChainResolutionHalted
        );
    }

    /// Exhaustive companion to the doc-test on [`DepsError::fetch_failure`]: every variant
    /// other than [`DepsError::RateLimited`], [`DepsError::ChainResolutionHalted`] and
    /// [`DepsError::PaginatedListIncomplete`] must classify as [`FetchFailure::Transient`] — including [`DepsError::Offline`] (#1295
    /// critic S5: deliberately *not* `Actionable`, see `fetch_failure`'s own comment on that
    /// arm). This is the invariant the doc comment calls security-load-bearing (a future
    /// variant wired to `Actionable` by mistake could leak raw, potentially IP-bearing error
    /// text into a diagnostic), so it must be a real test enumerating every variant, not just a
    /// handful of spot checks. The exempted variants carry no arbitrary payload, only a
    /// fixed, pre-vetted message, so each is safe to be an `Actionable`-producing variant (see
    /// their own docs, and #513's M2 fix for `ChainResolutionHalted`). A
    /// dedicated test above pins `PaginatedListIncomplete`'s fixed messages.
    #[test]
    fn test_fetch_failure_classifies_every_non_rate_limited_variant_as_transient() {
        // A `reqwest::Error` built from an invalid URL — `RequestBuilder::build`
        // is synchronous and fails on URL parsing alone, so this needs no network
        // access or async runtime.
        let reqwest_err = reqwest::Client::new()
            .get("not a valid url")
            .build()
            .unwrap_err();
        let json_err = serde_json::from_str::<serde_json::Value>("{invalid}").unwrap_err();
        let io_err = std::io::Error::new(std::io::ErrorKind::NotFound, "not found");

        let non_rate_limited = [
            DepsError::ParseError {
                file_type: "Cargo.toml".into(),
                kind: ParseFailureKind::Malformed,
                source: Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, "bad")),
            },
            DepsError::RegistryError {
                package: "flask".into(),
                source: reqwest_err.into(),
            },
            DepsError::Io(std::io::Error::other("connection reset")),
            DepsError::not_found_locally("flask", "PyPI"),
            DepsError::HttpStatus {
                url: "https://example.com".into(),
                status: 500,
            },
            DepsError::ApiResponse {
                package: "flask".into(),
                registry: "PyPI",
                source: json_err,
            },
            DepsError::ResponseTooLarge {
                url: "https://example.com".into(),
                limit: 1024,
            },
            DepsError::InvalidVersionReq("bad range".into()),
            DepsError::Io(io_err),
            DepsError::Json(serde_json::from_str::<serde_json::Value>("{bad}").unwrap_err()),
            DepsError::UnsupportedEcosystem(UnsupportedSubject::Id("unknown".into())),
            DepsError::AmbiguousEcosystem("file.txt".into()),
            DepsError::InvalidUri("not a uri".into()),
            DepsError::Offline {
                url: "https://example.com".into(),
            },
        ];

        for error in non_rate_limited {
            assert_eq!(
                error.fetch_failure(),
                FetchFailure::Transient,
                "expected Transient for {error:?}"
            );
        }

        for verified in [RateLimitEvidence::Confirmed, RateLimitEvidence::Inferred] {
            let rate_limited = DepsError::RateLimited {
                message: "set GITHUB_TOKEN to increase the rate limit".into(),
                verified,
                source_status: None,
            };
            assert_eq!(
                rate_limited.fetch_failure(),
                FetchFailure::Actionable("set GITHUB_TOKEN to increase the rate limit".into()),
                "verified={verified:?}"
            );
        }

        assert_eq!(
            DepsError::ChainResolutionHalted.fetch_failure(),
            FetchFailure::Actionable(
                "index unreachable — resolution halted, not falling back to a less-trusted \
                 index"
                    .to_string()
            )
        );
    }

    #[test]
    fn origin_table() {
        let endpoint = [
            DepsError::HttpStatus {
                url: "https://r.example/x".into(),
                status: 500,
            },
            DepsError::ResponseTooLarge {
                url: "https://r.example/x".into(),
                limit: 1,
            },
            DepsError::ChainResolutionHalted,
            DepsError::PaginatedListIncomplete {
                package: "p".into(),
                registry: "gitlab",
                reason: PaginationStop::PageCap,
            },
            DepsError::RateLimited {
                message: "m".into(),
                verified: RateLimitEvidence::Confirmed,
                source_status: Some(429),
            },
            crate::not_found_or(
                DepsError::HttpStatus {
                    url: "https://r.example/x".into(),
                    status: 404,
                },
                "p",
                "npm",
                &[],
            ),
        ];
        for error in endpoint {
            assert_eq!(error.origin(), ErrorOrigin::Endpoint, "{error:?}");
        }

        let unattributed = [
            DepsError::Io(std::io::Error::other("x")),
            DepsError::not_found_locally("p", "npm"),
            DepsError::PaginatedListIncomplete {
                package: "p".into(),
                registry: "gitlab",
                reason: PaginationStop::NoConsistentSnapshot,
            },
            DepsError::rate_limited("m", RateLimitEvidence::Confirmed),
            DepsError::Offline {
                url: "https://r.example/x".into(),
            },
        ];
        for error in unattributed {
            assert_eq!(error.origin(), ErrorOrigin::Unattributed, "{error:?}");
        }
    }

    /// Every `DepsError` variant has a declared origin, so a new variant's class is a decision
    /// made here and not a default.
    #[test]
    fn origin_of_every_remaining_variant() {
        let api = serde_json::from_str::<serde_json::Value>("{bad}").unwrap_err();
        let endpoint = [
            DepsError::ApiResponse {
                package: "p".into(),
                registry: "npm",
                source: api,
            },
            DepsError::PaginatedListIncomplete {
                package: "p".into(),
                registry: "gitlab",
                reason: PaginationStop::InvalidNextLink,
            },
            DepsError::PaginatedListIncomplete {
                package: "p".into(),
                registry: "gitlab",
                reason: PaginationStop::TimeBudget,
            },
        ];
        for error in endpoint {
            assert_eq!(error.origin(), ErrorOrigin::Endpoint, "{error:?}");
        }

        let unattributed = [
            DepsError::parse_error("Cargo.toml", &"bad"),
            DepsError::Io(std::io::Error::other("io")),
            DepsError::Json(serde_json::from_str::<serde_json::Value>("{bad}").unwrap_err()),
            DepsError::InvalidVersionReq("bad".into()),
            DepsError::InvalidPackageName(InvalidPackageName::new("bad")),
            DepsError::UnsupportedEcosystem(UnsupportedSubject::Id("x".into())),
            DepsError::AmbiguousEcosystem("x".into()),
            DepsError::InvalidUri("x".into()),
            DepsError::HostBlockedByPolicy {
                url: "https://r.example/".into(),
                block: BlockedHost::new(HostClass::PrivateV4, WorkspaceRegistryAccess::PublicOnly),
            },
            DepsError::CredentialOutsideTrustedPrefix {
                url: "https://r.example/".into(),
            },
        ];
        for error in unattributed {
            assert_eq!(error.origin(), ErrorOrigin::Unattributed, "{error:?}");
        }
    }

    #[tokio::test]
    async fn a_transport_error_that_is_not_a_builder_error_is_endpoint() {
        let port = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap().port()
        };
        let url = format!("http://127.0.0.1:{port}/pkg");
        let refused = reqwest::Client::new().get(&url).send().await.unwrap_err();
        let error = DepsError::RegistryError {
            package: url.as_str().into(),
            source: refused.into(),
        };

        assert_eq!(error.origin(), ErrorOrigin::Endpoint);
    }

    #[test]
    fn registry_error_origin_follows_the_sanitized_cause() {
        let builder = reqwest::Client::new().get("not a url").build().unwrap_err();
        assert_eq!(
            SanitizedRegistryError::from(builder).origin(),
            ErrorOrigin::Unattributed
        );
        assert_eq!(
            SanitizedRegistryError::from(ResolutionFailure::LookupFailed).origin(),
            ErrorOrigin::Unattributed
        );
    }
}
