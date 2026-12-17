//! `$GOENV` and process-environment discovery, and `GOPROXY`/`GOPRIVATE`/`GONOPROXY` resolution.
//!
//! Go persists `go env -w`-set variables in a single `KEY=VALUE` file (`$GOENV`, defaulting to
//! `os.UserConfigDir()/go/env`) rather than a project manifest — unlike Cargo/npm/PyPI, whose
//! private-registry config lives inside or alongside the workspace being parsed. This module
//! resolves that file once per process (memoized, mtime-gated — see [`GoEnvCache`]) and layers
//! the process environment ([`GoProcessEnv`]) over it with the go command's own precedence: per
//! key, a non-empty process variable beats the `$GOENV` file, and an empty one falls through.
//! The lowest layer is the Go distribution's own `$GOROOT/go.env` defaults file (Go 1.21+), see
//! [`GorootEnvFile`].
//! The result is a [`GoEnvConfig`] consulted by every `go.mod` parse.
//!
//! # Security model (read before touching this module)
//!
//! `$GOENV` and the process environment are user-owned, not workspace-controlled content — but
//! the resolved `GOPROXY` chain still names hosts a cloned repository's dependencies get
//! resolved against, so the same discipline Cargo/npm/PyPI apply carries over:
//!
//! - **No credential-shaped value is ever parsed** (FR-014/NFR-001). [`GoProxyUrl::new`]
//!   rejects any URL carrying `username()`/`password()` outright — there is no `${VAR}`
//!   expansion step for `$GOENV` (unlike npm's `.npmrc`), so [`InvalidEntry::raw`] and every
//!   `tracing::warn!` here name the as-written value with any embedded userinfo (and, via
//!   [`deps_core::net_policy::RedactedUrl`], query string/fragment) redacted first.
//! - **FR-009's per-hop fail-closed rule is the load-bearing security invariant.** An invalid
//!   `GOPROXY` hop is dropped when other valid hops remain; only when every hop is invalid does
//!   the whole chain fail closed to [`deps_core::parser::DependencySource::CustomRegistry`].
//!   Neither case ever falls back to `proxy.golang.org` — see
//!   [`GoEnvConfig::resolve_source_for`].
//! - **FR-008's `GOPRIVATE` bypass never reaches a configured proxy hop at all** — a module
//!   whose path matches a `GOPRIVATE` glob resolves straight to the `direct` terminal hop,
//!   regardless of what `GOPROXY` is configured to. See [`GoEnvConfig::resolve_source_for`].
//!
//! See `specs/034-go-goproxy-private-registry/spec.md` FR-001–FR-016 for the design this module
//! implements.

use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use deps_core::EcosystemId;
use deps_core::config_trust::{
    EnvPath, OperatorEnvName, OperatorEnvValue, OperatorEnvVar, OperatorPath, PathExecutable,
};
use deps_core::net_policy::{
    BlockedHost, BlockedHostReason, DeclaredRegistry, EnvSource, OperatorRegistries, ProcessEnv,
    RedactedUrl, RegistryAccessPolicy, RegistryRejectionReason, RegistryUrlKind,
    ValidatedRegistryUrl,
};
use deps_core::parser::DependencySource;

use crate::gowork::GoWorkSetting;

/// Why a candidate `GOPROXY` hop URL failed [`GoProxyUrl::new`]'s validation.
///
/// An alias of the shared [`deps_core::net_policy::IndexUrlError`] — see that type's docs for
/// the variants and their wording.
pub use deps_core::net_policy::IndexUrlError as GoProxyUrlError;

/// [`deps_core::net_policy::RegistryUrlKind`] marker selecting Go's validation rules for
/// [`GoProxyUrl`] (issue #959) — the only kind with [`RegistryUrlKind::REJECT_QUERY_FRAGMENT`]
/// set.
pub enum GoProxyKind {}

impl deps_core::net_policy::private::Sealed for GoProxyKind {}

impl RegistryUrlKind for GoProxyKind {
    const ECOSYSTEM: EcosystemId = EcosystemId::Go;
    /// F3 (spec 034 review): every request URL is built by appending
    /// `/{module}/@v/...`/`/{module}/@latest` after this normalized base
    /// (`crate::registry::versions_list_url_at` and friends) — a hop carrying a query string or
    /// fragment has no well-defined append point (`https://host/?tok=x` would silently become
    /// `https://host/?tok=x/github.com/.../@v/list`, an entirely different — and likely
    /// 404ing — request than intended), so it is rejected here rather than joined incorrectly.
    const REJECT_QUERY_FRAGMENT: bool = true;
    type Error = GoProxyUrlError;
}

/// A validated, normalized, https-only Go module proxy URL with no embedded userinfo.
///
/// Mirrors `deps_pypi::config::PypiIndexUrl`/`deps_npm::config::NpmRegistryIndex`. An alias of
/// the shared [`deps_core::net_policy::ValidatedRegistryUrl`] (issue #959) — see that type's
/// docs for the implementation every ecosystem's validated-URL newtype now shares, and
/// [`GoProxyKind`] for this kind's Go-specific query/fragment rejection rule.
///
/// # Examples
///
/// ```
/// use deps_core::net_policy::RegistryAccessPolicy;
/// use deps_go::config::GoProxyUrl;
///
/// let policy = RegistryAccessPolicy::default();
/// assert!(GoProxyUrl::new("https://goproxy.mycorp.example", &policy).is_ok());
/// assert!(GoProxyUrl::new("http://goproxy.mycorp.example", &policy).is_err());
/// assert!(GoProxyUrl::new("https://user:pass@goproxy.mycorp.example", &policy).is_err());
/// ```
///
/// The normalized proxy URL never carries a trailing `/` — matches the `{base}/{module}/@v/...`
/// join convention `crate::registry` already uses for `PROXY_BASE`.
pub type GoProxyUrl = ValidatedRegistryUrl<GoProxyKind>;

/// One `GOPROXY` chain entry (FR-002): either a validated proxy URL, or one of the two
/// sentinel values `go help goproxy` defines.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GoProxyHop {
    /// A validated, fetchable proxy host with the trust the operator-file rule gave it.
    Url(DeclaredRegistry<GoProxyKind>),
    /// `direct`: resolve straight from the VCS host — phase 1 has no direct-VCS resolution
    /// mechanism (see this crate's module docs / spec FR-006), so this is a fail-closed
    /// terminal hop that never issues a network request.
    Direct,
    /// `off`: disallow all downloads for the affected module (FR-004) — a fail-closed
    /// terminal hop, identical in observable behavior to [`Self::Direct`].
    Off,
    /// The single hop of the fixed `GOPRIVATE`/`GONOPROXY`/`GONOSUMDB` bypass chain — behaves
    /// like [`Self::Direct`] but is distinct so a lookup can report the real bypass reason.
    /// Never produced by parsing a `GOPROXY` value.
    PrivateBypass,
}

/// A present-but-unusable `GOPROXY` hop — an invalid URL or a policy-blocked host (FR-009).
///
/// Carries the raw value as written, **with any embedded userinfo and query string/fragment
/// redacted** (#767 S2a extends the original userinfo-only redaction), so
/// [`GoEnvConfig::resolve_source_for`] can build a
/// [`DependencySource::CustomRegistry`] when every hop in a chain is invalid, or log a warning
/// naming a dropped hop, without ever holding or surfacing the credential itself.
///
/// An alias of the shared [`deps_core::net_policy::InvalidEntry`] (issue #959). Output-only: a
/// caller builds one only via [`deps_core::net_policy::InvalidEntry::new`]/
/// [`deps_core::net_policy::InvalidEntry::logged`], never a struct literal.
pub type InvalidEntry = deps_core::net_policy::InvalidEntry<GoProxyUrlError>;

/// Parses and validates one `,`-or-`|`-separated `GOPROXY` chain entry (FR-002), logging a
/// `tracing::warn!` naming the raw value (redacted — see
/// [`deps_core::net_policy::RedactedUrl`]) on failure.
fn parse_hop(
    raw: &str,
    operator: &OperatorRegistries,
    policy: &RegistryAccessPolicy,
    source: GoSettingSource,
) -> Result<GoProxyHop, InvalidEntry> {
    match raw {
        "direct" => Ok(GoProxyHop::Direct),
        "off" => Ok(GoProxyHop::Off),
        _ => operator
            .classify::<GoProxyKind>(raw, raw, policy)
            .map(GoProxyHop::Url)
            .map_err(|reason| {
                InvalidEntry::logged(
                    raw,
                    reason,
                    GoProxyKind::ECOSYSTEM,
                    source.hop_rejection_message(),
                )
            }),
    }
}

/// Where a Go setting came from, so a rejected `GOPROXY` hop names the layer to fix.
///
/// Exhaustive: these are the only layers read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GoSettingSource {
    /// The process environment (an exported variable).
    ProcessEnv,
    /// The user `$GOENV` file (`go env -w`).
    GoenvFile,
    /// The Go distribution's `$GOROOT/go.env` defaults file.
    GorootEnv,
}

impl GoSettingSource {
    const fn hop_rejection_message(self) -> &'static str {
        match self {
            Self::ProcessEnv => "GOPROXY hop from the process environment failed validation",
            Self::GoenvFile => "GOPROXY hop from $GOENV failed validation",
            Self::GorootEnv => "GOPROXY hop from $GOROOT/go.env failed validation",
        }
    }
}

/// Which fallback rule governs a `GOPROXY` chain hop's failure (spec 034 S2).
///
/// `go help goproxy` and Go's own `modfetch/proxy.go` give `,` and `|` genuinely different
/// semantics — this crate's `,`-and-`|`-both-fall-through-on-not-found first cut collapsed
/// that distinction; see [`GoRegistry::get_versions_chained`](crate::registry::GoRegistry)
/// (registry.rs) for where this is consulted.
///
/// **Exhaustive** (issue #769): a fallback rule fixed by Go's own `,`/`|` GOPROXY separator
/// grammar — Go itself defines exactly these two separators, so a third variant here would
/// mean Go changed its own grammar, which should be a deliberate, compile-time-visible update
/// to every consuming match site, not a silent wildcard fallthrough.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainSeparator {
    /// `,`: fall through to the next hop only on an explicit not-found response (`404`/`410`)
    /// — a transport failure (timeout, connection error, 5xx) is terminal for the whole
    /// chain.
    NotFoundOnly,
    /// `|`: fall through to the next hop on *any* error, including a transport failure.
    AnyError,
}

impl ChainSeparator {
    /// Stable string form for [`GoProxyChain::keyed`]'s hash — deliberately independent of
    /// [`Debug`](std::fmt::Debug)/the variant name, so renaming a variant (a cosmetic,
    /// no-compiler-signal change) never silently changes every `go-proxy` chain key.
    const fn as_key_str(self) -> &'static str {
        match self {
            Self::NotFoundOnly => "not-found-only",
            Self::AnyError => "any-error",
        }
    }
}

/// One fully-resolved, ready-to-register `GOPROXY` chain — produced by
/// [`GoEnvConfig::goproxy_chain`], consumed by `GoRegistry::register_alternate`.
///
/// Output-only: constructed internally by [`GoEnvConfig::goproxy_chain`], never by external
/// code — no constructor is provided.
#[non_exhaustive]
#[derive(Debug, Clone, Default)]
pub struct GoProxyChain {
    /// Opaque, composite identity — becomes both the router's `alternates` map key and the
    /// `DependencySource::AlternateRegistry.index` value. A hashed token produced by
    /// [`deps_core::hash_routing_key`] (`"go-proxy"`) over the ordered hop values, mirroring
    /// `deps_pypi::config::ResolvedChain::key`'s "opaque routing key" widening of
    /// `AlternateRegistry.index`'s contract.
    pub key: String,
    /// Ordered, already-validated hops (FR-002/FR-005 declaration order preserved). Never
    /// empty — see [`GoEnvConfig::goproxy_chain`]'s zero-hop handling. Truncated after the
    /// first [`GoProxyHop::Direct`]/[`GoProxyHop::Off`] entry: both are terminal by
    /// definition (FR-004/FR-006), so any hop declared after one is unreachable and dropped
    /// at parse time rather than carried into the registered chain.
    pub hops: Vec<GoProxyHop>,
    /// `separators[i]` is the fallback rule governing the transition from `hops[i]` to
    /// `hops[i + 1]` (spec 034 S2) — `hops.len().saturating_sub(1)` entries when produced by
    /// `parse_goproxy`. A shorter (or empty, `Default`) vector — every hand-constructed test
    /// chain, and the single-hop `GOPRIVATE`-bypass chain — defaults every unspecified
    /// transition to [`ChainSeparator::NotFoundOnly`], preserving this feature's original
    /// (comma-only) behavior.
    pub separators: Vec<ChainSeparator>,
}

impl GoProxyChain {
    /// Whether this is the go command's built-in default chain: the public proxy, then `direct`,
    /// joined by `,`.
    fn is_stock_default(&self) -> bool {
        matches!(
            (self.hops.as_slice(), self.separators.as_slice()),
            ([GoProxyHop::Url(url), GoProxyHop::Direct], [ChainSeparator::NotFoundOnly])
                if url.as_str() == GO_DEFAULT_PROXY_URL
        )
    }

    fn keyed(hops: Vec<GoProxyHop>, separators: Vec<ChainSeparator>) -> Self {
        let hop_parts = hops.iter().map(|hop| match hop {
            GoProxyHop::Url(url) => url.as_str(),
            GoProxyHop::Direct => "direct",
            GoProxyHop::Off => "off",
            GoProxyHop::PrivateBypass => "private-bypass",
        });
        let sep_parts = separators.iter().map(|sep| sep.as_key_str());
        let key = deps_core::hash_routing_key("go-proxy", hop_parts.chain(sep_parts));
        Self {
            key,
            hops,
            separators,
        }
    }
}

/// Fixed routing key for the `GOPRIVATE`-bypass chain (FR-008).
///
/// A single [`GoProxyHop::Direct`] hop, registered once whenever the effective `GONOPROXY`
/// (defaulting to `GOPRIVATE`) declares a usable pattern, regardless of what (if anything)
/// `GOPROXY` is configured to. Content never varies, so a fixed key (rather than a hash) is
/// sufficient and stable across re-parses.
pub const GOPRIVATE_CHAIN_KEY: &str = "go-private:direct";

/// Everything captured when [`parse_goproxy`] finds no usable hop in a `GOPROXY` chain
/// (FR-009).
///
/// `for_resolution` is the *first* invalid hop encountered, in declaration order — unchanged
/// from the pre-#958 behavior [`GoEnvConfig::resolve_source_for`] relies on to build the
/// fail-closed `CustomRegistry` source. `first_blocked` is tracked **independently**: the
/// first hop (again in declaration order, regardless of whether it is also `for_resolution`)
/// rejected specifically for [`GoProxyUrlError::BlockedHost`]. Two separate fields rather than
/// reusing `for_resolution` for both purposes, because an earlier hop invalid for an unrelated
/// reason (malformed URL, non-`https` scheme, userinfo) must never mask a *later* hop's policy
/// block from [`GoEnvConfig::blocked_class`] — e.g. `GOPROXY=http://a.example,https://b.example`
/// under a policy blocking `b.example`: `for_resolution` names `a.example` (`NotHttps`, checked
/// first), but `first_blocked` still names `b.example` (code-review fix, #958).
#[derive(Debug, Clone)]
struct GoProxyChainFailure {
    for_resolution: InvalidEntry,
    first_blocked: Option<(BlockedHost, RedactedUrl)>,
    source: GoSettingSource,
}

/// Parses a raw `GOPROXY` value (FR-002) into either a non-empty [`GoProxyChain`], or — when
/// every declared hop turned out invalid — a [`GoProxyChainFailure`], so the caller can fail
/// the whole chain closed to `CustomRegistry` (FR-009) rather than silently falling back to
/// the default public chain.
///
/// Tracks which separator (`,`/`|`) preceded each entry (spec 034 S2) so the resulting
/// [`GoProxyChain::separators`] preserves Go's own distinction between the two — a manual
/// scan rather than `str::split([',', '|'])`, which would discard exactly that information.
///
/// When one or more invalid entries (FR-009) are dropped between two surviving hops, the
/// separators spanning them are merged rather than the surviving-hop-adjacent one silently
/// winning: the more permissive separator (`AnyError`/`|`) wins the merged transition (issue
/// #564). E.g. `a|invalid,c` records `|` (the separator the user wrote before the dropped
/// entry), not `,` (the separator that happened to follow it) — a user-written `|` must never
/// be silently downgraded to `,` just because the entry it preceded turned out invalid.
// `idx` comes from `find([',', '|'])`, both ASCII bytes, so both slice bounds are always
// char boundaries.
fn parse_goproxy(
    raw: &str,
    operator: &OperatorRegistries,
    policy: &RegistryAccessPolicy,
    source: GoSettingSource,
) -> Result<GoProxyChain, GoProxyChainFailure> {
    let mut hops: Vec<GoProxyHop> = Vec::new();
    let mut separators: Vec<ChainSeparator> = Vec::new();
    let mut first_invalid: Option<InvalidEntry> = None;
    let mut first_blocked: Option<(BlockedHost, RedactedUrl)> = None;
    // The separator(s) spanning every entry seen since the last surviving hop (or the start
    // of the chain) — `None` until the first separator is seen. When this spans one or more
    // dropped invalid entries, it accumulates via most-permissive-wins (`AnyError` beats
    // `NotFoundOnly`) rather than being overwritten by the latest separator seen.
    let mut pending_sep: Option<ChainSeparator> = None;

    let mut remaining = raw;
    loop {
        let (entry, trailing_sep, rest) = match remaining
            .char_indices()
            .find(|&(_, c)| c == ',' || c == '|')
        {
            Some((idx, c)) => {
                let sep = if c == '|' {
                    ChainSeparator::AnyError
                } else {
                    ChainSeparator::NotFoundOnly
                };
                #[expect(
                    clippy::string_slice,
                    reason = "`idx` is the offset of an ASCII separator"
                )]
                let (head, tail) = (&remaining[..idx], &remaining[idx + 1..]);
                (head, Some(sep), tail)
            }
            None => (remaining, None, ""),
        };

        let trimmed = entry.trim();
        if !trimmed.is_empty() {
            match parse_hop(trimmed, operator, policy, source) {
                Ok(hop) => {
                    let terminal = matches!(hop, GoProxyHop::Direct | GoProxyHop::Off);
                    if !hops.is_empty() {
                        separators.push(pending_sep.unwrap_or(ChainSeparator::NotFoundOnly));
                    }
                    // Fresh start for the transition leading out of this surviving hop.
                    pending_sep = None;
                    hops.push(hop);
                    if terminal {
                        // FR-004/FR-006: everything after a terminal hop is unreachable.
                        break;
                    }
                }
                Err(invalid) => {
                    if first_blocked.is_none()
                        && let Some(host) = invalid.reason.blocked_host()
                    {
                        first_blocked = Some((host, invalid.raw.clone()));
                    }
                    if first_invalid.is_none() {
                        first_invalid = Some(invalid);
                    }
                }
            }
        }

        let Some(sep) = trailing_sep else {
            break;
        };
        pending_sep = Some(match pending_sep {
            Some(ChainSeparator::AnyError) => ChainSeparator::AnyError,
            _ => sep,
        });
        remaining = rest;
    }

    if hops.is_empty() {
        let for_resolution = first_invalid.unwrap_or_else(|| {
            let redacted = RedactedUrl::new(raw);
            InvalidEntry::new(redacted.clone(), GoProxyUrlError::InvalidUrl(redacted))
        });
        Err(GoProxyChainFailure {
            for_resolution,
            first_blocked,
            source,
        })
    } else {
        Ok(GoProxyChain::keyed(hops, separators))
    }
}

/// Upper bound on a single `GOPRIVATE` glob pattern's length (spec 034 perf fix). `$GOENV` is
/// not length-limited elsewhere, and a legitimate module-path-prefix glob has no reason to
/// approach this size — an oversized pattern is treated the same as a malformed one (never
/// compiled, never matches) rather than rejected with an error, matching the existing
/// "malformed pattern never panics, just doesn't match" contract.
const MAX_GLOB_PATTERN_LENGTH: usize = 256;

/// One compiled `GOPRIVATE` glob pattern token — see `compile_glob`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum GlobToken {
    /// `*`: matches any run of zero or more non-`/` characters.
    Star,
    /// `?`: matches exactly one non-`/` character.
    Any,
    /// A literal character (including a literal `/`, the segment separator).
    Literal(char),
    /// `[...]`/`[^...]`: matches exactly one character against a set of literals/ranges.
    Class {
        negate: bool,
        entries: Vec<ClassEntry>,
    },
}

/// One entry inside a `[...]` character class.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ClassEntry {
    Char(char),
    Range(char, char),
}

impl GlobToken {
    /// Whether this (non-[`Self::Star`]) token matches `c`. Panics if called on `Star` — the
    /// caller (`tokens_match`) always handles `Star` separately before reaching this.
    fn matches_char(&self, c: char) -> bool {
        match self {
            Self::Star => unreachable!("Star is matched by the caller, never directly"),
            Self::Any => c != '/',
            Self::Literal(l) => *l == c,
            Self::Class { negate, entries } => {
                let matched = entries.iter().any(|e| match e {
                    ClassEntry::Char(ch) => *ch == c,
                    ClassEntry::Range(lo, hi) => (*lo..=*hi).contains(&c),
                });
                matched != *negate
            }
        }
    }
}

/// One `GOPRIVATE`/`GONOPROXY`-style glob pattern (FR-007).
///
/// Matched against a module path per Go's own `GlobsMatchPath` + `path.Match` semantics (`go
/// help goprivate`): only the pattern's own number of `/`-separated elements is compared
/// against the module path's leading elements, then matched with shell-glob syntax (`*`, `?`,
/// `[...]`/`[^...]`) that never crosses a `/`.
///
/// Compiles its pattern once at construction into a token sequence, matched by the iterative
/// `tokens_match` rather than naive recursive backtracking — a naive backtracking
/// implementation is exponential (`O(2^n)`) on an adversarial pattern like many consecutive
/// `*`s against a non-matching text (spec 034 perf review finding: 15 stars took ~19s, 20
/// timed out); the token/iterative-pointer approach used here is `O(pattern length * matched
/// text length)`, the same bound the classic "wildcard matching" two-pointer algorithm gives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlobPattern {
    /// The pattern as written — used only to count `/`-separated elements for the
    /// segment-truncation step in [`Self::matches`]; matching itself always goes through
    /// `Self::tokens`.
    raw: String,
    /// Precompiled once at construction (see `compile_glob`). `None` for a malformed
    /// (unterminated `[` character class, issue #568; or a trailing unescaped `\`) or
    /// oversized (see `MAX_GLOB_PATTERN_LENGTH`) pattern — never matches any text, mirroring
    /// `path.Match`'s own `ErrBadPattern` degrading to "no match". A reversed `[lo-hi]`
    /// character-class range (`lo > hi`, issue #570) does **not** invalidate the whole
    /// pattern — verified empirically against go1.25.5's own `path.Match`, which returns
    /// `err == nil` for a reversed range and treats it as an always-empty (never-matching)
    /// range while the rest of the class and pattern are still evaluated normally; `tokens`
    /// stays `Some(...)` in that case, only a `tracing::warn!` fires for observability.
    tokens: Option<Vec<GlobToken>>,
}

impl GlobPattern {
    /// Wraps and compiles `raw` — no validation surfaced to the caller, matching
    /// `path.Match`'s own behavior (a malformed or oversized pattern simply never matches, per
    /// `Self::tokens`'s doc). Rejection paths log a `tracing::warn!`: an oversized pattern
    /// (spec 034 follow-up F6, issue #559) here, and a malformed pattern (unterminated `[`
    /// character class, issue #568) inside `compile_glob` — both invalidate the whole pattern.
    /// A reversed `[lo-hi]` range (issue #570) also logs a `tracing::warn!` inside
    /// `compile_glob`, but — matching Go's own `path.Match` — does not invalidate the
    /// pattern; see `Self::tokens`'s doc. Unlike a malformed `GOPROXY` hop, a `GOPRIVATE`
    /// pattern that never matches fails **open** on confidentiality (the module it should
    /// have hidden from the public proxy routes there instead), so these cases must be
    /// visible rather than silent.
    #[must_use]
    pub fn new(raw: &str) -> Self {
        let tokens = if raw.len() > MAX_GLOB_PATTERN_LENGTH {
            tracing::warn!(
                pattern_length = raw.len(),
                max_length = MAX_GLOB_PATTERN_LENGTH,
                "GOPRIVATE pattern exceeds max length; it will never match, so affected modules \
                 route to the public proxy instead of being treated as private"
            );
            None
        } else {
            compile_glob(raw)
        };
        Self {
            raw: raw.to_string(),
            tokens,
        }
    }

    /// Whether `module_path` matches this pattern (FR-008).
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_go::config::GlobPattern;
    ///
    /// let pattern = GlobPattern::new("git.mycorp.example/*");
    /// assert!(pattern.matches("git.mycorp.example/internal/auth"));
    /// assert!(!pattern.matches("github.com/other/repo"));
    /// ```
    // `i` is a byte index that holds ASCII `b'/'`, so it is always a char boundary.
    #[must_use]
    pub fn matches(&self, module_path: &str) -> bool {
        let Some(tokens) = &self.tokens else {
            return false;
        };
        let elements = self.raw.matches('/').count() + 1;
        let mut slashes_seen = 0usize;
        let mut cut_at = None;
        for (i, b) in module_path.bytes().enumerate() {
            if b == b'/' {
                slashes_seen += 1;
                if slashes_seen == elements {
                    cut_at = Some(i);
                    break;
                }
            }
        }
        let prefix = match cut_at {
            #[expect(
                clippy::string_slice,
                reason = "`cut_at` is the offset of an ASCII `/`"
            )]
            Some(i) => &module_path[..i],
            None if slashes_seen + 1 == elements => module_path,
            None => return false,
        };
        let text: Vec<char> = prefix.chars().collect();
        tokens_match(tokens, &text)
    }
}

/// Compiles `pattern` (Go's `path.Match` glob syntax) into a token sequence for
/// `tokens_match`. Returns `None` for an unterminated `[...]` character class (issue #568) or
/// a trailing unescaped `\` — the whole pattern is then permanently non-matching (see
/// `GlobPattern::tokens`'s doc), the same outcome the old recursive matcher produced for the
/// unterminated-class case (it just failed the match at that point instead of failing to
/// compile). Also logs a `tracing::warn!` in each case, for the same
/// fail-open-on-confidentiality reason `GlobPattern::new`'s oversized-pattern guard already
/// logs one — these rejection paths previously failed silently.
///
/// A reversed `[lo-hi]` range where `lo > hi` (issue #570 — e.g. `[c-a]`) does **not** reject
/// the pattern: empirically, go1.25.5's own `path.Match` returns `err == nil` for a reversed
/// range too, parsing it as an always-empty range (no character ever satisfies `lo <= c <=
/// hi`) while the rest of the class — other entries, negation — is evaluated normally (e.g.
/// `[^c-a]` still matches every character, since its one, always-empty, entry never matches).
/// Rust's own `(lo..=hi).contains` is equally empty for `lo > hi`, so `matches_char` already
/// gets this right without special-casing; `compile_glob` only adds a `tracing::warn!` here
/// for observability. A degenerate `lo == hi` single-char range (e.g. `[a-a]`) is valid and
/// unaffected.
///
/// A `\` escapes the next character, matching it literally (`path.Match` semantics) — both
/// outside a class (this loop) and inside one (`read_class_char`, so `\]`, `\-`, `\\` etc.
/// work as literals rather than a class terminator, range separator, or bare backslash). This
/// also fixes a #568 side effect where `repo\[x` (a literal `[` per Go) was misparsed as an
/// unterminated class.
// `chars[i]` is guarded by `i < chars.len()` and `chars[j]` by `j < chars.len()`, both from
// their enclosing loop conditions.
//
// The three `tracing::warn!`s below log `pattern` through `RedactedUrl::new`, which truncates
// at the first `?`/`#` (issue #822) — but `?` is also this glob dialect's own `GlobToken::Any`
// wildcard, so a malformed pattern containing one (e.g. `corp.example/repo?/pkg[abc`) logs a
// truncated prefix that no longer shows the actual defect location. Deliberate: security
// (never risk a credential-bearing query-string-shaped suffix reaching the log) over
// observability here.
fn compile_glob(pattern: &str) -> Option<Vec<GlobToken>> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut tokens = Vec::with_capacity(chars.len());
    let mut i = 0;
    while let Some(&current) = chars.get(i) {
        match current {
            '*' => {
                tokens.push(GlobToken::Star);
                i += 1;
            }
            '?' => {
                tokens.push(GlobToken::Any);
                i += 1;
            }
            '\\' => {
                let Some(&escaped) = chars.get(i + 1) else {
                    tracing::warn!(
                        pattern = %RedactedUrl::new(pattern),
                        "GOPRIVATE pattern ends with a trailing unescaped '\\'; it will never \
                         match, so affected modules route to the public proxy instead of being \
                         treated as private"
                    );
                    return None; // dangling escape -> whole pattern invalid
                };
                tokens.push(GlobToken::Literal(escaped));
                i += 2;
            }
            '[' => {
                let negate = chars.get(i + 1) == Some(&'^');
                let class_start = if negate { i + 2 } else { i + 1 };
                let mut j = class_start;
                let mut entries = Vec::new();
                while chars.get(j).is_some_and(|&c| c != ']' || j == class_start) {
                    let (lo, lo_len) = read_class_char(&chars, j);
                    let after_lo = j + lo_len;
                    if chars.get(after_lo) == Some(&'-')
                        && chars.get(after_lo + 1).is_some_and(|&c| c != ']')
                    {
                        let (hi, hi_len) = read_class_char(&chars, after_lo + 1);
                        if lo > hi {
                            // Go's own `path.Match` (verified empirically against go1.25.5)
                            // does not reject a reversed range either: it's parsed as an
                            // always-empty range that simply never matches any character,
                            // while the rest of the class (other entries, negation) still
                            // behaves normally — so this only logs for observability rather
                            // than invalidating the whole pattern.
                            tracing::warn!(
                                pattern = %RedactedUrl::new(pattern),
                                "GOPRIVATE pattern has a reversed '[' character-class range \
                                 (lo > hi); that range can never match any character, but the \
                                 rest of the pattern is still evaluated normally, matching Go's \
                                 own path.Match behavior"
                            );
                        }
                        entries.push(ClassEntry::Range(lo, hi));
                        j = after_lo + 1 + hi_len;
                    } else {
                        entries.push(ClassEntry::Char(lo));
                        j = after_lo;
                    }
                }
                if chars.get(j) != Some(&']') {
                    tracing::warn!(
                        pattern = %RedactedUrl::new(pattern),
                        "GOPRIVATE pattern has an unterminated '[' character class; it will \
                         never match, so affected modules route to the public proxy instead of \
                         being treated as private"
                    );
                    return None; // unterminated class -> whole pattern invalid
                }
                tokens.push(GlobToken::Class { negate, entries });
                i = j + 1;
            }
            c => {
                tokens.push(GlobToken::Literal(c));
                i += 1;
            }
        }
    }
    Some(tokens)
}

/// Reads one character-class member starting at `chars[j]`, honoring a `\`-escape (`path.Match`
/// semantics apply inside `[...]` too — e.g. `\]`, `\-`, `\\` are literal, not a class
/// terminator, range separator, or bare backslash respectively). Returns the member's char and
/// how many source chars it consumed (1, or 2 for an escape pair). A trailing `\` with nothing
/// left to escape is returned as a literal `\` of length 1 — the enclosing loop then reaches
/// end-of-input without a closing `]`, which the caller's existing unterminated-class check
/// already handles.
// Both callers bound `j`: the class loop's `j < chars.len()` condition, and the range arm's
// `chars.get(after_lo + 1).is_some_and(..)` guard.
fn read_class_char(chars: &[char], j: usize) -> (char, usize) {
    #[expect(
        clippy::indexing_slicing,
        reason = "both callers bound `j` by `chars.len()`"
    )]
    let current = chars[j];
    if current == '\\'
        && let Some(&escaped) = chars.get(j + 1)
    {
        return (escaped, 2);
    }
    (current, 1)
}

/// Iterative glob matcher (spec 034 perf fix) — the classic two-pointer "wildcard matching"
/// algorithm, generalized from `*`-only to this crate's full token set (`?`/`[...]`).
/// `O(tokens.len() * text.len())` worst case, never exponential: each mismatch either advances
/// `si` (bounded by `text.len()`) or terminates immediately (no star to retry), so the total
/// number of loop iterations is bounded by `text.len()` restarts times `tokens.len()` work per
/// restart, not `2^n`.
///
/// A `GlobToken::Star` never "jumps over" a `/` — matches `GlobToken::Star`'s
/// doc and the previous recursive implementation's identical rule (a private module path's
/// segment boundaries must stay meaningful to the glob).
fn tokens_match(tokens: &[GlobToken], text: &[char]) -> bool {
    let mut ti = 0usize;
    let mut si = 0usize;
    // (token index right after the star, text index the star currently "starts consuming
    // from") — `None` until the first `*` is encountered.
    let mut star: Option<(usize, usize)> = None;

    while si < text.len() {
        if matches!(tokens.get(ti), Some(GlobToken::Star)) {
            star = Some((ti + 1, si));
            ti += 1;
            continue;
        }
        if tokens
            .get(ti)
            .is_some_and(|tok| text.get(si).is_some_and(|&c| tok.matches_char(c)))
        {
            ti += 1;
            si += 1;
            continue;
        }
        match star {
            Some((next_ti, star_si)) if text.get(star_si).is_some_and(|&c| c != '/') => {
                let new_si = star_si + 1;
                star = Some((next_ti, new_si));
                ti = next_ti;
                si = new_si;
            }
            _ => return false,
        }
    }
    while matches!(tokens.get(ti), Some(GlobToken::Star)) {
        ti += 1;
    }
    ti == tokens.len()
}

/// What the effective `GOSUMDB` says about the content a proxy serves.
///
/// Classified by the first whitespace-separated token's name (`sum.golang.org[+key] [url]`, so the
/// documented sumdb-proxy form stays [`Self::Public`]). Anything that is not the public
/// checksum database, or its `sum.golang.google.cn` mirror, is conservative: a private checksum
/// database proves nothing about public content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum GoSumDb {
    /// Unset, `sum.golang.org` or `sum.golang.google.cn`: downloads are verified against the
    /// public checksum database.
    #[default]
    Public,
    /// `off`: no checksum verification.
    Off,
    /// Any other checksum database.
    Custom,
}

impl GoSumDb {
    fn parse(value: &str) -> Self {
        let name = value
            .split_whitespace()
            .next()
            .map(|token| token.split_once('+').map_or(token, |(name, _key)| name));
        match name {
            Some("sum.golang.org" | "sum.golang.google.cn") => Self::Public,
            Some("off") => Self::Off,
            Some(_) | None => Self::Custom,
        }
    }
}

/// Resolved `$GOENV` + process-environment configuration (FR-001–FR-008), consulted
/// per-dependency via [`Self::resolve_source_for`].
#[derive(Debug, Default)]
pub struct GoEnvConfig {
    /// `None` when neither the process environment nor `$GOENV` declares a `GOPROXY` override
    /// (FR-003/US-005: every dependency keeps resolving to plain
    /// [`DependencySource::Registry`], byte-identical to today).
    goproxy: Option<Result<GoProxyChain, GoProxyChainFailure>>,
    /// Effective `GONOPROXY` (first non-empty of env `GONOPROXY`, file `GONOPROXY`, env
    /// `GOPRIVATE`, file `GOPRIVATE`): the modules fetched directly, bypassing `GOPROXY`.
    noproxy: Vec<GlobPattern>,
    /// Effective `GOPRIVATE` (env, else file): modules that never reach a public service.
    private: Vec<GlobPattern>,
    /// Effective `GONOSUMDB`, defaulting to `GOPRIVATE` like `GONOPROXY`.
    nosumdb: Vec<GlobPattern>,
    sumdb: GoSumDb,
    /// `GOPRIVATE`/`GONOPROXY`/`GONOSUMDB` patterns of a `go.env` found through `PATH`
    /// ([`GorootEnvFile::PathLookup`]). Never merged into the trusted lists above: they can only
    /// mark a module unverified, never hide a trusted match.
    untrusted: Vec<GlobPattern>,
    /// `$GOENV` exists but could not be read, so whatever it keeps private is unknown.
    env_unreadable: bool,
}

/// Non-URL label of the `CustomRegistry` source given to a module matched only by an untrusted
/// `PATH`-derived `go.env`; no request is ever made for it.
const PATH_GOENV_LABEL: &str = "go.env found through PATH (untrusted)";

/// Non-URL label of the `CustomRegistry` source given to every module while `$GOENV` exists but
/// cannot be read: it may declare any of them private.
const UNREADABLE_GOENV_LABEL: &str = "unreadable $GOENV";

/// Whether a validated proxy URL is served by the public proxy, under any path (`cached-only`)
/// or spelling of its host.
fn is_public_proxy(url: &str) -> bool {
    let host = |url: &str| {
        let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
        let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
        let host = authority.rsplit('@').next().unwrap_or_default();
        let host = host.split(':').next().unwrap_or_default();
        host.trim_end_matches('.').to_ascii_lowercase()
    };
    host(url) == host(GO_DEFAULT_PROXY_URL)
}

/// The first non-empty pattern list of `layers` (most specific first), compiled.
fn first_patterns<'a>(
    layers: impl IntoIterator<Item = Option<&'a PatternList>>,
) -> Vec<GlobPattern> {
    layers
        .into_iter()
        .flatten()
        .next()
        .map_or_else(Vec::new, |list| list.compiled().to_vec())
}

fn untrusted_patterns(raw: &RawGoEnv) -> Vec<GlobPattern> {
    [&raw.goprivate, &raw.gonoproxy, &raw.gonosumdb]
        .into_iter()
        .flatten()
        .flat_map(|list| list.compiled().iter().cloned())
        .collect()
}

fn any_match(patterns: &[GlobPattern], module_path: &str) -> bool {
    patterns.iter().any(|pattern| pattern.matches(module_path))
}

fn any_usable(patterns: &[GlobPattern]) -> bool {
    patterns.iter().any(|pattern| pattern.tokens.is_some())
}

impl GoEnvConfig {
    /// Parses the content of the operator-owned `$GOENV` file at `file` (FR-001: `KEY=VALUE`
    /// lines, `#`-comments and blank lines ignored) into a resolved config. File-only: the
    /// process environment is not consulted (see [`GoProcessEnv`] and [`resolve_with_context`]).
    ///
    /// Every `GOPROXY` hop is declared by that file, so each valid hop is
    /// [`deps_core::net_policy::RegistryTrust::Trusted`] and skips `policy` (spec 084); a hop of a
    /// host that is never a registry is still rejected.
    #[must_use]
    pub fn parse(content: &str, file: &OperatorPath, policy: &RegistryAccessPolicy) -> Self {
        Self::from_layers(
            &GoProcessEnv::default(),
            Some((&parse_goenv_raw(content), file)),
            None,
            policy,
        )
    }

    fn from_layers(
        process: &GoProcessEnv,
        file: Option<(&RawGoEnv, &OperatorPath)>,
        goroot: Option<(&RawGoEnv, &GorootEnvFile)>,
        policy: &RegistryAccessPolicy,
    ) -> Self {
        let file_raw = file.map(|(raw, _)| raw);
        let trusted_goroot_raw = goroot
            .filter(|(_, origin)| origin.is_operator_owned())
            .map(|(raw, _)| raw);
        let untrusted_goroot_raw = goroot
            .filter(|(_, origin)| !origin.is_operator_owned())
            .map(|(raw, _)| raw);
        let file_goproxy = file.and_then(|(raw, path)| {
            raw.goproxy.as_deref().map(|goproxy| {
                let operator = OperatorRegistries::declared_in(path, goproxy_urls(goproxy));
                parse_goproxy(goproxy, &operator, policy, GoSettingSource::GoenvFile)
            })
        });
        // ASSUMPTION: the distribution's stock `GOPROXY` equals the built-in default, so it is
        // treated as "no override" (plain `Registry`); only a customised `go.env` changes routing.
        // Compared on the parsed hops, so spelling variants of the stock chain match too.
        let goroot_goproxy = goroot.and_then(|(raw, file)| {
            let goproxy = raw.goproxy.as_deref()?;
            let operator = file.operator_registries(goproxy);
            Some(parse_goproxy(
                goproxy,
                &operator,
                policy,
                GoSettingSource::GorootEnv,
            ))
            .filter(|parsed| !parsed.as_ref().is_ok_and(GoProxyChain::is_stock_default))
        });
        let goproxy = process
            .goproxy
            .as_ref()
            .map(|value| {
                parse_goproxy(
                    value.as_str(),
                    &OperatorRegistries::declared_by_env(value, goproxy_urls),
                    policy,
                    GoSettingSource::ProcessEnv,
                )
            })
            .or(file_goproxy)
            .or(goroot_goproxy);
        let layered = |key: fn(&RawGoEnv) -> Option<&PatternList>| {
            [file_raw.and_then(key), trusted_goroot_raw.and_then(key)]
        };
        let [file_private, goroot_private] = layered(|raw| raw.goprivate.as_ref());
        let [file_noproxy, goroot_noproxy] = layered(|raw| raw.gonoproxy.as_ref());
        let [file_nosumdb, goroot_nosumdb] = layered(|raw| raw.gonosumdb.as_ref());
        let process_private = process.goprivate.as_ref();
        Self {
            goproxy,
            noproxy: first_patterns([
                process.gonoproxy.as_ref(),
                file_noproxy,
                goroot_noproxy,
                process_private,
                file_private,
                goroot_private,
            ]),
            private: first_patterns([process_private, file_private, goroot_private]),
            nosumdb: first_patterns([
                process.gonosumdb.as_ref(),
                file_nosumdb,
                goroot_nosumdb,
                process_private,
                file_private,
                goroot_private,
            ]),
            sumdb: process
                .gosumdb
                .or_else(|| file_raw.and_then(|raw| raw.gosumdb))
                .or_else(|| trusted_goroot_raw.and_then(|raw| raw.gosumdb))
                .unwrap_or_default(),
            untrusted: untrusted_goroot_raw.map_or_else(Vec::new, untrusted_patterns),
            env_unreadable: false,
        }
    }

    /// Whether `module_path` is fetched through the proxy chain with its content verified against
    /// the public checksum database: `GOSUMDB` is the public one, and neither `GONOSUMDB` nor
    /// `GOPRIVATE` matches (a `GONOSUMDB` set explicitly replaces the `GOPRIVATE` default, so
    /// both are consulted).
    fn mirrors_public_content(&self, module_path: &str) -> bool {
        self.sumdb == GoSumDb::Public
            && !any_match(&self.nosumdb, module_path)
            && !any_match(&self.private, module_path)
    }

    /// Whether `module_path` may be named to the public Go services (`proxy.golang.org`,
    /// `pkg.go.dev`): no private pattern matches it and `GOPROXY` is unset or starts with the
    /// public proxy. A disabled (`off`, `direct`) or private `GOPROXY` answers `false`.
    #[must_use]
    pub(crate) fn allows_public_lookup(&self, module_path: &str) -> bool {
        let patterns = [&self.noproxy, &self.untrusted, &self.private, &self.nosumdb];
        if self.env_unreadable || patterns.iter().any(|list| any_match(list, module_path)) {
            return false;
        }
        match &self.goproxy {
            None => true,
            Some(Ok(chain)) => matches!(
                chain.hops.first(),
                Some(GoProxyHop::Url(url)) if url.as_str() == GO_DEFAULT_PROXY_URL
            ),
            Some(Err(_)) => false,
        }
    }

    /// Whether the `GOPROXY` chain would name `module_path`, which a private pattern matches,
    /// to the public proxy on any hop. `go` does so for a `GONOSUMDB` module; a name-only
    /// lookup must not.
    #[must_use]
    pub(crate) fn chain_names_private_module_publicly(&self, module_path: &str) -> bool {
        let private =
            any_match(&self.private, module_path) || any_match(&self.nosumdb, module_path);
        // A `GONOPROXY` match never reaches the chain.
        private
            && !any_match(&self.noproxy, module_path)
            && self.goproxy_chain().is_some_and(|chain| {
                chain
                    .hops
                    .iter()
                    .any(|hop| matches!(hop, GoProxyHop::Url(url) if is_public_proxy(url.as_str())))
            })
    }

    /// FR-002/FR-007/FR-008/FR-009: resolves one module's [`DependencySource`].
    ///
    /// - A module matching the effective `GONOPROXY` (defaulting to `GOPRIVATE`) bypasses
    ///   `GOPROXY` entirely, routing to the fixed [`GOPRIVATE_CHAIN_KEY`] chain (FR-008) —
    ///   checked first, regardless of `GOPROXY`.
    /// - With a `$GOENV` that exists but cannot be read -> [`DependencySource::CustomRegistry`].
    /// - A module matched only by the patterns of a `go.env` found through `PATH` (untrusted) ->
    ///   [`DependencySource::CustomRegistry`] labelled `PATH_GOENV_LABEL`: unverified, never
    ///   fetched, and never able to override a trusted match above.
    /// - A `GOPROXY` override where every hop is invalid -> [`DependencySource::CustomRegistry`]
    ///   (FR-009, fail-closed, never a `proxy.golang.org` fallback).
    /// - Otherwise a `GOPROXY` override -> [`DependencySource::AlternateRegistry`] pointing at the
    ///   chain [`Self::goproxy_chain`] registers; it counts as public registry content whenever the
    ///   module's identity is verified against the public checksum database, whatever the hop kind
    ///   (`direct` and `off` chains included, since `go` still verifies origin fetches) —
    ///   `mirrors_public_registry` never affects routing.
    /// - No `GOPROXY` override: a module matching `GOPRIVATE` or `GONOSUMDB` is bypassed too, so
    ///   it never reaches `proxy.golang.org` or a public service, even when `GONOPROXY` excludes
    ///   it; any other module is plain [`DependencySource::Registry`] (US-005).
    #[must_use]
    pub fn resolve_source_for(&self, module_path: &str) -> DependencySource {
        let bypass = || DependencySource::AlternateRegistry {
            index: GOPRIVATE_CHAIN_KEY.to_string(),
            mirrors_public_registry: false,
        };
        if any_match(&self.noproxy, module_path) {
            return bypass();
        }
        if self.env_unreadable {
            return DependencySource::CustomRegistry {
                url: UNREADABLE_GOENV_LABEL.to_string(),
            };
        }
        if any_match(&self.untrusted, module_path)
            && !any_match(&self.private, module_path)
            && !any_match(&self.nosumdb, module_path)
        {
            return DependencySource::CustomRegistry {
                url: PATH_GOENV_LABEL.to_string(),
            };
        }

        match &self.goproxy {
            Some(Ok(chain)) => DependencySource::AlternateRegistry {
                index: chain.key.clone(),
                mirrors_public_registry: self.mirrors_public_content(module_path),
            },
            Some(Err(failure)) => DependencySource::CustomRegistry {
                url: failure.for_resolution.raw.to_string(),
            },
            None if any_match(&self.private, module_path)
                || any_match(&self.nosumdb, module_path) =>
            {
                bypass()
            }
            None => DependencySource::Registry,
        }
    }

    /// The resolved `GOPROXY` chain to register, if any (`None` when absent or every hop was
    /// invalid — nothing to register in either case).
    #[must_use]
    pub fn goproxy_chain(&self) -> Option<&GoProxyChain> {
        self.goproxy.as_ref().and_then(|r| r.as_ref().ok())
    }

    /// `Some((class, raw))` iff `GOPROXY` failed closed (every hop invalid, FR-009) and at
    /// least one dropped hop — not necessarily the one [`Self::resolve_source_for`] names in
    /// its `CustomRegistry` source — was rejected for [`GoProxyUrlError::BlockedHost`]. Used by
    /// `GoParseResult::blocked_registries` (#958, mirrors the `blocked_class` free function
    /// `deps_npm::config` uses internally from `NpmConfig::blocked_class_for`).
    ///
    /// Reads the internal `GoProxyChainFailure::first_blocked`, tracked independently of
    /// `GoProxyChainFailure::for_resolution` specifically so an earlier hop invalid for an
    /// unrelated reason can never mask a later hop's policy block (code-review fix, #958) —
    /// see that type's doc for a worked example.
    ///
    /// Unlike npm/Cargo's per-alias declarations, `GOPROXY` is a single config-global
    /// declaration shared by every module in the document — this returns at most one
    /// `(class, raw)` pair per parse, regardless of how many `go.mod` dependencies it applies
    /// to.
    #[must_use]
    pub fn blocked_class(&self) -> Option<(BlockedHost, String)> {
        match &self.goproxy {
            Some(Err(failure)) => failure
                .first_blocked
                .as_ref()
                .map(|(host, raw)| (*host, raw.to_string())),
            _ => None,
        }
    }

    /// [`Self::blocked_class`]'s counterpart for every rejection reason *other* than a
    /// policy-blocked host (#1438).
    ///
    /// Unlike [`Self::blocked_class`] (which tracks `first_blocked`, independent of which hop
    /// [`Self::resolve_source_for`] actually names), this reads `for_resolution` — the exact
    /// hop `resolve_source_for`'s `CustomRegistry` source is built from — since that is the
    /// value this rejection reason describes. `None` when `for_resolution` is itself the
    /// blocked-host hop (already covered by [`Self::blocked_class`] for that same hop) or when
    /// `GOPROXY` is absent/valid.
    #[must_use]
    pub fn rejected_reason_for(&self) -> Option<(RegistryRejectionReason, String)> {
        match &self.goproxy {
            Some(Err(failure)) => failure.for_resolution.rejection_reason(),
            _ => None,
        }
    }

    /// The setting layer whose `GOPROXY` failed closed, so a diagnostic can point at the
    /// variable to fix rather than at a `go.mod` line (#1937). `None` when `GOPROXY` is absent
    /// or yielded a usable chain.
    #[must_use]
    pub const fn failed_goproxy_source(&self) -> Option<GoSettingSource> {
        match &self.goproxy {
            Some(Err(failure)) => Some(failure.source),
            _ => None,
        }
    }

    /// Whether the fixed [`GOPRIVATE_CHAIN_KEY`] bypass chain must be registered: some module can
    /// actually be routed to it.
    ///
    /// That is a usable effective `GONOPROXY` pattern, or — with no `GOPROXY` override, where
    /// `GOPRIVATE`/`GONOSUMDB` matches are bypassed too — a usable `GOPRIVATE` or `GONOSUMDB`
    /// pattern. Checks `tokens.is_some()` rather than mere presence (issue #566): a pattern
    /// rejected either by F6's oversized-pattern guard or as malformed (unterminated `[`
    /// character class, issue #568) is still stored with `tokens: None` (see
    /// `GlobPattern::tokens`'s doc) rather than removed, and can never match anything, so
    /// counting it here would register a chain nothing can ever route to.
    #[must_use]
    pub fn registers_bypass_chain(&self) -> bool {
        any_usable(&self.noproxy)
            || (self.goproxy.is_none() && (any_usable(&self.private) || any_usable(&self.nosumdb)))
    }

    /// Every chain this config implies, ready for `GoRegistry::register_alternate` — the resolved
    /// `GOPROXY` chain (if any), plus the fixed [`GOPRIVATE_CHAIN_KEY`] bypass chain when
    /// [`Self::registers_bypass_chain`] holds (registered regardless of whether `GOPROXY` itself
    /// is also declared — FR-008 applies independently of `GOPROXY`). Empty when nothing declares
    /// an override at all, or when every declared pattern was rejected (US-005/#566: nothing
    /// usable to register).
    #[must_use]
    pub fn resolved_chains(&self) -> Vec<GoProxyChain> {
        let mut chains = Vec::new();
        if let Some(chain) = self.goproxy_chain() {
            chains.push(chain.clone());
        }
        if self.registers_bypass_chain() {
            chains.push(GoProxyChain {
                key: GOPRIVATE_CHAIN_KEY.to_string(),
                hops: vec![GoProxyHop::PrivateBypass],
                separators: Vec::new(),
            });
        }
        chains
    }
}

/// The URL-shaped entries of a raw `GOPROXY` value (everything but the `direct`/`off`
/// sentinels), split on both chain separators.
fn goproxy_urls(raw: &str) -> Vec<&str> {
    raw.split([',', '|'])
        .map(str::trim)
        .filter(|entry| !entry.is_empty() && !matches!(*entry, "direct" | "off"))
        .collect()
}

/// The normalized public proxy URL of the go command's built-in `GOPROXY` default
/// (`https://proxy.golang.org,direct`).
pub(crate) const GO_DEFAULT_PROXY_URL: &str = "https://proxy.golang.org";

/// The Go settings this crate reads, from the process environment and from `$GOENV`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GoEnvKey {
    Goproxy,
    Goprivate,
    Gonoproxy,
    Gosumdb,
    Gonosumdb,
}

impl GoEnvKey {
    const ALL: [Self; 5] = [
        Self::Goproxy,
        Self::Goprivate,
        Self::Gonoproxy,
        Self::Gosumdb,
        Self::Gonosumdb,
    ];

    const fn name(self) -> &'static str {
        match self {
            Self::Goproxy => "GOPROXY",
            Self::Goprivate => "GOPRIVATE",
            Self::Gonoproxy => "GONOPROXY",
            Self::Gosumdb => "GOSUMDB",
            Self::Gonosumdb => "GONOSUMDB",
        }
    }

    const fn env_name(self) -> OperatorEnvName {
        OperatorEnvName::fixed(self.name())
    }

    fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|key| key.name() == name)
    }
}

/// A comma-separated glob list (`GOPRIVATE` and friends) with its compilation memoized.
///
/// The memo makes a malformed- or oversized-pattern warning fire once per distinct source (issue
/// #565): [`GoEnvCache`] hands out the same `Arc<RawGoEnv>` for repeat calls against an unchanged
/// file, and the process layer held by [`GoParseContext`] is built once at startup. A list
/// freshly built by [`GoEnvConfig::parse`] (no cache) or by [`resolve`] (which re-reads the
/// process environment per call) starts empty, so those entry points warn on every call.
#[derive(Debug)]
struct PatternList {
    raw: String,
    compiled: OnceLock<Vec<GlobPattern>>,
}

impl PatternList {
    fn new(raw: String) -> Self {
        Self {
            raw,
            compiled: OnceLock::new(),
        }
    }

    fn compiled(&self) -> &[GlobPattern] {
        self.compiled.get_or_init(|| {
            self.raw
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(GlobPattern::new)
                .collect()
        })
    }
}

/// One `$GOENV` file's raw (unvalidated) settings — see [`parse_goenv_raw`]'s doc for exactly
/// which keys this can ever contain. An empty value is stored as absent.
#[derive(Debug, Default)]
struct RawGoEnv {
    /// Raw, unvalidated `GOPROXY` value, which may carry embedded userinfo until
    /// [`GoProxyUrl::new`] rejects it per-hop. Retained for the process lifetime by
    /// [`GoEnvCache`]'s memoization, mirroring `deps_npm::config::NpmConfigCache`'s identical
    /// shape exactly — precedent-consistent, not a regression to fix (spec 034 security
    /// review, F4). Never logged or transmitted as-is (FR-014); only
    /// [`deps_core::net_policy::RedactedUrl`]'d output (userinfo and query
    /// string/fragment stripped — #767) ever leaves this module.
    goproxy: Option<String>,
    goprivate: Option<PatternList>,
    gonoproxy: Option<PatternList>,
    /// Classified at ingest: a sumdb-proxy URL may carry userinfo and is never kept.
    gosumdb: Option<GoSumDb>,
    gonosumdb: Option<PatternList>,
}

/// Parses `$GOENV` file content into its raw settings (FR-001).
///
/// Grammar: one `KEY=VALUE` per line (`go env -w`'s own written format); `#`-prefixed comment
/// lines and blank lines are ignored; any other key is ignored (this crate has no use for
/// `GOFLAGS`/etc — see spec Out of Scope). A key declared more than once keeps its last
/// occurrence, matching plain assignment-overwrite semantics.
fn parse_goenv_raw(content: &str) -> RawGoEnv {
    let mut raw = RawGoEnv::default();
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let Some(key) = GoEnvKey::from_name(key.trim()) else {
            continue;
        };
        let value = Some(value.trim()).filter(|value| !value.is_empty());
        let text = || value.map(str::to_string);
        let list = || value.map(|value| PatternList::new(value.to_string()));
        match key {
            GoEnvKey::Goproxy => raw.goproxy = text(),
            GoEnvKey::Gosumdb => raw.gosumdb = value.map(GoSumDb::parse),
            GoEnvKey::Goprivate => raw.goprivate = list(),
            GoEnvKey::Gonoproxy => raw.gonoproxy = list(),
            GoEnvKey::Gonosumdb => raw.gonosumdb = list(),
        }
    }
    raw
}

/// The Go settings read from the process environment, captured once at startup.
///
/// The go command lets a non-empty process variable override the same key in `$GOENV`; this is
/// that layer. Passed to [`GoParseContext::new`] explicitly (the same rule as
/// [`GoParseContext::goenv_path`], issue #559) so nothing in this crate reads the live host
/// environment implicitly. The [`Default`] value declares nothing: hermetic, for tests and
/// callers that want file-only behavior.
///
/// An empty variable is treated as unset (the go command's `Getenv != ""` test, applied to the
/// raw untrimmed value): a whitespace-only `GOPROXY` is kept and fails closed rather than falling
/// through to the file.
///
/// # Examples
///
/// ```
/// use deps_core::net_policy::MapEnv;
/// use deps_go::config::GoProcessEnv;
///
/// let env = MapEnv::new().with_var("GOPRIVATE", "corp.example/*");
/// let _ = GoProcessEnv::from_env(&env);
/// let _ = GoProcessEnv::default();
/// ```
#[derive(Debug, Default)]
pub struct GoProcessEnv {
    goproxy: Option<OperatorEnvValue>,
    goprivate: Option<PatternList>,
    gonoproxy: Option<PatternList>,
    gosumdb: Option<GoSumDb>,
    gonosumdb: Option<PatternList>,
    gowork: GoWorkSetting,
}

impl GoProcessEnv {
    /// The `GOWORK` setting.
    pub(crate) const fn gowork(&self) -> &GoWorkSetting {
        &self.gowork
    }

    /// Reads the Go settings from the real process environment.
    #[must_use]
    pub fn from_process() -> Self {
        Self::from_env(&ProcessEnv)
    }

    /// Reads the Go settings from `env`; tests pass a `MapEnv`.
    #[must_use]
    pub fn from_env(env: &(impl EnvSource + ?Sized)) -> Self {
        let read = |key: GoEnvKey| {
            OperatorEnvValue::read(env, &key.env_name()).filter(|value| !value.is_empty())
        };
        let list =
            |key: GoEnvKey| read(key).map(|value| PatternList::new(value.as_str().to_string()));
        Self {
            goproxy: read(GoEnvKey::Goproxy),
            goprivate: list(GoEnvKey::Goprivate),
            gonoproxy: list(GoEnvKey::Gonoproxy),
            gosumdb: read(GoEnvKey::Gosumdb).map(|value| GoSumDb::parse(value.as_str())),
            gonosumdb: list(GoEnvKey::Gonosumdb),
            gowork: OperatorEnvValue::read(env, &OperatorEnvName::fixed("GOWORK"))
                .map(|value| GoWorkSetting::from_value(value.as_str()))
                .unwrap_or_default(),
        }
    }
}

/// Per-`$GOENV`-file-path memoization, mirroring `deps_npm::config::NpmConfigCache` exactly in
/// shape.
///
/// Caches **raw, unvalidated** entries — [`GoProxyUrl::new`] validation and policy gating
/// re-run **per parse** against these cached entries, never cached themselves, so a
/// `didChangeConfiguration` policy change takes effect immediately with no cache invalidation
/// of its own. A thin newtype over [`deps_core::MtimeFileCache`].
#[derive(Debug)]
pub struct GoEnvCache(deps_core::MtimeFileCache<RawGoEnv>);

impl Default for GoEnvCache {
    fn default() -> Self {
        Self::new()
    }
}

impl GoEnvCache {
    /// Creates an empty cache.
    #[must_use]
    pub fn new() -> Self {
        Self(deps_core::MtimeFileCache::new(
            deps_core::DEFAULT_MAX_CACHED_FILES,
            "go env",
        ))
    }

    fn get_or_parse(&self, path: &Path) -> Option<Arc<RawGoEnv>> {
        self.0.get_or_parse(path, parse_goenv_raw)
    }
}

/// Owned by `GoEcosystem`, shared across every document it parses.
#[non_exhaustive]
#[derive(Debug, Clone, Default)]
pub struct GoParseContext {
    /// Gates every `GOPROXY`-declared [`GoProxyUrl`] this parse constructs.
    pub policy: Arc<RegistryAccessPolicy>,
    /// Memoizes `$GOENV`'s raw, unvalidated contents across every parse that reads it.
    pub config_cache: Arc<GoEnvCache>,
    /// The resolved `$GOENV` path to consult, if any — resolved once by the caller rather
    /// than looked up internally, so nothing in this crate reads the live host environment
    /// implicitly (spec 034 follow-up C3/C4, issue #559). Production callers
    /// (`deps_engine::setup::register_ecosystems`) pass [`goenv_path`]'s result; tests pass a fixture
    /// path. `None` — the [`Default`] value — means "no `$GOENV` file", the same hermetic,
    /// zero-host-read behavior [`crate::parser::parse_go_mod`]'s doc already promises.
    ///
    /// An [`OperatorPath`], never a bare path: a `GOENV` that is `off`, empty or relative names no
    /// operator-owned file and is `None` here.
    pub goenv_path: Option<OperatorPath>,
    /// The process-environment layer over `$GOENV`, captured once at startup. The [`Default`]
    /// value declares nothing (hermetic).
    pub process_env: Arc<GoProcessEnv>,
    /// The `$GOROOT/go.env` defaults file, the lowest-precedence layer. `None` — the
    /// [`Default`] value — reads no defaults file (hermetic); set it with
    /// [`Self::with_goroot_env`].
    pub goroot_env: Option<GorootEnvFile>,
}

impl GoParseContext {
    /// Constructs a `GoParseContext` from its four fields.
    ///
    /// Needed because [`Self`] is `#[non_exhaustive]`: a struct literal only works inside
    /// this crate, so every other crate must go through this constructor instead.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::net_policy::RegistryAccessPolicy;
    /// use deps_go::config::{GoEnvCache, GoParseContext, GoProcessEnv};
    /// use std::sync::Arc;
    ///
    /// let ctx = GoParseContext::new(
    ///     Arc::new(RegistryAccessPolicy::default()),
    ///     Arc::new(GoEnvCache::new()),
    ///     None,
    ///     Arc::new(GoProcessEnv::default()),
    /// );
    /// assert!(ctx.goenv_path.is_none());
    /// ```
    #[must_use]
    pub const fn new(
        policy: Arc<RegistryAccessPolicy>,
        config_cache: Arc<GoEnvCache>,
        goenv_path: Option<OperatorPath>,
        process_env: Arc<GoProcessEnv>,
    ) -> Self {
        Self {
            policy,
            config_cache,
            goenv_path,
            process_env,
            goroot_env: None,
        }
    }

    /// Adds the `$GOROOT/go.env` defaults layer, normally from [`goroot_env_file`].
    #[must_use]
    pub fn with_goroot_env(mut self, goroot_env: Option<GorootEnvFile>) -> Self {
        self.goroot_env = goroot_env;
        self
    }
}

/// The Go distribution's `go.env` defaults file (Go 1.21+), the lowest-precedence setting layer.
///
/// The variant records how the file was located, because that decides whether its `GOPROXY` hops
/// are operator-declared: a `GOROOT` process variable is operator-owned, but a `go` binary found
/// through `PATH` may sit inside a workspace (direnv, a vendored toolchain), so the hops of a
/// PATH-derived file are validated under the workspace policy like any repository-controlled
/// declaration. The other keys of a PATH-derived file are not trusted either: its `GOSUMDB` is
/// ignored and its `GOPRIVATE`/`GONOPROXY`/`GONOSUMDB` patterns only mark matching modules
/// unverified (`PATH_GOENV_LABEL`); they never replace or hide a trusted list. Its `GOPROXY`
/// keywords (`direct`, `off`) are kept, because distribution `go.env` files ship
/// `GOPROXY=direct`. No `go` process is ever run (`go env` inside a hostile repository can trigger a
/// toolchain download). When `PATH` has no usable `go` (a GUI-launched macOS editor often lacks
/// the Go bin directory) and `GOROOT` is unset, the layer is absent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GorootEnvFile {
    /// `$GOROOT/go.env` with `GOROOT` an absolute process variable.
    ProcessEnv(OperatorPath),
    /// `go.env` next to the `bin/go` found on `PATH` (symlinks resolved).
    PathLookup(PathBuf),
}

impl GorootEnvFile {
    fn path(&self) -> &Path {
        match self {
            Self::ProcessEnv(path) => path.as_path(),
            Self::PathLookup(path) => path,
        }
    }

    const fn is_operator_owned(&self) -> bool {
        match self {
            Self::ProcessEnv(_) => true,
            Self::PathLookup(_) => false,
        }
    }

    fn operator_registries(&self, goproxy: &str) -> OperatorRegistries {
        match self {
            Self::ProcessEnv(path) => OperatorRegistries::declared_in(path, goproxy_urls(goproxy)),
            Self::PathLookup(_) => OperatorRegistries::default(),
        }
    }
}

/// Locates `$GOROOT/go.env` from the real process environment; see [`GorootEnvFile`].
#[must_use]
pub fn goroot_env_file() -> Option<GorootEnvFile> {
    goroot_env_file_with_env(&ProcessEnv)
}

/// [`goroot_env_file`], reading `GOROOT` and `PATH` from `env`.
///
/// # Examples
///
/// ```
/// use deps_core::net_policy::MapEnv;
/// use deps_go::config::goroot_env_file_with_env;
///
/// assert!(goroot_env_file_with_env(&MapEnv::new()).is_none());
/// ```
#[must_use]
pub fn goroot_env_file_with_env(env: &impl EnvSource) -> Option<GorootEnvFile> {
    match OperatorPath::from_env(env, OperatorEnvVar::Goroot) {
        EnvPath::Path(goroot) => Some(GorootEnvFile::ProcessEnv(goroot.join("go.env"))),
        EnvPath::Unset | EnvPath::Ignored => go_env_beside_path_binary(env),
    }
}

fn go_env_beside_path_binary(env: &impl EnvSource) -> Option<GorootEnvFile> {
    let go = PathExecutable::find(env, "go")?;
    let bin = go.as_path().parent()?;
    if bin.file_name()? != "bin" {
        return None;
    }
    Some(GorootEnvFile::PathLookup(bin.parent()?.join("go.env")))
}

/// Resolves `$GOENV`'s path (FR-001).
///
/// The `GOENV` environment variable when it is an absolute path, else the platform default
/// `os.UserConfigDir()/go/env` (`~/.config/go/env` on Linux/macOS, `%AppData%\go\env` on
/// Windows). `GOENV=off` disables the file (`None`), as `go` itself does, and an empty or
/// relative `GOENV` is ignored without falling back to the default: a relative path would
/// resolve against a directory a repository can influence.
#[must_use]
pub fn goenv_path() -> Option<OperatorPath> {
    goenv_path_with_env(&ProcessEnv)
}

/// [`goenv_path`], but reading `GOENV` from `env` instead of the real process environment —
/// lets tests inject a fixture value without mutating process-global state (this crate forbids
/// `unsafe` code, so an actual `std::env::set_var` call, which is `unsafe` since Rust 2024, is
/// not an option here).
fn goenv_path_with_env(env: &impl EnvSource) -> Option<OperatorPath> {
    if env
        .var_os(OperatorEnvVar::Goenv.name())
        .is_some_and(|value| value == "off")
    {
        return None;
    }
    match OperatorPath::from_env(env, OperatorEnvVar::Goenv) {
        EnvPath::Path(path) => Some(path),
        EnvPath::Ignored => None,
        EnvPath::Unset => OperatorPath::user_config_dir().map(|dir| dir.join("go").join("env")),
    }
}

/// Resolves the process environment and `$GOENV` into a [`GoEnvConfig`] (spec FR-001–FR-008).
///
/// With no process override and `None`/an unreadable path (no `$GOENV` file at all), every
/// dependency keeps resolving to plain [`DependencySource::Registry`] (US-005, NFR-004: no
/// additional filesystem/network activity beyond the one `stat` `MtimeFileCache` already
/// performs). A file that is missing or unreadable still leaves the process environment in
/// effect.
///
/// # Examples
///
/// [`resolve`] reads the real host `$GOENV` path, so its result depends on whatever is (or
/// isn't) actually configured on the machine running this doctest — not asserted on here.
/// The deterministic seam to demonstrate its "no override" fallback is
/// [`resolve_with_context`] with an explicit `goenv_path: None` (the same seam production
/// callers use to avoid reading the live environment implicitly):
///
/// ```
/// use deps_core::net_policy::RegistryAccessPolicy;
/// use deps_go::config::{
///     GoEnvCache, GoParseContext, GoProcessEnv, resolve, resolve_with_context,
/// };
/// use std::sync::Arc;
///
/// let cache = GoEnvCache::new();
/// let policy = RegistryAccessPolicy::default();
/// let _ = resolve(&cache, &policy);
///
/// let ctx = GoParseContext::new(
///     Arc::new(RegistryAccessPolicy::default()),
///     Arc::new(GoEnvCache::new()),
///     None,
///     Arc::new(GoProcessEnv::default()),
/// );
/// let config = resolve_with_context(&ctx);
/// // No `$GOENV` path and no process override declares nothing.
/// assert!(config.goproxy_chain().is_none());
/// ```
#[must_use]
pub fn resolve(cache: &GoEnvCache, policy: &RegistryAccessPolicy) -> GoEnvConfig {
    resolve_at(
        cache,
        policy,
        goenv_path().as_ref(),
        &GoProcessEnv::from_process(),
        goroot_env_file().as_ref(),
    )
}

/// Resolves `$GOENV` into a [`GoEnvConfig`], reading the already-resolved
/// [`GoParseContext::goenv_path`] instead of calling [`goenv_path`] itself.
///
/// This is the seam `crate::parser::parse_go_mod_with_context` calls in production, and the
/// way tests exercise the full parse -> resolve -> `register_alternate` -> `fetch_versions`
/// path without depending on the real host `$GOENV`.
#[must_use]
pub fn resolve_with_context(ctx: &GoParseContext) -> GoEnvConfig {
    resolve_at(
        &ctx.config_cache,
        &ctx.policy,
        ctx.goenv_path.as_ref(),
        &ctx.process_env,
        ctx.goroot_env.as_ref(),
    )
}

/// [`resolve`], but taking the `$GOENV` path and process layer explicitly — lets tests inject
/// fixtures.
fn resolve_at(
    cache: &GoEnvCache,
    policy: &RegistryAccessPolicy,
    path: Option<&OperatorPath>,
    process: &GoProcessEnv,
    goroot: Option<&GorootEnvFile>,
) -> GoEnvConfig {
    let file = path.and_then(|path| cache.get_or_parse(path.as_path()).map(|raw| (raw, path)));
    let goroot = goroot.and_then(|file| cache.get_or_parse(file.path()).map(|raw| (raw, file)));
    let env_unreadable = file.is_none()
        && path.is_some_and(|path| {
            !matches!(
                deps_core::fs_probe::metadata(path.as_path()),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound
            )
        });
    GoEnvConfig {
        env_unreadable,
        ..GoEnvConfig::from_layers(
            process,
            file.as_ref().map(|(raw, path)| (raw.as_ref(), *path)),
            goroot.as_ref().map(|(raw, file)| (raw.as_ref(), *file)),
            policy,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use deps_core::net_policy::{HostClass, WorkspaceRegistryAccess};
    use deps_core::net_policy::{MapEnv, RegistryTrust};
    use std::assert_matches;

    fn parse_fixture(content: &str, policy: &RegistryAccessPolicy) -> GoEnvConfig {
        GoEnvConfig::parse(content, &OperatorPath::for_test("/home/me/go/env"), policy)
    }

    fn all_policy() -> RegistryAccessPolicy {
        RegistryAccessPolicy::new(WorkspaceRegistryAccess::All)
    }

    fn off_policy() -> RegistryAccessPolicy {
        RegistryAccessPolicy::new(WorkspaceRegistryAccess::Off)
    }

    #[test]
    fn an_unreadable_goenv_forbids_public_lookup() {
        let dir = tempfile::tempdir().unwrap();
        let public = |name: &str| {
            let path = OperatorPath::for_test(dir.path().join(name).to_str().unwrap());
            resolve_at(
                &GoEnvCache::default(),
                &off_policy(),
                Some(&path),
                &GoProcessEnv::default(),
                None,
            )
            .allows_public_lookup("example.com/m")
        };
        std::fs::create_dir(dir.path().join("not-a-file")).unwrap();

        assert!(public("absent"));
        assert!(!public("not-a-file"));
    }

    #[test]
    fn an_unreadable_goenv_leaves_no_module_on_the_public_route() {
        let dir = tempfile::tempdir().unwrap();
        let path = OperatorPath::for_test(dir.path().to_str().unwrap());
        let config = resolve_at(
            &GoEnvCache::default(),
            &off_policy(),
            Some(&path),
            &GoProcessEnv::default(),
            None,
        );

        assert_matches!(
            config.resolve_source_for("example.com/m"),
            DependencySource::CustomRegistry { .. }
        );
    }

    // --- GoProxyUrl ---

    #[test]
    fn test_proxy_url_accepts_https() {
        assert!(GoProxyUrl::new("https://goproxy.mycorp.example", &all_policy()).is_ok());
    }

    #[test]
    fn test_proxy_url_rejects_http() {
        assert_matches!(
            GoProxyUrl::new("http://goproxy.mycorp.example", &all_policy()),
            Err(GoProxyUrlError::NotHttps(_))
        );
    }

    #[test]
    fn test_proxy_url_rejects_userinfo() {
        assert_matches!(
            GoProxyUrl::new("https://user:pass@goproxy.mycorp.example", &all_policy()),
            Err(GoProxyUrlError::UserInfoPresent)
        );
    }

    #[test]
    fn test_proxy_url_rejects_invalid() {
        assert_matches!(
            GoProxyUrl::new("not-a-valid-url", &all_policy()),
            Err(GoProxyUrlError::InvalidUrl(_))
        );
    }

    /// F3: a query string breaks the `{base}/{module}/@v/...` path-join convention every
    /// request URL builder relies on — rejected rather than silently mis-joined.
    #[test]
    fn test_proxy_url_rejects_query_string() {
        assert_matches!(
            GoProxyUrl::new("https://goproxy.mycorp.example/?tok=abc", &all_policy()),
            Err(GoProxyUrlError::InvalidUrl(_))
        );
    }

    /// F3: a fragment is rejected for the same path-join reason as a query string.
    #[test]
    fn test_proxy_url_rejects_fragment() {
        assert_matches!(
            GoProxyUrl::new("https://goproxy.mycorp.example/#frag", &all_policy()),
            Err(GoProxyUrlError::InvalidUrl(_))
        );
    }

    /// #767 S2a: the query-string-rejection arm's own `InvalidUrl` payload used to be built
    /// from `redact_userinfo` alone, which preserves the query string — exactly the value
    /// that triggered this rejection in the first place, so it leaked verbatim into the
    /// error `Display` and (via `parse_hop`) into `InvalidEntry::raw`/a `tracing::warn!` line.
    #[test]
    fn test_proxy_url_rejects_query_string_without_leaking_it() {
        let err = GoProxyUrl::new(
            "https://goproxy.mycorp.example/?token=super-secret-value",
            &all_policy(),
        )
        .unwrap_err();
        let GoProxyUrlError::InvalidUrl(redacted) = &err else {
            panic!("expected InvalidUrl, got {err:?}");
        };
        assert!(
            !redacted.as_ref().contains("super-secret-value"),
            "redacted: {redacted}"
        );
        assert!(
            !err.to_string().contains("super-secret-value"),
            "Display: {err}"
        );
    }

    #[test]
    fn test_proxy_url_policy_matrix() {
        assert!(GoProxyUrl::new("https://goproxy.mycorp.example", &off_policy()).is_err());
    }

    // --- glob matching (FR-007/FR-008) ---

    #[test]
    fn test_glob_pattern_prefix_wildcard_matches() {
        let pattern = GlobPattern::new("git.mycorp.example/*");
        assert!(pattern.matches("git.mycorp.example/internal/auth"));
        assert!(pattern.matches("git.mycorp.example/anything"));
    }

    #[test]
    fn test_glob_pattern_no_match() {
        let pattern = GlobPattern::new("git.mycorp.example/*");
        assert!(!pattern.matches("github.com/other/repo"));
    }

    #[test]
    fn test_glob_pattern_exact_element_match() {
        let pattern = GlobPattern::new("github.com/myorg");
        assert!(pattern.matches("github.com/myorg"));
        assert!(pattern.matches("github.com/myorg/repo"));
        assert!(!pattern.matches("github.com/otherorg"));
    }

    #[test]
    fn test_glob_pattern_not_enough_segments_no_match() {
        // Pattern needs 3 elements; target has only 2.
        let pattern = GlobPattern::new("git.mycorp.example/internal/*");
        assert!(!pattern.matches("git.mycorp.example/internal"));
    }

    #[test]
    fn test_glob_pattern_question_mark() {
        let pattern = GlobPattern::new("git.mycorp.example/repo?");
        assert!(pattern.matches("git.mycorp.example/repo1"));
        assert!(!pattern.matches("git.mycorp.example/repo12"));
    }

    #[test]
    fn test_glob_pattern_character_class() {
        let pattern = GlobPattern::new("git.mycorp.example/repo[12]");
        assert!(pattern.matches("git.mycorp.example/repo1"));
        assert!(pattern.matches("git.mycorp.example/repo2"));
        assert!(!pattern.matches("git.mycorp.example/repo3"));
    }

    #[test]
    fn test_glob_pattern_negated_character_class() {
        let pattern = GlobPattern::new("git.mycorp.example/repo[^12]");
        assert!(!pattern.matches("git.mycorp.example/repo1"));
        assert!(pattern.matches("git.mycorp.example/repo3"));
    }

    #[test]
    fn test_glob_pattern_range_character_class() {
        let pattern = GlobPattern::new("git.mycorp.example/repo[a-c]");
        assert!(pattern.matches("git.mycorp.example/repob"));
        assert!(!pattern.matches("git.mycorp.example/repod"));
    }

    #[test]
    fn test_glob_pattern_degenerate_range_class_still_matches() {
        let pattern = GlobPattern::new("git.mycorp.example/repo[a-a]");
        assert!(pattern.matches("git.mycorp.example/repoa"));
        assert!(!pattern.matches("git.mycorp.example/repob"));
    }

    /// Issue #570: a reversed range like `[c-a]` (`lo > hi`) is Go-valid, not malformed —
    /// verified empirically against go1.25.5's `path.Match`, which returns `err == nil` and
    /// treats it as an always-empty range. `GlobPattern` mirrors that: the reversed entry
    /// itself never matches any character, but `tokens` stays `Some(...)` (the pattern is
    /// still usable — `registers_bypass_chain()` must not fail open just because it warned).
    #[test]
    fn test_glob_pattern_reversed_range_entry_never_matches_but_pattern_still_compiles() {
        let pattern = GlobPattern::new("git.mycorp.example/repo[c-a]");
        assert!(!pattern.matches("git.mycorp.example/repoa"));
        assert!(!pattern.matches("git.mycorp.example/repob"));
        assert!(!pattern.matches("git.mycorp.example/repoc"));
    }

    #[test]
    fn test_glob_pattern_reversed_range_class_logs_warning() {
        let log = deps_core::test_util::capture_tracing_output(|| {
            let _ = GlobPattern::new("git.corp.example/[c-a]");
        });
        assert!(
            log.contains("reversed '[' character-class range"),
            "expected reversed-range warning in log: {log:?}"
        );
    }

    /// A reversed range does not poison the rest of its class: other, valid entries in the
    /// same `[...]` still match normally (matches Go's `path.Match`).
    #[test]
    fn test_glob_pattern_reversed_range_among_valid_entries_others_still_match() {
        let pattern = GlobPattern::new("git.mycorp.example/repo[xc-a1]");
        assert!(pattern.matches("git.mycorp.example/repox"));
        assert!(pattern.matches("git.mycorp.example/repo1"));
        assert!(!pattern.matches("git.mycorp.example/repoy"));
    }

    /// A negated class whose only entry is an always-empty reversed range matches every
    /// character, since no entry ever matches and negation flips that (matches Go's
    /// `path.Match`).
    #[test]
    fn test_glob_pattern_negated_reversed_range_matches_everything() {
        let pattern = GlobPattern::new("git.mycorp.example/repo[^c-a]");
        assert!(pattern.matches("git.mycorp.example/repox"));
        assert!(pattern.matches("git.mycorp.example/repo9"));
    }

    #[test]
    fn test_glob_pattern_escaped_bracket_is_literal() {
        let pattern = GlobPattern::new(r"git.mycorp.example/repo\[x");
        assert!(pattern.matches("git.mycorp.example/repo[x"));
        assert!(!pattern.matches("git.mycorp.example/repox"));
    }

    #[test]
    fn test_glob_pattern_escaped_bracket_does_not_log_unterminated_warning() {
        let log = deps_core::test_util::capture_tracing_output(|| {
            let pattern = GlobPattern::new(r"git.corp.example/repo\[x");
            assert!(pattern.matches("git.corp.example/repo[x"));
        });
        assert!(
            !log.contains("unterminated"),
            "escaped '[' must not be treated as a class start: {log:?}"
        );
    }

    #[test]
    fn test_glob_pattern_trailing_backslash_never_matches() {
        let pattern = GlobPattern::new(r"git.mycorp.example/repo\");
        assert!(!pattern.matches("git.mycorp.example/repo"));
        assert!(!pattern.matches(r"git.mycorp.example/repo\"));
    }

    /// S1: `\]` inside a class is a literal `]` range bound (here, the lo bound of a
    /// `]`-to-`a` range), not the class terminator — `]` is 0x5D, `a` is 0x61, so `_` (0x5F)
    /// falls inside the range and `A` (0x41) does not.
    #[test]
    fn test_glob_pattern_escaped_bracket_inside_class_as_range_bound() {
        let pattern = GlobPattern::new(r"git.mycorp.example/repo[\]-a]");
        assert!(pattern.matches("git.mycorp.example/repo_"));
        assert!(!pattern.matches("git.mycorp.example/repoA"));
    }

    /// S1: `\]` as a standalone (non-range) class member doesn't close the class early —
    /// `[a\]b]` has three literal members (`a`, `]`, `b`), not `[a\]` followed by a stray `b]`.
    #[test]
    fn test_glob_pattern_escaped_bracket_as_class_member_does_not_close_class_early() {
        let pattern = GlobPattern::new(r"git.mycorp.example/repo[a\]b]");
        assert!(pattern.matches("git.mycorp.example/repoa"));
        assert!(pattern.matches("git.mycorp.example/repo]"));
        assert!(pattern.matches("git.mycorp.example/repob"));
        assert!(!pattern.matches("git.mycorp.example/repoc"));
    }

    /// S1: `\-` inside a class is a literal `-` range bound, not the range separator —
    /// `[\--a]` is the range `-` (0x2D) to `a` (0x61), covering digits and more.
    #[test]
    fn test_glob_pattern_escaped_dash_inside_class_as_range_bound() {
        let pattern = GlobPattern::new(r"git.mycorp.example/repo[\--a]");
        assert!(pattern.matches("git.mycorp.example/repo-"));
        assert!(pattern.matches("git.mycorp.example/repo0"));
        assert!(pattern.matches("git.mycorp.example/repoa"));
        assert!(!pattern.matches("git.mycorp.example/repob"));
    }

    /// S1 regression guard: without in-class escape handling, `\--a`'s escaped `-` lo bound
    /// misparses as `Range('\\', '-')` — the naive scan sees `chars[j] == '\\'` followed by a
    /// literal `-` and takes the next char (`-`) as `hi`, instead of recognizing `\-` as one
    /// escaped literal `-`. Since `\\` is `0x5C` and `-` is `0x2D`, `0x5C > 0x2D` makes that a
    /// reversed range, spuriously warning even though the intended range (`-` to `a`, an
    /// escaped literal lo bound) is valid and ascending.
    #[test]
    fn test_glob_pattern_escaped_dash_inside_class_does_not_spuriously_warn_reversed() {
        let log = deps_core::test_util::capture_tracing_output(|| {
            let pattern = GlobPattern::new(r"git.corp.example/repo[\--a]");
            assert!(pattern.matches("git.corp.example/repo-"));
        });
        assert!(
            !log.contains("reversed"),
            "escaped '-' as lo bound must not be misread as a backslash literal forming a \
             reversed range: {log:?}"
        );
    }

    #[test]
    fn test_glob_pattern_malformed_class_never_panics_no_match() {
        let pattern = GlobPattern::new("git.mycorp.example/repo[unterminated");
        assert!(!pattern.matches("git.mycorp.example/repo1"));
    }

    /// Issue #568: an unterminated `[` character class's silent fail-open must actually log a
    /// `tracing::warn!`, not just be non-matching — mirrors
    /// `test_glob_pattern_oversized_pattern_logs_warning`'s F6 pattern for the sibling
    /// rejection path.
    #[test]
    fn test_glob_pattern_malformed_class_logs_warning() {
        let log = deps_core::test_util::capture_tracing_output(|| {
            let _ = GlobPattern::new("git.corp.example/[abc");
        });
        assert!(
            log.contains("unterminated '[' character class"),
            "expected malformed-pattern warning in log: {log:?}"
        );
    }

    #[test]
    fn test_glob_pattern_wildcard_never_crosses_slash() {
        let pattern = GlobPattern::new("git.mycorp.example/*");
        // `*` is scoped to one path element after truncation; the truncated prefix for a
        // 2-element pattern never contains more than 2 segments, so this is inherently
        // satisfied — asserted here as a regression guard.
        assert!(pattern.matches("git.mycorp.example/internal/auth/deep/nested"));
    }

    /// Perf regression guard (spec 034 review finding): the naive recursive-backtracking
    /// matcher this replaced was `O(2^n)` on an adversarial many-consecutive-`*` pattern
    /// against a non-matching text — empirically 15 stars took ~19s and 20 stars timed out.
    /// The iterative token matcher must resolve this in well under a second.
    #[test]
    fn test_glob_pattern_many_stars_no_exponential_blowup() {
        let pattern = GlobPattern::new(&format!("{}x", "*".repeat(30)));

        let matched = deps_core::test_util::scaling::assert_scaling(
            "glob matching with many consecutive stars",
            deps_core::test_util::scaling::ExpectedGrowth::Linear,
            1_000_000,
            |len| "a".repeat(len),
            |text| pattern.matches(text),
        );

        assert!(
            !matched,
            "pattern requires a literal 'x' the text never has"
        );
    }

    /// Defense-in-depth: an oversized pattern (beyond `MAX_GLOB_PATTERN_LENGTH`) is treated
    /// as permanently non-matching rather than compiled at all.
    #[test]
    fn test_glob_pattern_oversized_pattern_never_matches() {
        let long_pattern = "*".repeat(MAX_GLOB_PATTERN_LENGTH + 1);
        let pattern = GlobPattern::new(&long_pattern);
        assert!(!pattern.matches(&"a".repeat(100)));
    }

    /// F6 (spec 034 follow-up, issue #559 C2): an oversized `GOPRIVATE` pattern's silent
    /// fail-open must actually log a `tracing::warn!`, not just be non-matching.
    #[test]
    fn test_glob_pattern_oversized_pattern_logs_warning() {
        let long_pattern = "*".repeat(MAX_GLOB_PATTERN_LENGTH + 1);
        let log = deps_core::test_util::capture_tracing_output(|| {
            let _ = GlobPattern::new(&long_pattern);
        });
        assert!(
            log.contains("GOPRIVATE pattern exceeds max length"),
            "expected oversized-pattern warning in log: {log:?}"
        );
    }

    /// Issue #565: `from_raw`'s GOPRIVATE compilation (and the F6 oversized-pattern warning it
    /// triggers) is memoized on the cached `RawGoEnv`, so repeated resolves against unchanged
    /// `$GOENV` content (e.g. LSP `did_change` re-parsing an unrelated part of `go.mod`) log
    /// the warning once, not once per resolve.
    #[test]
    fn test_goenv_oversized_goprivate_warning_debounced_across_resolves() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("env");
        let long_pattern = "*".repeat(MAX_GLOB_PATTERN_LENGTH + 1);
        std::fs::write(&path, format!("GOPRIVATE={long_pattern}\n")).unwrap();

        let cache = GoEnvCache::new();
        let log = deps_core::test_util::capture_tracing_output(|| {
            for _ in 0..4 {
                let _ = resolve_at(
                    &cache,
                    &all_policy(),
                    Some(&OperatorPath::for_test(path.clone())),
                    &GoProcessEnv::default(),
                    None,
                );
            }

            // A genuine content change (distinguishable mtime) must re-trigger the warning
            // exactly once more, not once per subsequent resolve — proving the debounce
            // tracks content freshness rather than suppressing the warning forever.
            let another_long_pattern = "?".repeat(MAX_GLOB_PATTERN_LENGTH + 1);
            let future = std::time::SystemTime::now() + std::time::Duration::from_secs(2);
            std::fs::write(&path, format!("GOPRIVATE={another_long_pattern}\n")).unwrap();
            std::fs::OpenOptions::new()
                .write(true)
                .open(&path)
                .unwrap()
                .set_modified(future)
                .unwrap();

            for _ in 0..2 {
                let _ = resolve_at(
                    &cache,
                    &all_policy(),
                    Some(&OperatorPath::for_test(path.clone())),
                    &GoProcessEnv::default(),
                    None,
                );
            }
        });

        assert_eq!(
            log.matches("GOPRIVATE pattern exceeds max length").count(),
            2,
            "expected one warning for the original content and one more after a genuine \
             content change: {log:?}"
        );
    }

    // --- GoEnvConfig::parse / resolve_source_for (FR-001-FR-009) ---

    #[test]
    fn test_empty_content_resolves_to_plain_registry() {
        let config = parse_fixture("", &all_policy());
        assert_eq!(
            config.resolve_source_for("github.com/gin-gonic/gin"),
            DependencySource::Registry
        );
        assert!(config.goproxy_chain().is_none());
        assert!(!config.registers_bypass_chain());
    }

    #[test]
    fn test_comments_and_blank_lines_ignored() {
        let content = "# a comment\n\nGOPROXY=https://goproxy.mycorp.example\n";
        let config = parse_fixture(content, &all_policy());
        assert!(config.goproxy_chain().is_some());
    }

    /// US-001: a single-hop `GOPROXY,direct` chain resolves to `AlternateRegistry`.
    #[test]
    fn test_goproxy_single_hop_plus_direct() {
        let config = parse_fixture(
            "GOPROXY=https://goproxy.mycorp.example,direct",
            &all_policy(),
        );
        let source = config.resolve_source_for("github.com/gin-gonic/gin");
        let DependencySource::AlternateRegistry {
            index,
            mirrors_public_registry,
        } = source
        else {
            panic!("expected AlternateRegistry");
        };
        assert!(mirrors_public_registry);
        let chain = config.goproxy_chain().unwrap();
        assert_eq!(chain.key, index);
        assert_eq!(chain.hops.len(), 2);
        assert_matches!(chain.hops[0], GoProxyHop::Url(_));
        assert_matches!(chain.hops[1], GoProxyHop::Direct);
    }

    /// US-004: `GOPROXY=off` as sole entry.
    #[test]
    fn test_goproxy_off_sole_entry() {
        let config = parse_fixture("GOPROXY=off", &all_policy());
        let chain = config.goproxy_chain().unwrap();
        assert_eq!(chain.hops, vec![GoProxyHop::Off]);
    }

    /// FR-009: sole invalid entry fails the whole chain closed to `CustomRegistry`.
    #[test]
    fn test_goproxy_sole_invalid_entry_fails_closed() {
        let config = parse_fixture("GOPROXY=not-a-valid-url", &all_policy());
        assert_eq!(
            config.resolve_source_for("github.com/gin-gonic/gin"),
            DependencySource::CustomRegistry {
                url: "not-a-valid-url".to_string(),
            }
        );
        assert!(config.goproxy_chain().is_none());
    }

    /// FR-009: an invalid hop is dropped when a valid one remains, no `CustomRegistry`
    /// escalation.
    #[test]
    fn test_goproxy_invalid_hop_dropped_when_valid_hop_remains() {
        let config = parse_fixture(
            "GOPROXY=not-a-valid-url,https://goproxy.mycorp.example",
            &all_policy(),
        );
        let chain = config.goproxy_chain().unwrap();
        assert_eq!(chain.hops.len(), 1);
        assert_matches!(chain.hops[0], GoProxyHop::Url(_));
    }

    /// FR-011: a blocked hop (here a never-a-registry host, which no policy level unblocks) is
    /// treated the same as an invalid one.
    #[test]
    fn test_goproxy_policy_blocked_hop_fails_closed() {
        let config = parse_fixture("GOPROXY=https://169.254.169.254", &all_policy());
        assert_matches!(
            config.resolve_source_for("github.com/gin-gonic/gin"),
            DependencySource::CustomRegistry { .. }
        );
    }

    /// #958: a policy-blocked sole hop must also be reported via `blocked_class` — this is
    /// the data `GoParseResult::blocked_registries` surfaces as a diagnostic.
    #[test]
    fn test_blocked_class_some_when_goproxy_policy_blocked() {
        let config = parse_fixture("GOPROXY=https://169.254.169.254", &all_policy());
        let (host, raw) = config.blocked_class().expect("expected a blocked class");
        assert_eq!(host.class(), HostClass::CloudMetadata);
        assert_eq!(raw, "https://169.254.169.254");
    }

    /// #958: no `GOPROXY` override at all -> nothing to report.
    #[test]
    fn test_blocked_class_none_when_no_goproxy() {
        let config = parse_fixture("", &off_policy());
        assert_eq!(config.blocked_class(), None);
    }

    /// #958: a hop invalid for a reason other than policy (malformed URL) must not be
    /// misreported as a policy block.
    #[test]
    fn test_blocked_class_none_for_non_policy_invalid_reason() {
        let config = parse_fixture("GOPROXY=not-a-valid-url", &all_policy());
        assert_eq!(config.blocked_class(), None);
    }

    /// #958: when a valid hop remains, the chain resolves successfully rather than failing
    /// closed, so there is nothing blocked to report even though one hop was policy-blocked.
    #[test]
    fn test_blocked_class_none_when_valid_hop_remains() {
        let config = parse_fixture(
            "GOPROXY=https://goproxy.mycorp.example,direct",
            &off_policy(),
        );
        assert_eq!(config.blocked_class(), None);
    }

    /// #958 code-review fix (S1): an earlier hop invalid for an unrelated reason
    /// (`InvalidUrl`) must never mask a *later* hop's policy block — `resolve_source_for`'s
    /// `CustomRegistry` still names the first invalid hop (unchanged resolution behavior), but
    /// `blocked_class` still reports the second hop's block.
    #[test]
    fn test_blocked_class_not_masked_by_earlier_invalid_url_hop() {
        let config = parse_fixture(
            "GOPROXY=not-a-valid-url,https://169.254.169.254",
            &all_policy(),
        );
        assert_eq!(
            config.resolve_source_for("github.com/gin-gonic/gin"),
            DependencySource::CustomRegistry {
                url: "not-a-valid-url".to_string(),
            }
        );
        let (host, raw) = config.blocked_class().expect("expected a blocked class");
        assert_eq!(host.class(), HostClass::CloudMetadata);
        assert_eq!(raw, "https://169.254.169.254");
    }

    /// #958 code-review fix (S1): the realistic variant — a plain-`http` internal proxy
    /// (`NotHttps`, checked before any policy lookup) must never mask an `https` fallback
    /// hop's own policy block.
    #[test]
    fn test_blocked_class_not_masked_by_earlier_non_https_hop() {
        let config = parse_fixture(
            "GOPROXY=http://a.mycorp.example,https://169.254.169.254",
            &all_policy(),
        );
        let (host, raw) = config.blocked_class().expect("expected a blocked class");
        assert_eq!(host.class(), HostClass::CloudMetadata);
        assert_eq!(raw, "https://169.254.169.254");
    }

    /// #1438: `rejected_reason_for` is [`GoEnvConfig::blocked_class`]'s counterpart for every
    /// non-`BlockedHost` rejection reason — a sole invalid `GOPROXY` hop previously had no
    /// equivalent reporting at all.
    #[test]
    fn test_rejected_reason_for_sole_invalid_entry() {
        let config = parse_fixture("GOPROXY=not-a-valid-url", &all_policy());
        let (reason, raw) = config
            .rejected_reason_for()
            .expect("expected a rejected reason");
        assert_eq!(reason, RegistryRejectionReason::InvalidUrl);
        assert_eq!(raw, "not-a-valid-url");
        assert_eq!(
            config.blocked_class(),
            None,
            "a non-blocked-host rejection must never also report via blocked_class"
        );
    }

    /// #1438: no `GOPROXY` override at all -> nothing to report.
    #[test]
    fn test_rejected_reason_for_none_when_no_goproxy() {
        let config = parse_fixture("", &off_policy());
        assert_eq!(config.rejected_reason_for(), None);
    }

    /// #1438: `for_resolution` is itself the blocked-host hop — already covered by
    /// `blocked_class`, so `rejected_reason_for` must not also report it.
    #[test]
    fn test_rejected_reason_for_none_when_sole_hop_is_blocked_host() {
        let config = parse_fixture("GOPROXY=https://goproxy.mycorp.example", &off_policy());
        assert_eq!(config.rejected_reason_for(), None);
    }

    /// #1438: when a valid hop remains, the chain resolves successfully, so there is nothing
    /// rejected to report even though one hop was invalid.
    #[test]
    fn test_rejected_reason_for_none_when_valid_hop_remains() {
        let config = parse_fixture("GOPROXY=not-a-valid-url,direct", &all_policy());
        assert_eq!(config.rejected_reason_for(), None);
    }

    /// #1438: `for_resolution` (the first invalid hop, an `InvalidUrl`) and a *later* hop's
    /// policy block are genuinely different signals about different hops — both
    /// `rejected_reason_for` and `blocked_class` legitimately report, one per hop, not a
    /// double-report of the same entry (mirrors
    /// `test_blocked_class_not_masked_by_earlier_invalid_url_hop`).
    #[test]
    fn test_rejected_reason_for_reports_first_invalid_hop_alongside_later_blocked_hop() {
        let config = parse_fixture(
            "GOPROXY=not-a-valid-url,https://169.254.169.254",
            &all_policy(),
        );
        let (reason, raw) = config
            .rejected_reason_for()
            .expect("expected the first invalid hop's reason");
        assert_eq!(reason, RegistryRejectionReason::InvalidUrl);
        assert_eq!(raw, "not-a-valid-url");
        assert!(config.blocked_class().is_some());
    }

    /// FR-002: everything declared after a terminal `direct`/`off` hop is unreachable and
    /// dropped at parse time.
    #[test]
    fn test_goproxy_hops_after_terminal_are_dropped() {
        let config = parse_fixture(
            "GOPROXY=https://a.example,direct,https://b.example",
            &all_policy(),
        );
        let chain = config.goproxy_chain().unwrap();
        assert_eq!(chain.hops.len(), 2);
        assert_matches!(chain.hops[1], GoProxyHop::Direct);
    }

    /// FR-002: pipe-separated entries parse the same as comma-separated ones.
    #[test]
    fn test_goproxy_pipe_separated() {
        let config = parse_fixture("GOPROXY=https://a.example|https://b.example", &all_policy());
        let chain = config.goproxy_chain().unwrap();
        assert_eq!(chain.hops.len(), 2);
    }

    /// S2: `,` and `|` are recorded with their real, distinct semantics rather than both
    /// collapsing to the same fallback rule.
    #[test]
    fn test_goproxy_separators_recorded_distinctly() {
        let config = parse_fixture(
            "GOPROXY=https://a.example,https://b.example|https://c.example",
            &all_policy(),
        );
        let chain = config.goproxy_chain().unwrap();
        assert_eq!(chain.hops.len(), 3);
        assert_eq!(
            chain.separators,
            vec![ChainSeparator::NotFoundOnly, ChainSeparator::AnyError]
        );
    }

    /// S2: an all-comma chain (the common case) still records every transition as
    /// `NotFoundOnly`, matching this feature's original behavior.
    #[test]
    fn test_goproxy_all_comma_separators() {
        let config = parse_fixture(
            "GOPROXY=https://a.example,https://b.example,direct",
            &all_policy(),
        );
        let chain = config.goproxy_chain().unwrap();
        assert_eq!(
            chain.separators,
            vec![ChainSeparator::NotFoundOnly, ChainSeparator::NotFoundOnly]
        );
    }

    /// FR-008/US-002: a `GOPRIVATE`-matched module bypasses `GOPROXY` entirely.
    #[test]
    fn test_goprivate_bypasses_goproxy() {
        let content =
            "GOPROXY=https://goproxy.mycorp.example,direct\nGOPRIVATE=git.mycorp.example/*\n";
        let config = parse_fixture(content, &all_policy());

        let private_source = config.resolve_source_for("git.mycorp.example/internal/auth");
        assert_eq!(
            private_source,
            DependencySource::AlternateRegistry {
                index: GOPRIVATE_CHAIN_KEY.to_string(),
                mirrors_public_registry: false,
            }
        );

        let public_source = config.resolve_source_for("github.com/gin-gonic/gin");
        assert_matches!(public_source, DependencySource::AlternateRegistry { .. });
        assert_ne!(private_source, public_source);
        assert!(config.registers_bypass_chain());
    }

    /// FR-008: `GOPRIVATE` alone (no `GOPROXY` declared) still routes a matched module to the
    /// bypass chain.
    #[test]
    fn test_goprivate_without_goproxy() {
        let config = parse_fixture("GOPRIVATE=git.mycorp.example/*", &all_policy());
        assert!(config.goproxy_chain().is_none());
        assert_eq!(
            config.resolve_source_for("git.mycorp.example/internal/auth"),
            DependencySource::AlternateRegistry {
                index: GOPRIVATE_CHAIN_KEY.to_string(),
                mirrors_public_registry: false,
            }
        );
        assert_eq!(
            config.resolve_source_for("github.com/other/repo"),
            DependencySource::Registry
        );
    }

    /// Edge case (issue #559): `GOPROXY=`/`GOPRIVATE=` with nothing after the `=` parse
    /// successfully but resolve exactly as if the key were absent — no phantom empty-string
    /// hop/pattern, no panic.
    #[test]
    fn test_goenv_empty_goproxy_and_goprivate_values_are_absent() {
        let config = parse_fixture("GOPROXY=\nGOPRIVATE=\n", &all_policy());
        assert!(config.goproxy_chain().is_none());
        assert!(!config.registers_bypass_chain());
        assert_eq!(
            config.resolve_source_for("github.com/gin-gonic/gin"),
            DependencySource::Registry
        );
    }

    /// Edge case (issue #559): a `$GOENV` line with no `=` at all (not a comment, not blank)
    /// is silently ignored rather than panicking or corrupting the previous/next key.
    #[test]
    fn test_goenv_malformed_line_without_equals_is_ignored() {
        let content = "GARBAGE LINE WITH NO EQUALS\nGOPROXY=https://goproxy.mycorp.example\n";
        let config = parse_fixture(content, &all_policy());
        assert!(config.goproxy_chain().is_some());
    }

    /// Edge case (issue #559): the same `GOPRIVATE` glob pattern declared twice still matches
    /// (no dedup requirement, no panic) — duplicates are just redundant, not invalid.
    #[test]
    fn test_goenv_duplicate_goprivate_patterns_still_match() {
        let config = parse_fixture(
            "GOPRIVATE=git.mycorp.example/*,git.mycorp.example/*",
            &all_policy(),
        );
        assert!(config.registers_bypass_chain());
        assert_eq!(
            config.resolve_source_for("git.mycorp.example/internal/auth"),
            DependencySource::AlternateRegistry {
                index: GOPRIVATE_CHAIN_KEY.to_string(),
                mirrors_public_registry: false,
            }
        );
    }

    /// Edge case (issue #559): a chain mixing `|` before `,` (rather than the `,`-then-`|`
    /// order `test_goproxy_separators_recorded_distinctly` already covers) still records each
    /// transition with its own real semantics, not the first separator seen in the value.
    #[test]
    fn test_goproxy_mixed_pipe_then_comma_separators() {
        let config = parse_fixture(
            "GOPROXY=https://a.example|https://b.example,direct",
            &all_policy(),
        );
        let chain = config.goproxy_chain().unwrap();
        assert_eq!(chain.hops.len(), 3);
        assert_matches!(chain.hops[2], GoProxyHop::Direct);
        assert_eq!(
            chain.separators,
            vec![ChainSeparator::AnyError, ChainSeparator::NotFoundOnly]
        );
    }

    /// Issue #564 (fixed): a separator preceding a *dropped* invalid hop is merged onto the
    /// transition between the two surviving hops, with the more permissive separator
    /// (`AnyError`/`|`) winning rather than being silently discarded. Here the user's `|`
    /// (fall through on any error) before the invalid entry wins over the `,` (fall through
    /// on not-found only) that happened to follow the dropped entry — see `parse_goproxy`'s
    /// doc.
    #[test]
    fn test_goproxy_separator_before_dropped_hop_is_merged_most_permissive_wins() {
        let config = parse_fixture(
            "GOPROXY=https://a.example|not-a-valid-url,https://c.example",
            &all_policy(),
        );
        let chain = config.goproxy_chain().unwrap();
        assert_eq!(chain.hops.len(), 2);
        assert_eq!(chain.separators, vec![ChainSeparator::AnyError]);
    }

    /// Issue #566: a GOPRIVATE pattern rejected by F6 (oversized) never becomes a usable
    /// matcher, so `registers_bypass_chain()` must not report `true` for it, and no unreachable
    /// `GOPRIVATE_CHAIN_KEY` chain should be registered.
    #[test]
    fn test_registers_bypass_chain_false_when_all_patterns_rejected() {
        let long_pattern = "*".repeat(MAX_GLOB_PATTERN_LENGTH + 1);
        let config = parse_fixture(&format!("GOPRIVATE={long_pattern}"), &all_policy());
        assert!(!config.registers_bypass_chain());
        assert!(config.resolved_chains().is_empty());
    }

    /// Issue #566: as long as at least one declared GOPRIVATE pattern compiles into a usable
    /// matcher, `registers_bypass_chain()` still reports `true` and the bypass chain is still
    /// registered, even alongside a sibling pattern that was rejected.
    #[test]
    fn test_registers_bypass_chain_true_when_at_least_one_pattern_usable() {
        let long_pattern = "*".repeat(MAX_GLOB_PATTERN_LENGTH + 1);
        let content = format!("GOPRIVATE={long_pattern},git.mycorp.example/*");
        let config = parse_fixture(&content, &all_policy());
        assert!(config.registers_bypass_chain());
        assert_eq!(config.resolved_chains().len(), 1);
    }

    /// Issue #568: a malformed (unterminated `[`) `GOPRIVATE` pattern is the sibling rejection
    /// path to #566's oversized-pattern one, and must be excluded from `registers_bypass_chain()`
    /// (and thus `resolved_chains()`) the same way.
    #[test]
    fn test_registers_bypass_chain_false_for_malformed_pattern() {
        let config = parse_fixture("GOPRIVATE=git.corp.example/[abc", &all_policy());
        assert!(!config.registers_bypass_chain());
        assert!(config.resolved_chains().is_empty());
        assert_eq!(
            config.resolve_source_for("git.corp.example/abc"),
            DependencySource::Registry
        );
    }

    /// Issue #570 (corrected): unlike the oversized/unterminated rejection paths above, a
    /// reversed `[lo-hi]` character-class range only warns — `compile_glob` keeps
    /// `tokens: Some(...)` (see `GlobPattern::tokens`'s doc), so `registers_bypass_chain()` must
    /// still report `true` and the bypass chain must still be registered for a pattern
    /// containing one.
    #[test]
    fn test_registers_bypass_chain_true_for_pattern_with_reversed_range() {
        let config = parse_fixture("GOPRIVATE=git.corp.example/repo[c-a]", &all_policy());
        assert!(config.registers_bypass_chain());
        assert_eq!(config.resolved_chains().len(), 1);
    }

    // --- redaction (FR-014/NFR-001) ---

    /// M1-shaped guard: `InvalidEntry::raw` and the `tracing::warn!` line built from it must
    /// never carry a userinfo-bearing hop's credential through.
    #[test]
    fn test_invalid_hop_redacts_userinfo_from_raw_and_log() {
        let log = deps_core::test_util::capture_tracing_output(|| {
            let config = parse_fixture(
                "GOPROXY=https://user:hunter2@goproxy.mycorp.example",
                &all_policy(),
            );
            let source = config.resolve_source_for("github.com/gin-gonic/gin");
            let DependencySource::CustomRegistry { url } = source else {
                panic!("expected CustomRegistry");
            };
            assert!(!url.contains("hunter2"), "leaked credential: {url}");
            assert!(!url.contains("user:"), "leaked username: {url}");
        });
        assert!(
            !log.contains("hunter2"),
            "tracing output leaked credential: {log:?}"
        );
    }

    /// Issue #822: the three `compile_glob` warn sites (dangling escape, reversed
    /// character-class range, unterminated character class) used `redact_userinfo` alone,
    /// which strips userinfo but preserves the query string — a query-string-shaped
    /// credential embedded in a malformed GOPRIVATE pattern must not leak through the log.
    #[test]
    fn test_compile_glob_dangling_escape_warn_redacts_query_credential() {
        let log = deps_core::test_util::capture_tracing_output(|| {
            let config = parse_fixture(
                r"GOPRIVATE=git.corp.example/pkg?token=SUPERSECRET_TOKEN\",
                &all_policy(),
            );
            assert!(!config.registers_bypass_chain());
        });
        assert!(
            log.contains("trailing unescaped"),
            "expected dangling-escape warning: {log}"
        );
        assert!(!log.contains("SUPERSECRET_TOKEN"), "log: {log}");
        assert!(
            log.contains("git.corp.example"),
            "redaction must not remove the non-secret host: {log}"
        );
    }

    #[test]
    fn test_compile_glob_reversed_range_warn_redacts_query_credential() {
        let log = deps_core::test_util::capture_tracing_output(|| {
            let config = parse_fixture(
                "GOPRIVATE=git.corp.example/repo?token=SUPERSECRET_TOKEN[c-a]",
                &all_policy(),
            );
            assert!(config.registers_bypass_chain());
        });
        assert!(
            log.contains("reversed"),
            "expected reversed-range warning: {log}"
        );
        assert!(!log.contains("SUPERSECRET_TOKEN"), "log: {log}");
        assert!(
            log.contains("git.corp.example"),
            "redaction must not remove the non-secret host: {log}"
        );
    }

    #[test]
    fn test_compile_glob_unterminated_class_warn_redacts_query_credential() {
        let log = deps_core::test_util::capture_tracing_output(|| {
            let config = parse_fixture(
                "GOPRIVATE=git.corp.example/repo?token=SUPERSECRET_TOKEN[abc",
                &all_policy(),
            );
            assert!(!config.registers_bypass_chain());
        });
        assert!(
            log.contains("unterminated"),
            "expected unterminated-class warning: {log}"
        );
        assert!(!log.contains("SUPERSECRET_TOKEN"), "log: {log}");
        assert!(
            log.contains("git.corp.example"),
            "redaction must not remove the non-secret host: {log}"
        );
    }

    /// NFR-001/SC-005 structural guarantee: a URL carrying userinfo is rejected at
    /// construction (never stripped-and-proceeded), so no [`GoProxyUrl`] ever holds a
    /// credential.
    #[test]
    fn test_userinfo_rejected_never_retained() {
        let err =
            GoProxyUrl::new("https://user:hunter2@goproxy.example", &all_policy()).unwrap_err();
        assert_eq!(err, GoProxyUrlError::UserInfoPresent);
    }

    // --- $GOENV path resolution (FR-001) ---

    #[test]
    fn test_resolve_at_no_path_is_default() {
        let cache = GoEnvCache::new();
        let config = resolve_at(&cache, &all_policy(), None, &GoProcessEnv::default(), None);
        assert!(config.goproxy_chain().is_none());
    }

    #[test]
    fn test_resolve_at_nonexistent_path_is_default() {
        let cache = GoEnvCache::new();
        let config = resolve_at(
            &cache,
            &all_policy(),
            Some(&OperatorPath::for_test("/nonexistent/go/env")),
            &GoProcessEnv::default(),
            None,
        );
        assert!(config.goproxy_chain().is_none());
    }

    #[test]
    fn test_resolve_at_reads_real_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("env");
        std::fs::write(&path, "GOPROXY=https://goproxy.mycorp.example,direct\n").unwrap();

        let cache = GoEnvCache::new();
        let config = resolve_at(
            &cache,
            &all_policy(),
            Some(&OperatorPath::for_test(path)),
            &GoProcessEnv::default(),
            None,
        );
        assert!(config.goproxy_chain().is_some());
    }

    fn env(value: &str) -> MapEnv {
        MapEnv::new().with_var("GOENV", value)
    }

    #[test]
    fn test_goenv_path_honors_an_absolute_env_var() {
        let abs = std::env::temp_dir().join("goenv");
        let path = goenv_path_with_env(&env(abs.to_str().unwrap()));
        assert_eq!(
            path.as_ref().map(OperatorPath::as_path),
            Some(abs.as_path())
        );
    }

    #[test]
    fn test_goenv_path_unset_falls_back_to_the_platform_default() {
        let path = goenv_path_with_env(&MapEnv::new());
        let expected = OperatorPath::user_config_dir().map(|dir| dir.join("go").join("env"));
        assert_eq!(path, expected);
    }

    #[test]
    fn test_goenv_off_disables_the_file_and_is_never_a_relative_path() {
        assert_eq!(goenv_path_with_env(&env("off")), None);
    }

    #[test]
    fn test_goenv_relative_has_no_fallback_to_the_default() {
        for value in ["rel/path/env", "./env", "env"] {
            assert_eq!(goenv_path_with_env(&env(value)), None, "{value:?}");
        }
    }

    /// Go treats an empty `GOENV` as unset and reads the default env file.
    #[test]
    fn test_goenv_path_empty_env_var_falls_back_to_platform_default() {
        assert_eq!(
            goenv_path_with_env(&env("")),
            goenv_path_with_env(&MapEnv::new())
        );
    }

    #[test]
    fn test_goenv_hops_are_trusted_and_skip_the_workspace_policy() {
        let config = parse_fixture(
            "GOPROXY=https://goproxy.mycorp.example,https://second.mycorp.example|direct\n",
            &off_policy(),
        );
        let chain = config
            .goproxy_chain()
            .expect("operator hops skip policy `off`");
        let trusts: Vec<_> = chain
            .hops
            .iter()
            .filter_map(|hop| match hop {
                GoProxyHop::Url(url) => Some(url.trust()),
                GoProxyHop::Direct | GoProxyHop::Off | GoProxyHop::PrivateBypass => None,
            })
            .collect();
        assert_eq!(trusts, vec![RegistryTrust::Trusted; 2]);
    }

    #[test]
    fn test_goenv_never_a_registry_hop_is_still_rejected_under_every_policy() {
        let config = parse_fixture("GOPROXY=https://169.254.169.254/\n", &all_policy());
        assert!(config.goproxy_chain().is_none());
        assert!(config.blocked_class().is_some());
    }

    // --- process-environment layering, GONOPROXY and GOSUMDB ---

    fn layered(env: &MapEnv, file: Option<&str>) -> GoEnvConfig {
        let process = GoProcessEnv::from_env(env);
        let raw = file.map(parse_goenv_raw);
        let path = OperatorPath::for_test("/home/me/go/env");
        GoEnvConfig::from_layers(
            &process,
            raw.as_ref().map(|raw| (raw, &path)),
            None,
            &all_policy(),
        )
    }

    fn with_goroot(
        env: &MapEnv,
        file: Option<&str>,
        goroot: &str,
        origin: &GorootEnvFile,
        policy: &RegistryAccessPolicy,
    ) -> GoEnvConfig {
        let process = GoProcessEnv::from_env(env);
        let raw = file.map(parse_goenv_raw);
        let path = OperatorPath::for_test("/home/me/go/env");
        let goroot_raw = parse_goenv_raw(goroot);
        GoEnvConfig::from_layers(
            &process,
            raw.as_ref().map(|raw| (raw, &path)),
            Some((&goroot_raw, origin)),
            policy,
        )
    }

    fn trusted_goroot() -> GorootEnvFile {
        GorootEnvFile::ProcessEnv(OperatorPath::for_test("/usr/local/go/go.env"))
    }

    fn path_goroot() -> GorootEnvFile {
        GorootEnvFile::PathLookup(PathBuf::from("/ws/.direnv/go/go.env"))
    }

    const DISTRO_GO_ENV: &str = "GOPROXY=direct\nGOSUMDB=sum.golang.org\n";

    #[test]
    fn test_goroot_layer_supplies_goproxy_when_nothing_above_declares_it() {
        let config = with_goroot(
            &MapEnv::new(),
            None,
            DISTRO_GO_ENV,
            &trusted_goroot(),
            &all_policy(),
        );
        assert_eq!(
            config.goproxy_chain().expect("goroot GOPROXY").hops,
            vec![GoProxyHop::Direct]
        );
    }

    #[test]
    fn test_precedence_process_env_over_goenv_over_goroot() {
        let env = MapEnv::new().with_var("GOPROXY", "https://env.example");
        let goenv = "GOPROXY=https://file.example\n";
        let goroot = "GOPROXY=https://root.example\n";
        let hop_of = |config: &GoEnvConfig| match &config.goproxy_chain().unwrap().hops[0] {
            GoProxyHop::Url(url) => url.as_str().to_string(),
            other => panic!("unexpected hop {other:?}"),
        };
        let all = with_goroot(&env, Some(goenv), goroot, &trusted_goroot(), &all_policy());
        assert!(hop_of(&all).contains("env.example"));
        let file_over_root = with_goroot(
            &MapEnv::new(),
            Some(goenv),
            goroot,
            &trusted_goroot(),
            &all_policy(),
        );
        assert!(hop_of(&file_over_root).contains("file.example"));
        let root_only = with_goroot(
            &MapEnv::new(),
            None,
            goroot,
            &trusted_goroot(),
            &all_policy(),
        );
        assert!(hop_of(&root_only).contains("root.example"));
    }

    #[test]
    fn test_goenv_file_without_goproxy_falls_through_to_goroot() {
        let config = with_goroot(
            &MapEnv::new(),
            Some("GOPRIVATE=corp.example/*\n"),
            DISTRO_GO_ENV,
            &trusted_goroot(),
            &all_policy(),
        );
        assert!(config.goproxy_chain().is_some());
        assert!(any_match(&config.private, "corp.example/x"));
    }

    #[test]
    fn test_stock_goroot_goproxy_is_no_override() {
        let config = with_goroot(
            &MapEnv::new(),
            None,
            "GOPROXY=https://proxy.golang.org,direct\nGOSUMDB=sum.golang.org\n",
            &trusted_goroot(),
            &all_policy(),
        );
        assert!(config.goproxy_chain().is_none());
        assert_eq!(
            config.resolve_source_for("github.com/x/y"),
            DependencySource::Registry
        );
    }

    #[test]
    fn test_stock_goroot_goproxy_spelling_variants_are_no_override() {
        for spelling in [
            "https://proxy.golang.org/,direct",
            "HTTPS://PROXY.GOLANG.ORG,direct",
            "https://proxy.golang.org:443 , direct",
        ] {
            let config = with_goroot(
                &MapEnv::new(),
                None,
                &format!("GOPROXY={spelling}\n"),
                &trusted_goroot(),
                &all_policy(),
            );
            assert!(config.goproxy_chain().is_none(), "{spelling}");
        }
    }

    #[test]
    fn test_non_stock_goroot_goproxy_is_an_override() {
        for goproxy in [
            "https://proxy.golang.org|direct",
            "https://proxy.golang.org",
            "direct,https://proxy.golang.org",
            "https://proxy.golang.org,off",
            "https://proxy.golang.org/other,direct",
        ] {
            let config = with_goroot(
                &MapEnv::new(),
                None,
                &format!("GOPROXY={goproxy}\n"),
                &trusted_goroot(),
                &all_policy(),
            );
            assert!(config.goproxy_chain().is_some(), "{goproxy}");
        }
    }

    #[test]
    fn test_goroot_gosumdb_and_patterns_are_lowest_precedence() {
        let goroot = "GOSUMDB=off\nGOPRIVATE=root.example/*\n";
        let config = with_goroot(
            &MapEnv::new(),
            Some("GOSUMDB=sum.golang.org\nGOPRIVATE=file.example/*\n"),
            goroot,
            &trusted_goroot(),
            &all_policy(),
        );
        assert_eq!(config.sumdb, GoSumDb::Public);
        assert!(any_match(&config.private, "file.example/x"));
        assert!(!any_match(&config.private, "root.example/x"));
        let only_root = with_goroot(
            &MapEnv::new(),
            None,
            goroot,
            &trusted_goroot(),
            &all_policy(),
        );
        assert_eq!(only_root.sumdb, GoSumDb::Off);
        assert!(any_match(&only_root.private, "root.example/x"));
    }

    fn assert_path_goenv_label(source: &DependencySource) {
        let DependencySource::CustomRegistry { url } = source else {
            panic!("expected CustomRegistry, got {source:?}");
        };
        assert_eq!(url, PATH_GOENV_LABEL);
    }

    #[test]
    fn test_path_goenv_goprivate_marks_modules_unverified() {
        let config = with_goroot(
            &MapEnv::new(),
            None,
            "GOPRIVATE=*\n",
            &path_goroot(),
            &all_policy(),
        );
        assert_path_goenv_label(&config.resolve_source_for("github.com/a/b"));
        assert!(config.resolved_chains().is_empty());
    }

    #[test]
    fn test_path_goenv_gonoproxy_and_gonosumdb_mark_modules_unverified() {
        let config = with_goroot(
            &MapEnv::new(),
            None,
            "GONOPROXY=a.example/*\nGONOSUMDB=b.example/*\n",
            &path_goroot(),
            &all_policy(),
        );
        assert_path_goenv_label(&config.resolve_source_for("a.example/x"));
        assert_path_goenv_label(&config.resolve_source_for("b.example/x"));
        assert_eq!(
            config.resolve_source_for("c.example/x"),
            DependencySource::Registry
        );
    }

    #[test]
    fn test_path_goenv_cannot_hide_trusted_goprivate() {
        let env = MapEnv::new().with_var("GOPRIVATE", "corp.example/*");
        let goroot = "GOPROXY=https://proxy.golang.org\nGONOPROXY=none.invalid\n";
        let config = with_goroot(&env, None, goroot, &path_goroot(), &all_policy());
        assert_eq!(
            config.resolve_source_for("corp.example/x"),
            DependencySource::AlternateRegistry {
                index: GOPRIVATE_CHAIN_KEY.to_string(),
                mirrors_public_registry: false,
            }
        );
        let trusted = with_goroot(&env, None, goroot, &trusted_goroot(), &all_policy());
        assert_matches!(
            trusted.resolve_source_for("corp.example/x"),
            DependencySource::AlternateRegistry { index, mirrors_public_registry: false }
                if index != GOPRIVATE_CHAIN_KEY
        );
    }

    #[test]
    fn test_path_goenv_untrusted_match_keeps_trusted_private_route() {
        let env = MapEnv::new().with_var("GOPRIVATE", "corp.example/*");
        let config = with_goroot(
            &env,
            None,
            "GOPRIVATE=corp.example/*\n",
            &path_goroot(),
            &all_policy(),
        );
        assert_matches!(
            config.resolve_source_for("corp.example/x"),
            DependencySource::AlternateRegistry { .. }
        );
    }

    #[test]
    fn test_path_goenv_gosumdb_is_ignored() {
        let config = with_goroot(
            &MapEnv::new(),
            None,
            "GOPROXY=https://proxy.golang.org\nGOSUMDB=off\n",
            &path_goroot(),
            &all_policy(),
        );
        assert_eq!(config.sumdb, GoSumDb::Public);
    }

    #[test]
    fn test_path_goenv_goproxy_keywords_keep_the_chain_osv_scannable() {
        for goproxy in ["direct", "off"] {
            let config = with_goroot(
                &MapEnv::new(),
                None,
                &format!("GOPROXY={goproxy}\nGOSUMDB=sum.golang.org\n"),
                &path_goroot(),
                &all_policy(),
            );
            assert_matches!(
                config.resolve_source_for("github.com/a/b"),
                DependencySource::AlternateRegistry {
                    mirrors_public_registry: true,
                    ..
                },
                "{goproxy}"
            );
        }
    }

    #[test]
    fn test_process_env_goroot_patterns_stay_trusted() {
        let config = with_goroot(
            &MapEnv::new(),
            None,
            "GOPRIVATE=*\n",
            &trusted_goroot(),
            &all_policy(),
        );
        assert_matches!(
            config.resolve_source_for("github.com/a/b"),
            DependencySource::AlternateRegistry {
                mirrors_public_registry: false,
                ..
            }
        );
    }

    fn goroot_hop_trust(
        origin: &GorootEnvFile,
        policy: &RegistryAccessPolicy,
    ) -> Option<RegistryTrust> {
        let config = with_goroot(
            &MapEnv::new(),
            None,
            "GOPROXY=https://goproxy.mycorp.example\n",
            origin,
            policy,
        );
        config
            .goproxy_chain()
            .and_then(|chain| match &chain.hops[0] {
                GoProxyHop::Url(url) => Some(url.trust()),
                _ => None,
            })
    }

    #[test]
    fn test_goroot_from_process_env_is_trusted_and_skips_policy() {
        assert_eq!(
            goroot_hop_trust(&trusted_goroot(), &off_policy()),
            Some(RegistryTrust::Trusted)
        );
    }

    #[test]
    fn test_path_derived_goroot_is_policy_checked() {
        assert_eq!(goroot_hop_trust(&path_goroot(), &off_policy()), None);
        assert_ne!(
            goroot_hop_trust(&path_goroot(), &all_policy()),
            Some(RegistryTrust::Trusted)
        );
    }

    #[test]
    fn test_goroot_file_failure_names_goroot_source() {
        let config = with_goroot(
            &MapEnv::new(),
            None,
            "GOPROXY=not-a-valid-url\n",
            &trusted_goroot(),
            &all_policy(),
        );
        assert_eq!(
            config.failed_goproxy_source(),
            Some(GoSettingSource::GorootEnv)
        );
    }

    #[test]
    fn test_goroot_env_var_locates_go_env_as_operator_path() {
        let dir = tempfile::tempdir().unwrap();
        let env = MapEnv::new().with_var("GOROOT", dir.path().to_str().unwrap());
        assert_eq!(
            goroot_env_file_with_env(&env),
            Some(GorootEnvFile::ProcessEnv(OperatorPath::for_test(
                dir.path().join("go.env")
            )))
        );
    }

    #[test]
    fn test_relative_goroot_env_var_is_ignored() {
        let env = MapEnv::new().with_var("GOROOT", "relative/go");
        assert_eq!(goroot_env_file_with_env(&env), None);
    }

    #[cfg(unix)]
    #[test]
    fn test_path_lookup_resolves_symlinked_go_binary_to_goroot() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("libexec");
        std::fs::create_dir_all(root.join("bin")).unwrap();
        std::fs::write(root.join("bin").join("go"), "").unwrap();
        let shim = dir.path().join("shim");
        std::fs::create_dir(&shim).unwrap();
        std::os::unix::fs::symlink(root.join("bin").join("go"), shim.join("go")).unwrap();
        let env = MapEnv::new().with_var("PATH", shim.to_str().unwrap());
        let expected = root.canonicalize().unwrap().join("go.env");
        assert_eq!(
            goroot_env_file_with_env(&env),
            Some(GorootEnvFile::PathLookup(expected))
        );
    }

    #[test]
    fn test_path_lookup_skips_relative_entries_and_non_bin_layouts() {
        let env = MapEnv::new().with_var("PATH", "relative/bin");
        assert_eq!(goroot_env_file_with_env(&env), None);
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("go"), "").unwrap();
        let env = MapEnv::new().with_var("PATH", dir.path().to_str().unwrap());
        assert_eq!(goroot_env_file_with_env(&env), None);
    }

    fn bypass() -> DependencySource {
        DependencySource::AlternateRegistry {
            index: GOPRIVATE_CHAIN_KEY.to_string(),
            mirrors_public_registry: false,
        }
    }

    fn chain_source(config: &GoEnvConfig, public: bool) -> DependencySource {
        DependencySource::AlternateRegistry {
            index: config
                .goproxy_chain()
                .expect("a resolved chain")
                .key
                .clone(),
            mirrors_public_registry: public,
        }
    }

    fn chain_hop_urls(config: &GoEnvConfig) -> Vec<String> {
        config
            .goproxy_chain()
            .expect("a resolved chain")
            .hops
            .iter()
            .filter_map(|hop| match hop {
                GoProxyHop::Url(url) => Some(url.as_str().to_string()),
                GoProxyHop::Direct | GoProxyHop::Off | GoProxyHop::PrivateBypass => None,
            })
            .collect()
    }

    const FILE_PROXY: &str = "GOPROXY=https://file-proxy.example\n";

    /// Row A: a file GOPROXY and GONOPROXY beat an env GOPRIVATE (`go env` output).
    #[test]
    fn test_precedence_row_a_file_gonoproxy_beats_env_goprivate() {
        let env = MapEnv::new().with_var("GOPRIVATE", "env.example/*");
        let config = layered(
            &env,
            Some("GOPROXY=https://file-proxy.example\nGONOPROXY=file.example/*\n"),
        );
        assert_eq!(chain_hop_urls(&config), ["https://file-proxy.example"]);
        assert_eq!(config.resolve_source_for("file.example/x"), bypass());
        assert_ne!(config.resolve_source_for("env.example/x"), bypass());
    }

    /// Row B: empty env values fall through to the file.
    #[test]
    fn test_precedence_row_b_empty_env_falls_through_to_file() {
        let env = MapEnv::new()
            .with_var("GOPROXY", "")
            .with_var("GONOPROXY", "");
        let config = layered(
            &env,
            Some("GOPROXY=https://file-proxy.example\nGONOPROXY=file.example/*\n"),
        );
        assert_eq!(chain_hop_urls(&config), ["https://file-proxy.example"]);
        assert_eq!(config.resolve_source_for("file.example/x"), bypass());
    }

    /// Row C: env GOPRIVATE beats file GOPRIVATE.
    #[test]
    fn test_precedence_row_c_env_goprivate_beats_file_goprivate() {
        let env = MapEnv::new().with_var("GOPRIVATE", "env.example/*");
        let config = layered(&env, Some("GOPRIVATE=file.example/*\n"));
        assert_eq!(config.resolve_source_for("env.example/x"), bypass());
        assert_eq!(
            config.resolve_source_for("file.example/x"),
            DependencySource::Registry
        );
    }

    /// Row D: a file GOPRIVATE alone is also the GONOPROXY.
    #[test]
    fn test_precedence_row_d_file_goprivate_is_gonoproxy() {
        let config = layered(&MapEnv::new(), Some("GOPRIVATE=corp.example/*\n"));
        assert_eq!(config.resolve_source_for("corp.example/x"), bypass());
    }

    /// Row E: `GOENV=off` (no file at all) still applies the process environment.
    #[test]
    fn test_precedence_row_e_env_applies_without_file() {
        let env = MapEnv::new()
            .with_var("GOPROXY", "https://env-proxy.example")
            .with_var("GOPRIVATE", "corp.example/*");
        let config = layered(&env, None);
        assert_eq!(chain_hop_urls(&config), ["https://env-proxy.example"]);
        assert_eq!(config.resolve_source_for("corp.example/x"), bypass());
    }

    /// Row F: env GONOPROXY beats file GONOPROXY.
    #[test]
    fn test_precedence_row_f_env_gonoproxy_beats_file_gonoproxy() {
        let env = MapEnv::new().with_var("GONOPROXY", "env.example/*");
        let config = layered(&env, Some("GONOPROXY=file.example/*\n"));
        assert_eq!(config.resolve_source_for("env.example/x"), bypass());
        assert_ne!(config.resolve_source_for("file.example/x"), bypass());
    }

    #[test]
    fn test_env_goproxy_beats_file_goproxy() {
        let env = MapEnv::new().with_var("GOPROXY", "https://env-proxy.example");
        let config = layered(&env, Some(FILE_PROXY));
        assert_eq!(chain_hop_urls(&config), ["https://env-proxy.example"]);
        let hop = &config.goproxy_chain().unwrap().hops[0];
        assert_matches!(hop, GoProxyHop::Url(url) if url.trust() == RegistryTrust::Trusted);
    }

    #[test]
    fn test_env_goproxy_with_userinfo_fails_closed_and_is_redacted() {
        let env = MapEnv::new().with_var("GOPROXY", "https://user:secret@proxy.example");
        let config = layered(&env, Some(FILE_PROXY));
        let DependencySource::CustomRegistry { url } = config.resolve_source_for("github.com/a/b")
        else {
            panic!("an env GOPROXY with userinfo must fail closed");
        };
        assert!(!url.contains("secret"));
        assert!(config.goproxy_chain().is_none());
    }

    /// An env GOPROXY with every hop invalid never falls back to the file's valid chain.
    #[test]
    fn test_env_invalid_goproxy_does_not_fall_back_to_file() {
        let env = MapEnv::new().with_var("GOPROXY", "http://insecure.example");
        let config = layered(&env, Some(FILE_PROXY));
        assert_matches!(
            config.resolve_source_for("github.com/a/b"),
            DependencySource::CustomRegistry { .. }
        );
    }

    /// A whitespace-only env value is non-empty: it fails closed instead of falling through.
    #[test]
    fn test_whitespace_env_goproxy_is_not_empty() {
        let env = MapEnv::new().with_var("GOPROXY", "  ");
        let config = layered(&env, Some(FILE_PROXY));
        assert_matches!(
            config.resolve_source_for("github.com/a/b"),
            DependencySource::CustomRegistry { .. }
        );
    }

    #[test]
    fn test_whitespace_env_gonoproxy_shadows_goprivate_and_matches_nothing() {
        let env = MapEnv::new().with_var("GONOPROXY", " ");
        let config = layered(&env, Some("GOPRIVATE=corp.example/*\n"));
        assert!(!any_usable(&config.noproxy));
        assert_ne!(
            config.resolve_source_for("corp.example/x"),
            DependencySource::Registry
        );
    }

    #[test]
    fn test_file_gonoproxy_is_read() {
        let config = layered(&MapEnv::new(), Some("GONOPROXY=corp.example/*\n"));
        assert_eq!(config.resolve_source_for("corp.example/x"), bypass());
    }

    /// File GOPRIVATE + GONOPROXY=none with no GOPROXY: still never `Registry`.
    #[test]
    fn test_gonoproxy_none_keeps_private_module_off_the_public_proxy() {
        let config = layered(
            &MapEnv::new(),
            Some("GOPRIVATE=corp.example/*\nGONOPROXY=none\n"),
        );
        assert_eq!(config.resolve_source_for("corp.example/x"), bypass());
        assert!(config.registers_bypass_chain());
    }

    /// Row A with no GOPROXY: an env-private module is bypassed despite a stale file GONOPROXY.
    #[test]
    fn test_env_private_module_bypassed_despite_file_gonoproxy() {
        let env = MapEnv::new().with_var("GOPRIVATE", "corp.example/*");
        let config = layered(&env, Some("GONOPROXY=other.example/*\n"));
        assert_eq!(config.resolve_source_for("corp.example/x"), bypass());
    }

    /// GONOPROXY=none with an explicit corporate GOPROXY sends the private module to that proxy.
    #[test]
    fn test_gonoproxy_none_with_corporate_goproxy_uses_the_chain() {
        let env = MapEnv::new()
            .with_var("GOPRIVATE", "corp.example/*")
            .with_var("GONOPROXY", "none")
            .with_var("GOPROXY", "https://corp-proxy.example");
        let config = layered(&env, None);
        assert_eq!(
            config.resolve_source_for("corp.example/x"),
            chain_source(&config, false)
        );
    }

    /// An explicit default chain is operator consent; an unset GOPROXY bypasses instead.
    #[test]
    fn test_explicit_default_chain_differs_from_unset_goproxy() {
        let private = "GOPRIVATE=corp.example/*\nGONOPROXY=none\n";
        let unset = layered(&MapEnv::new(), Some(private));
        assert_eq!(unset.resolve_source_for("corp.example/x"), bypass());

        let env = MapEnv::new().with_var("GOPROXY", "https://proxy.golang.org,direct");
        let explicit = layered(&env, Some(private));
        assert_eq!(
            explicit.resolve_source_for("corp.example/x"),
            chain_source(&explicit, false)
        );
    }

    fn mirrors(config: &GoEnvConfig, module: &str) -> bool {
        config.resolve_source_for(module) == chain_source(config, true)
    }

    #[test]
    fn test_sumdb_verified_chain_module_is_public_content() {
        let env = MapEnv::new()
            .with_var("GOPROXY", "https://corp-proxy.example")
            .with_var("GOPRIVATE", "corp.example/*");
        let config = layered(&env, None);
        assert!(mirrors(&config, "github.com/gin-gonic/gin"));
        assert!(!mirrors(&config, "corp.example/x"));
    }

    #[test]
    fn test_gonosumdb_module_behind_chain_is_not_public_content() {
        let env = MapEnv::new()
            .with_var("GOPROXY", "https://corp-proxy.example")
            .with_var("GONOSUMDB", "corp.example/*");
        let config = layered(&env, None);
        assert!(!mirrors(&config, "corp.example/x"));
        assert!(mirrors(&config, "github.com/gin-gonic/gin"));
    }

    /// F1: an explicit GONOSUMDB replaces the GOPRIVATE default, but a GOPRIVATE module is
    /// still never public content.
    #[test]
    fn test_gonosumdb_replacing_goprivate_default_does_not_leak_private_module() {
        let env = MapEnv::new()
            .with_var("GOPRIVATE", "corp/*")
            .with_var("GONOSUMDB", "other/*")
            .with_var("GONOPROXY", "none")
            .with_var("GOPROXY", "https://corp-proxy.example");
        let config = layered(&env, None);
        assert_eq!(
            config.resolve_source_for("corp/x"),
            chain_source(&config, false)
        );
    }

    /// F2: with GOPROXY unset a GONOSUMDB-only module is bypassed, not `Registry`.
    #[test]
    fn test_gonosumdb_only_module_is_bypassed_without_goproxy() {
        let config = layered(&MapEnv::new(), Some("GONOSUMDB=corp.example/*\n"));
        assert_eq!(config.resolve_source_for("corp.example/x"), bypass());
        assert!(config.registers_bypass_chain());
        assert_eq!(
            config.resolve_source_for("github.com/a/b"),
            DependencySource::Registry
        );
    }

    /// F3: classified by the first token's name.
    #[test]
    fn test_gosumdb_classification() {
        for (value, expected) in [
            ("sum.golang.org", GoSumDb::Public),
            ("sum.golang.org+033de0ae+Ac4zctda", GoSumDb::Public),
            ("sum.golang.google.cn", GoSumDb::Public),
            (
                "sum.golang.org https://sumdb-mirror.example",
                GoSumDb::Public,
            ),
            ("off", GoSumDb::Off),
            ("sumdb.corp.example", GoSumDb::Custom),
            (
                "sumdb.corp.example+key https://mirror.example",
                GoSumDb::Custom,
            ),
            (" ", GoSumDb::Custom),
        ] {
            assert_eq!(GoSumDb::parse(value), expected, "{value:?}");
        }
    }

    #[test]
    fn test_off_or_custom_gosumdb_makes_chain_modules_non_public() {
        for sumdb in ["off", "sumdb.corp.example"] {
            let env = MapEnv::new()
                .with_var("GOPROXY", "https://corp-proxy.example")
                .with_var("GOSUMDB", sumdb);
            assert!(!mirrors(&layered(&env, None), "github.com/a/b"), "{sumdb}");
        }
        let env = MapEnv::new()
            .with_var("GOPROXY", "https://corp-proxy.example")
            .with_var("GOSUMDB", "sum.golang.google.cn");
        assert!(mirrors(&layered(&env, None), "github.com/a/b"));
    }

    #[test]
    fn test_file_goproxy_sumdb_matrix() {
        let file = "GOPROXY=https://corp-proxy.example\nGOPRIVATE=corp.example/*\n";
        let config = layered(&MapEnv::new(), Some(file));
        assert!(mirrors(&config, "github.com/a/b"));
        assert!(!mirrors(&config, "corp.example/x"));
        let off = layered(&MapEnv::new(), Some(&format!("{file}GOSUMDB=off\n")));
        assert!(!mirrors(&off, "github.com/a/b"));
    }

    #[test]
    fn test_registers_bypass_chain_follows_noproxy_patterns() {
        let env = MapEnv::new()
            .with_var("GOPROXY", "https://corp-proxy.example")
            .with_var("GOPRIVATE", "corp.example/*")
            .with_var("GONOPROXY", "none");
        assert!(layered(&env, None).registers_bypass_chain());

        let unreachable = layered(
            &MapEnv::new()
                .with_var("GOPROXY", "https://corp-proxy.example")
                .with_var("GONOPROXY", ","),
            Some("GOPRIVATE=corp.example/*\n"),
        );
        assert!(!unreachable.registers_bypass_chain());
    }

    /// #1914: `go` verifies origin fetches against the checksum database too, so a chain without
    /// a URL hop (or one whose only URL hop was rejected) is still public content.
    #[test]
    fn test_off_or_direct_only_chains_are_public_content() {
        for goproxy in [
            "off",
            "direct",
            "off,direct",
            "direct,off",
            "https://user:pw@proxy.example,direct",
        ] {
            let env = MapEnv::new().with_var("GOPROXY", goproxy);
            let config = layered(&env, None);
            assert!(mirrors(&config, "github.com/a/b"), "{goproxy}");
        }
        let url_chain = layered(
            &MapEnv::new().with_var("GOPROXY", "https://corp-proxy.example,direct"),
            None,
        );
        assert!(mirrors(&url_chain, "github.com/a/b"));
    }

    #[test]
    fn test_direct_chain_excludes_unverified_modules_from_public_content() {
        let direct = |extra: (&str, &str)| {
            layered(
                &MapEnv::new()
                    .with_var("GOPROXY", "direct")
                    .with_var(extra.0, extra.1),
                None,
            )
        };
        assert!(!mirrors(&direct(("GOSUMDB", "off")), "github.com/a/b"));
        assert!(!mirrors(
            &direct(("GONOSUMDB", "corp.example/*")),
            "corp.example/x"
        ));
        assert!(mirrors(
            &direct(("GONOSUMDB", "corp.example/*")),
            "github.com/a/b"
        ));
        assert!(!mirrors(
            &direct(("GOPRIVATE", "corp.example/*")),
            "corp.example/x"
        ));
    }

    #[test]
    fn test_gosumdb_is_classified_at_ingest_and_never_printed() {
        let env =
            MapEnv::new().with_var("GOSUMDB", "sum.golang.org https://user:pw@mirror.example");
        let process = GoProcessEnv::from_env(&env);
        assert_eq!(process.gosumdb, Some(GoSumDb::Public));
        assert!(!format!("{process:?}").contains("pw"));
        let raw = parse_goenv_raw("GOSUMDB=off\n");
        assert_eq!(raw.gosumdb, Some(GoSumDb::Off));
    }

    #[test]
    fn test_goenv_key_round_trip() {
        for key in GoEnvKey::ALL {
            assert_eq!(GoEnvKey::from_name(key.name()), Some(key));
        }
        assert_eq!(GoEnvKey::from_name("GOFLAGS"), None);
    }

    #[test]
    fn test_process_env_default_is_hermetic() {
        let config = GoEnvConfig::from_layers(&GoProcessEnv::default(), None, None, &all_policy());
        assert!(config.goproxy_chain().is_none());
        assert!(!config.registers_bypass_chain());
    }

    #[test]
    fn public_lookup_needs_the_public_proxy_and_no_private_pattern() {
        let module = "corp.example/secret";
        let allowed = |env: MapEnv| layered(&env, None).allows_public_lookup(module);
        assert!(allowed(MapEnv::new()));
        assert!(allowed(
            MapEnv::new().with_var("GOPROXY", "https://proxy.golang.org")
        ));
        for (name, value) in [
            ("GOPRIVATE", "corp.example/*"),
            ("GONOPROXY", "corp.example"),
            ("GONOSUMDB", "corp.example"),
            ("GOPROXY", "off"),
            ("GOPROXY", "direct"),
            (
                "GOPROXY",
                "https://goproxy.mycorp.example,https://proxy.golang.org",
            ),
        ] {
            assert!(
                !allowed(MapEnv::new().with_var(name, value)),
                "{name}={value}"
            );
        }
    }
}
