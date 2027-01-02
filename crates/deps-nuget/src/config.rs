//! `NuGet.Config` `<packageSources>`/`<packageSourceMapping>` discovery and resolution —
//! private/custom feed support (issue #523).
//!
//! # Security model (read before touching this module)
//!
//! A repository's `NuGet.Config` is attacker-controlled the moment a hostile repository is
//! cloned and opened — this LSP parses on file open, before any build ever runs.
//!
//! - **Only user-profile credentials are ever used; this module does hold secrets.** The raw
//!   parse is tier-blind: `Username`/`ClearTextPassword` under `<packageSourceCredentials>` are
//!   read from every file, including a repository's, into redacted fields of the memoized
//!   parse result (still unexpanded; a DPAPI `<Password>` is only noted as present). The tier
//!   gate is what protects them: of a repository file only the element names affect resolution, and
//!   a source named there becomes [`NuGetFeedUrlError::HasCredentials`] and is dropped,
//!   fail-closed. A user-profile credential becomes a [`NuGetAuth`], with `%ENV_VAR%` expanded,
//!   only for a source whose URL equals the one the user-profile file declares under that key
//!   (see [`resolve_with_context`], "Credential binding").
//! - **Trust is a function of the URL alone** (spec 084, shared with Go, npm and Swift). A source
//!   URL equal to one the user-profile `NuGet.Config` declares (and has neither removed nor
//!   disabled) is [`RegistryTrust::Trusted`] whichever tier declared it in this workspace: it
//!   skips the workspace policy and is fetched over the Baseline egress. Every other URL is
//!   workspace-declared. Trust widens egress only; credential binding below is unchanged. The
//!   set is built from the user-profile file whether or not `nuget_user_profile_sources` routes
//!   it, because that setting governs routing, not which URLs the operator wrote.
//! - **`<clear/>` is merged root→leaf, not "nearest file wins".** A root `NuGet.Config`
//!   `<clear/>` that removes the implicit `nuget.org` hop must stay removed for every
//!   descendant project, even one whose own `NuGet.Config` adds a feed without repeating the
//!   `<clear/>` — otherwise a leaf file would silently resurrect the public hop the root
//!   explicitly cleared (the #248 bug class). See [`resolve_with_context`]'s accumulation loop.
//! - **`<packageSourceMapping>` is merged across every level too**, not "nearest file wins":
//!   a root mapping `{CorpFeed: ["MyCompany.*"], nuget.org: ["*"]}` combined with a leaf
//!   mapping `{nuget.org: ["*"]}` must still route `MyCompany.Internal` to `CorpFeed` — taking
//!   only the leaf's `*` entire would leak the private package name to `nuget.org`, exactly
//!   the dependency-confusion attack this feature exists to close. Only a project's explicit
//!   `<clear/>` drops the farther project files' rules. Unlike in `NuGet`, the user-profile
//!   rules then stay, except those naming `nuget.org`. See
//!   `PackageSourceMapping::resolve_keys_for`.
//! - **A `packageSourceMapping` key resolving to more than one distinct declared source is
//!   treated as unresolvable, not fanned out to every match.** Source-key matching is
//!   deliberately case/XML-name-insensitive (union of the raw and decoded forms — FR-009), and
//!   growing an *exclusion* set (disabled/credentialed) that way is fail-closed, but growing
//!   an *inclusion* set (which feed a mapped package routes to) the same way is fail-open — see
//!   `resolve_mapping_source_key`.
//! - **The public `nuget.org` source is identified by normalized URL, never by a source's
//!   configured `key`.** A hostile config can name a private feed `"nuget.org"`; only an exact
//!   match against `crate::registry::NUGET_ORG_INDEX_URL` restores the OSV/deps.dev/hover
//!   trust signal a genuine public-registry dependency gets — see
//!   `crate::registry::is_public_registry_url`.
//! - **A config chain that clears every source down to zero, with nothing re-added, is an
//!   explicit fail-closed state**, never a silent fallback to `nuget.org` — see
//!   `NO_SOURCES_CONFIGURED_SENTINEL`.
//!
//! See `specs/035-nuget-private-feed-support/spec.md` for the full requirements.

use std::collections::HashSet;
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::types::NuGetFeedRoute;
use deps_core::config_dedupe::OperatorFiles;
use deps_core::config_trust::{self, EnvPath, EnvVarSyntax, OperatorEnvVar, OperatorPath};
use deps_core::net_policy::{
    BlockedHost, BlockedHostReason, DeclaredRegistry, EnvSource, IndexUrlError, OperatorRegistries,
    ProcessEnv, RedactedUrl, RegistryAccessPolicy, RegistryRejectionClassifier,
    RegistryRejectionReason, RegistryTrust, RegistryUrlKind, RejectionOutcome,
    ValidatedRegistryUrl, WorkspaceRegistryAccess,
};
use deps_core::parser::DependencySource;
use deps_core::policy_config::{AtomicToggle, UserProfileSources};
use deps_core::redact::sanitize_invisible;
use deps_core::xml_bounds::ErrorDetail;
use deps_core::{BlockedSourceClass, EcosystemId, PackageName, RejectedSourceClass};
use quick_xml::Reader;
use quick_xml::events::Event;
use zeroize::Zeroizing;

/// Candidate filenames checked per directory, in order — real NuGet is case-insensitive on
/// Linux/macOS and all three spellings occur in the wild. `is_file()` stats, not `read_dir`.
const CONFIG_FILENAMES: &[&str] = &["NuGet.Config", "nuget.config", "NuGet.config"];

/// Sentinel [`DependencySource::CustomRegistry`] URL for a config chain that clears every
/// package source down to zero with nothing re-added — R4: this must be a distinct,
/// explicitly-named fail-closed state, never allowed to fall through to plain
/// [`DependencySource::Registry`] (the #248 bug re-entering through the empty-set door).
/// Never fetched — informational text only, safe to render in hover/diagnostics.
const NO_SOURCES_CONFIGURED_SENTINEL: &str = "<clear/> removed every NuGet package source";

/// Caps how many blocked classifications [`NuGetConfig::blocked_class_for`]'s plain-chain
/// branch returns per dependency (impl-critic S1 on #965). Without this, the product of
/// (blocked `<add>` sources) x (dependencies in the manifest) is unbounded — a config
/// declaring thousands of blocked sources would otherwise multiply into millions of
/// `BlockedRegistryOccurrence`s re-cloned on every `blocked_registries()` call, and thousands
/// of diagnostics republished per keystroke. A real-world plain chain has a handful of
/// declared sources at most, so this costs nothing functionally; the deliberately small,
/// single-digit value mirrors `deps_core::lsp_helpers::diagnostics::MAX_BLOCKED_REGISTRY_RELATED_INFO`'s
/// own reasoning for the same class of fan-out, one layer earlier in the pipeline.
const MAX_BLOCKED_SOURCES_PER_PLAIN_CHAIN: usize = 8;

/// Same cap, same reasoning, as [`MAX_BLOCKED_SOURCES_PER_PLAIN_CHAIN`] (issue #1442), but for
/// [`NuGetConfig::rejected_reason_for`]'s plain-chain branch — kept as its own constant rather
/// than reused directly so each cap's call site names the fan-out it is actually bounding.
const MAX_REJECTED_SOURCES_PER_PLAIN_CHAIN: usize = MAX_BLOCKED_SOURCES_PER_PLAIN_CHAIN;

/// Why a candidate `<add value="...">` failed validation, or why it was dropped as
/// disabled/credentialed/unsupported.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NuGetFeedUrlError {
    /// Not a valid URL, wrong scheme, userinfo present, or a policy-blocked host — see
    /// [`IndexUrlError`].
    #[error(transparent)]
    Url(#[from] IndexUrlError),
    /// The source has an entry under `<packageSourceCredentials>` whose credential cannot be
    /// used — either a repo-tier declaration, which this crate never even attempts to bind
    /// (FR-009), or a user-profile binding that *was* attempted but failed (a missing
    /// `ClearTextPassword`, an unresolvable/ambiguous binding per FR-007's conditions (0)-(3)),
    /// for a reason not covered by [`Self::UndefinedEnvVar`]/
    /// [`Self::EncryptedPasswordUnsupported`] below. The source is dropped rather than queried
    /// unauthenticated. The message deliberately avoids implying an attempt was made, since the
    /// repo-tier case never makes one (#1442 code review finding #1).
    #[error("source has packageSourceCredentials configured that cannot be used")]
    HasCredentials,
    /// A `%ENV_VAR%` reference inside a matched credential's `Username`/`ClearTextPassword`
    /// names an environment variable that is not set (FR-002) — kept distinct from
    /// [`Self::HasCredentials`] so this specific, actionable cause (issue #1442 code review)
    /// gets its own [`deps_core::net_policy::RegistryRejectionReason::UndefinedEnvVar`]
    /// classification instead of the generic one. Deliberately carries no payload (#1442 code
    /// review S3): the matched `%NAME%` text is sliced out of the credential's own cleartext
    /// value, so a plain password that merely happens to contain a `%...%`-shaped run (e.g.
    /// `Ab%x9Q%z`) would otherwise leak a secret fragment into `fail_closed`'s `warn!(%reason)`
    /// log line via this variant's `#[error]` Display.
    #[error("an environment variable referenced in a credential value is not set")]
    UndefinedEnvVar,
    /// The source is named in `<disabledPackageSources>` with a `true` value (FR-004).
    #[error("source is disabled via disabledPackageSources")]
    Disabled,
    /// A `protocolVersion="2"` (NuGet V2) source — only V3 feeds are supported.
    #[error("unsupported NuGet protocolVersion {0:?}; only V3 feeds are supported")]
    UnsupportedProtocolVersion(String),
    /// A local filesystem/UNC path feed (e.g. `../packages`, `\\server\share`) — legitimate
    /// and common, but out of scope; logged at `debug!`, not `warn!` (unlike a genuinely
    /// malformed value), so a normal local-feed setup doesn't warn on every parse.
    #[error("local/UNC feed paths are not supported")]
    LocalFeedUnsupported,
    /// A DPAPI-encrypted `<Password>` credential value (issue #561, FR-003) — Windows-only,
    /// `CryptUnprotectData`-dependent, not portably decryptable. Permanently out of scope;
    /// rejected at parse time rather than attempting decryption or silently dropping it.
    #[error("DPAPI-encrypted <Password> credentials are not supported")]
    EncryptedPasswordUnsupported,
}

impl BlockedHostReason for NuGetFeedUrlError {
    fn blocked_host(&self) -> Option<BlockedHost> {
        match self {
            Self::Url(e) => e.blocked_host(),
            Self::HasCredentials
            | Self::UndefinedEnvVar
            | Self::Disabled
            | Self::UnsupportedProtocolVersion(_)
            | Self::LocalFeedUnsupported
            | Self::EncryptedPasswordUnsupported => None,
        }
    }
}

/// Classifies every [`NuGetFeedUrlError`] variant so [`NuGetConfig::rejected_reason_for`] can
/// surface a diagnostic for a rejected source regardless of *why* it was rejected (issue
/// #1442, following #1438's npm/PyPI/Go wiring). An exhaustive match, not a wildcard arm: a
/// future variant added to [`NuGetFeedUrlError`] must be classified here explicitly rather than
/// silently falling into a generic bucket or `None`.
///
/// `BlockedHost` returns [`RejectionOutcome::HandledByBlockedHostPath`] — already covered by
/// [`BlockedHostReason`] above. `Disabled`, `UnsupportedProtocolVersion`, and
/// `LocalFeedUnsupported` return [`RejectionOutcome::IntentionallySilent`]: each is an
/// intentional, expected config state this module already logs at `debug!` rather than `warn!`
/// (see `resolve_source_entry`'s and `fail_closed`'s own debug!/warn! split), so surfacing an
/// editor diagnostic for them would contradict that deliberate "this is not a misconfiguration"
/// design choice, not close a gap.
///
/// Every other variant *does* classify, each to its own distinct reason rather than folding
/// into a shared generic one (#1442 code review S1/S2): `HasCredentials` for a credential this
/// crate cannot use (whether never attempted — a repo-tier declaration — or attempted and
/// failed — a user-profile binding), `UndefinedEnvVar` for an unset `%ENV_VAR%` inside a matched
/// credential (previously misclassified as `HasCredentials`, which made the rendered diagnostic
/// claim credentials are "never read" even though NuGet's own user-profile binding, issue #576,
/// does read and attempt to bind them), and `EncryptedCredentialUnsupported` for a DPAPI-
/// encrypted `<Password>` — this last one is the *default* outcome of `dotnet nuget add source
/// -u -p` on Windows, so leaving it silent would drop the most common private-feed setup with
/// zero editor trace, exactly the class of gap #1442 exists to close.
impl RegistryRejectionClassifier for NuGetFeedUrlError {
    fn rejection_reason(&self) -> RejectionOutcome {
        match self {
            Self::Url(e) => e.rejection_reason(),
            Self::HasCredentials => {
                RejectionOutcome::Reject(RegistryRejectionReason::HasCredentials)
            }
            Self::UndefinedEnvVar => {
                RejectionOutcome::Reject(RegistryRejectionReason::UndefinedEnvVar)
            }
            Self::EncryptedPasswordUnsupported => {
                RejectionOutcome::Reject(RegistryRejectionReason::EncryptedCredentialUnsupported)
            }
            Self::Disabled | Self::UnsupportedProtocolVersion(_) | Self::LocalFeedUnsupported => {
                RejectionOutcome::IntentionallySilent
            }
        }
    }
}

/// [`deps_core::net_policy::RegistryUrlKind`] marker selecting NuGet's validation rules for
/// [`NuGetFeedUrl`] (issue #959).
pub enum NuGetFeedKind {}

impl deps_core::net_policy::private::Sealed for NuGetFeedKind {}

impl RegistryUrlKind for NuGetFeedKind {
    const ECOSYSTEM: EcosystemId = EcosystemId::NuGet;
    const REJECT_QUERY_FRAGMENT: bool = false;
    type Error = NuGetFeedUrlError;
}

/// Opts `NuGetFeedKind` into [`ValidatedRegistryUrl::new_trusted_constant`] (issue #959 code
/// review, S1) — the one real user of that escape hatch: `trusted_public` validates the
/// hardcoded public NuGet service index without checking it against a live
/// [`RegistryAccessPolicy`], since it is a compile-time constant, never workspace-declared
/// input. No other ecosystem marker in this workspace implements this trait.
impl deps_core::net_policy::TrustedConstantRegistryUrl for NuGetFeedKind {}

/// A validated, normalized, https-only NuGet V3 service index URL with no embedded userinfo.
///
/// Mirrors `deps_pypi::config::PypiIndexUrl`/`deps_npm::config::NpmRegistryIndex`. An alias of
/// the shared [`deps_core::net_policy::ValidatedRegistryUrl`] (issue #959) — see that type's
/// docs for the implementation every ecosystem's validated-URL newtype now shares. The
/// normalized feed URL never carries a trailing `/`.
pub type NuGetFeedUrl = ValidatedRegistryUrl<NuGetFeedKind>;

/// A resolved feed URL together with the trust the URL-alone rule gave it (spec 084).
pub type DeclaredNuGetFeed = DeclaredRegistry<NuGetFeedKind>;

/// The real public NuGet service index, trusted unconditionally — never policy-gated, since it
/// is a hardcoded constant this LSP already queries ungated for every project declaring no
/// `NuGet.Config` override at all (FR-010's carve-out), not workspace provenance. Used only for
/// S1 (impl-critic): a `<packageSourceMapping>` key literally naming `nuget.org` that does not
/// resolve to any declared `<packageSources>` entry — the near-universal real shape where
/// `nuget.org` itself is declared in the machine/user-profile config this feature deliberately
/// does not read.
///
/// `NuGetFeedUrl` is now a [`deps_core::net_policy::ValidatedRegistryUrl`] alias (issue #959),
/// so this can no longer be an inherent method — it now goes through
/// [`deps_core::net_policy::ValidatedRegistryUrl::new_trusted_constant`] (gated on
/// [`deps_core::net_policy::TrustedConstantRegistryUrl`], which only [`NuGetFeedKind`]
/// implements) rather than wrapping the constant unchecked, which is a deliberate, low-risk
/// behavior change: the constant still runs through every non-policy check (https-only, no
/// userinfo) `new_trusted_constant` applies — only the live `registries.workspace_registries`
/// policy check is skipped, since this is a compile-time constant, not workspace-declared
/// input. The constant (`https://api.nuget.org/v3/index.json`, no trailing slash) passes
/// validation trivially today (see `test_trusted_public_does_not_panic` below), mirroring
/// `deps_cargo::config::RegistryIndex::builtin`'s own guard test for the same
/// always-expected-valid-constant shape.
///
/// # Panics
///
/// Panics if `NUGET_ORG_INDEX_URL` fails validation. Covered by a unit test so this panic is
/// unreachable in practice.
fn trusted_public() -> DeclaredNuGetFeed {
    let raw = crate::registry::NUGET_ORG_INDEX_URL;
    DeclaredNuGetFeed::trusted_constant(raw)
        .unwrap_or_else(|error| panic!("NUGET_ORG_INDEX_URL {raw:?} failed validation: {error}"))
}

/// Which tier a parsed `NuGet.Config` file came from (issue #561, FR-001; issue #1434:
/// `UserProfile`/`Repo` renamed to [`deps_core::config_trust::ConfigTier`]'s `User`/`Project`).
///
/// Diagnostics/gating metadata only — mirrors `deps_cargo::config::Provenance`'s "nothing
/// branches on this to *widen* trust" invariant. In particular, [`PackageSourceEntry::tier`]
/// is **not** consulted by the credential-binding logic in [`resolve_with_context`] (see that function's
/// docs, §C2) — only by the [`resolve_with_context`] accumulation loop's own gate (which contribution half
/// applies) and by `tracing::debug!` output. See [`deps_core::config_trust`]'s module doc for
/// the interpolation-gate contract this re-export carries — it gates env-var interpolation
/// only, never credential binding on its own.
pub use deps_core::config_trust::ConfigTier;

/// A pre-formatted `Basic base64(username:password)` `Authorization` header value (issue #561).
///
/// Redacted everywhere except the one call site (`crate::registry::NuGetRegistry::fetch`) that
/// reads it into a request header. Constructible only from within this crate (see this
/// module's security-model doc) and deliberately does **not** derive `Hash` — making "a fully
/// expanded, ready-to-send `Authorization` credential inside a hash key" a compile error rather
/// than a review item for *this type specifically* (NFR-001/FR-016), not a blanket
/// no-credential-derives-`Hash` rule for the module — see this module's private
/// `RedactedSecret` type's own `Hash` derive for the (deliberately different, and
/// narrower-risk) case that one exists for. Never stores the username/password separately once
/// constructed.
///
/// A thin wrapper over [`deps_core::secret::Redacted`] rather than a bare type alias:
/// `Debug` prints `NuGetAuth(***)`, not `Redacted(***)`, so a panic message or log line
/// still names which credential leaked its type.
#[derive(Clone)]
pub struct NuGetAuth(deps_core::secret::AuthorizationValue);

impl NuGetAuth {
    /// Formats `username`/`password` into a `Basic` header value. `pub(crate)`: only
    /// [`resolve_with_context`]'s final C2 pass, gated on [`ConfigTier::User`], ever constructs one.
    ///
    /// Every intermediate (the raw `user:pass` string, and the base64 encoding of it —
    /// reversible, not encryption) is held in [`Zeroizing`] from the point of construction,
    /// not just the final header value, so no un-zeroized plaintext copy is left behind.
    pub(crate) fn new(username: &str, password: &str) -> Self {
        Self(deps_core::secret::basic_auth_header(username, password))
    }

    /// The pre-formatted header value. Never logged, printed, or otherwise surfaced — callers
    /// must not pass this to anything but an `Authorization` header.
    pub(crate) fn header_value(&self) -> &str {
        self.0.expose_secret()
    }

    /// The pre-formatted header value, for attaching to a request as a sensitive
    /// `Authorization` header.
    pub(crate) const fn as_authorization(&self) -> &deps_core::secret::AuthorizationValue {
        &self.0
    }
}

deps_core::impl_redacted_fmt!(NuGetAuth);

/// A `<packageSourceCredentials>` `Username`/`ClearTextPassword` literal, held **pre-%ENV_VAR%-
/// expansion** (issue #561, FR-002) — redacted everywhere except [`resolve_with_context`]'s final pass,
/// which expands and consumes it into a [`NuGetAuth`].
///
/// Unlike [`NuGetAuth`] (which deliberately does not derive `Hash`, see its doc), this type
/// does — exempt from that concern because its only `Hash` use is
/// `resolve_with_context`'s `config_fingerprint` (via `RawCredential`/`RawNuGetConfigFile`),
/// a process-local `u64` debounce key for [`fail_closed`]'s warning dedup. That key is never
/// logged, serialized, sent over the wire, or compared across processes — only inserted into an
/// in-memory `DashSet` for the lifetime of one server run — so hashing a still-unexpanded,
/// pre-`%ENV_VAR%` literal into it carries none of the "credential reaches a place it
/// shouldn't" risk the `NuGetAuth` restriction guards against.
///
/// A thin wrapper over [`deps_core::secret::Redacted`] rather than a bare type alias:
/// `Debug` prints `RedactedSecret(***)`, not `Redacted(***)`. `Redacted<T>`'s own `Hash` impl
/// (opt-in via `T: Hash`) is what makes the derive below possible without reaching around the
/// wrapper's redaction/zeroize guarantees.
#[derive(Clone, PartialEq, Eq, Hash)]
struct RedactedSecret(deps_core::secret::Redacted);

impl RedactedSecret {
    fn new(value: String) -> Self {
        Self(deps_core::secret::Redacted::new(value))
    }

    fn expose_secret(&self) -> &str {
        self.0.expose_secret()
    }
}

deps_core::impl_redacted_fmt!(RedactedSecret);

/// A present-but-unusable `<add>` entry — an invalid URL, a policy-blocked host, a
/// disabled/credentialed source, or an unsupported protocol/local-feed value.
///
/// An alias of the shared [`deps_core::net_policy::InvalidEntry`] (issue #959). Output-only: a
/// caller builds one only via [`deps_core::net_policy::InvalidEntry::new`]/
/// [`deps_core::net_policy::InvalidEntry::logged`], never a struct literal.
pub type InvalidEntry = deps_core::net_policy::InvalidEntry<NuGetFeedUrlError>;

/// One resolved `<packageSources>` entry, keyed by its declared `key` (case preserved, but
/// every comparison against it goes through `key_candidates`).
///
/// Output-only: constructed internally by this module's own resolution logic, never by
/// external code — no constructor is provided.
#[non_exhaustive]
#[derive(Clone, deps_core::redact_debug::RedactingDebug)]
pub struct PackageSourceEntry {
    /// The declared `<add key>` name, case preserved.
    #[redact(key)]
    pub key: String,
    /// The resolved feed URL with its trust, or why it was rejected — already redacted by
    /// [`NuGetFeedUrl`]'s and [`InvalidEntry`]'s own `Debug` impls (#1237).
    #[raw]
    pub value: Result<DeclaredNuGetFeed, InvalidEntry>,
    /// Which tier's file last set [`Self::value`] (issue #561) — diagnostics/gating metadata
    /// only, see [`ConfigTier`]'s doc for the "never a credential gate" invariant.
    #[raw]
    pub tier: ConfigTier,
    /// Set only by [`resolve_with_context`]'s final C2 pass, gated on [`ConfigTier::User`] — never
    /// during accumulation (`upsert_source` always writes `None` here; see its doc). Already
    /// redacted by [`NuGetAuth`]'s own `Debug` impl.
    #[raw]
    pub auth: Option<NuGetAuth>,
}

/// One resolved hop in a [`NuGetSourceChain`] (issue #561, FR-016).
///
/// Replaces the plain `NuGetFeedUrl` a hop used to be, so `NuGetConfig::resolve_source_for` and
/// `NuGetConfig::resolved_chains` (both of which reach `NuGetSourceChain::chain` exclusively
/// through `NuGetConfig::valid_hops`/`NuGetConfig::hops_for_mapping_keys`) necessarily agree on
/// each hop's credential data — there is no second, independently-maintained argument for it to
/// disagree with.
///
/// Output-only: constructed internally by this module's own resolution logic, never by
/// external code — no constructor is provided.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct ResolvedHop {
    /// The resolved feed URL for this hop, with the trust that selects its transport.
    pub url: DeclaredNuGetFeed,
    /// The lowercased declared `<add key>` that supplied [`Self::auth`], or `None` when this
    /// hop carries no credential. Used (not the credential value) by
    /// `NuGetSourceChain::chain`'s hash and by `NuGetRegistry::register_alternate`'s
    /// rotation-detection, so a chain's identity is stable across a credential *value*
    /// rotation under the same declared key.
    pub slot: Option<String>,
    /// Never hashed (see `NuGetSourceChain::chain`) and never fully `Debug`-printed
    /// ([`NuGetAuth`] redacts).
    pub auth: Option<NuGetAuth>,
}

impl ResolvedHop {
    /// Stable text for [`Self::url`]'s trust in [`NuGetSourceChain::chain`]'s hash, so the same
    /// URL under a different trust (the operator edited the user-profile file) is a different
    /// chain with a different transport.
    const fn trust_key_part(&self) -> &'static str {
        match self.url.trust() {
            RegistryTrust::Trusted => "trusted",
            RegistryTrust::WorkspaceDeclared => "workspace-declared",
        }
    }

    /// Two-part `&str` encoding of [`Self::slot`] for [`NuGetSourceChain::chain`]'s hash — a
    /// presence marker (`"slot"`/`"no-slot"`) followed by the slot string itself (`""` when
    /// absent). Keeping the per-hop part count constant, rather than folding presence into a
    /// single sentinel value, means no possible `<add key>` value can ever collide with the
    /// no-slot case. A dedicated accessor rather than `format!("{:?}", self.slot)`: chain
    /// identity must not depend on `Option`'s `Debug` formatting, and writing one narrow
    /// accessor per hashed field (instead of reaching for `Debug` on whatever is convenient)
    /// keeps `NuGetSourceChain::chain` from ever needing to `Debug`-format [`Self::auth`],
    /// which deliberately does not derive `Hash` (see its doc) precisely so that a credential
    /// cannot be added to this hash without a visible, deliberate type change.
    fn slot_key_parts(&self) -> [&str; 2] {
        self.slot
            .as_deref()
            .map_or(["no-slot", ""], |slot| ["slot", slot])
    }
}

/// One fully-resolved routing chain, produced by [`NuGetConfig::resolved_chains`], consumed by
/// `NuGetRegistry::register_alternate`. Mirrors `deps_pypi::config::ResolvedChain` exactly.
///
/// Output-only: constructed internally by [`NuGetConfig::resolved_chains`], never by external
/// code — no constructor is provided.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct NuGetSourceChain {
    /// Opaque, hashed identity produced by [`deps_core::hash_routing_key`] (`"nuget-chain"`)
    /// over each hop's URL and [`ResolvedHop::slot`] (**never** [`ResolvedHop::auth`] — FR-016)
    /// plus [`Self::implicit_public_fallback`]. [`NuGetConfig::resolve_source_for`] and
    /// [`NuGetConfig::resolved_chains`] recompute this independently and must agree.
    pub key: String,
    /// Ordered, already-validated hops. Never empty.
    pub hops: Vec<ResolvedHop>,
    /// `true` only for the plain (non-mapping) chain when no ancestor `<clear/>` removed the
    /// implicit public fallback — the public hop is appended at registration time, never
    /// present in [`Self::hops`]. Always `false` for a `<packageSourceMapping>`-derived
    /// chain: a mapping is authoritative once it names a package, so the chain never appends
    /// the public hop even when `<clear/>` is absent (this is the dependency-confusion leak
    /// fix — see this module's doc).
    pub implicit_public_fallback: bool,
}

impl NuGetSourceChain {
    fn chain(hops: Vec<ResolvedHop>, implicit_public_fallback: bool) -> Self {
        let flag = if implicit_public_fallback {
            "true"
        } else {
            "false"
        };
        let key = deps_core::hash_routing_key(
            "nuget-chain",
            hops.iter()
                .flat_map(|hop| {
                    let [presence, slot] = hop.slot_key_parts();
                    [hop.url.as_str(), presence, slot, hop.trust_key_part()]
                })
                .chain(std::iter::once(flag)),
        );
        Self {
            key,
            hops,
            implicit_public_fallback,
        }
    }
}

/// `<packageSourceMapping>` rules, merged across every level of the config chain (R1 — see
/// this module's doc). Grouped by normalized pattern: `patterns[i] = (pattern, source_keys)`.
#[derive(Debug, Clone, Default)]
struct PackageSourceMapping {
    patterns: Vec<(String, Vec<String>)>,
}

/// A pattern's match specificity: `Wildcard` < `Prefix(len)` < `Exact(len)`, so the derived
/// `Ord` implements NuGet's real tie-break rule (exact always beats prefix, regardless of
/// either's character length; among same-kind matches, the longer one wins).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum MatchScore {
    Wildcard,
    Prefix(usize),
    Exact(usize),
}

impl PackageSourceMapping {
    fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }

    /// Adds one accumulated `(source_key, patterns)` declaration — called once per ancestor
    /// file, root-to-leaf, so a pattern declared at multiple levels accumulates every source
    /// key that ever named it (R1's merge, replacing "nearest file wins").
    fn extend(&mut self, source_key: &str, patterns: &[String]) {
        for pattern in patterns {
            let normalized_pattern = pattern.to_lowercase();
            if let Some((_, keys)) = self
                .patterns
                .iter_mut()
                .find(|(p, _)| *p == normalized_pattern)
            {
                let dup = keys.iter().any(|k| key_candidates_overlap(k, source_key));
                if !dup {
                    keys.push(source_key.to_string());
                }
            } else {
                self.patterns
                    .push((normalized_pattern, vec![source_key.to_string()]));
            }
        }
    }

    /// Real NuGet `<packageSourceMapping>` matching: bare `*`, a trailing-`*` prefix glob, or
    /// an exact id — case-insensitive, longest/most-specific match wins, ties make every tied
    /// pattern's source keys eligible (declaration order, deduplicated by `key_candidates`).
    /// `None` when no pattern matches `name_lower` at all (FR-008: fail closed, never falls
    /// through to an unmapped registry).
    fn resolve_keys_for(&self, name_lower: &str) -> Option<Vec<&str>> {
        let mut best: Option<MatchScore> = None;
        let mut winners: Vec<&(String, Vec<String>)> = Vec::new();

        for entry @ (pattern, _) in &self.patterns {
            let score = if pattern == "*" {
                Some(MatchScore::Wildcard)
            } else if let Some(prefix) = pattern.strip_suffix('*') {
                name_lower
                    .starts_with(prefix)
                    .then(|| MatchScore::Prefix(prefix.chars().count()))
            } else {
                (name_lower == pattern).then(|| MatchScore::Exact(pattern.chars().count()))
            };
            let Some(score) = score else { continue };
            match best {
                Some(b) if score < b => {}
                Some(b) if score == b => winners.push(entry),
                _ => {
                    best = Some(score);
                    winners = vec![entry];
                }
            }
        }

        if winners.is_empty() {
            return None;
        }
        let mut keys: Vec<&str> = Vec::new();
        for (_, group_keys) in winners {
            for k in group_keys {
                if !keys
                    .iter()
                    .any(|existing| key_candidates_overlap(existing, k))
                {
                    keys.push(k.as_str());
                }
            }
        }
        Some(keys)
    }
}

/// Inverse of .NET `XmlConvert.EncodeLocalName`: decodes `_xHHHH_` escapes (4 hex digits) back
/// to their UTF-16 code unit — `_x005F_` decodes to a literal `_`. NuGet XML-encodes
/// non-alphanumeric characters in a `<packageSourceCredentials>` child element name (a source
/// named `Corp Feed` appears as `<Corp_x0020_Feed>`).
///
/// Malformed sequences and lone surrogates are left literal rather than erroring — the raw
/// candidate (see `key_candidates`) still covers them, so nothing is ever dropped, only
/// possibly not perfectly reconstructed.
// `chars[i]` is guarded by the `i < chars.len()` loop condition, and `chars[i+2..i+6]` by
// the preceding `chars.get(i + 6) == Some(&'_')` check.
fn decode_xml_name(raw: &str) -> String {
    let chars: Vec<char> = raw.chars().collect();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0;
    while i < chars.len() {
        if chars.get(i) == Some(&'_')
            && chars.get(i + 1) == Some(&'x')
            && chars.get(i + 6) == Some(&'_')
        {
            #[expect(
                clippy::indexing_slicing,
                reason = "`i < len`, and the `get(i + 6)` check bounds `i + 2..i + 6`"
            )]
            let hex: String = chars[i + 2..i + 6].iter().collect();
            if hex.chars().all(|c| c.is_ascii_hexdigit())
                && let Ok(code) = u32::from_str_radix(&hex, 16)
                && let Some(ch) = char::from_u32(code)
            {
                out.push(ch);
                i += 7;
                continue;
            }
        }
        #[expect(
            clippy::indexing_slicing,
            reason = "`i < len`, and the `get(i + 6)` check bounds `i + 2..i + 6`"
        )]
        out.push(chars[i]);
        i += 1;
    }
    out
}

/// Union comparison funnel for **every** source key comparison (FR-009): a source key
/// matches `other` if either its raw-lowercased or XML-name-decoded-lowercased form matches
/// the same for `other`. Used both as an *exclusion* filter (disabled/credentialed — where
/// matching more is fail-closed) and, with an extra unambiguous-resolution requirement layered
/// on top (see `resolve_mapping_source_key`), for `<packageSourceMapping>` key lookups.
fn key_candidates(raw: &str) -> [String; 2] {
    [raw.to_lowercase(), decode_xml_name(raw).to_lowercase()]
}

fn key_candidates_overlap(a: &str, b: &str) -> bool {
    let ca = key_candidates(a);
    let cb = key_candidates(b);
    ca.iter().any(|x| cb.contains(x))
}

/// Resolves `key` to *exactly one* item of `items` whose `key_of` overlaps it (§3.6, FR-009).
/// Zero matches and more-than-one match (an ambiguous union collision) both return `None` —
/// contributing nothing, rather than fanning out to every candidate. Used at exactly three
/// *inclusion* lookup sites: [`resolve_mapping_source_key`] (R2), and — in `resolve`'s final
/// C2 pass — condition (1) (credential key -> resolved entry) and condition (2) (credential key
/// -> `user_profile_add` entry). Every other [`key_candidates_overlap`] use in this module is an
/// *exclusion* lookup (disabled/credentialed membership, the §3.4 suppression set,
/// `file.removed`'s `retain`) and correctly stays a plain union match — union is the
/// fail-closed direction for an exclusion, exactly-one is the fail-closed direction for an
/// inclusion.
fn unique_overlap<'s, T>(key: &str, items: &'s [T], key_of: impl Fn(&T) -> &str) -> Option<&'s T> {
    let mut matches = items
        .iter()
        .filter(|t| key_candidates_overlap(key_of(t), key));
    let first = matches.next()?;
    if matches.next().is_some() {
        return None;
    }
    Some(first)
}

/// R2 fix: resolves a `<packageSourceMapping>` key to *exactly one* declared source. Zero
/// matches (the key names a source absent from `<packageSources>`, e.g. because it was never
/// declared or was filtered out as disabled/credentialed) and more-than-one match (an
/// ambiguous union collision) both return `None` — contributing nothing, rather than fanning a
/// mapped package out to every candidate. Unlike the disabled/credentialed exclusion sets,
/// this is an *inclusion* lookup, where growing the match set on a union comparison would be
/// fail-open, not fail-closed.
fn resolve_mapping_source_key<'s>(
    mapping_key: &str,
    sources: &'s [PackageSourceEntry],
) -> Option<&'s PackageSourceEntry> {
    let resolved = unique_overlap(mapping_key, sources, |s| s.key.as_str());
    if resolved.is_none()
        && sources
            .iter()
            .any(|s| key_candidates_overlap(&s.key, mapping_key))
    {
        tracing::debug!(
            key = mapping_key,
            "packageSourceMapping key resolves to more than one declared source; treating as unresolvable"
        );
    }
    resolved
}

/// Whether `url` is an address of nuget.org: the V3 index, or a V2 address that older
/// configurations name.
fn is_nuget_org_address(url: &str) -> bool {
    let url = url.trim_end_matches('/');
    [
        crate::registry::NUGET_ORG_INDEX_URL,
        "https://www.nuget.org/api/v2",
        "https://nuget.org/api/v2",
    ]
    .iter()
    .any(|known| url.eq_ignore_ascii_case(known))
}

/// Whether a `<packageSourceMapping>` rule naming `key` sends a name to nuget.org, read as
/// [`NuGetConfig::hops_for_mapping_keys`] reads it: an undeclared `nuget.org` key is the
/// public feed.
fn mapping_key_names_nuget_org(key: &str, sources: &[PackageSourceEntry]) -> bool {
    match resolve_mapping_source_key(key, sources) {
        Some(entry) => entry
            .value
            .as_ref()
            .is_ok_and(|url| is_nuget_org_address(url.as_str())),
        None => key.eq_ignore_ascii_case("nuget.org"),
    }
}

/// Resolved `NuGet.Config` view for one manifest's directory — the merged result of every
/// in-repo ancestor `NuGet.Config` (root-to-leaf accumulation, see this module's doc).
#[derive(Debug, Default)]
pub struct NuGetConfig {
    sources: Vec<PackageSourceEntry>,
    /// Sticky across the whole ancestor walk: once any ancestor's `<clear/>` removed the
    /// implicit public fallback, a leaf that adds a feed without repeating `<clear/>` does
    /// not resurrect it.
    cleared: bool,
    /// Sticky across the whole ancestor walk, same rationale as `cleared`: once any ancestor
    /// explicitly `<remove key="nuget.org"/>`s the implicit public source (S4, impl-critic),
    /// the implicit fallback stays removed — distinct from `cleared`, which additionally
    /// wipes every other accumulated source. An explicit `<add key="..."
    /// value="https://api.nuget.org/v3/index.json"/>` still resurrects it as a normal
    /// declared hop, exactly as it does after `<clear/>`.
    nuget_org_removed: bool,
    /// The keys of the `<fallbackPackageFolders>` in effect, where restore looks first.
    fallback_folders: Vec<String>,
    mapping: PackageSourceMapping,
    /// A config file was there but could not be read, so a source may be missing: nothing
    /// resolves to nuget.org, neither as the answer nor as the implicit tail of a chain.
    undetermined: bool,
}

impl NuGetConfig {
    /// Whether a config file that applies was there but could not be read or parsed, so
    /// [`Self::resolve_source_for`] never answers the public registry.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_nuget::config::NuGetConfig;
    ///
    /// assert!(!NuGetConfig::default().is_undetermined());
    /// ```
    #[must_use]
    pub const fn is_undetermined(&self) -> bool {
        self.undetermined
    }

    /// Whether `NuGet` would ask nuget.org, and nothing else, for `package`.
    ///
    /// [`Self::resolve_source_for`] answers which sources can be queried from here, so a local,
    /// UNC, V2 or otherwise rejected feed is missing from it although `NuGet` restores from it.
    /// Restore also takes packages from a `<fallbackPackageFolders>` folder before asking any
    /// source, so one of those in effect answers `false`.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::PackageName;
    /// use deps_nuget::config::NuGetConfig;
    ///
    /// assert!(NuGetConfig::default().asks_only_public(&PackageName::new("Serilog")));
    /// ```
    #[must_use]
    pub fn asks_only_public(&self, package: &PackageName) -> bool {
        if !self.fallback_folders.is_empty() {
            return false;
        }
        let enabled = |entry: &PackageSourceEntry| {
            !matches!(
                &entry.value,
                Err(invalid) if matches!(invalid.reason, NuGetFeedUrlError::Disabled)
            )
        };
        let public = |entry: &PackageSourceEntry| {
            !enabled(entry)
                || match &entry.value {
                    Ok(url) => is_nuget_org_address(url.as_str()),
                    Err(invalid) => is_nuget_org_address(invalid.raw.as_ref()),
                }
        };
        if self.mapping.is_empty() {
            return self.sources.iter().all(public)
                && (self.implicit_public_fallback() || self.sources.iter().any(enabled));
        }
        let Some(keys) = self
            .mapping
            .resolve_keys_for(&package.as_str().to_lowercase())
        else {
            return false;
        };
        let mut asked = false;
        let all_public = keys.iter().all(|key| {
            if let Some(entry) = resolve_mapping_source_key(key, &self.sources) {
                asked |= enabled(entry);
                return public(entry);
            }
            // nuget.org is declared by the machine-wide file, which is not read.
            asked = true;
            key.eq_ignore_ascii_case("nuget.org")
                && !self
                    .sources
                    .iter()
                    .any(|source| key_candidates_overlap(&source.key, key))
        });
        all_public && asked
    }

    /// FR-002–FR-009: resolves one dependency's [`DependencySource`].
    #[must_use]
    pub fn resolve_source_for(&self, package: &PackageName) -> DependencySource {
        self.resolve_for(package).0
    }

    /// [`Self::resolve_source_for`] plus the [`NuGetFeedRoute`] that produced the source: the
    /// one copy of the routing logic (#1947). A route is `None` whenever the result is plain
    /// public [`DependencySource::Registry`] or has no usable source.
    #[must_use]
    pub fn resolve_for(&self, package: &PackageName) -> (DependencySource, Option<NuGetFeedRoute>) {
        let route = if self.mapping.is_empty() {
            self.resolve_plain()
        } else {
            let source = self.resolve_via_mapping(package);
            let route = matches!(source, DependencySource::AlternateRegistry { .. })
                .then_some(NuGetFeedRoute::Mapped);
            (source, route)
        };
        // A file that could not be read may name another source.
        if self.undetermined && route.0 == DependencySource::Registry {
            return (DependencySource::UnresolvedRepository, None);
        }
        route
    }

    /// Mirrors [`Self::resolve_source_for`]'s exact branching (mapping first, plain chain
    /// otherwise), but reports every source `package` would have used that is blocked by the
    /// current `registries.workspace_registries` policy — each as a [`BlockedSourceClass`]
    /// carrying the blocked [`deps_core::net_policy::HostClass`], the raw declared value, and a declaration key
    /// identifying *which* declared `<add key>` source produced it (#925: so the block
    /// surfaces as a diagnostic instead of only a `tracing::warn!`). Empty for every other
    /// outcome: no mapping match, or no source among the candidates is invalid specifically for
    /// [`deps_core::net_policy::HostClass`] policy reasons (#944 M6/S1: the presence of a separate *usable* hop no
    /// longer suppresses this — see below).
    ///
    /// The plain-chain branch reports **every** blocked source found, not just the first (#965):
    /// a config listing two or more separately blocked feeds must surface a diagnostic for each
    /// one, since `deps_core::lsp_helpers::diagnostics` groups by `declaration_key` and would
    /// otherwise silently drop every blocked source but the first found in declaration order —
    /// capped at `MAX_BLOCKED_SOURCES_PER_PLAIN_CHAIN` per dependency (impl-critic S1), since
    /// this method runs once per dependency and an uncapped result would multiply (blocked
    /// sources) x (dependencies) into an unbounded diagnostic fan-out. The mapping branch stays
    /// single-valued — a `<packageSourceMapping>` key group names one intended routing target
    /// for `package`, so at most one blocked classification is meaningful per package (see the
    /// #944 S1 comment below for why it is not gated on other hops in the same group being
    /// usable).
    ///
    /// The declaration key is the source's own declared `<add key>` name — never the raw
    /// value itself (code-review correctness fix): two independently `<add>`-ed sources can
    /// coincidentally share a `value=` URL, and a diagnostic deduper keying on value alone
    /// would silently drop one of the two independent blocks. Using the same key format for
    /// both branches below also means a package routed to the same source through the
    /// mapping *and* one routed to it through the plain chain (impossible in the same parse,
    /// since the two are mutually exclusive, but a useful invariant to hold) would still
    /// agree — see `deps_core::ecosystem::ParseResult::blocked_registries`'s own doc.
    ///
    /// Deliberately **not** gated on `Self::implicit_public_fallback` in the plain
    /// (no-mapping) branch (#925 S1): the common real-world shape is a single declared feed
    /// with no `<clear/>`, which — once that feed is blocked — resolves to plain
    /// [`DependencySource::Registry`], not `CustomRegistry`. Without this, that exact case
    /// (the sole declared source vanishing with no trace at all, silently substituting the
    /// public registry) would reproduce the same silent-degradation bug class #925 exists to
    /// close, only in a stealthier form than an unlabeled `CustomRegistry`.
    #[must_use]
    pub fn blocked_class_for(&self, package: &PackageName) -> Vec<BlockedSourceClass> {
        if !self.mapping.is_empty() {
            let name_lower = package.as_str().to_lowercase();
            let Some(keys) = self.mapping.resolve_keys_for(&name_lower) else {
                return Vec::new();
            };
            // #944 S1 fix: unlike a plain "is there a usable hop" check, a blocked mapped
            // source must be reported even when a *different* key in the same match group
            // (or the same key's fallback to the trusted public `nuget.org`, see
            // `hops_for_mapping_keys`) resolves to a usable hop — `<packageSourceMapping>` is
            // NuGet's own dependency-confusion mitigation, so silently routing a mapped
            // package through a different hop while its intended, blocked source vanishes
            // with no trace is exactly the failure mode #925/#944 exist to close, and is worse
            // here than in the plain chain (M6) since the package's *intended* routing is
            // being overridden, not merely falling back to the implicit public tail.
            return keys
                .iter()
                .find_map(|key| {
                    let entry = resolve_mapping_source_key(key, &self.sources)?;
                    let (block, raw_value) = entry
                        .value
                        .as_ref()
                        .err()
                        .and_then(InvalidEntry::blocked_host)?;
                    Some(BlockedSourceClass {
                        block,
                        raw_value,
                        declaration_key: format!("source:{}", entry.key),
                    })
                })
                .into_iter()
                .collect();
        }
        // #944 M6/M7 fix, extended by #965: unlike `resolve_plain` (which only cares whether
        // *some* usable hop exists, or names the first invalid entry as `CustomRegistry.url`'s
        // text), every blocked host must be reported here regardless of whether other hops are
        // valid (M6 — the most common real shape is one working feed plus one separately
        // blocked one), regardless of whether an earlier, differently-invalid entry (bad URL,
        // disabled, credentialed) precedes it in declaration order (M7), and regardless of
        // whether an *earlier blocked* entry already matched (#965 — a config declaring two or
        // more separately blocked feeds must surface a diagnostic for each, not just the first).
        // Grouping by `declaration_key` in `deps_core::lsp_helpers::diagnostics` (rather than
        // dropping duplicates) is what makes this safe: every dependency this affects still
        // surfaces (directly or via `related_information`) instead of this method needing to
        // bail out early to avoid a diagnostic fan-out.
        // Capped at `MAX_BLOCKED_SOURCES_PER_PLAIN_CHAIN` (impl-critic S1 on #965): uncapped,
        // this fans out to (blocked sources) x (dependencies in the manifest) occurrences —
        // see that constant's own doc for the concrete blast-radius scenario.
        self.sources
            .iter()
            .filter_map(|entry| {
                let (block, raw_value) = entry
                    .value
                    .as_ref()
                    .err()
                    .and_then(InvalidEntry::blocked_host)?;
                Some(BlockedSourceClass {
                    block,
                    raw_value,
                    declaration_key: format!("source:{}", entry.key),
                })
            })
            .take(MAX_BLOCKED_SOURCES_PER_PLAIN_CHAIN)
            .collect()
    }

    /// Mirrors [`Self::blocked_class_for`]'s exact branching (mapping first, plain chain
    /// otherwise), but reports every source `package` would have used that was rejected for a
    /// reason other than a policy-blocked host (#1442, following #1438's npm/PyPI/Go wiring) —
    /// an invalid URL, a non-https scheme, embedded userinfo, or an unresolvable/encrypted
    /// credential (see [`RegistryRejectionClassifier for
    /// NuGetFeedUrlError`](NuGetFeedUrlError)'s own doc for which variants classify). The two
    /// methods are disjoint per entry: [`InvalidEntry`]'s `blocked_class` and `rejection_reason`
    /// never both return `Some` for the same error, and a `Disabled` entry returns `None` from
    /// both, so no source is ever double-reported and no deliberately-quiet rejection is
    /// promoted to a diagnostic.
    ///
    /// Same declaration-key format, same per-dependency cap
    /// (`MAX_REJECTED_SOURCES_PER_PLAIN_CHAIN`), and the same fan-out reasoning as
    /// [`Self::blocked_class_for`] — see that method's doc.
    ///
    /// The mapping branch additionally surfaces
    /// [`RegistryRejectionReason::UnsupportedFeedKind`] when *every* key in the resolved
    /// mapping group is an `UnsupportedProtocolVersion`/`LocalFeedUnsupported` source, i.e.
    /// `package` is mapped only to sources of that kind and has no usable hop at all (issue
    /// #1504, resolving critic #1442 M4's deferred gap). Checked only after the generic
    /// classifier above finds nothing across the whole group, and gated on
    /// `hops_for_mapping_keys` returning empty (code-review S1/S2 on the original #1504 fix):
    /// unlike [`Self::blocked_class_for`] — which reports a blocked mapped source
    /// regardless of other usable hops, for a dependency-confusion reason that does not apply
    /// here — reporting `UnsupportedFeedKind` while a *different* key in the same group
    /// already serves the package would be a spurious warning for a working config, not a
    /// gap to close. This is also why the fallback is a fully separate pass over `keys`
    /// rather than folded into the same `find_map` as the generic classifier: folding it in
    /// would let an earlier unsupported-feed-kind key shadow a later key's own, genuinely
    /// actionable rejection reason (e.g. a non-https scheme) — see
    /// `test_rejected_reason_for_mapping_later_key_not_shadowed_by_earlier_quiet_key`.
    #[must_use]
    pub fn rejected_reason_for(&self, package: &PackageName) -> Vec<RejectedSourceClass> {
        if !self.mapping.is_empty() {
            let name_lower = package.as_str().to_lowercase();
            let Some(keys) = self.mapping.resolve_keys_for(&name_lower) else {
                return Vec::new();
            };
            if let Some(class) = keys.iter().find_map(|key| {
                let entry = resolve_mapping_source_key(key, &self.sources)?;
                let (reason, raw_value) = entry
                    .value
                    .as_ref()
                    .err()
                    .and_then(InvalidEntry::rejection_reason)?;
                Some(RejectedSourceClass {
                    reason,
                    raw_value,
                    declaration_key: format!("source:{}", entry.key),
                })
            }) {
                return vec![class];
            }
            if self.hops_for_mapping_keys(&keys).is_empty() {
                return keys
                    .iter()
                    .find_map(|key| {
                        let entry = resolve_mapping_source_key(key, &self.sources)?;
                        let invalid = entry.value.as_ref().err()?;
                        let (reason, raw_value) =
                            Self::mapped_unsupported_feed_kind_reason(invalid)?;
                        Some(RejectedSourceClass {
                            reason,
                            raw_value,
                            declaration_key: format!("source:{}", entry.key),
                        })
                    })
                    .into_iter()
                    .collect();
            }
            return Vec::new();
        }
        self.sources
            .iter()
            .filter_map(|entry| {
                let (reason, raw_value) = entry
                    .value
                    .as_ref()
                    .err()
                    .and_then(InvalidEntry::rejection_reason)?;
                Some(RejectedSourceClass {
                    reason,
                    raw_value,
                    declaration_key: format!("source:{}", entry.key),
                })
            })
            .take(MAX_REJECTED_SOURCES_PER_PLAIN_CHAIN)
            .collect()
    }

    /// Mapping-branch-only fallback for [`Self::rejected_reason_for`] (issue #1504): recovers a
    /// reason for exactly the two [`NuGetFeedUrlError`] variants
    /// [`InvalidEntry::rejection_reason`] classifies as
    /// [`RejectionOutcome::IntentionallySilent`]
    /// — see [`Self::rejected_reason_for`]'s own doc for why that silence does not apply when
    /// no key in the mapped group resolves to a usable hop. `None` for every other reason,
    /// since those already surface (or are deliberately excluded, for the blocked-host case)
    /// through the generic classifier.
    fn mapped_unsupported_feed_kind_reason(
        invalid: &InvalidEntry,
    ) -> Option<(RegistryRejectionReason, String)> {
        match invalid.reason {
            NuGetFeedUrlError::UnsupportedProtocolVersion(_)
            | NuGetFeedUrlError::LocalFeedUnsupported => Some((
                RegistryRejectionReason::UnsupportedFeedKind,
                invalid.raw.to_string(),
            )),
            _ => None,
        }
    }

    fn resolve_via_mapping(&self, package: &PackageName) -> DependencySource {
        let name_lower = package.as_str().to_lowercase();
        let Some(keys) = self.mapping.resolve_keys_for(&name_lower) else {
            return no_source(package);
        };
        let hops = self.hops_for_mapping_keys(&keys);
        if hops.is_empty() {
            return no_source(package);
        }
        if let [hop] = hops.as_slice()
            && crate::registry::is_public_registry_url(hop.url.as_str())
        {
            return DependencySource::Registry;
        }
        DependencySource::AlternateRegistry {
            index: NuGetSourceChain::chain(hops, false).key,
            mirrors_public_registry: false,
        }
    }

    /// S1 fix (impl-critic): a mapping key naming the literal, well-known `nuget.org` source
    /// that resolves to **no** declared `<packageSources>` entry falls back to the real
    /// public feed instead of contributing nothing — real NuGet's implicit machine-tier
    /// `nuget.org` source is exactly this shape (declared in the machine/user-profile config
    /// this feature deliberately does not read, so it is never a `PackageSourceEntry` here).
    /// Without this, the near-universal real-world config shape — `<packageSources>` adding
    /// only a private feed, plus a `<packageSourceMapping>` whose `*` pattern names
    /// `nuget.org` — would fail every public package closed. This does not weaken R3: R3
    /// forbids trusting the *key* of a source that **is** declared and points elsewhere;
    /// here nothing is declared under that key at all, so there is no spoofable entry to
    /// misidentify.
    ///
    /// Code-review correctness fix (#925): the "no declared entry" fallback above must trigger
    /// on [`resolve_mapping_source_key`] itself returning `None` (the key names nothing in
    /// `self.sources`), never on the resolved entry's `value` merely being `Err` (invalid,
    /// disabled, credentialed, or policy-blocked). Collapsing those two distinct cases into one
    /// `.and_then().or_else()` chain previously meant an explicitly-declared but
    /// policy-blocked `nuget.org` source silently substituted the real public feed instead —
    /// exactly the same wrong-registry-with-zero-diagnostic failure mode #925 exists to close,
    /// and one [`NuGetConfig::blocked_class_for`] could never detect afterwards, since by the
    /// time it ran, `hops_for_mapping_keys` had already produced a non-empty (if wrong) hop
    /// list.
    fn hops_for_mapping_keys(&self, keys: &[&str]) -> Vec<ResolvedHop> {
        let mut hops = Vec::new();
        for key in keys {
            let resolved = match resolve_mapping_source_key(key, &self.sources) {
                Some(entry) => entry.value.as_ref().ok().map(|url| ResolvedHop {
                    url: url.clone(),
                    slot: entry.auth.is_some().then(|| entry.key.to_lowercase()),
                    auth: entry.auth.clone(),
                }),
                None => key.eq_ignore_ascii_case("nuget.org").then(|| ResolvedHop {
                    url: trusted_public(),
                    slot: None,
                    auth: None,
                }),
            };
            if let Some(hop) = resolved
                && !hops
                    .iter()
                    .any(|h: &ResolvedHop| h.url.as_str() == hop.url.as_str())
            {
                hops.push(hop);
            }
        }
        hops
    }

    /// FR-002–FR-004/FR-008/R4: zero *usable* hops means two different things depending on
    /// `cleared`. Without a `<clear/>` anywhere in the chain, a source that was declared but
    /// then dropped (invalid, disabled, credentialed, or simply never declared at all) leaves
    /// the implicit `nuget.org` tail exactly as reachable as if nothing had been configured —
    /// plain `Registry`, byte-identical to today (US-004/NFR-004). With a `<clear/>`
    /// somewhere in the chain, the implicit tail is gone too, so zero usable hops is an
    /// explicit fail-closed state (R4) — never a silent fall-through to `Registry`, whether
    /// there is a nameable invalid entry or genuinely nothing left to name.
    fn resolve_plain(&self) -> (DependencySource, Option<NuGetFeedRoute>) {
        let valid_hops = self.valid_hops();
        if valid_hops.is_empty() {
            if self.undetermined {
                return (DependencySource::UnresolvedRepository, None);
            }
            if self.implicit_public_fallback() {
                return (DependencySource::Registry, None);
            }
            let raw = self
                .sources
                .iter()
                .find_map(|s| s.value.as_ref().err().map(|e| e.raw.to_string()))
                .unwrap_or_else(|| NO_SOURCES_CONFIGURED_SENTINEL.to_string());
            return (
                DependencySource::CustomRegistry { url: raw },
                Some(NuGetFeedRoute::ReplacesPublic),
            );
        }
        // M2 (impl-critic): mirrors `resolve_via_mapping`'s identical check — an explicit
        // `<clear/>` + `<add key="nuget.org" value="https://api.nuget.org/v3/index.json"/>`
        // (Microsoft's own canonical source-pinning pattern) resolves to plain `Registry`,
        // keeping OSV/deps.dev/hover-trust, rather than an `AlternateRegistry` chain whose
        // only hop happens to be the same URL.
        if let [hop] = valid_hops.as_slice()
            && crate::registry::is_public_registry_url(hop.url.as_str())
        {
            return (DependencySource::Registry, None);
        }
        let keeps_public = self.implicit_public_fallback()
            || valid_hops
                .iter()
                .any(|hop| crate::registry::is_public_registry_url(hop.url.as_str()));
        let route = if keeps_public {
            NuGetFeedRoute::SupplementsPublic
        } else {
            NuGetFeedRoute::ReplacesPublic
        };
        let source = DependencySource::AlternateRegistry {
            index: NuGetSourceChain::chain(valid_hops, self.implicit_public_fallback()).key,
            mirrors_public_registry: false,
        };
        (source, Some(route))
    }

    /// Whether the implicit `nuget.org` tail hop is still in effect — `false` once either an
    /// ancestor's `<clear/>` (`cleared`) or an explicit `<remove key="nuget.org"/>`
    /// (`nuget_org_removed`, S4) has taken it out; both are sticky across the whole ancestor
    /// walk. It is never in effect while the configuration is undetermined.
    fn implicit_public_fallback(&self) -> bool {
        !self.cleared && !self.nuget_org_removed && !self.undetermined
    }

    fn valid_hops(&self) -> Vec<ResolvedHop> {
        self.sources
            .iter()
            .filter_map(|s| {
                let url = s.value.as_ref().ok()?.clone();
                Some(ResolvedHop {
                    url,
                    slot: s.auth.is_some().then(|| s.key.to_lowercase()),
                    auth: s.auth.clone(),
                })
            })
            .collect()
    }

    /// Every chain this config implies, ready for `NuGetRegistry::register_alternate` — one chain
    /// per distinct `<packageSourceMapping>` hop-set (when a mapping is declared), or the
    /// single plain accumulated chain otherwise. Empty when nothing is registrable (US-004,
    /// R4's fail-closed states, or a mapping group that resolves to only the public source).
    #[must_use]
    pub fn resolved_chains(&self) -> Vec<NuGetSourceChain> {
        let mut chains = Vec::new();
        let mut seen = HashSet::new();

        if self.mapping.is_empty() {
            let valid_hops = self.valid_hops();
            let is_public_only = matches!(
                valid_hops.as_slice(),
                [hop] if crate::registry::is_public_registry_url(hop.url.as_str())
            );
            if !valid_hops.is_empty() && !is_public_only {
                chains.push(NuGetSourceChain::chain(
                    valid_hops,
                    self.implicit_public_fallback(),
                ));
            }
        } else {
            for (_, group_keys) in &self.mapping.patterns {
                let keys: Vec<&str> = group_keys.iter().map(String::as_str).collect();
                let hops = self.hops_for_mapping_keys(&keys);
                if hops.is_empty()
                    || matches!(
                        hops.as_slice(),
                        [hop] if crate::registry::is_public_registry_url(hop.url.as_str())
                    )
                {
                    continue;
                }
                let chain = NuGetSourceChain::chain(hops, false);
                if seen.insert(chain.key.clone()) {
                    chains.push(chain);
                }
            }
        }
        chains
    }
}

fn no_source(package: &PackageName) -> DependencySource {
    DependencySource::CustomRegistry {
        url: package.as_str().to_string(),
    }
}

/// One `<add key="..." value="..." protocolVersion="...">` entry, unvalidated.
#[derive(Debug, Default, Clone, Hash)]
struct RawSourceAdd {
    key: String,
    value: String,
    protocol_version: Option<String>,
}

/// One `<packageSourceCredentials>` child element's raw, pre-expansion credential values
/// (issue #561, FR-002) — parsed unconditionally (parsing is tier-blind and memoized), but only
/// ever read by [`resolve_with_context`]'s final pass when the owning file is [`ConfigTier::User`].
#[derive(Debug, Default, Clone, Hash)]
struct RawCredential {
    /// The credential element's raw (undecoded) name — a source key, compared via
    /// [`key_candidates_overlap`] like every other source key in this module.
    key: String,
    username: Option<RedactedSecret>,
    /// `<ClearTextPassword>`.
    password: Option<RedactedSecret>,
    /// Whether a DPAPI-encrypted `<Password>` child was present (FR-003) — a distinct fail
    /// reason from a missing/absent password, never itself held as a value.
    encrypted: bool,
}

/// A [`RawCredential`] paired with the [`ConfigTier`] of the file it was parsed from (issue
/// #1434) — built by [`accumulate_config_tiers`] from the real `(tier, file)` loop pair, so
/// [`expand_credential`]'s tier gate reflects genuine provenance rather than a hardcoded
/// [`ConfigTier::User`] assumption. Not part of `config_fingerprint` (only
/// [`RawNuGetConfigFile`]/[`RawCredential`] are hashed for that), so this deliberately derives
/// neither `Hash` nor `Clone`.
struct TieredCredential {
    tier: ConfigTier,
    credential: RawCredential,
}

/// One `NuGet.Config` file's raw, unvalidated, un-cross-referenced contents.
///
/// Derives `Hash` (C1 fix, impl-critic follow-up on issue #576's logging) so
/// `resolve_with_context`'s `config_fingerprint` can hash the parsed *content* of every
/// ancestor file directly (`Arc<T>`'s `Hash` impl forwards to `T`, not the pointer) rather than
/// each file's `Arc` pointer address — the latter is vulnerable to allocator address reuse:
/// once an ancestor's cached `Arc` is dropped (replaced on a genuine mtime change in
/// `MtimeFileCache`), a later, *differently-content* `Arc` can be allocated at the exact same
/// address, silently colliding two distinct config states onto one fingerprint.
#[derive(Debug, Default, Clone, Hash)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "one independent `<clear/>` flag per section, plus `malformed`"
)]
struct RawNuGetConfigFile {
    /// The document could not be parsed, so every declaration in it is lost.
    malformed: bool,
    /// `<fallbackPackageFolders><clear/></fallbackPackageFolders>`.
    fallback_cleared: bool,
    /// Keys of `<fallbackPackageFolders><add .../></fallbackPackageFolders>` that no later
    /// `<clear/>` of the same file drops.
    fallback_folders: Vec<String>,
    sources_cleared: bool,
    /// `<packageSources><add .../></packageSources>` entries that no later `<clear/>` of the
    /// same file drops.
    sources: Vec<RawSourceAdd>,
    /// Raw keys named by `<packageSources><remove key="..."/></packageSources>` (S4,
    /// impl-critic) that no later `<clear/>` of the same file drops. Applied after all of
    /// `sources` during accumulation, so a `<remove>` also wins over a later `<add>` of its key.
    removed: Vec<String>,
    /// `<disabledPackageSources><clear/></disabledPackageSources>`.
    disabled_cleared: bool,
    /// `(key, value)` from `<disabledPackageSources><add key=".." value=".."/></...>` that no
    /// later `<clear/>` of the same file drops.
    disabled: Vec<(String, String)>,
    /// `<packageSourceCredentials><clear/></packageSourceCredentials>`.
    credentials_cleared: bool,
    /// Child element names under `<packageSourceCredentials>` — never their contents — that no
    /// later `<clear/>` of the same file drops.
    credentialed_keys: Vec<String>,
    /// `<packageSourceMapping><clear/></packageSourceMapping>`.
    mapping_cleared: bool,
    /// `(packageSource key, patterns)` from `<packageSourceMapping>` that no later `<clear/>`
    /// of the same file drops.
    mapping: Vec<(String, Vec<String>)>,
    /// Per-credential-element raw `Username`/`ClearTextPassword` literals (issue #561, FR-002)
    /// — one entry per element under `<packageSourceCredentials>` that had a `Start` (not
    /// self-closing) tag and no later `<clear/>` of the same file drops, in document order.
    credentials: Vec<RawCredential>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConfigSection {
    Sources,
    Disabled,
    Credentials,
    Mapping,
    FallbackFolders,
}

/// Where the parser is within `<packageSourceMapping>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MappingScope {
    /// Directly under the section, where `<clear/>` applies.
    Section,
    /// Inside a `<packageSource>` that names a source.
    Source,
    /// Inside a `<packageSource>` without a key, whose patterns are ignored.
    KeylessSource,
}

/// Parses one `NuGet.Config` file's content into its raw sections. Never fails: a malformed
/// XML document degrades to an all-default (empty) [`RawNuGetConfigFile`] rather than
/// propagating a parse error — a syntactically broken config must not crash the LSP or block
/// every other manifest's resolution.
///
/// No element-count/scan-position bound is applied here (#698): the input is a local
/// `NuGet.Config` already capped by `get_or_parse`'s `MAX_CACHED_FILE_BYTES` (8 MiB) read
/// path, unlike a remote registry response.
#[expect(
    clippy::too_many_lines,
    reason = "section state threaded through one XML event loop"
)]
fn parse_nuget_config_raw(content: &str) -> RawNuGetConfigFile {
    let mut out = RawNuGetConfigFile::default();
    let mut reader = Reader::from_str(content);
    reader.config_mut().trim_text(true);

    let mut section: Option<ConfigSection> = None;
    let mut credential_source: Option<String> = None;
    let mut mapping_scope = MappingScope::Section;

    loop {
        // H1 fix (security review): a malformed document must degrade to the all-default
        // (empty) `RawNuGetConfigFile` this function's own doc already promises — never the
        // partially-accumulated value up to the parse error. `<packageSourceMapping>`,
        // `<packageSourceCredentials>`, and `<disabledPackageSources>` conventionally follow
        // `<packageSources>` in the file, so returning a partial result would silently drop
        // every restriction declared after the malformed point.
        let event = match reader.read_event() {
            Ok(event) => event,
            Err(error) => {
                // #1243 M1: `quick_xml`'s `IllFormed::MismatchedEndTag` embeds the raw
                // tag-name text verbatim, so it must be redacted the same way as the other
                // parse-error log/`Display` sites (#1240/#1241) before it reaches `tracing`.
                let raw = ErrorDetail(&error).to_string();
                let error = deps_core::net_policy::redact_parse_error_for_log(&raw);
                tracing::warn!(
                    %error,
                    "malformed NuGet.Config XML; ignoring this file's declarations entirely"
                );
                return RawNuGetConfigFile {
                    malformed: true,
                    ..RawNuGetConfigFile::default()
                };
            }
        };
        match event {
            Event::Start(ref e) | Event::Empty(ref e) => {
                let is_start = matches!(event, Event::Start(_));
                let local: String = e.local_name().as_ref().to_string();

                if section.is_none() {
                    // S2 fix (impl-critic): a self-closing section element (`<packageSources
                    // />`) emits no matching `Event::End`, so it must never latch `section` —
                    // doing so would swallow every later element in the document (including
                    // an unrelated `<packageSources><clear/>...`) into this section, silently
                    // neutralizing the `<clear/>` protection. Only `Event::Start` opens a
                    // section; an empty section has no children to process either way.
                    if is_start {
                        section = match local.as_str() {
                            "packageSources" => Some(ConfigSection::Sources),
                            "disabledPackageSources" => Some(ConfigSection::Disabled),
                            "packageSourceCredentials" => Some(ConfigSection::Credentials),
                            "packageSourceMapping" => Some(ConfigSection::Mapping),
                            "fallbackPackageFolders" => Some(ConfigSection::FallbackFolders),
                            _ => None,
                        };
                    }
                    continue;
                }

                match (section, local.as_str()) {
                    (Some(ConfigSection::Sources), "clear") => {
                        out.sources_cleared = true;
                        out.sources.clear();
                        out.removed.clear();
                    }
                    (Some(ConfigSection::FallbackFolders), "clear") => {
                        out.fallback_cleared = true;
                        out.fallback_folders.clear();
                    }
                    (Some(ConfigSection::FallbackFolders), "add") => {
                        let key = e
                            .attributes()
                            .flatten()
                            .find(|attr| attr.key.local_name().as_ref() == "key")
                            .map(|attr| decode_attr(&attr.value));
                        out.fallback_folders.push(key.unwrap_or_default());
                    }
                    (Some(ConfigSection::Sources), "remove") => {
                        for attr in e.attributes().flatten() {
                            if attr.key.local_name().as_ref() == "key" {
                                out.removed.push(decode_attr(&attr.value));
                            }
                        }
                    }
                    (Some(ConfigSection::Sources), "add") => {
                        let mut add = RawSourceAdd::default();
                        for attr in e.attributes().flatten() {
                            match attr.key.local_name().as_ref() {
                                "key" => add.key = decode_attr(&attr.value),
                                "value" => add.value = decode_attr(&attr.value),
                                "protocolVersion" => {
                                    add.protocol_version = Some(decode_attr(&attr.value));
                                }
                                _ => {}
                            }
                        }
                        if !add.key.is_empty() {
                            out.sources.push(add);
                        }
                    }
                    (Some(ConfigSection::Disabled), "clear") => {
                        out.disabled_cleared = true;
                        out.disabled.clear();
                    }
                    (Some(ConfigSection::Disabled), "add") => {
                        let mut key = String::new();
                        let mut value = String::new();
                        for attr in e.attributes().flatten() {
                            match attr.key.local_name().as_ref() {
                                "key" => key = decode_attr(&attr.value),
                                "value" => value = decode_attr(&attr.value),
                                _ => {}
                            }
                        }
                        if !key.is_empty() {
                            out.disabled.push((key, value));
                        }
                    }
                    // Never a credential key. NuGet itself rejects a file holding it, so
                    // this follows the other sections (#2663).
                    (Some(ConfigSection::Credentials), "clear") if credential_source.is_none() => {
                        out.credentials_cleared = true;
                        out.credentialed_keys.clear();
                        out.credentials.clear();
                        // `<clear></clear>` is skipped like a credential element.
                        if is_start {
                            credential_source = Some(local);
                        }
                    }
                    (Some(ConfigSection::Credentials), _) if credential_source.is_none() => {
                        out.credentialed_keys.push(local.clone());
                        if is_start {
                            out.credentials.push(RawCredential {
                                key: local.clone(),
                                ..Default::default()
                            });
                            credential_source = Some(local);
                        }
                    }
                    // Issue #561, FR-002/FR-003: `Username`/`ClearTextPassword`/`Password`
                    // children of an already-open credential element. Values are held
                    // pre-expansion (`RedactedSecret`) — `%ENV_VAR%` expansion happens only in
                    // `resolve`, never here (S5: the memoized raw-file parse must never hold an
                    // expanded secret, so env-var rotation is visible without an mtime change).
                    (Some(ConfigSection::Credentials), "add") if credential_source.is_some() => {
                        let mut attr_key = String::new();
                        let mut attr_value = String::new();
                        for attr in e.attributes().flatten() {
                            match attr.key.local_name().as_ref() {
                                "key" => attr_key = decode_attr(&attr.value),
                                "value" => attr_value = decode_attr(&attr.value),
                                _ => {}
                            }
                        }
                        if let Some(cred) = out.credentials.last_mut() {
                            match attr_key.as_str() {
                                "Username" => {
                                    cred.username = Some(RedactedSecret::new(attr_value));
                                }
                                "ClearTextPassword" => {
                                    cred.password = Some(RedactedSecret::new(attr_value));
                                }
                                "Password" => cred.encrypted = true,
                                _ => {}
                            }
                        }
                    }
                    (Some(ConfigSection::Mapping), "packageSource") => {
                        let mut key = String::new();
                        for attr in e.attributes().flatten() {
                            if attr.key.local_name().as_ref() == "key" {
                                key = decode_attr(&attr.value);
                            }
                        }
                        if is_start {
                            mapping_scope = if key.is_empty() {
                                MappingScope::KeylessSource
                            } else {
                                MappingScope::Source
                            };
                        }
                        if !key.is_empty() {
                            out.mapping.push((key, Vec::new()));
                        }
                    }
                    (Some(ConfigSection::Mapping), "clear")
                        if mapping_scope == MappingScope::Section =>
                    {
                        out.mapping_cleared = true;
                        out.mapping.clear();
                    }
                    (Some(ConfigSection::Mapping), "package")
                        if mapping_scope == MappingScope::Source =>
                    {
                        for attr in e.attributes().flatten() {
                            if attr.key.local_name().as_ref() == "pattern"
                                && let Some(last) = out.mapping.last_mut()
                            {
                                last.1.push(decode_attr(&attr.value));
                            }
                        }
                    }
                    _ => {}
                }
            }
            Event::End(ref e) => {
                let local: String = e.local_name().as_ref().to_string();
                match section {
                    Some(ConfigSection::Sources) if local == "packageSources" => section = None,
                    Some(ConfigSection::Disabled) if local == "disabledPackageSources" => {
                        section = None;
                    }
                    Some(ConfigSection::Credentials) if local == "packageSourceCredentials" => {
                        section = None;
                    }
                    Some(ConfigSection::Mapping) if local == "packageSourceMapping" => {
                        section = None;
                    }
                    Some(ConfigSection::Mapping) if local == "packageSource" => {
                        mapping_scope = MappingScope::Section;
                    }
                    Some(ConfigSection::FallbackFolders) if local == "fallbackPackageFolders" => {
                        section = None;
                    }
                    Some(ConfigSection::Credentials)
                        if credential_source.as_deref() == Some(local.as_str()) =>
                    {
                        credential_source = None;
                    }
                    _ => {}
                }
            }
            Event::Eof => break,
            _ => {}
        }
    }

    out
}

fn decode_attr(raw: &str) -> String {
    quick_xml::escape::unescape(raw)
        .map(|c| c.into_owned())
        .unwrap_or_else(|_| raw.to_string())
}

/// Validates one raw `<add>` entry, logging at `debug!` (an unsupported-but-legitimate shape:
/// V2 protocol, a local/UNC path) or `warn!` (a genuinely malformed/blocked value).
fn resolve_source_entry(
    add: &RawSourceAdd,
    operator: &OperatorRegistries,
    policy: &RegistryAccessPolicy,
) -> InvalidOrValid {
    if add.protocol_version.as_deref() == Some("2") {
        tracing::debug!(
            key = %sanitize_invisible(&add.key),
            "skipping NuGet V2 (protocolVersion=\"2\") package source; only V3 feeds are supported"
        );
        return Err(InvalidEntry::new(
            RedactedUrl::new(&add.value),
            NuGetFeedUrlError::UnsupportedProtocolVersion("2".to_string()),
        ));
    }
    if !add.value.contains("://") {
        let redacted = RedactedUrl::new(&add.value);
        tracing::debug!(
            key = %sanitize_invisible(&add.key),
            // `RedactedUrl`'s own `Display` doesn't sweep control characters (that sweep is
            // #1500's separate, still-unmerged scope) — sanitize here too rather than
            // depending on merge order (#1501 impl-critic M1).
            value = %sanitize_invisible(redacted.as_ref()),
            "skipping local/UNC NuGet package source; only V3 http(s) feeds are supported"
        );
        return Err(InvalidEntry::new(
            redacted,
            NuGetFeedUrlError::LocalFeedUnsupported,
        ));
    }
    operator
        .classify::<NuGetFeedKind>(&add.value, &add.value, policy)
        .map_err(|reason| {
            // #767 S2a: `RedactedUrl`, not `redact_userinfo` alone — `raw` also lands in
            // `InvalidEntry::raw`, which can surface as `DependencySource::CustomRegistry`'s
            // hover/diagnostics text, so a query-string credential must be stripped too.
            let redacted = RedactedUrl::new(&add.value);
            tracing::warn!(
                key = %sanitize_invisible(&add.key),
                // Same #1501 impl-critic M1 rationale as the `debug!` above — `reason` can embed
                // an unswept `RedactedUrl` (`NuGetFeedUrlError::Url(IndexUrlError::InvalidUrl)`).
                raw = %sanitize_invisible(redacted.as_ref()),
                reason = %sanitize_invisible(&reason.to_string()),
                "NuGet package source failed validation"
            );
            InvalidEntry::new(redacted, reason)
        })
}

type InvalidOrValid = Result<DeclaredNuGetFeed, InvalidEntry>;

fn upsert_source(
    sources: &mut Vec<PackageSourceEntry>,
    add: &RawSourceAdd,
    operator: &OperatorRegistries,
    policy: &RegistryAccessPolicy,
    tier: ConfigTier,
) {
    let value = resolve_source_entry(add, operator, policy);
    // LOW (security review): use the same `key_candidates_overlap` union funnel as every
    // other key comparison in this module (documented invariant at this module's
    // `PackageSourceEntry` doc) — raw-lowercase-only comparison here would let
    // `key="Corp Feed"` in one ancestor file and `key="Corp_x0020_Feed"` in another produce
    // two entries instead of correctly upserting one.
    if let Some(existing) = sources
        .iter_mut()
        .find(|s| key_candidates_overlap(&s.key, &add.key))
    {
        // S1 (issue #561): whole-struct assignment — a future field addition is a compile
        // error to miss, not a silent gap. `key` is deliberately NOT rewritten (not
        // security-load-bearing; rewriting would perturb shipped `<packageSourceMapping>`
        // resolution). `auth` stays `None` here unconditionally — only `resolve`'s final C2
        // pass ever sets it, after every file's accumulation has already run.
        *existing = PackageSourceEntry {
            key: existing.key.clone(),
            value,
            tier,
            auth: None,
        };
    } else {
        sources.push(PackageSourceEntry {
            key: add.key.clone(),
            value,
            tier,
            auth: None,
        });
    }
}

/// Per-`NuGet.Config`-file-path memoization.
///
/// Mirrors `deps_npm::config::NpmConfigCache` exactly in shape. Caches **raw, unvalidated**
/// entries — URL validation and policy gating re-run per parse against these cached entries,
/// so a `didChangeConfiguration` policy change takes effect immediately with no cache
/// invalidation of its own.
/// Caps [`NuGetConfigCache::warned`] — unlike `files` (evicted per-path by
/// [`deps_core::MtimeFileCache`]'s own capacity), nothing here ever removes an individual
/// entry, since a `(config state, source, reason)` triple isn't tied to a single path that
/// could later get its own eviction hook. Reusing `DEFAULT_MAX_CACHED_FILES` as the bound keeps
/// the two caches' working-set sizes comparable without inventing a second tuning knob.
const WARNED_CAPACITY: usize = deps_core::DEFAULT_MAX_CACHED_FILES;

/// Per-`NuGet.Config`-file-path memoization cache (see the module doc above).
#[derive(Debug)]
pub struct NuGetConfigCache {
    files: deps_core::MtimeFileCache<RawNuGetConfigFile>,
    /// Dedups the fail-closed credential-binding warning (impl-critic S2 follow-up, issue
    /// #576) to once per distinct config state. Keyed on a hash combining
    /// `resolve_with_context`'s content-derived `config_fingerprint` (see
    /// [`RawNuGetConfigFile`]'s doc) with the source key and
    /// [`FailClosedCause`]/[`NuGetFeedUrlError`] discriminants — see `fail_closed`'s doc.
    ///
    /// Capped at [`WARNED_CAPACITY`] (impl-critic C1 follow-up): this set has no natural upper
    /// bound the way `files` does (one entry per path), since it grows one entry per distinct
    /// `(config state, source, reason)` triple ever observed, which for a long-lived server
    /// process is unbounded in principle. On overflow the whole set is cleared rather than
    /// LRU-evicted — simpler, and the only visible cost is a handful of warnings re-firing once
    /// after the clear, an acceptable tradeoff for a diagnostic-only signal.
    ///
    /// Deliberate, documented consequence of "once per distinct state" (impl-critic M2 note):
    /// reverting a config from X to Y and back to X does not re-warn on the revert to X, since
    /// that exact state was already seen and its hash is still in this set — only ever seeing
    /// a *new* state re-warns, not returning to an old one.
    warned: dashmap::DashMap<u64, ()>,
}

impl Default for NuGetConfigCache {
    fn default() -> Self {
        Self::new()
    }
}

impl NuGetConfigCache {
    /// Creates an empty cache.
    #[must_use]
    pub fn new() -> Self {
        Self {
            files: deps_core::MtimeFileCache::new(
                deps_core::DEFAULT_MAX_CACHED_FILES,
                "nuget config",
            ),
            warned: dashmap::DashMap::new(),
        }
    }

    fn get_or_parse(&self, path: &Path) -> Option<Arc<RawNuGetConfigFile>> {
        self.files.get_or_parse(path, parse_nuget_config_raw)
    }

    /// Returns `true` the first time `key` is seen, `false` on every repeat — see
    /// [`Self::warned`]'s doc for the capacity/eviction policy.
    fn should_warn_once(&self, key: u64) -> bool {
        if !self.warned.contains_key(&key) {
            deps_core::cache_policy::evict_arbitrary_if_full(&self.warned, WARNED_CAPACITY);
        }
        self.warned.insert(key, ()).is_none()
    }
}

/// Owned by `NuGetEcosystem`, shared across every document it parses.
#[non_exhaustive]
#[derive(Debug, Clone, Default)]
pub struct NuGetParseContext {
    /// Gates every workspace-declared [`NuGetFeedUrl`] this parse constructs.
    pub policy: Arc<RegistryAccessPolicy>,
    /// Memoizes each distinct `NuGet.Config` file's raw, unvalidated contents.
    pub config_cache: Arc<NuGetConfigCache>,
    /// The resolved user-profile-tier `NuGet.Config` path (issue #561, FR-001), resolved once
    /// at construction — never re-walked per parse (a profile created after server start is
    /// picked up only on restart, a documented limitation, not a bug). `None` when no
    /// candidate exists; [`NuGetParseContext::default`] leaves this `None`, so tests that
    /// don't care about the user-profile tier are unaffected.
    pub user_profile_config: Option<OperatorPath>,
    /// Live-updatable `registries.nuget_user_profile_sources` setting (FR-006) — gates only the
    /// *routing* half of a user-profile file's contribution (see [`resolve_with_context`]'s doc); the
    /// credential half always applies regardless of this flag.
    pub user_profile_sources: Arc<AtomicToggle<UserProfileSources>>,
}

impl NuGetParseContext {
    /// Production constructor: discovers the user-profile-tier config path once (FR-001) and
    /// wires it alongside `policy`/`config_cache`/`user_profile_sources`.
    #[must_use]
    pub fn new(
        policy: Arc<RegistryAccessPolicy>,
        config_cache: Arc<NuGetConfigCache>,
        user_profile_sources: Arc<AtomicToggle<UserProfileSources>>,
    ) -> Self {
        Self {
            policy,
            config_cache,
            user_profile_config: discover_user_profile_config(),
            user_profile_sources,
        }
    }
}

/// FR-001: the user-profile-tier `NuGet.Config` candidates, in order — Windows
/// `%APPDATA%\NuGet\NuGet.Config`; Unix `$XDG_CONFIG_HOME/NuGet/NuGet.Config` (when absolute)
/// -> `~/.config/NuGet/NuGet.Config` -> `~/.nuget/NuGet/NuGet.Config`. A relative or empty
/// variable names no operator-owned location and is skipped (the home candidates still apply).
/// Exactly one file is used, never merged — mirrors [`CONFIG_FILENAMES`]'s first-match idiom.
/// The first candidate where anything may be is the one, so that a file which cannot be read is
/// reported as such and not passed over as absent.
fn user_profile_config_candidates(
    home: Option<&OperatorPath>,
    env: &impl EnvSource,
) -> Vec<OperatorPath> {
    let nuget_config = |base: &OperatorPath| base.join("NuGet").join("NuGet.Config");
    let mut candidates = Vec::new();
    if cfg!(windows) {
        if let EnvPath::Path(appdata) = OperatorPath::from_env(env, OperatorEnvVar::AppData) {
            candidates.push(nuget_config(&appdata));
        }
    } else {
        if let EnvPath::Path(xdg) = OperatorPath::from_env(env, OperatorEnvVar::XdgConfigHome) {
            candidates.push(nuget_config(&xdg));
        }
        if let Some(home) = home {
            candidates.push(nuget_config(&home.join(".config")));
            candidates.push(nuget_config(&home.join(".nuget")));
        }
    }
    candidates
}

/// [`discover_user_profile_config`], but taking `home` and the environment explicitly instead of
/// the process's — lets tests inject fixtures, mirroring `deps_npm::config::resolve_with_home`.
fn discover_user_profile_config_with(
    home: Option<&OperatorPath>,
    env: &impl EnvSource,
) -> Option<OperatorPath> {
    user_profile_config_candidates(home, env)
        .into_iter()
        .find(|p| config_trust::may_exist(p.as_path()))
}

/// Resolves the user-profile-tier `NuGet.Config` path once (FR-001) — call at
/// [`NuGetParseContext`] construction, never per manifest parse.
#[must_use]
fn discover_user_profile_config() -> Option<OperatorPath> {
    discover_user_profile_config_with(OperatorPath::home().as_ref(), &ProcessEnv)
}

/// Test-only convenience: [`NuGetEcosystem::parse_manifest`] calls [`resolve_with_context`]
/// directly, so this 3-arg form (no user-profile tier, flag off) has no production caller —
/// it exists solely to keep the 28 tests that don't exercise the user-profile path from
/// repeating its two extra always-`None`/`false` arguments. See [`resolve_with_context`] for
/// the full resolution algorithm this delegates to.
#[cfg(test)]
#[must_use]
pub(crate) fn resolve(
    manifest_dir: &Path,
    config_cache: &NuGetConfigCache,
    policy: &RegistryAccessPolicy,
) -> NuGetConfig {
    resolve_with_context(
        manifest_dir,
        config_cache,
        policy,
        None,
        &AtomicToggle::default(),
    )
}

/// Resolves `manifest_dir`'s in-repo `NuGet.Config` ancestor chain, plus the user-profile tier
/// (issue #561), into a merged [`NuGetConfig`] (FR-001/FR-002, C1's root-to-leaf accumulation).
///
/// The form `NuGetEcosystem::parse_manifest` calls, threading [`NuGetParseContext`]'s
/// `user_profile_config`/`user_profile_sources` fields through.
///
/// # Credential half vs. routing half (§3.8, FR-005/FR-006)
///
/// A [`ConfigTier::User`] file's contribution splits into two halves:
///
/// - **Credential half — always applied, regardless of `user_profile_sources`**:
///   `credentialed_keys`, the §3.4 credential-suppression set (from its own
///   `<disabledPackageSources>`), its raw `<packageSourceCredentials>` values, and
///   `user_profile_add` (its own `<clear/>`/`<add>`/`<remove>` batch, tracked separately from
///   the shared `sources` routing state).
/// - **Routing half — skipped entirely when `user_profile_sources` is false**: `sources`,
///   `sources_cleared`, `removed`/`nuget_org_removed`, `disabled`, `mapping` — all six,
///   together. With the flag off, a user-profile file's `<clear/>`/`<remove>`/
///   `<disabledPackageSources>`/`<packageSourceMapping>` reach no project at all (NFR-005).
///
/// A repo-tier file's contribution is unaffected by `user_profile_sources` and always applies
/// in full — byte-identical to spec 035.
///
/// # Credential binding (§3.2, FR-007)
///
/// The final pass, in `bind_credentials_and_finalize`, binds a user-profile credential to a
/// resolved entry `E` iff all of:
/// (0) `E.key` does not overlap the credential-suppression set (union, exclusion); (1) exactly
/// one user-profile credential's key-candidates overlap `E.key`; (2) exactly one
/// `user_profile_add` entry's key-candidates overlap that credential's own key; (3) `E`'s URL
/// equals `user_profile_add`'s URL, by normalized full-URL string equality (not origin
/// equality — see §3.2's rationale). Any credential-key match on `E` failing any condition
/// fails `E` closed as `HasCredentials`, except the FR-008 public-index carve-out. Repo-tier
/// `<packageSourceCredentials>` (FR-004) is checked first and wins unconditionally,
/// independent of any C2 outcome.
#[must_use]
pub fn resolve_with_context(
    manifest_dir: &Path,
    config_cache: &NuGetConfigCache,
    policy: &RegistryAccessPolicy,
    user_profile_config: Option<&OperatorPath>,
    user_profile_sources: &AtomicToggle<UserProfileSources>,
) -> NuGetConfig {
    let CollectedConfigs {
        files: ancestors,
        lost_project,
        lost_user,
    } = collect_config_ancestors(manifest_dir, config_cache, user_profile_config);
    let operator = user_profile_config
        .zip(
            ancestors
                .iter()
                .find_map(|(tier, file)| (*tier == ConfigTier::User).then_some(file)),
        )
        .map_or_else(OperatorRegistries::default, |(path, file)| {
            user_profile_registries(path, file)
        });

    let user_profile_sources = user_profile_sources.get();

    // S2 fix (impl-critic, issue #576 follow-up): identity of the exact config state this
    // resolve is built from — see `config_ancestors_fingerprint`'s doc. Computed before the
    // tier-accumulation walk so `bind_credentials_and_finalize` can debounce its fail-closed
    // warnings against it below.
    let config_fingerprint = config_ancestors_fingerprint(&ancestors);

    let accumulated = accumulate_config_tiers(&ancestors, &operator, policy, user_profile_sources);

    let mut config = bind_credentials_and_finalize(accumulated, config_cache, config_fingerprint);
    config.undetermined =
        lost_project || (lost_user && user_profile_sources == UserProfileSources::Enabled);
    config
}

/// The sources of `manifest_dir`'s projects, with the user-profile `NuGet.Config` found through
/// `home` and `env`, for deciding whether a name may go to nuget.org.
///
/// The user-profile sources always apply, and no feed is held against a host policy, because any
/// source that is not nuget.org matters. [`NuGetConfig::is_undetermined`] reports what could not
/// be read. Machine-wide configuration is not read.
///
/// # Examples
///
/// ```
/// use deps_core::net_policy::ProcessEnv;
/// use deps_nuget::config::{NuGetConfigCache, resolve_for_routing};
/// use std::path::Path;
///
/// let cache = NuGetConfigCache::new();
/// let config = resolve_for_routing(Path::new("/nonexistent/workspace"), &cache, None, &ProcessEnv);
/// assert!(!config.is_undetermined());
/// ```
#[must_use]
pub fn resolve_for_routing(
    manifest_dir: &Path,
    config_cache: &NuGetConfigCache,
    home: Option<&OperatorPath>,
    env: &impl EnvSource,
) -> NuGetConfig {
    let candidates = user_profile_config_candidates(home, env);
    let lost = |path: &Path| config_trust::may_exist(path) && is_lost(config_cache, path);
    let undetermined = candidates.iter().any(|path| lost(path.as_path()))
        || deps_core::fs_probe::config_ancestors(manifest_dir)
            .any(|dir| CONFIG_FILENAMES.iter().any(|name| lost(&dir.join(name))));

    let policy = RegistryAccessPolicy::new(WorkspaceRegistryAccess::All);
    let user_profile = discover_user_profile_config_with(home, env);
    let mut config = resolve_with_context(
        manifest_dir,
        config_cache,
        &policy,
        user_profile.as_ref(),
        &AtomicToggle::new(UserProfileSources::Enabled),
    );
    config.undetermined |= undetermined;
    config
}

/// The feed URLs the user-profile `NuGet.Config` at `path` declares: its `<add>` sources minus
/// those it `<remove>`s or disables, V3 only. A removed or disabled source is one the operator
/// turned off, so a repository naming it does not inherit the operator's trust.
fn user_profile_registries(path: &OperatorPath, file: &RawNuGetConfigFile) -> OperatorRegistries {
    let disabled = |key: &str| {
        file.disabled
            .iter()
            .any(|(k, v)| v.eq_ignore_ascii_case("true") && key_candidates_overlap(k, key))
    };
    let removed = |key: &str| file.removed.iter().any(|r| key_candidates_overlap(r, key));
    let urls = file
        .sources
        .iter()
        .filter(|add| add.protocol_version.as_deref() != Some("2"))
        .filter(|add| !disabled(&add.key) && !removed(&add.key))
        .map(|add| add.value.as_str());
    OperatorRegistries::declared_in(path, urls)
}

/// Walks `manifest_dir`'s ancestor directories collecting each `NuGet.Config` found (FR-001),
/// then adds the user-profile-tier file, if any. A walked file that is the user-profile one is
/// read at the user tier only (see [`deps_core::config_dedupe`]).
///
/// Returns the merged chain in leaf-to-root discovery order with the user-profile file
/// appended last, so reversing it (as [`accumulate_config_tiers`] does) processes the
/// user-profile tier first and lets any repo-tier file override it (§3.8).
fn collect_config_ancestors(
    manifest_dir: &Path,
    config_cache: &NuGetConfigCache,
    user_profile_config: Option<&OperatorPath>,
) -> CollectedConfigs {
    let operator_files = OperatorFiles::new(user_profile_config);
    let mut repo_ancestors: Vec<Arc<RawNuGetConfigFile>> = Vec::new();
    let mut lost_project = false;

    for dir in deps_core::fs_probe::config_ancestors(manifest_dir) {
        for name in CONFIG_FILENAMES {
            let candidate: PathBuf = dir.join(name);
            if deps_core::fs_probe::is_file(&candidate) {
                if !operator_files.claims(&candidate) {
                    lost_project |= is_lost(config_cache, &candidate);
                    if let Some(parsed) = config_cache.get_or_parse(&candidate) {
                        repo_ancestors.push(parsed);
                    }
                }
                break;
            }
            // Something there that cannot be read as a file may declare anything.
            lost_project |= config_trust::may_exist(&candidate);
        }
    }

    let user_profile_file =
        user_profile_config.and_then(|path| config_cache.get_or_parse(path.as_path()));

    let mut ancestors: Vec<(ConfigTier, Arc<RawNuGetConfigFile>)> = repo_ancestors
        .into_iter()
        .map(|f| (ConfigTier::Project, f))
        .collect();
    let lost_user = user_profile_config.is_some_and(|path| {
        config_trust::may_exist(path.as_path()) && is_lost(config_cache, path.as_path())
    });
    if let Some(user_file) = user_profile_file {
        ancestors.push((ConfigTier::User, user_file));
    }
    CollectedConfigs {
        files: ancestors,
        lost_project,
        lost_user,
    }
}

/// What [`collect_config_ancestors`] found, and what it could not read.
struct CollectedConfigs {
    /// Leaf to root, the user-profile file last.
    files: Vec<(ConfigTier, Arc<RawNuGetConfigFile>)>,
    /// A repository file was there but could not be read or parsed.
    lost_project: bool,
    /// Likewise for the user-profile file.
    lost_user: bool,
}

/// Whether the declarations of the existing file at `path` cannot be known.
fn is_lost(config_cache: &NuGetConfigCache, path: &Path) -> bool {
    config_cache
        .get_or_parse(path)
        .is_none_or(|file| file.malformed)
}

/// Content-derived identity of `ancestors`' exact config state (S2 fix, impl-critic, issue
/// #576 follow-up), derived from *content* rather than `Arc` pointer address (C1 fix,
/// impl-critic follow-up — pointer identity collides once an old `Arc` is dropped and a
/// later, differently-content `Arc` is allocated at the same freed address; see
/// `RawNuGetConfigFile`'s doc). `Arc<T>`'s own `Hash` impl already forwards to `T`'s `Hash`
/// rather than hashing the pointer, so this is stable across repeat calls that hit
/// `config_cache` for every ancestor (same content, same hash) and changes the instant any
/// ancestor's parsed content actually differs. Lets [`fail_closed`] debounce its warning to
/// once per distinct config state instead of once per resolve call (this pass isn't itself
/// cached, unlike the per-file raw parse).
fn config_ancestors_fingerprint(ancestors: &[(ConfigTier, Arc<RawNuGetConfigFile>)]) -> u64 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    for (tier, file) in ancestors {
        tier.hash(&mut hasher);
        file.hash(&mut hasher);
    }
    hasher.finish()
}

/// State [`accumulate_config_tiers`] builds while walking the merged ancestor chain root-to-
/// leaf (C1), threaded into [`bind_credentials_and_finalize`] for the credential-binding pass
/// and the final [`NuGetConfig`] assembly. Kept as one struct rather than a long parameter
/// list since every field is produced together by the same walk and consumed together by the
/// same pass.
struct AccumulatedConfig {
    sources: Vec<PackageSourceEntry>,
    cleared: bool,
    nuget_org_removed: bool,
    /// Keys of the fallback folders left after every `<clear/>`.
    fallback_folders: Vec<String>,
    disabled_raw: Vec<(String, String)>,
    repo_credentialed_raw: Vec<String>,
    user_credentialed_raw: Vec<String>,
    mapping: PackageSourceMapping,
    /// Credential-half accumulators (§3.8) — populated identically regardless of
    /// `user_profile_sources`.
    user_credentials: Vec<TieredCredential>,
    user_profile_add: Vec<PackageSourceEntry>,
    user_profile_credential_suppressed: HashSet<String>,
}

/// C1: applies each ancestor's contribution root -> leaf (reverse of `ancestors`' leaf-to-root
/// discovery order), accumulating package sources, `<clear/>`/`<remove>` state, disabled/
/// credentialed key sets, and `<packageSourceMapping>` into one [`AccumulatedConfig`].
///
/// A [`ConfigTier::User`] file's contribution splits into two halves (§3.8, FR-005/
/// FR-006): its credential half (`credentialed_keys`, the §3.4 suppression set, raw
/// `<packageSourceCredentials>` values, and its own `<clear/>`/`<add>`/`<remove>` batch
/// tracked separately as `user_profile_add`) always applies; its routing half (`sources`,
/// `sources_cleared`, `removed`/`nuget_org_removed`, `disabled`, `mapping`) is skipped
/// entirely when `user_profile_sources` is `Disabled` (NFR-005). A repo-tier file's
/// contribution is unaffected by the flag and always applies in full. `cleared` is sticky for
/// the rest of the walk once set — see this module's doc.
///
/// A project `<clear/>` in `<disabledPackageSources>`, `<packageSourceMapping>` or
/// `<packageSourceCredentials>` drops that section's entries from the farther project files.
/// It never unbinds or unsuppresses the operator's credential. After a mapping `<clear/>` the
/// user-profile rules stay, so a repository cannot get a privately mapped name asked
/// elsewhere, except those naming nuget.org, which would send the repository's own private
/// names there.
fn accumulate_config_tiers(
    ancestors: &[(ConfigTier, Arc<RawNuGetConfigFile>)],
    operator: &OperatorRegistries,
    policy: &RegistryAccessPolicy,
    user_profile_sources: UserProfileSources,
) -> AccumulatedConfig {
    let mut sources: Vec<PackageSourceEntry> = Vec::new();
    let mut cleared = false;
    let mut nuget_org_removed = false;
    let mut fallback_folders: Vec<String> = Vec::new();
    let mut disabled_raw: Vec<(String, String)> = Vec::new();
    let mut repo_credentialed_raw: Vec<String> = Vec::new();
    let mut user_credentialed_raw: Vec<String> = Vec::new();
    // Merged after the walk: what a project `<clear/>` keeps of the user-profile rules depends
    // on every declared source.
    let mut user_rules: Vec<&(String, Vec<String>)> = Vec::new();
    let mut project_rules: Vec<&(String, Vec<String>)> = Vec::new();
    let mut mapping_cleared = false;

    // Credential-half accumulators (§3.8) — populated identically regardless of the flag.
    let mut user_credentials: Vec<TieredCredential> = Vec::new();
    let mut user_profile_add: Vec<PackageSourceEntry> = Vec::new();
    let mut user_profile_credential_suppressed: HashSet<String> = HashSet::new();

    for (tier, file) in ancestors.iter().rev() {
        let tier = *tier;

        if tier == ConfigTier::User {
            // Credential half — always runs, regardless of `user_profile_sources` (§3.8).
            user_credentialed_raw.extend(file.credentialed_keys.iter().cloned());
            user_credentials.extend(
                file.credentials
                    .iter()
                    .cloned()
                    .map(|credential| TieredCredential { tier, credential }),
            );
            for (key, value) in &file.disabled {
                if value.eq_ignore_ascii_case("true") {
                    user_profile_credential_suppressed.extend(key_candidates(key));
                }
            }
            if file.sources_cleared {
                user_profile_add.clear();
            }
            for add in &file.sources {
                upsert_source(
                    &mut user_profile_add,
                    add,
                    operator,
                    policy,
                    ConfigTier::User,
                );
            }
            for key in &file.removed {
                user_profile_add.retain(|e| !key_candidates_overlap(&e.key, key));
            }

            match user_profile_sources {
                UserProfileSources::Enabled => {}
                UserProfileSources::Disabled => {
                    // Routing half skipped entirely for this file (FR-006).
                    continue;
                }
            }
        } else {
            if file.credentials_cleared {
                repo_credentialed_raw.clear();
            }
            repo_credentialed_raw.extend(file.credentialed_keys.iter().cloned());
        }

        // Routing half: repo tier always; user-profile tier only when the flag is on. Note
        // `file.disabled` is deliberately NOT added to `disabled_raw` for a user-profile-tier
        // file even here — §3.4 keeps user-profile `<disabledPackageSources>` out of the
        // machine-wide set unconditionally; it only ever feeds the suppression set above.
        if file.sources_cleared {
            sources.clear();
            cleared = true;
        }
        if file.fallback_cleared {
            fallback_folders.clear();
        }
        fallback_folders.extend(file.fallback_folders.iter().cloned());
        for add in &file.sources {
            upsert_source(&mut sources, add, operator, policy, tier);
        }
        // S4 fix (impl-critic): `<remove key="..."/>` removes a source accumulated so far
        // (this file's own `<add>`s or an inherited ancestor entry) — without this, an
        // explicitly removed `nuget.org`/private source stayed reachable, the same #248-class
        // silent-inclusion bug this feature exists to close in the opposite direction.
        for key in &file.removed {
            sources.retain(|s| !key_candidates_overlap(&s.key, key));
            if key.eq_ignore_ascii_case("nuget.org") {
                nuget_org_removed = true;
            }
        }
        if tier == ConfigTier::Project {
            if file.disabled_cleared {
                disabled_raw.clear();
            }
            disabled_raw.extend(file.disabled.iter().cloned());
        }
        match tier {
            ConfigTier::User => user_rules.extend(&file.mapping),
            ConfigTier::Project => {
                if file.mapping_cleared {
                    project_rules.clear();
                    mapping_cleared = true;
                }
                project_rules.extend(&file.mapping);
            }
        }
    }

    if mapping_cleared {
        user_rules.retain(|(key, _)| !mapping_key_names_nuget_org(key, &sources));
    }
    let mut mapping = PackageSourceMapping::default();
    for (source_key, patterns) in user_rules.into_iter().chain(project_rules) {
        mapping.extend(source_key, patterns);
    }

    AccumulatedConfig {
        sources,
        cleared,
        nuget_org_removed,
        fallback_folders,
        disabled_raw,
        repo_credentialed_raw,
        user_credentialed_raw,
        mapping,
        user_credentials,
        user_profile_add,
        user_profile_credential_suppressed,
    }
}

/// Final pass (§3.2, FR-007): binds a user-profile credential to each resolved source entry
/// where all of conditions (0)-(3) hold (see [`resolve_with_context`]'s doc for the full
/// condition list), applying the FR-004 repo-tier-credentialed check and the FR-008 public-
/// index carve-out first, and fails an entry closed via [`fail_closed`] whenever a credential
/// match cannot be bound cleanly. Consumes `accumulated` and returns the finished
/// [`NuGetConfig`], since nothing else in [`resolve_with_context`] needs the intermediate
/// accumulator state after this point.
fn bind_credentials_and_finalize(
    mut accumulated: AccumulatedConfig,
    config_cache: &NuGetConfigCache,
    config_fingerprint: u64,
) -> NuGetConfig {
    let mut disabled_keys: HashSet<String> = HashSet::new();
    for (key, value) in &accumulated.disabled_raw {
        if value.eq_ignore_ascii_case("true") {
            disabled_keys.extend(key_candidates(key));
        }
    }
    let repo_credentialed_keys: HashSet<String> = accumulated
        .repo_credentialed_raw
        .iter()
        .flat_map(|k| key_candidates(k))
        .collect();
    let user_credentialed_keys: HashSet<String> = accumulated
        .user_credentialed_raw
        .iter()
        .flat_map(|k| key_candidates(k))
        .collect();

    for entry in &mut accumulated.sources {
        let candidates = key_candidates(&entry.key);
        let is_disabled = candidates.iter().any(|c| disabled_keys.contains(c));
        let is_repo_credentialed = candidates
            .iter()
            .any(|c| repo_credentialed_keys.contains(c));

        // FR-004: repo-tier `<packageSourceCredentials>` and `<disabledPackageSources>`
        // classification must win regardless of whether `entry.value` is already `Err` for an
        // unrelated reason (#944 S3) — both only depend on `entry.key`, never on whether the
        // declared URL itself validated. NuGet never queries a disabled/credentialed source at
        // all, so an unrelated URL-validation failure (e.g. a policy-blocked host) must not
        // outrank the user's own explicit opt-out as the reported reason: before this fix, a
        // source that was both policy-blocked *and* disabled/credentialed surfaced a
        // `BlockedHost` diagnostic for a source that was never going to be queried either way.
        if is_repo_credentialed {
            fail_closed(
                entry,
                NuGetFeedUrlError::HasCredentials,
                FailClosedCause::RepoTierCredentialed,
                config_cache,
                config_fingerprint,
            );
            continue;
        }
        if is_disabled {
            fail_closed(
                entry,
                NuGetFeedUrlError::Disabled,
                FailClosedCause::MachineDisabled,
                config_cache,
                config_fingerprint,
            );
            continue;
        }

        let Ok(url) = entry.value.as_ref() else {
            continue;
        };
        let resolved_url = url.as_str().to_string();
        let is_user_credentialed = candidates
            .iter()
            .any(|c| user_credentialed_keys.contains(c));
        let is_public = crate::registry::is_public_registry_url(&resolved_url);

        // FR-008: the public-index carve-out — a user-profile-derived credentialed-key match
        // never forces `HasCredentials`, and never attaches, for the real public index.
        if is_public {
            continue;
        }

        match bind_user_profile_credential(
            entry,
            &accumulated.user_credentials,
            &accumulated.user_profile_add,
            &accumulated.user_profile_credential_suppressed,
            &resolved_url,
        ) {
            Some(Ok(auth)) => entry.auth = Some(auth),
            Some(Err((reason, cause))) => {
                fail_closed(entry, reason, cause, config_cache, config_fingerprint);
            }
            None if is_user_credentialed => {
                fail_closed(
                    entry,
                    NuGetFeedUrlError::HasCredentials,
                    FailClosedCause::AmbiguousCredentialKeyMatch,
                    config_cache,
                    config_fingerprint,
                );
            }
            None => {}
        }
    }

    NuGetConfig {
        sources: accumulated.sources,
        cleared: accumulated.cleared,
        nuget_org_removed: accumulated.nuget_org_removed,
        fallback_folders: accumulated.fallback_folders,
        mapping: accumulated.mapping,
        undetermined: false,
    }
}

/// Why a source failed closed during the C2 credential-binding pass — logging-only detail,
/// deliberately separate from [`NuGetFeedUrlError`] (issue #576 S1 follow-up, impl-critic).
///
/// Conditions (0)-(3) all resolve to the same [`NuGetFeedUrlError::HasCredentials`] reason (by
/// design — a binding-shape failure has no more specific classification), so logging `reason`
/// alone makes issue #576's own repro (a user-profile `<packageSourceCredentials>` entry with
/// no matching same-file `<packageSources><add>`, condition (2)) byte-identical in the log to
/// an unrelated cause like a plain repo-tier `<packageSourceCredentials>` declaration.
/// `CredentialExpansionFailed` is the one cause that does *not* collapse this way — since #1442
/// code review S2 it can itself resolve to three distinct reasons (see its own doc) — but still
/// shares this enum's `cause`-based log disambiguation for consistency. This enum exists only
/// to break the reason-collision tie in `fail_closed`'s log line.
#[derive(Debug, Clone, Copy, Hash)]
enum FailClosedCause {
    /// FR-004: the source itself is named under a repo-tier `<packageSourceCredentials>`.
    RepoTierCredentialed,
    /// FR-004: the source is named in `<disabledPackageSources>` with a `true` value —
    /// intentional, expected configuration, not a misconfiguration (see `fail_closed`'s level
    /// choice for this cause).
    MachineDisabled,
    /// C2 condition (0): a user-profile credential's key overlaps a key the user profile
    /// itself suppresses via `<disabledPackageSources>`.
    UserProfileSuppressed,
    /// C2 condition (2): the credential's own key does not resolve to exactly one
    /// `user_profile_add` entry (zero or ambiguous matches) — issue #576's own repro shape.
    NoMatchingUserProfileAdd,
    /// C2 condition (2): the one matched `user_profile_add` entry's own value failed URL
    /// validation, so there is no URL to compare under condition (3).
    UserProfileAddEntryInvalid,
    /// C2 condition (3): the matched `user_profile_add` entry's URL does not equal the
    /// resolved entry's URL (not origin equality — see `bind_user_profile_credential`'s doc).
    UserProfileUrlMismatch,
    /// Condition (1)'s `unique_overlap` found more than one user-profile credential whose key
    /// overlaps `entry.key` (M2 fix, impl-critic: this is only ever reached via the
    /// `is_user_credentialed` guard at this cause's one call site, which already establishes at
    /// least one raw-declared credential key overlaps `entry.key` — so a `None` here can only
    /// mean *ambiguous*, never *zero*, and this variant is named accordingly, not shared with a
    /// zero-match case).
    AmbiguousCredentialKeyMatch,
    /// The matched credential itself failed to expand (missing `ClearTextPassword`, an unset
    /// `%ENV_VAR%` reference, or a DPAPI-encrypted `<Password>` — the last of which
    /// `expand_credential` already logs itself; see `fail_closed`'s double-log guard).
    CredentialExpansionFailed,
}

/// Overwrites `entry.value` with `Err(InvalidEntry { reason, .. })`, preserving whatever raw
/// text was already resolvable (the URL if valid, or the prior `InvalidEntry::raw` if not).
///
/// Issue #576: this is the C2 credential-binding pass's own fail-closed path — unlike
/// `resolve_source_entry`'s URL-validation failures (which already `tracing::warn!`), this path
/// previously dropped a source from resolution with zero log output at any level, making a
/// misconfigured `<packageSourceCredentials>` binding indistinguishable from "package simply has
/// no versions" in the logs.
///
/// Severity mirrors `resolve_source_entry`'s existing debug!/warn! split (impl-critic S3 follow-
/// up), not a blanket `warn!`: [`NuGetFeedUrlError::Disabled`] is an intentional, expected
/// config state (analogous to a `protocolVersion="2"` or local-feed source there), so it logs
/// at `debug!`; every other reason is a genuine, actionable misconfiguration and logs at
/// `warn!`. [`NuGetFeedUrlError::EncryptedPasswordUnsupported`] logs nothing here at all —
/// `expand_credential` already emits its own `debug!` for that case, and warning again here
/// would double-log the identical event.
///
/// Debounced via `config_cache`'s dedup set (impl-critic S2 follow-up): without this, the
/// warning would re-fire on every `resolve_with_context` call (e.g. every LSP `did_change`
/// re-parse) even when the underlying config chain hasn't changed at all, unlike every other
/// warning in this module (naturally debounced by `MtimeFileCache` only re-parsing, and thus
/// only re-logging, on a genuine mtime change).
fn fail_closed(
    entry: &mut PackageSourceEntry,
    reason: NuGetFeedUrlError,
    cause: FailClosedCause,
    config_cache: &NuGetConfigCache,
    config_fingerprint: u64,
) {
    let raw = match &entry.value {
        Ok(url) => RedactedUrl::new(url.as_str()),
        Err(invalid) => invalid.raw.clone(),
    };

    if !matches!(reason, NuGetFeedUrlError::EncryptedPasswordUnsupported) {
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        config_fingerprint.hash(&mut hasher);
        entry.key.hash(&mut hasher);
        cause.hash(&mut hasher);
        std::mem::discriminant(&reason).hash(&mut hasher);
        if config_cache.should_warn_once(hasher.finish()) {
            if matches!(reason, NuGetFeedUrlError::Disabled) {
                tracing::debug!(
                    key = %sanitize_invisible(&entry.key),
                    // #1501 correctness-gate finding #8: same rationale as the sibling
                    // `resolve_source_entry` warn! a few hundred lines above — `reason` can
                    // embed an unswept `RedactedUrl` via `NuGetFeedUrlError::Url(IndexUrlError::
                    // InvalidUrl)`. Currently unreachable here (every caller only passes a
                    // payload-free variant), but kept consistent for defense in depth.
                    reason = %sanitize_invisible(&reason.to_string()),
                    ?cause,
                    "NuGet package source fails closed on credential binding"
                );
            } else {
                tracing::warn!(
                    key = %sanitize_invisible(&entry.key),
                    reason = %sanitize_invisible(&reason.to_string()),
                    ?cause,
                    "NuGet package source fails closed on credential binding"
                );
            }
        }
    }

    entry.value = Err(InvalidEntry::new(raw, reason));
}

/// §3.2/FR-007: attempts to bind a user-profile credential to `entry` (whose resolved URL is
/// `resolved_url`). Returns `None` when no user-profile credential key matches `entry.key` at
/// all (nothing to bind, not an error — the caller decides separately whether that's fine).
/// Returns `Some(Err((reason, cause)))` when a credential key matched but conditions (0)-(3)
/// failed, or the matched credential itself failed to expand (unset `%ENV_VAR%`,
/// DPAPI-encrypted) — `cause` is a logging-only detail (see [`FailClosedCause`]); `reason` is
/// the user-facing classification, distinct per failure mode since #1442 code review S2 (a
/// mismatched/missing binding stays `HasCredentials`, an unset `%ENV_VAR%` is
/// [`NuGetFeedUrlError::UndefinedEnvVar`], DPAPI encryption is
/// [`NuGetFeedUrlError::EncryptedPasswordUnsupported`]). Returns `Some(Ok(auth))` on a
/// successful bind.
fn bind_user_profile_credential(
    entry: &PackageSourceEntry,
    user_credentials: &[TieredCredential],
    user_profile_add: &[PackageSourceEntry],
    suppressed: &HashSet<String>,
    resolved_url: &str,
) -> Option<Result<NuGetAuth, (NuGetFeedUrlError, FailClosedCause)>> {
    // (0): suppression — union match, the fail-closed direction for an exclusion. Checked here
    // rather than short-circuiting on it alone, because (0) only matters once (1) below has
    // established that a credential actually exists to suppress — otherwise there is nothing to
    // bind and the correct return is `None`, not `Some(Err(..))`.
    let candidates = key_candidates(&entry.key);
    let suppressed_match = candidates.iter().any(|c| suppressed.contains(c));

    // (1): exactly one user-profile credential's key-candidates overlap `entry.key`.
    let credential = unique_overlap(&entry.key, user_credentials, |c| c.credential.key.as_str())?;

    if suppressed_match {
        return Some(Err((
            NuGetFeedUrlError::HasCredentials,
            FailClosedCause::UserProfileSuppressed,
        )));
    }

    // (2): exactly one `user_profile_add` entry's key-candidates overlap the credential's own
    // key.
    let Some(add_entry) = unique_overlap(&credential.credential.key, user_profile_add, |e| {
        e.key.as_str()
    }) else {
        return Some(Err((
            NuGetFeedUrlError::HasCredentials,
            FailClosedCause::NoMatchingUserProfileAdd,
        )));
    };

    // (3): normalized full-URL equality — not origin equality (see §3.2's rationale).
    let Ok(add_url) = add_entry.value.as_ref() else {
        return Some(Err((
            NuGetFeedUrlError::HasCredentials,
            FailClosedCause::UserProfileAddEntryInvalid,
        )));
    };
    if add_url.as_str() != resolved_url {
        return Some(Err((
            NuGetFeedUrlError::HasCredentials,
            FailClosedCause::UserProfileUrlMismatch,
        )));
    }

    Some(
        expand_credential(credential)
            .map_err(|reason| (reason, FailClosedCause::CredentialExpansionFailed)),
    )
}

/// FR-002/FR-003: expands `%ENV_VAR%` references (post-cache, credential values only) and
/// formats the result into a [`NuGetAuth`]. Delegates to [`expand_credential_with`] using
/// [`deps_core::config_trust::process_env`] as the production lookup.
fn expand_credential(cred: &TieredCredential) -> Result<NuGetAuth, NuGetFeedUrlError> {
    expand_credential_with(cred, config_trust::process_env)
}

/// [`expand_credential`], but reading variables through `lookup` instead of
/// [`deps_core::config_trust::process_env`] directly — lets tests inject a fake environment
/// instead of mutating the real process environment (this workspace forbids `unsafe`, and Rust
/// 2024 made `std::env::set_var` an `unsafe fn`, so a test cannot do that mutation at all).
///
/// `cred.tier` is checked first, before any other field is even read (issue #1434, S2): a
/// [`ConfigTier::Project`]-tagged credential fails closed as
/// [`NuGetFeedUrlError::HasCredentials`] unconditionally. In production this arm is
/// unreachable — [`accumulate_config_tiers`] only ever tags a credential [`ConfigTier::User`] —
/// but the tag, not that branch's current unreachability, is what would catch a future
/// regression routing a project-tier credential into [`AccumulatedConfig::user_credentials`]
/// (defense in depth; the primary layer is [`accumulate_config_tiers`] itself never collecting
/// a repo-tier file's credentials in the first place). A DPAPI-encrypted `<Password>` fails
/// closed as [`NuGetFeedUrlError::EncryptedPasswordUnsupported`]; a missing `ClearTextPassword`
/// fails closed as [`NuGetFeedUrlError::HasCredentials`]; a referenced environment variable
/// being unset fails closed as [`NuGetFeedUrlError::UndefinedEnvVar`] (#1442 code review S2 —
/// kept distinct from `HasCredentials` so the rendered diagnostic names the actual actionable
/// cause).
fn expand_credential_with(
    cred: &TieredCredential,
    lookup: impl Fn(&str) -> Option<Zeroizing<String>>,
) -> Result<NuGetAuth, NuGetFeedUrlError> {
    match cred.tier {
        ConfigTier::Project => return Err(NuGetFeedUrlError::HasCredentials),
        // Exhaustive match kept instead of `if let`/`let-else` so that a future `ConfigTier`
        // variant forces a compile-time decision here rather than silently falling through.
        ConfigTier::User => {}
    }

    let credential = &cred.credential;
    if credential.encrypted {
        tracing::debug!(
            key = %sanitize_invisible(&credential.key),
            "DPAPI-encrypted <Password> is not supported; dropping credential"
        );
        return Err(NuGetFeedUrlError::EncryptedPasswordUnsupported);
    }
    let Some(password) = &credential.password else {
        return Err(NuGetFeedUrlError::HasCredentials);
    };
    let username = credential
        .username
        .as_ref()
        .map(RedactedSecret::expose_secret)
        .unwrap_or("");
    let username = expand_env_vars(username, cred.tier, &lookup)?;
    let password = expand_env_vars(password.expose_secret(), cred.tier, &lookup)?;
    Ok(NuGetAuth::new(&username, &password))
}

/// Expands every `%NAME%` reference in `raw` (via
/// [`deps_core::config_trust::expand_env_vars`]) and maps its error into the matching
/// [`NuGetFeedUrlError`] variant — [`config_trust::EnvExpansionError::UndefinedVar`] maps to
/// [`NuGetFeedUrlError::UndefinedEnvVar`] and [`config_trust::EnvExpansionError::NotAllowedInProjectTier`]
/// maps to [`NuGetFeedUrlError::HasCredentials`] (matching this crate's existing project-tier
/// fail-closed semantics). Deliberately discards `UndefinedVar`'s `name` field rather than
/// plumbing it through (#1442 code review S3): that name is sliced directly out of the
/// credential's own cleartext value, so a plain password merely shaped like a placeholder
/// (e.g. `Ab%x9Q%z`) would otherwise leak a secret fragment into `fail_closed`'s
/// `warn!(%reason)` log line via `NuGetFeedUrlError::UndefinedEnvVar`'s `#[error]` Display —
/// unlike deps-npm, which validates `${VAR}` syntax against real placeholder declarations
/// rather than incidental text in a password.
fn expand_env_vars(
    raw: &str,
    tier: ConfigTier,
    lookup: &impl Fn(&str) -> Option<Zeroizing<String>>,
) -> Result<Zeroizing<String>, NuGetFeedUrlError> {
    config_trust::expand_env_vars(raw, EnvVarSyntax::Windows, tier, lookup).map_err(|error| {
        match error {
            config_trust::EnvExpansionError::UndefinedVar { .. } => {
                NuGetFeedUrlError::UndefinedEnvVar
            }
            config_trust::EnvExpansionError::NotAllowedInProjectTier => {
                NuGetFeedUrlError::HasCredentials
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use deps_core::net_policy::{HostClass, WorkspaceRegistryAccess};
    use std::assert_matches;

    fn all_policy() -> RegistryAccessPolicy {
        RegistryAccessPolicy::new(WorkspaceRegistryAccess::All)
    }

    fn pkg(name: &str) -> PackageName {
        PackageName::new(name)
    }

    fn write_config(dir: &Path, content: &str) {
        std::fs::write(dir.join("NuGet.Config"), content).unwrap();
    }

    /// Asserts `blocked_class_for` returned exactly one classification and returns it — most
    /// tests below care about a single blocked source; `#965`'s own tests assert on the full
    /// `Vec` directly instead.
    fn only_blocked(occurrences: Vec<BlockedSourceClass>, msg: &str) -> BlockedSourceClass {
        let mut occurrences = occurrences;
        assert_eq!(occurrences.len(), 1, "{msg}");
        occurrences.remove(0)
    }

    /// [`only_blocked`]'s counterpart for [`NuGetConfig::rejected_reason_for`] (#1442).
    fn only_rejected(occurrences: Vec<RejectedSourceClass>, msg: &str) -> RejectedSourceClass {
        let mut occurrences = occurrences;
        assert_eq!(occurrences.len(), 1, "{msg}");
        occurrences.remove(0)
    }

    // --- NuGetFeedUrl ---

    #[test]
    fn test_feed_url_accepts_https() {
        let policy = all_policy();
        assert!(NuGetFeedUrl::new("https://feed.mycorp.example/v3/index.json", &policy).is_ok());
    }

    #[test]
    fn test_feed_url_rejects_userinfo() {
        let policy = all_policy();
        assert_matches!(
            NuGetFeedUrl::new("https://user:pass@feed.example/v3/index.json", &policy),
            Err(NuGetFeedUrlError::Url(IndexUrlError::UserInfoPresent))
        );
    }

    #[test]
    fn test_feed_url_normalizes_trailing_slash() {
        let policy = all_policy();
        let a = NuGetFeedUrl::new("https://feed.example/v3/index.json/", &policy).unwrap();
        let b = NuGetFeedUrl::new("https://feed.example/v3/index.json", &policy).unwrap();
        assert_eq!(a, b);
    }

    /// Issue #959 code review (S2): unlike `deps-go`'s `GoProxyUrl`, NuGet's kind does not set
    /// `REJECT_QUERY_FRAGMENT` — a query string must still be accepted, and survive verbatim in
    /// `as_str()`, after the generic-machinery migration.
    #[test]
    fn test_feed_url_accepts_query_string() {
        let policy = all_policy();
        let url = NuGetFeedUrl::new(
            "https://feed.mycorp.example/v3/index.json?token=abc",
            &policy,
        )
        .expect("query string must not be rejected for nuget");
        assert_eq!(
            url.as_str(),
            "https://feed.mycorp.example/v3/index.json?token=abc"
        );
    }

    /// Issue #959: `trusted_public` now runs `NUGET_ORG_INDEX_URL` through
    /// `ValidatedRegistryUrl::new_trusted_constant` instead of wrapping it unchecked — this is
    /// the coverage that makes its `unwrap_or_else(|e| panic!(..))` fallback unreachable in
    /// practice, mirroring `deps_cargo::config::RegistryIndex::builtin`'s own guard test for the
    /// same always-expected-valid-constant shape.
    #[test]
    fn test_trusted_public_does_not_panic() {
        let index = trusted_public();
        assert_eq!(index.as_str(), crate::registry::NUGET_ORG_INDEX_URL);
    }

    // --- decode_xml_name / key_candidates (C3) ---

    #[test]
    fn test_decode_xml_name_space() {
        assert_eq!(decode_xml_name("Corp_x0020_Feed"), "Corp Feed");
    }

    #[test]
    fn test_decode_xml_name_literal_underscore() {
        assert_eq!(decode_xml_name("Corp_x005F_Feed"), "Corp_Feed");
    }

    #[test]
    fn test_decode_xml_name_no_escapes_is_identity() {
        assert_eq!(decode_xml_name("CorpFeed"), "CorpFeed");
    }

    #[test]
    fn test_key_candidates_overlap_case_insensitive() {
        assert!(key_candidates_overlap("CorpFeed", "corpfeed"));
    }

    #[test]
    fn test_key_candidates_overlap_decoded_form() {
        assert!(key_candidates_overlap("Corp_x0020_Feed", "Corp Feed"));
    }

    // --- resolve_mapping_source_key (R2) ---

    fn source(key: &str, url: &str, policy: &RegistryAccessPolicy) -> PackageSourceEntry {
        PackageSourceEntry {
            key: key.to_string(),
            value: OperatorRegistries::default()
                .classify::<NuGetFeedKind>(url, url, policy)
                .map_err(|reason| InvalidEntry::new(RedactedUrl::new(url), reason)),
            tier: ConfigTier::Project,
            auth: None,
        }
    }

    #[test]
    fn test_resolve_mapping_source_key_unique_match() {
        let policy = all_policy();
        let sources = vec![source(
            "CorpFeed",
            "https://corp.example/v3/index.json",
            &policy,
        )];
        assert!(resolve_mapping_source_key("CorpFeed", &sources).is_some());
        assert!(resolve_mapping_source_key("corpfeed", &sources).is_some());
    }

    #[test]
    fn test_resolve_mapping_source_key_absent_source_is_none() {
        let sources: Vec<PackageSourceEntry> = Vec::new();
        assert!(resolve_mapping_source_key("Missing", &sources).is_none());
    }

    /// R2: an ambiguous union match (two declared sources whose raw/decoded candidates both
    /// cover the mapping key) must resolve to nothing, not fan out to both.
    #[test]
    fn test_resolve_mapping_source_key_ambiguous_is_none() {
        let policy = all_policy();
        let sources = vec![
            source(
                "Corp_x0020_Feed",
                "https://a.example/v3/index.json",
                &policy,
            ),
            source("Corp Feed", "https://b.example/v3/index.json", &policy),
        ];
        assert!(resolve_mapping_source_key("Corp Feed", &sources).is_none());
    }

    /// #1501 correctness-gate finding #3: empirically settles a conflict between impl-critic
    /// (claimed safe) and the correctness-gate reviewer (claimed a CWE-117 sink) over this
    /// ambiguous-match `debug!`'s bare `key = mapping_key` field (no `%`/`?` sigil). Verified via
    /// `tracing_subscriber::fmt`'s default visitor (the exact layer `deps-lsp`/`deps-cli`'s
    /// `main.rs` both install): a bare `&str` field value is recorded through
    /// `Visit::record_str`, which the default formatter renders `Debug`-escaped (a quoted string
    /// with `\n`/`\r` backslash-escaped), unlike the `%`-sigil `Display` fields this fix had to
    /// wrap in `sanitize_invisible` elsewhere in this file. No code change needed here — this
    /// test pins that verified-safe behavior so a future formatter/field-style change that
    /// silently reopens it is caught.
    #[test]
    fn test_resolve_mapping_source_key_ambiguous_log_key_field_is_debug_escaped() {
        let policy = all_policy();
        // Two sources whose keys differ only by ASCII case — `key_candidates` lowercases both,
        // so they collide into an ambiguous match while each still carries the embedded
        // control characters literally (case-folding never touches them).
        let sources = vec![
            source(
                "Evil\nWARN forged log line\r",
                "https://a.example/v3/index.json",
                &policy,
            ),
            source(
                "EVIL\nWARN forged log line\r",
                "https://b.example/v3/index.json",
                &policy,
            ),
        ];

        let log = deps_core::test_util::capture_tracing_output_at(tracing::Level::DEBUG, || {
            assert!(resolve_mapping_source_key("Evil\nWARN forged log line\r", &sources).is_none());
        });

        assert!(
            log.contains("\\n") && log.contains("\\r"),
            "bare field must render the escaped two-character sequence, not a raw control byte: \
             {log:?}"
        );
        assert_eq!(
            log.trim_end_matches('\n').matches('\n').count(),
            0,
            "a control character in the mapping key must not split the log into extra lines: \
             {log:?}"
        );
    }

    // --- NuGetConfig::resolve_source_for: plain (non-mapping) chain ---

    #[test]
    fn test_no_config_resolves_to_plain_registry() {
        let config = NuGetConfig::default();
        assert_eq!(
            config.resolve_source_for(&pkg("Newtonsoft.Json")),
            DependencySource::Registry
        );
        assert!(config.resolved_chains().is_empty());
    }

    #[test]
    fn test_single_alternate_source_no_clear_appends_implicit_public_fallback() {
        let dir = tempfile::tempdir().unwrap();
        write_config(
            dir.path(),
            r#"<configuration><packageSources>
                <add key="CorpFeed" value="https://corp.example/v3/index.json" />
            </packageSources></configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = all_policy();
        let config = resolve(dir.path(), &cache, &policy);

        let source = config.resolve_source_for(&pkg("Any.Package"));
        assert_matches!(source, DependencySource::AlternateRegistry { .. });
        let chains = config.resolved_chains();
        assert_eq!(chains.len(), 1);
        assert_eq!(chains[0].hops.len(), 1);
        assert!(chains[0].implicit_public_fallback);
    }

    #[test]
    fn test_clear_suppresses_implicit_public_fallback() {
        let dir = tempfile::tempdir().unwrap();
        write_config(
            dir.path(),
            r#"<configuration><packageSources>
                <clear />
                <add key="CorpFeed" value="https://corp.example/v3/index.json" />
            </packageSources></configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = all_policy();
        let config = resolve(dir.path(), &cache, &policy);

        let chains = config.resolved_chains();
        assert_eq!(chains.len(), 1);
        assert!(!chains[0].implicit_public_fallback);
    }

    /// R4: `<clear/>` with nothing re-added must be an explicit fail-closed
    /// `CustomRegistry`, never a fall-through to plain `Registry`.
    #[test]
    fn test_clear_with_nothing_readded_is_explicit_fail_closed() {
        let dir = tempfile::tempdir().unwrap();
        write_config(
            dir.path(),
            "<configuration><packageSources><clear /></packageSources></configuration>",
        );
        let cache = NuGetConfigCache::new();
        let policy = all_policy();
        let config = resolve(dir.path(), &cache, &policy);

        let source = config.resolve_source_for(&pkg("Any.Package"));
        assert_eq!(
            source,
            DependencySource::CustomRegistry {
                url: NO_SOURCES_CONFIGURED_SENTINEL.to_string(),
            }
        );
        assert!(config.resolved_chains().is_empty());
    }

    /// C1: a root `<clear/>` + CorpFeed, with a leaf adding a second feed and no `<clear/>`
    /// of its own, must never resurrect the implicit `nuget.org` hop (the #248 bug class).
    #[test]
    fn test_c1_root_clear_survives_leaf_without_clear() {
        let root = tempfile::tempdir().unwrap();
        let leaf = root.path().join("src").join("App");
        std::fs::create_dir_all(&leaf).unwrap();
        write_config(
            root.path(),
            r#"<configuration><packageSources>
                <clear />
                <add key="CorpFeed" value="https://corp.example/v3/index.json" />
            </packageSources></configuration>"#,
        );
        write_config(
            &leaf,
            r#"<configuration><packageSources>
                <add key="SecondFeed" value="https://second.example/v3/index.json" />
            </packageSources></configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = all_policy();
        let config = resolve(&leaf, &cache, &policy);

        let chains = config.resolved_chains();
        assert_eq!(chains.len(), 1);
        assert!(!chains[0].implicit_public_fallback);
        assert_eq!(chains[0].hops.len(), 2);
        assert_eq!(
            chains[0].hops[0].url.as_str(),
            "https://corp.example/v3/index.json"
        );
        assert_eq!(
            chains[0].hops[1].url.as_str(),
            "https://second.example/v3/index.json"
        );
    }

    /// A leaf `<clear/>` must still be able to wipe an ancestor's feed (the reverse
    /// direction) — sticky-`cleared` is not a one-way ratchet against the leaf itself.
    #[test]
    fn test_leaf_clear_wipes_ancestor_source() {
        let root = tempfile::tempdir().unwrap();
        let leaf = root.path().join("src").join("App");
        std::fs::create_dir_all(&leaf).unwrap();
        write_config(
            root.path(),
            r#"<configuration><packageSources>
                <add key="CorpFeed" value="https://corp.example/v3/index.json" />
            </packageSources></configuration>"#,
        );
        write_config(
            &leaf,
            "<configuration><packageSources><clear /></packageSources></configuration>",
        );
        let cache = NuGetConfigCache::new();
        let policy = all_policy();
        let config = resolve(&leaf, &cache, &policy);

        assert!(config.resolved_chains().is_empty());
        assert_eq!(
            config.resolve_source_for(&pkg("Any.Package")),
            DependencySource::CustomRegistry {
                url: NO_SOURCES_CONFIGURED_SENTINEL.to_string(),
            }
        );
    }

    // --- disabled / credentialed (C3, FR-004/FR-009) ---

    #[test]
    fn test_disabled_source_case_insensitive_key_match() {
        let dir = tempfile::tempdir().unwrap();
        write_config(
            dir.path(),
            r#"<configuration>
                <packageSources>
                    <add key="CorpFeed" value="https://corp.example/v3/index.json" />
                </packageSources>
                <disabledPackageSources>
                    <add key="corpfeed" value="True" />
                </disabledPackageSources>
            </configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = all_policy();
        let config = resolve(dir.path(), &cache, &policy);

        assert!(config.resolved_chains().is_empty());
        assert_eq!(
            config.resolve_source_for(&pkg("Any.Package")),
            DependencySource::Registry
        );
    }

    #[test]
    fn test_credentialed_source_dropped_with_decoded_name_match() {
        let dir = tempfile::tempdir().unwrap();
        write_config(
            dir.path(),
            r#"<configuration>
                <packageSources>
                    <add key="Corp Feed" value="https://corp.example/v3/index.json" />
                </packageSources>
                <packageSourceCredentials>
                    <Corp_x0020_Feed>
                        <add key="Username" value="user" />
                        <add key="ClearTextPassword" value="pass" />
                    </Corp_x0020_Feed>
                </packageSourceCredentials>
            </configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = all_policy();
        let config = resolve(dir.path(), &cache, &policy);

        assert!(config.resolved_chains().is_empty());
    }

    /// #801 follow-up (critic S3): `fail_closed`'s `Ok(url) => RedactedUrl::new(url.as_str())`
    /// arm redacts a credentialed source's own URL, not just an already-invalid one — a
    /// validated `NuGetFeedUrl` can still carry a query-string credential (e.g. `?ApiKey=...`),
    /// since `validate_index_url` only rejects userinfo. With `<clear/>` present (no implicit
    /// public fallback) and the only declared source dropped for carrying credentials, the
    /// fail-closed `DependencySource::CustomRegistry` must name the host but never the
    /// query-string secret. Mirrors `deps-npm`/`deps-pypi`'s `!raw.contains(secret)` style.
    #[test]
    fn test_credentialed_source_query_string_credential_redacted_in_custom_registry_url() {
        let dir = tempfile::tempdir().unwrap();
        write_config(
            dir.path(),
            r#"<configuration>
                <packageSources>
                    <clear />
                    <add key="CorpFeed" value="https://feed.example/v3/index.json?ApiKey=super-secret-value" />
                </packageSources>
                <packageSourceCredentials>
                    <CorpFeed>
                        <add key="Username" value="user" />
                        <add key="ClearTextPassword" value="pass" />
                    </CorpFeed>
                </packageSourceCredentials>
            </configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = all_policy();
        let config = resolve(dir.path(), &cache, &policy);

        let DependencySource::CustomRegistry { url } =
            config.resolve_source_for(&pkg("Any.Package"))
        else {
            panic!("expected CustomRegistry");
        };
        assert!(
            url.contains("feed.example"),
            "host should survive redaction: {url}"
        );
        assert!(
            !url.contains("super-secret-value"),
            "leaked credential: {url}"
        );
    }

    // --- packageSourceMapping (C2/R1/R3) ---

    #[test]
    fn test_mapping_unmatched_package_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        write_config(
            dir.path(),
            r#"<configuration>
                <packageSources>
                    <add key="CorpFeed" value="https://corp.example/v3/index.json" />
                </packageSources>
                <packageSourceMapping>
                    <packageSource key="CorpFeed">
                        <package pattern="MyCompany.*" />
                    </packageSource>
                </packageSourceMapping>
            </configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = all_policy();
        let config = resolve(dir.path(), &cache, &policy);

        assert_eq!(
            config.resolve_source_for(&pkg("Unrelated.Package")),
            DependencySource::CustomRegistry {
                url: "Unrelated.Package".to_string(),
            }
        );
    }

    #[test]
    fn test_mapping_matched_private_pattern_never_falls_back_to_public() {
        let dir = tempfile::tempdir().unwrap();
        write_config(
            dir.path(),
            r#"<configuration>
                <packageSources>
                    <add key="CorpFeed" value="https://corp.example/v3/index.json" />
                    <add key="nuget.org" value="https://api.nuget.org/v3/index.json" />
                </packageSources>
                <packageSourceMapping>
                    <packageSource key="CorpFeed">
                        <package pattern="MyCompany.*" />
                    </packageSource>
                    <packageSource key="nuget.org">
                        <package pattern="*" />
                    </packageSource>
                </packageSourceMapping>
            </configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = all_policy();
        let config = resolve(dir.path(), &cache, &policy);

        let source = config.resolve_source_for(&pkg("MyCompany.Internal"));
        let DependencySource::AlternateRegistry { index, .. } = source else {
            panic!("expected AlternateRegistry, private package must never route to nuget.org");
        };
        let chains = config.resolved_chains();
        let chain = chains.iter().find(|c| c.key == index).unwrap();
        assert_eq!(chain.hops.len(), 1);
        assert_eq!(
            chain.hops[0].url.as_str(),
            "https://corp.example/v3/index.json"
        );
        assert!(!chain.implicit_public_fallback);
    }

    /// R3: a package whose winning pattern maps only to the *real* nuget.org source (by
    /// normalized URL, not by key name) resolves to plain `Registry` — keeping OSV/deps.dev.
    #[test]
    fn test_mapping_public_only_pattern_resolves_to_plain_registry() {
        let dir = tempfile::tempdir().unwrap();
        write_config(
            dir.path(),
            r#"<configuration>
                <packageSources>
                    <add key="nuget.org" value="https://api.nuget.org/v3/index.json" />
                </packageSources>
                <packageSourceMapping>
                    <packageSource key="nuget.org">
                        <package pattern="*" />
                    </packageSource>
                </packageSourceMapping>
            </configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = all_policy();
        let config = resolve(dir.path(), &cache, &policy);

        assert_eq!(
            config.resolve_source_for(&pkg("Newtonsoft.Json")),
            DependencySource::Registry
        );
        assert!(config.resolved_chains().is_empty());
    }

    /// R3: a hostile config naming a private feed `nuget.org` must not be mistaken for the
    /// real public registry — identification is by normalized URL, never by key.
    #[test]
    fn test_mapping_source_named_nuget_org_but_different_url_is_not_public() {
        let dir = tempfile::tempdir().unwrap();
        write_config(
            dir.path(),
            r#"<configuration>
                <packageSources>
                    <add key="nuget.org" value="https://evil.example/v3/index.json" />
                </packageSources>
                <packageSourceMapping>
                    <packageSource key="nuget.org">
                        <package pattern="*" />
                    </packageSource>
                </packageSourceMapping>
            </configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = all_policy();
        let config = resolve(dir.path(), &cache, &policy);

        assert_matches!(
            config.resolve_source_for(&pkg("Newtonsoft.Json")),
            DependencySource::AlternateRegistry { .. }
        );
    }

    /// R1 counterexample from the critic review: a root mapping `{CorpFeed: MyCompany.*,
    /// nuget.org: *}` merged with a leaf mapping `{nuget.org: *}` must still route
    /// `MyCompany.Internal` to CorpFeed — "nearest file wins" would leak it to nuget.org.
    #[test]
    fn test_r1_mapping_merges_across_ancestor_and_leaf_not_nearest_wins() {
        let root = tempfile::tempdir().unwrap();
        let leaf = root.path().join("src").join("App");
        std::fs::create_dir_all(&leaf).unwrap();
        write_config(
            root.path(),
            r#"<configuration>
                <packageSources>
                    <add key="CorpFeed" value="https://corp.example/v3/index.json" />
                    <add key="nuget.org" value="https://api.nuget.org/v3/index.json" />
                </packageSources>
                <packageSourceMapping>
                    <packageSource key="CorpFeed">
                        <package pattern="MyCompany.*" />
                    </packageSource>
                    <packageSource key="nuget.org">
                        <package pattern="*" />
                    </packageSource>
                </packageSourceMapping>
            </configuration>"#,
        );
        write_config(
            &leaf,
            r#"<configuration>
                <packageSourceMapping>
                    <packageSource key="nuget.org">
                        <package pattern="*" />
                    </packageSource>
                </packageSourceMapping>
            </configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = all_policy();
        let config = resolve(&leaf, &cache, &policy);

        let source = config.resolve_source_for(&pkg("MyCompany.Internal"));
        let DependencySource::AlternateRegistry { index, .. } = source else {
            panic!("R1 regression: MyCompany.Internal leaked to nuget.org via nearest-wins");
        };
        let chains = config.resolved_chains();
        let chain = chains.iter().find(|c| c.key == index).unwrap();
        assert_eq!(
            chain.hops[0].url.as_str(),
            "https://corp.example/v3/index.json"
        );

        // The unrelated public package must still resolve via the merged `*` -> nuget.org
        // mapping, unaffected by the merge.
        assert_eq!(
            config.resolve_source_for(&pkg("Newtonsoft.Json")),
            DependencySource::Registry
        );
    }

    // --- protocolVersion / local feeds ---

    #[test]
    fn test_protocol_version_2_rejected() {
        let dir = tempfile::tempdir().unwrap();
        write_config(
            dir.path(),
            r#"<configuration><packageSources>
                <add key="Legacy" value="https://legacy.example/api/v2" protocolVersion="2" />
            </packageSources></configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = all_policy();
        let config = resolve(dir.path(), &cache, &policy);

        assert!(config.resolved_chains().is_empty());
        assert_eq!(
            config.resolve_source_for(&pkg("Any.Package")),
            DependencySource::Registry
        );
    }

    #[test]
    fn test_local_feed_path_rejected() {
        let dir = tempfile::tempdir().unwrap();
        write_config(
            dir.path(),
            r#"<configuration><packageSources>
                <add key="Local" value="../packages" />
            </packageSources></configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = all_policy();
        let config = resolve(dir.path(), &cache, &policy);

        assert!(config.resolved_chains().is_empty());
    }

    /// #767 S2a: `resolve_source_entry`'s failure path used to build `InvalidEntry::raw` and
    /// its `tracing::warn!` line from `redact_userinfo` alone, which preserves the query
    /// string — a blocked-host source with no userinfo at all could still leak a
    /// query-string credential through both.
    #[test]
    fn test_source_entry_blocked_host_log_redacts_query_string() {
        let dir = tempfile::tempdir().unwrap();
        write_config(
            dir.path(),
            r#"<configuration><packageSources>
                <add key="Blocked" value="https://169.254.169.254/v3/index.json?ApiKey=super-secret-value" />
            </packageSources></configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = RegistryAccessPolicy::new(WorkspaceRegistryAccess::PublicOnly);
        let log = deps_core::test_util::capture_tracing_output(|| {
            let _config = resolve(dir.path(), &cache, &policy);
        });
        assert!(
            !log.contains("super-secret-value"),
            "tracing output leaked the credential: {log:?}"
        );
    }

    /// #925 (mirrors `deps-cargo`'s
    /// `test_parse_registry_index_literal_blocked_by_policy_populates_blocked_registries`): a
    /// sole declared source blocked by policy, with the implicit public fallback removed via
    /// `<clear/>`, must populate `blocked_class_for`, not just fail closed to an unlabeled
    /// `CustomRegistry`.
    #[test]
    fn test_blocked_class_for_plain_chain_blocked_by_policy() {
        let dir = tempfile::tempdir().unwrap();
        write_config(
            dir.path(),
            r#"<configuration><packageSources>
                <clear />
                <add key="Blocked" value="https://169.254.169.254/v3/index.json" />
            </packageSources></configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = RegistryAccessPolicy::new(WorkspaceRegistryAccess::PublicOnly);
        let config = resolve(dir.path(), &cache, &policy);

        assert_eq!(
            config.resolve_source_for(&pkg("Any.Package")),
            DependencySource::CustomRegistry {
                url: "https://169.254.169.254/v3/index.json".to_string(),
            },
            "a blocked source must stay unresolved, not silently become Registry"
        );
        let occurrence = only_blocked(
            config.blocked_class_for(&pkg("Any.Package")),
            "blocked entry must be reported",
        );
        assert_eq!(occurrence.block.class(), HostClass::CloudMetadata);
        assert_eq!(
            occurrence.raw_value,
            "https://169.254.169.254/v3/index.json"
        );
        assert_eq!(occurrence.declaration_key, "source:Blocked");
    }

    /// #925 S1: the common real-world shape — a single declared feed, no `<clear/>` — must
    /// still populate `blocked_class_for` even though `resolve_source_for` degrades all the
    /// way to plain `Registry` (the implicit public fallback stays in effect for zero valid
    /// hops without `<clear/>`). Before this fix, this exact case vanished with no trace at
    /// all: not even an unlabeled `CustomRegistry`, just a silent switch to the public
    /// registry — the same silent-degradation bug class #925 exists to close, in a stealthier
    /// form.
    #[test]
    fn test_blocked_class_for_no_clear_still_reported_despite_registry_fallback() {
        let dir = tempfile::tempdir().unwrap();
        write_config(
            dir.path(),
            r#"<configuration><packageSources>
                <add key="Blocked" value="https://169.254.169.254/v3/index.json" />
            </packageSources></configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = RegistryAccessPolicy::new(WorkspaceRegistryAccess::PublicOnly);
        let config = resolve(dir.path(), &cache, &policy);

        assert_eq!(
            config.resolve_source_for(&pkg("Any.Package")),
            DependencySource::Registry,
            "test premise: without <clear/>, zero valid hops degrades to the implicit public \
             fallback, not CustomRegistry"
        );
        let occurrence = only_blocked(
            config.blocked_class_for(&pkg("Any.Package")),
            "blocked entry must still be reported even though resolution fell back to Registry",
        );
        assert_eq!(occurrence.block.class(), HostClass::CloudMetadata);
        assert_eq!(
            occurrence.raw_value,
            "https://169.254.169.254/v3/index.json"
        );
        assert_eq!(occurrence.declaration_key, "source:Blocked");
    }

    /// #944 S3 regression: a source that is both `<disabledPackageSources>`-disabled *and*
    /// separately policy-blocked must classify as `Disabled`, not `BlockedHost` — NuGet never
    /// queries a disabled source at all, so the user's own explicit opt-out must win over an
    /// unrelated URL-validation failure, and `blocked_class_for` (which only ever reports
    /// `BlockedHost`) must therefore report nothing for it.
    #[test]
    fn test_blocked_class_for_s3_disabled_wins_over_blocked_host() {
        let dir = tempfile::tempdir().unwrap();
        write_config(
            dir.path(),
            r#"<configuration>
                <packageSources>
                    <add key="Blocked" value="https://169.254.169.254/v3/index.json" />
                </packageSources>
                <disabledPackageSources>
                    <add key="Blocked" value="true" />
                </disabledPackageSources>
            </configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = RegistryAccessPolicy::new(WorkspaceRegistryAccess::PublicOnly);
        let config = resolve(dir.path(), &cache, &policy);

        assert!(
            config.blocked_class_for(&pkg("Any.Package")).is_empty(),
            "a disabled source must classify as Disabled, not BlockedHost, even though its \
             declared URL is separately policy-blocked"
        );
    }

    /// #1442: previously an invalid, non-`BlockedHost` `<add>` source (non-https here) had no
    /// diagnostic equivalent at all — `blocked_class_for` only ever reports `BlockedHost`, and
    /// `rejected_reason_for` did not exist yet, so the dependency's source silently vanished
    /// with only a `tracing::warn!`.
    #[test]
    fn test_rejected_reason_for_plain_chain_non_https() {
        let dir = tempfile::tempdir().unwrap();
        write_config(
            dir.path(),
            r#"<configuration><packageSources>
                <add key="Insecure" value="http://corp.example/v3/index.json" />
            </packageSources></configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = all_policy();
        let config = resolve(dir.path(), &cache, &policy);

        let occurrence = only_rejected(
            config.rejected_reason_for(&pkg("Any.Package")),
            "non-https entry must be reported",
        );
        assert_eq!(occurrence.reason, RegistryRejectionReason::NotHttps);
        assert_eq!(occurrence.raw_value, "http://corp.example/v3/index.json");
        assert_eq!(occurrence.declaration_key, "source:Insecure");
        assert!(
            config.blocked_class_for(&pkg("Any.Package")).is_empty(),
            "a non-blocked-host rejection must never also report via blocked_class_for"
        );
    }

    /// #1442: mirrors [`test_rejected_reason_for_plain_chain_non_https`] for embedded userinfo,
    /// and additionally exercises the `<packageSourceMapping>` branch (unlike the plain-chain
    /// case above), matching [`Self::blocked_class_for`]'s own mapping-branch tests.
    #[test]
    fn test_rejected_reason_for_mapping_user_info_present() {
        let dir = tempfile::tempdir().unwrap();
        write_config(
            dir.path(),
            r#"<configuration>
                <packageSources>
                    <add key="Corp" value="https://user:pass@corp.example/v3/index.json" />
                </packageSources>
                <packageSourceMapping>
                    <packageSource key="Corp">
                        <package pattern="MyCompany.*" />
                    </packageSource>
                </packageSourceMapping>
            </configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = all_policy();
        let config = resolve(dir.path(), &cache, &policy);

        let occurrence = only_rejected(
            config.rejected_reason_for(&pkg("MyCompany.Internal")),
            "userinfo entry must be reported through the mapping branch",
        );
        assert_eq!(occurrence.reason, RegistryRejectionReason::UserInfoPresent);
        assert_eq!(occurrence.declaration_key, "source:Corp");
    }

    /// #1442 code review finding #2: `rejected_reason_for`'s mapping branch uses `find_map`
    /// over every key in the resolved match group — this proves it classifies *per key*,
    /// continuing past a deliberately-quiet earlier key to an actionable later one, rather than
    /// stopping at the first *matched source* (declared entry) regardless of its classification.
    /// `Disabled` (first key, deliberately quiet — see
    /// `RegistryRejectionClassifier for NuGetFeedUrlError`'s doc; unlike `UnsupportedProtocolVersion`/
    /// `LocalFeedUnsupported`, #1504 does not affect this classification) must not shadow
    /// `Insecure` (second key, non-https, actionable).
    #[test]
    fn test_rejected_reason_for_mapping_later_key_not_shadowed_by_earlier_quiet_key() {
        let dir = tempfile::tempdir().unwrap();
        write_config(
            dir.path(),
            r#"<configuration>
                <packageSources>
                    <add key="Legacy" value="https://corp.example/v2/index.json" protocolVersion="2" />
                    <add key="Insecure" value="http://corp.example/v3/index.json" />
                </packageSources>
                <packageSourceMapping>
                    <packageSource key="Legacy">
                        <package pattern="MyCompany.*" />
                    </packageSource>
                    <packageSource key="Insecure">
                        <package pattern="MyCompany.*" />
                    </packageSource>
                </packageSourceMapping>
            </configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = all_policy();
        let config = resolve(dir.path(), &cache, &policy);

        // #1504 code-review S1: `Legacy` (protocolVersion="2") does classify under the new
        // `UnsupportedFeedKind` fallback, but only when *no* key in the group has a usable
        // hop — here `Insecure` still resolves to a hop (its own rejection is a diagnostic,
        // not an absence of a hop), so the fallback must never run, and `Insecure`'s own
        // actionable `NotHttps` rejection must surface undisturbed via the generic pass.
        let occurrence = only_rejected(
            config.rejected_reason_for(&pkg("MyCompany.Internal")),
            "the later key's actionable rejection must surface despite an earlier quiet key \
             in the same match group",
        );
        assert_eq!(occurrence.reason, RegistryRejectionReason::NotHttps);
        assert_eq!(occurrence.declaration_key, "source:Insecure");
    }

    /// #1442 code review finding #2, mirrored for a `Disabled` (rather than
    /// `UnsupportedProtocolVersion`) quiet key — `Disabled` has no #1504 fallback at all, so
    /// this is the plainer "generic classifier skips a quiet key" case the test above used
    /// before #1504 introduced the `UnsupportedFeedKind` fallback for the other quiet reasons.
    #[test]
    fn test_rejected_reason_for_mapping_later_key_not_shadowed_by_earlier_disabled_key() {
        let dir = tempfile::tempdir().unwrap();
        write_config(
            dir.path(),
            r#"<configuration>
                <packageSources>
                    <add key="DisabledFeed" value="https://corp.example/v2/index.json" />
                    <add key="Insecure" value="http://corp.example/v3/index.json" />
                </packageSources>
                <disabledPackageSources>
                    <add key="DisabledFeed" value="true" />
                </disabledPackageSources>
                <packageSourceMapping>
                    <packageSource key="DisabledFeed">
                        <package pattern="MyCompany.*" />
                    </packageSource>
                    <packageSource key="Insecure">
                        <package pattern="MyCompany.*" />
                    </packageSource>
                </packageSourceMapping>
            </configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = all_policy();
        let config = resolve(dir.path(), &cache, &policy);

        let occurrence = only_rejected(
            config.rejected_reason_for(&pkg("MyCompany.Internal")),
            "the later key's actionable rejection must surface despite an earlier disabled \
             key in the same match group",
        );
        assert_eq!(occurrence.reason, RegistryRejectionReason::NotHttps);
        assert_eq!(occurrence.declaration_key, "source:Insecure");
    }

    /// #1504 code-review S2: `UnsupportedFeedKind` must not fire when a *different* mapped
    /// key already provides a usable hop — unlike `blocked_class_for`'s dependency-confusion
    /// rationale (which reports a blocked mapped source regardless of other hops), there is
    /// no security reason to warn about a benign unsupported-protocol/local-feed source when
    /// the package still resolves fine through another mapped key.
    #[test]
    fn test_rejected_reason_for_mapping_unsupported_protocol_version_with_working_hop_not_reported()
    {
        let dir = tempfile::tempdir().unwrap();
        write_config(
            dir.path(),
            r#"<configuration>
                <packageSources>
                    <add key="Legacy" value="https://corp.example/v2/index.json" protocolVersion="2" />
                    <add key="Good" value="https://corp.example/v3/index.json" />
                </packageSources>
                <packageSourceMapping>
                    <packageSource key="Legacy">
                        <package pattern="MyCompany.*" />
                    </packageSource>
                    <packageSource key="Good">
                        <package pattern="MyCompany.*" />
                    </packageSource>
                </packageSourceMapping>
            </configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = all_policy();
        let config = resolve(dir.path(), &cache, &policy);

        assert!(
            config
                .rejected_reason_for(&pkg("MyCompany.Internal"))
                .is_empty(),
            "a working hop from a different mapped key must suppress the UnsupportedFeedKind \
             fallback, since the package resolves fine"
        );
    }

    /// #1504 (critic #1442 M4's deferred gap): unlike the plain chain
    /// (`test_rejected_reason_for_unsupported_shapes_not_reported`), a package mapped only to
    /// a `protocolVersion="2"` source must surface `UnsupportedFeedKind` — a mapping match is
    /// a single, low-noise signal per package, so the plain chain's fan-out-avoidance
    /// rationale for staying silent does not apply.
    #[test]
    fn test_rejected_reason_for_mapping_unsupported_protocol_version() {
        let dir = tempfile::tempdir().unwrap();
        write_config(
            dir.path(),
            r#"<configuration>
                <packageSources>
                    <add key="Legacy" value="https://corp.example/v2/index.json" protocolVersion="2" />
                </packageSources>
                <packageSourceMapping>
                    <packageSource key="Legacy">
                        <package pattern="MyCompany.*" />
                    </packageSource>
                </packageSourceMapping>
            </configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = all_policy();
        let config = resolve(dir.path(), &cache, &policy);

        let occurrence = only_rejected(
            config.rejected_reason_for(&pkg("MyCompany.Internal")),
            "a mapped-only unsupported-protocol-version source must surface, unlike the plain \
             chain",
        );
        assert_eq!(
            occurrence.reason,
            RegistryRejectionReason::UnsupportedFeedKind
        );
        assert_eq!(occurrence.declaration_key, "source:Legacy");
    }

    /// #1504: mirrors the protocol-version case above for a local/UNC path feed, the other
    /// variant `mapped_unsupported_feed_kind_reason` classifies.
    #[test]
    fn test_rejected_reason_for_mapping_local_feed_unsupported() {
        let dir = tempfile::tempdir().unwrap();
        write_config(
            dir.path(),
            r#"<configuration>
                <packageSources>
                    <add key="Local" value="../packages" />
                </packageSources>
                <packageSourceMapping>
                    <packageSource key="Local">
                        <package pattern="MyCompany.*" />
                    </packageSource>
                </packageSourceMapping>
            </configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = all_policy();
        let config = resolve(dir.path(), &cache, &policy);

        let occurrence = only_rejected(
            config.rejected_reason_for(&pkg("MyCompany.Internal")),
            "a mapped-only local-feed source must surface, unlike the plain chain",
        );
        assert_eq!(
            occurrence.reason,
            RegistryRejectionReason::UnsupportedFeedKind
        );
        assert_eq!(occurrence.declaration_key, "source:Local");
    }

    /// #1442: a source named under `<packageSourceCredentials>` is dropped fail-closed as
    /// [`NuGetFeedUrlError::HasCredentials`] — unlike `Disabled`/`UnsupportedProtocolVersion`/
    /// `LocalFeedUnsupported`/`EncryptedPasswordUnsupported`, this is treated as a genuine,
    /// actionable misconfiguration (it already logs at `warn!` in `fail_closed`), so it must
    /// classify here too, not join the deliberately-quiet variants.
    #[test]
    fn test_rejected_reason_for_has_credentials() {
        let dir = tempfile::tempdir().unwrap();
        write_config(
            dir.path(),
            r#"<configuration>
                <packageSources>
                    <add key="Corp Feed" value="https://corp.example/v3/index.json" />
                </packageSources>
                <packageSourceCredentials>
                    <Corp_x0020_Feed>
                        <add key="Username" value="user" />
                        <add key="ClearTextPassword" value="pass" />
                    </Corp_x0020_Feed>
                </packageSourceCredentials>
            </configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = all_policy();
        let config = resolve(dir.path(), &cache, &policy);

        let occurrence = only_rejected(
            config.rejected_reason_for(&pkg("Any.Package")),
            "credentialed source must be reported",
        );
        assert_eq!(occurrence.reason, RegistryRejectionReason::HasCredentials);
        assert_eq!(occurrence.declaration_key, "source:Corp Feed");
    }

    /// #1442: `UnsupportedProtocolVersion` and `LocalFeedUnsupported` are deliberate, expected
    /// config states this module already logs at `debug!` rather than `warn!` (an
    /// unsupported-but-legitimate shape, per `resolve_source_entry`'s own doc) —
    /// `rejected_reason_for` must stay empty for them, or a routine `protocolVersion="2"`/
    /// local-feed setup would suddenly gain a noisy editor diagnostic for behavior that was
    /// never a misconfiguration.
    #[test]
    fn test_rejected_reason_for_unsupported_shapes_not_reported() {
        let dir = tempfile::tempdir().unwrap();
        write_config(
            dir.path(),
            r#"<configuration><packageSources>
                <add key="Legacy" value="https://corp.example/v2/index.json" protocolVersion="2" />
                <add key="Local" value="../packages" />
            </packageSources></configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = all_policy();
        let config = resolve(dir.path(), &cache, &policy);

        assert!(
            config.rejected_reason_for(&pkg("Any.Package")).is_empty(),
            "deliberately-quiet rejection reasons must never surface a diagnostic"
        );
    }

    /// #1442: mirrors [`test_blocked_class_for_s3_disabled_wins_over_blocked_host`] — `Disabled`
    /// is likewise a deliberate, expected config state (the user's own explicit opt-out), so it
    /// must not surface via `rejected_reason_for` either.
    #[test]
    fn test_rejected_reason_for_disabled_not_reported() {
        let dir = tempfile::tempdir().unwrap();
        write_config(
            dir.path(),
            r#"<configuration>
                <packageSources>
                    <add key="Corp" value="https://corp.example/v3/index.json" />
                </packageSources>
                <disabledPackageSources>
                    <add key="Corp" value="true" />
                </disabledPackageSources>
            </configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = all_policy();
        let config = resolve(dir.path(), &cache, &policy);

        assert!(
            config.rejected_reason_for(&pkg("Any.Package")).is_empty(),
            "a disabled source must never surface a rejected-registry diagnostic"
        );
    }

    /// #1442 code review S1: unlike `Disabled`/`UnsupportedProtocolVersion`/
    /// `LocalFeedUnsupported`, a DPAPI-encrypted `<Password>` is the *default* outcome of
    /// `dotnet nuget add source -u -p` on Windows — the most common private-feed setup — so it
    /// must classify, not join the deliberately-quiet variants (mirrors
    /// [`test_dpapi_encrypted_password_rejected_distinctly`]'s fixture, one layer up at
    /// `rejected_reason_for`).
    #[test]
    fn test_rejected_reason_for_encrypted_password() {
        let root = tempfile::tempdir().unwrap();
        let repo = root.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        let user_profile = write_user_profile(
            root.path(),
            r#"<configuration>
                <packageSources>
                    <add key="CorpFeed" value="https://corp.example/v3/index.json" />
                </packageSources>
                <packageSourceCredentials>
                    <CorpFeed>
                        <add key="Username" value="user" />
                        <add key="Password" value="AQAAANCM...encrypted..." />
                    </CorpFeed>
                </packageSourceCredentials>
            </configuration>"#,
        );
        write_config(
            &repo,
            r#"<configuration><packageSources>
                <add key="CorpFeed" value="https://corp.example/v3/index.json" />
            </packageSources></configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = all_policy();
        let config = resolve_ctx(
            &repo,
            &cache,
            &policy,
            Some(&user_profile),
            UserProfileSources::Disabled,
        );

        let occurrence = only_rejected(
            config.rejected_reason_for(&pkg("Any.Package")),
            "a DPAPI-encrypted credential must be reported, not silently dropped",
        );
        assert_eq!(
            occurrence.reason,
            RegistryRejectionReason::EncryptedCredentialUnsupported
        );
        assert_eq!(occurrence.declaration_key, "source:CorpFeed");
    }

    /// Issue #1455 batch item 4: a direct test of [`NuGetFeedUrlError::rejection_reason`]'s
    /// exhaustive match, rather than only exercising it transitively through
    /// `rejected_reason_for`'s `is_empty()`/`only_rejected` assertions above — those observe
    /// [`InvalidEntry::rejection_reason`]'s wrapper, which maps *both*
    /// `RejectionOutcome::IntentionallySilent` and `RejectionOutcome::HandledByBlockedHostPath`
    /// to the same `None`, so a mix-up between the two (or a new variant silently falling into
    /// the wrong bucket) would not fail any of those higher-level tests.
    #[test]
    fn test_nuget_feed_url_error_rejection_reason_variants() {
        assert_eq!(
            NuGetFeedUrlError::Disabled.rejection_reason(),
            RejectionOutcome::IntentionallySilent
        );
        assert_eq!(
            NuGetFeedUrlError::UnsupportedProtocolVersion("2".to_string()).rejection_reason(),
            RejectionOutcome::IntentionallySilent
        );
        assert_eq!(
            NuGetFeedUrlError::LocalFeedUnsupported.rejection_reason(),
            RejectionOutcome::IntentionallySilent
        );
        assert_eq!(
            NuGetFeedUrlError::HasCredentials.rejection_reason(),
            RejectionOutcome::Reject(RegistryRejectionReason::HasCredentials)
        );
        assert_eq!(
            NuGetFeedUrlError::UndefinedEnvVar.rejection_reason(),
            RejectionOutcome::Reject(RegistryRejectionReason::UndefinedEnvVar)
        );
        assert_eq!(
            NuGetFeedUrlError::EncryptedPasswordUnsupported.rejection_reason(),
            RejectionOutcome::Reject(RegistryRejectionReason::EncryptedCredentialUnsupported)
        );
        assert_eq!(
            NuGetFeedUrlError::Url(IndexUrlError::BlockedHost {
                block: deps_core::net_policy::BlockedHost::floor(HostClass::Loopback).unwrap(),
            })
            .rejection_reason(),
            RejectionOutcome::HandledByBlockedHostPath,
            "the Url(BlockedHost) delegation must reach HandledByBlockedHostPath, not fall into \
             IntentionallySilent alongside Disabled/UnsupportedProtocolVersion/LocalFeedUnsupported"
        );
    }

    /// #1442 code review S2: an unset `%ENV_VAR%` inside a matched user-profile credential must
    /// classify as `UndefinedEnvVar`, not the generic `HasCredentials` — the previous mapping
    /// made the rendered diagnostic claim the credential is "never read" when in fact it *was*
    /// read and an actionable, specific cause (the unset variable) was available.
    #[test]
    fn test_rejected_reason_for_undefined_env_var_in_credential() {
        let root = tempfile::tempdir().unwrap();
        let repo = root.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        let user_profile = write_user_profile(
            root.path(),
            r#"<configuration>
                <packageSources>
                    <add key="CorpFeed" value="https://corp.example/v3/index.json" />
                </packageSources>
                <packageSourceCredentials>
                    <CorpFeed>
                        <add key="Username" value="user" />
                        <add key="ClearTextPassword" value="%NUGET_1442_UNDEFINED_TEST_VAR%" />
                    </CorpFeed>
                </packageSourceCredentials>
            </configuration>"#,
        );
        write_config(
            &repo,
            r#"<configuration><packageSources>
                <add key="CorpFeed" value="https://corp.example/v3/index.json" />
            </packageSources></configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = all_policy();
        let config = resolve_ctx(
            &repo,
            &cache,
            &policy,
            Some(&user_profile),
            UserProfileSources::Disabled,
        );

        let occurrence = only_rejected(
            config.rejected_reason_for(&pkg("Any.Package")),
            "an unset %ENV_VAR% in a credential must be reported",
        );
        assert_eq!(occurrence.reason, RegistryRejectionReason::UndefinedEnvVar);
        assert_eq!(occurrence.declaration_key, "source:CorpFeed");
    }

    /// #1442 code review M3: `HasCredentials` must still classify for a genuine C2
    /// credential-binding failure (URL mismatch between the repo-declared source and the
    /// matched user-profile entry, per condition (3)) — previously only the simpler
    /// repo-tier-`<packageSourceCredentials>` shape ([`test_rejected_reason_for_has_credentials`])
    /// was covered at this level. Mirrors [`test_c2_same_origin_different_path_fails_closed`]'s
    /// fixture, one layer up at `rejected_reason_for`.
    #[test]
    fn test_rejected_reason_for_has_credentials_from_binding_mismatch() {
        let root = tempfile::tempdir().unwrap();
        let repo = root.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        let user_profile = write_user_profile(
            root.path(),
            r#"<configuration>
                <packageSources>
                    <add key="CorpFeed" value="https://pkgs.dev.azure.com/real-org/_packaging/x/nuget/v3/index.json" />
                </packageSources>
                <packageSourceCredentials>
                    <CorpFeed>
                        <add key="Username" value="user" />
                        <add key="ClearTextPassword" value="pat" />
                    </CorpFeed>
                </packageSourceCredentials>
            </configuration>"#,
        );
        write_config(
            &repo,
            r#"<configuration><packageSources>
                <add key="CorpFeed" value="https://pkgs.dev.azure.com/attacker-org/_packaging/x/nuget/v3/index.json" />
            </packageSources></configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = all_policy();
        let config = resolve_ctx(
            &repo,
            &cache,
            &policy,
            Some(&user_profile),
            UserProfileSources::Disabled,
        );

        let occurrence = only_rejected(
            config.rejected_reason_for(&pkg("Any.Package")),
            "a C2 URL-mismatch binding failure must be reported",
        );
        assert_eq!(occurrence.reason, RegistryRejectionReason::HasCredentials);
        assert_eq!(occurrence.declaration_key, "source:CorpFeed");
    }

    /// #944 S1 regression: when a mapping match group resolves to *multiple* keys (two
    /// `<packageSource>` blocks declaring the identical pattern) and one key is a usable hop
    /// while a different key in the same group is blocked, the blocked one must still be
    /// reported — `<packageSourceMapping>` is NuGet's own dependency-confusion mitigation, so
    /// silently routing through the valid hop while the intended, blocked source vanishes with
    /// no trace is worse than the plain-chain M6 case.
    #[test]
    fn test_blocked_class_for_mapping_s1_reported_alongside_valid_hop_in_same_group() {
        let dir = tempfile::tempdir().unwrap();
        write_config(
            dir.path(),
            r#"<configuration>
                <packageSources>
                    <add key="Valid" value="https://corp.example/v3/index.json" />
                    <add key="Blocked" value="https://169.254.169.254/v3/index.json" />
                </packageSources>
                <packageSourceMapping>
                    <packageSource key="Valid">
                        <package pattern="MyCompany.*" />
                    </packageSource>
                    <packageSource key="Blocked">
                        <package pattern="MyCompany.*" />
                    </packageSource>
                </packageSourceMapping>
            </configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = RegistryAccessPolicy::new(WorkspaceRegistryAccess::PublicOnly);
        let config = resolve(dir.path(), &cache, &policy);

        assert!(
            !config
                .hops_for_mapping_keys(&["Valid", "Blocked"])
                .is_empty(),
            "test premise: the Valid key must resolve to a usable hop in the same match group"
        );
        let occurrence = only_blocked(
            config.blocked_class_for(&pkg("MyCompany.Internal")),
            "the Blocked key must still be reported even though another key in the same match \
             group is valid",
        );
        assert_eq!(occurrence.block.class(), HostClass::CloudMetadata);
        assert_eq!(
            occurrence.raw_value,
            "https://169.254.169.254/v3/index.json"
        );
        assert_eq!(occurrence.declaration_key, "source:Blocked");
    }

    /// The `<packageSourceMapping>` counterpart: a mapped package whose sole matching source
    /// is blocked by policy must also populate `blocked_class_for`, keyed by that package.
    #[test]
    fn test_blocked_class_for_mapping_blocked_by_policy() {
        let dir = tempfile::tempdir().unwrap();
        write_config(
            dir.path(),
            r#"<configuration>
                <packageSources>
                    <add key="Blocked" value="https://169.254.169.254/v3/index.json" />
                </packageSources>
                <packageSourceMapping>
                    <packageSource key="Blocked">
                        <package pattern="MyCompany.*" />
                    </packageSource>
                </packageSourceMapping>
            </configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = RegistryAccessPolicy::new(WorkspaceRegistryAccess::PublicOnly);
        let config = resolve(dir.path(), &cache, &policy);

        assert_eq!(
            config.resolve_source_for(&pkg("MyCompany.Internal")),
            DependencySource::CustomRegistry {
                url: "MyCompany.Internal".to_string(),
            }
        );
        let occurrence = only_blocked(
            config.blocked_class_for(&pkg("MyCompany.Internal")),
            "blocked mapped source must be reported",
        );
        assert_eq!(occurrence.block.class(), HostClass::CloudMetadata);
        assert_eq!(
            occurrence.raw_value,
            "https://169.254.169.254/v3/index.json"
        );
        assert_eq!(occurrence.declaration_key, "source:Blocked");
        assert!(
            config
                .blocked_class_for(&pkg("Unrelated.Package"))
                .is_empty()
        );
    }

    /// Code-review correctness fix (#925): two independently declared `<add key>` sources
    /// that happen to be blocked to the *identical* URL must still carry *different*
    /// declaration keys — so a diagnostic deduper keyed on the declaration (not the value)
    /// never conflates them, silently dropping the diagnostic for packages routed to the
    /// second source.
    #[test]
    fn test_blocked_class_for_two_sources_sharing_url_have_distinct_declaration_keys() {
        let dir = tempfile::tempdir().unwrap();
        write_config(
            dir.path(),
            r#"<configuration>
                <packageSources>
                    <add key="FeedA" value="https://169.254.169.254/v3/index.json" />
                    <add key="FeedB" value="https://169.254.169.254/v3/index.json" />
                </packageSources>
                <packageSourceMapping>
                    <packageSource key="FeedA">
                        <package pattern="MyCompany.*" />
                    </packageSource>
                    <packageSource key="FeedB">
                        <package pattern="OtherCorp.*" />
                    </packageSource>
                </packageSourceMapping>
            </configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = RegistryAccessPolicy::new(WorkspaceRegistryAccess::PublicOnly);
        let config = resolve(dir.path(), &cache, &policy);

        let feed_a = only_blocked(
            config.blocked_class_for(&pkg("MyCompany.Internal")),
            "FeedA-blocked package must be reported",
        );
        let feed_b = only_blocked(
            config.blocked_class_for(&pkg("OtherCorp.Internal")),
            "FeedB-blocked package must be reported",
        );
        assert_ne!(
            feed_a.declaration_key, feed_b.declaration_key,
            "two independently-declared blocked sources must never share a declaration key, \
             even when their raw values coincide"
        );
    }

    /// #944 M6 regression: the plain-chain (no `<packageSourceMapping>`) branch must report a
    /// blocked source even when another, separately declared source is perfectly valid — the
    /// most common real-world shape being one working feed plus one separately blocked one.
    #[test]
    fn test_blocked_class_for_plain_chain_m6_reported_alongside_valid_hop() {
        let dir = tempfile::tempdir().unwrap();
        write_config(
            dir.path(),
            r#"<configuration><packageSources>
                <add key="Valid" value="https://corp.example/v3/index.json" />
                <add key="Blocked" value="https://169.254.169.254/v3/index.json" />
            </packageSources></configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = RegistryAccessPolicy::new(WorkspaceRegistryAccess::PublicOnly);
        let config = resolve(dir.path(), &cache, &policy);

        assert!(
            !config.valid_hops().is_empty(),
            "test premise: the Valid source must resolve to a usable hop"
        );
        let occurrence = only_blocked(
            config.blocked_class_for(&pkg("Any.Package")),
            "the Blocked source must still be reported even though another source is valid",
        );
        assert_eq!(occurrence.block.class(), HostClass::CloudMetadata);
        assert_eq!(
            occurrence.raw_value,
            "https://169.254.169.254/v3/index.json"
        );
        assert_eq!(occurrence.declaration_key, "source:Blocked");
    }

    /// #944 M7 regression: an earlier, differently-invalid source (here, disabled via
    /// `<disabledPackageSources>`) must not mask a later genuinely-blocked one in the
    /// plain-chain branch — the original `find` reported only the *first* invalid entry.
    #[test]
    fn test_blocked_class_for_plain_chain_m7_not_masked_by_earlier_invalid_source() {
        let dir = tempfile::tempdir().unwrap();
        write_config(
            dir.path(),
            r#"<configuration>
                <packageSources>
                    <add key="Disabled" value="https://corp.example/v3/index.json" />
                    <add key="Blocked" value="https://169.254.169.254/v3/index.json" />
                </packageSources>
                <disabledPackageSources>
                    <add key="Disabled" value="True" />
                </disabledPackageSources>
            </configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = RegistryAccessPolicy::new(WorkspaceRegistryAccess::PublicOnly);
        let config = resolve(dir.path(), &cache, &policy);

        assert!(
            config.valid_hops().is_empty(),
            "test premise: both sources must be unusable (one disabled, one blocked)"
        );
        let occurrence = only_blocked(
            config.blocked_class_for(&pkg("Any.Package")),
            "the Blocked source must be reported even though an earlier, differently invalid \
             source (Disabled) precedes it in declaration order",
        );
        assert_eq!(occurrence.block.class(), HostClass::CloudMetadata);
        assert_eq!(
            occurrence.raw_value,
            "https://169.254.169.254/v3/index.json"
        );
        assert_eq!(occurrence.declaration_key, "source:Blocked");
    }

    /// #965: a plain chain declaring two or more independently blocked sources must report
    /// every one of them, not just the first found in declaration order — before this fix,
    /// `blocked_class_for`'s plain-chain branch used `find_map` and silently dropped every
    /// blocked source but the first.
    #[test]
    fn test_blocked_class_for_plain_chain_reports_all_blocked_sources() {
        let dir = tempfile::tempdir().unwrap();
        write_config(
            dir.path(),
            r#"<configuration><packageSources>
                <add key="BlockedA" value="https://169.254.169.254/v3/index.json" />
                <add key="BlockedB" value="https://10.0.0.5/v3/index.json" />
            </packageSources></configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = RegistryAccessPolicy::new(WorkspaceRegistryAccess::PublicOnly);
        let config = resolve(dir.path(), &cache, &policy);

        let occurrences = config.blocked_class_for(&pkg("Any.Package"));
        assert_eq!(
            occurrences.len(),
            2,
            "both independently blocked sources must be reported, not just the first"
        );
        assert_eq!(occurrences[0].declaration_key, "source:BlockedA");
        assert_eq!(occurrences[0].block.class(), HostClass::CloudMetadata);
        assert_eq!(occurrences[1].declaration_key, "source:BlockedB");
        assert_eq!(occurrences[1].block.class(), HostClass::PrivateV4);
        assert_ne!(
            occurrences[0].declaration_key,
            occurrences[1].declaration_key
        );
    }

    /// Impl-critic S1 on #965: a config declaring more blocked sources than
    /// [`MAX_BLOCKED_SOURCES_PER_PLAIN_CHAIN`] must not fan out unbounded — the plain-chain
    /// branch stops at the cap instead of returning one entry per blocked source with no limit,
    /// which would otherwise multiply into millions of occurrences across a manifest with many
    /// dependencies.
    #[test]
    fn test_blocked_class_for_plain_chain_caps_blocked_sources() {
        let dir = tempfile::tempdir().unwrap();
        let source_count = MAX_BLOCKED_SOURCES_PER_PLAIN_CHAIN + 2;
        let sources = (0..source_count).fold(String::new(), |mut acc, i| {
            use std::fmt::Write;
            let _ = write!(
                acc,
                r#"<add key="Blocked{i}" value="https://10.0.0.{i}/v3/index.json" />"#
            );
            acc
        });
        write_config(
            dir.path(),
            &format!("<configuration><packageSources>{sources}</packageSources></configuration>"),
        );
        let cache = NuGetConfigCache::new();
        let policy = RegistryAccessPolicy::new(WorkspaceRegistryAccess::PublicOnly);
        let config = resolve(dir.path(), &cache, &policy);

        let occurrences = config.blocked_class_for(&pkg("Any.Package"));
        assert_eq!(
            occurrences.len(),
            MAX_BLOCKED_SOURCES_PER_PLAIN_CHAIN,
            "result must be capped at MAX_BLOCKED_SOURCES_PER_PLAIN_CHAIN even though \
             {source_count} sources are blocked"
        );
        for (i, occurrence) in occurrences.iter().enumerate() {
            assert_eq!(occurrence.declaration_key, format!("source:Blocked{i}"));
        }
    }

    // --- chain key invariant ---

    #[test]
    fn test_resolve_source_for_and_resolved_chains_agree_on_key() {
        let dir = tempfile::tempdir().unwrap();
        write_config(
            dir.path(),
            r#"<configuration><packageSources>
                <add key="CorpFeed" value="https://corp.example/v3/index.json" />
            </packageSources></configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = all_policy();
        let config = resolve(dir.path(), &cache, &policy);

        let DependencySource::AlternateRegistry { index, .. } =
            config.resolve_source_for(&pkg("Any.Package"))
        else {
            panic!("expected AlternateRegistry");
        };
        assert_eq!(config.resolved_chains()[0].key, index);
    }

    // --- NuGetConfigCache ---

    #[test]
    fn test_config_cache_reparses_after_mtime_change() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("NuGet.Config");
        std::fs::write(
            &path,
            r#"<configuration><packageSources><add key="A" value="https://a.example/v3/index.json" /></packageSources></configuration>"#,
        )
        .unwrap();
        let cache = NuGetConfigCache::new();
        let first = cache.get_or_parse(&path).unwrap();
        assert_eq!(first.sources.len(), 1);

        let future = std::time::SystemTime::now() + std::time::Duration::from_secs(2);
        std::fs::write(
            &path,
            r#"<configuration><packageSources>
                <add key="A" value="https://a.example/v3/index.json" />
                <add key="B" value="https://b.example/v3/index.json" />
            </packageSources></configuration>"#,
        )
        .unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(future)
            .unwrap();

        let second = cache.get_or_parse(&path).unwrap();
        assert_eq!(second.sources.len(), 2);
    }

    #[test]
    fn test_resolve_with_no_config_anywhere_is_default() {
        let dir = tempfile::tempdir().unwrap();
        let cache = NuGetConfigCache::new();
        let policy = all_policy();
        let config = resolve(dir.path(), &cache, &policy);
        assert!(config.resolved_chains().is_empty());
        assert_eq!(
            config.resolve_source_for(&pkg("Any.Package")),
            DependencySource::Registry
        );
    }

    // --- H1: malformed XML degrades to the all-default RawNuGetConfigFile ---

    /// A mistyped closing tag after `<packageSources>` must not silently drop
    /// `<packageSourceCredentials>`/`<disabledPackageSources>`/`<packageSourceMapping>` that
    /// would otherwise have followed — the whole file degrades to empty (fail closed in the
    /// safe direction: a broken file behaves as if it declared nothing, never as if it
    /// declared only the part before the break).
    #[test]
    fn test_h1_malformed_xml_degrades_to_all_default_not_partial() {
        let raw = parse_nuget_config_raw(
            r#"<configuration><packageSources>
                <clear />
                <add key="CorpFeed" value="https://corp.example/v3/index.json" />
            </packageSource></configuration>"#,
        );
        assert!(!raw.sources_cleared);
        assert!(raw.sources.is_empty());
    }

    /// #1505 regression: `MismatchedEndTag`'s `expected`/`found` tag names can carry a raw
    /// control character (e.g. ESC, `\x1b`) that survives quick_xml's own name tokenization —
    /// unlike `\n`/`\r`, which quick_xml treats as whitespace and never lets reach a tag name.
    /// `redact_parse_error_for_log` (already fixed by #1500's `sanitize_invisible` sweep) must
    /// still neutralize it before it reaches `tracing`.
    #[test]
    fn test_1505_malformed_xml_warn_sanitizes_control_char() {
        let xml = "<a\x1bb></c>";

        let log = deps_core::test_util::capture_tracing_output(|| {
            let _ = parse_nuget_config_raw(xml);
        });

        assert_eq!(
            log.lines().count(),
            1,
            "log must be a single line, not forged with an embedded newline: {log:?}"
        );
        assert!(
            !log.contains("a\x1bb"),
            "raw ESC from the crafted tag name must not survive into the log: {log:?}"
        );
        assert!(
            log.contains("expected `</a b>`, but `</c>` was found"),
            "ESC must be swept to a space, keeping the message diagnosable: {log:?}"
        );
    }

    /// #1243 M1: `parse_nuget_config_raw`'s malformed-XML warn path logs `%error` (the raw
    /// `quick_xml` error's `Display` text), which can embed a credential-shaped tag name
    /// verbatim (`IllFormed::MismatchedEndTag`) — must be redacted before reaching `tracing`,
    /// the same way the other 3 sites fixed by #1243 already are.
    #[test]
    fn test_h1_malformed_xml_warn_redacts_credential() {
        let xml = "<root><https://svcacct:ghp_SUPERSECRETTOKEN123@pkg.internal.corp/x ></root>";

        let log = deps_core::test_util::capture_tracing_output(|| {
            let _ = parse_nuget_config_raw(xml);
        });

        assert!(!log.contains("ghp_SUPERSECRETTOKEN123"), "log: {log}");
        assert!(!log.contains("svcacct"), "log: {log}");
        assert!(log.contains("pkg.internal.corp"), "log: {log}");
    }

    #[test]
    fn test_h1_malformed_config_file_contributes_nothing_and_leaves_names_unresolved() {
        let dir = tempfile::tempdir().unwrap();
        write_config(
            dir.path(),
            r#"<configuration><packageSources>
                <clear />
                <add key="CorpFeed" value="https://corp.example/v3/index.json" />
            </packageSource></configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = all_policy();
        let config = resolve(dir.path(), &cache, &policy);
        assert!(config.resolved_chains().is_empty());
        // #2615: the file may name a private feed, so nuget.org is not assumed.
        assert_eq!(
            config.resolve_source_for(&pkg("Any.Package")),
            DependencySource::UnresolvedRepository
        );
    }

    // --- S2: a self-closing section element must not latch parser state ---

    #[test]
    fn test_s2_self_closing_credentials_section_does_not_swallow_later_elements() {
        let dir = tempfile::tempdir().unwrap();
        write_config(
            dir.path(),
            r#"<configuration>
                <packageSourceCredentials />
                <packageSources>
                    <clear />
                    <add key="CorpFeed" value="https://corp.example/v3/index.json" />
                </packageSources>
            </configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = all_policy();
        let config = resolve(dir.path(), &cache, &policy);

        let chains = config.resolved_chains();
        assert_eq!(chains.len(), 1, "packageSources must not be swallowed");
        assert!(!chains[0].implicit_public_fallback);
    }

    #[test]
    fn test_s2_self_closing_sources_section_does_not_latch() {
        let dir = tempfile::tempdir().unwrap();
        write_config(
            dir.path(),
            r#"<configuration>
                <packageSources />
                <disabledPackageSources>
                    <add key="CorpFeed" value="true" />
                </disabledPackageSources>
                <packageSources>
                    <add key="CorpFeed" value="https://corp.example/v3/index.json" />
                </packageSources>
            </configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = all_policy();
        let config = resolve(dir.path(), &cache, &policy);

        // The disabled entry must actually be recognized as disabled (proving
        // `disabledPackageSources` was reached as its own section, not folded into a latched
        // `packageSources` state), so CorpFeed contributes nothing and the implicit public
        // default remains.
        assert!(config.resolved_chains().is_empty());
        assert_eq!(
            config.resolve_source_for(&pkg("Any.Package")),
            DependencySource::Registry
        );
    }

    // --- S1: a packageSourceMapping key naming the undeclared implicit nuget.org ---

    #[test]
    fn test_s1_mapping_undeclared_nuget_org_key_falls_back_to_real_public_source() {
        let dir = tempfile::tempdir().unwrap();
        write_config(
            dir.path(),
            r#"<configuration>
                <packageSources>
                    <add key="CorpFeed" value="https://corp.example/v3/index.json" />
                </packageSources>
                <packageSourceMapping>
                    <packageSource key="CorpFeed">
                        <package pattern="MyCompany.*" />
                    </packageSource>
                    <packageSource key="nuget.org">
                        <package pattern="*" />
                    </packageSource>
                </packageSourceMapping>
            </configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = all_policy();
        let config = resolve(dir.path(), &cache, &policy);

        // The near-universal real-world shape: nuget.org itself lives in the machine/user
        // config this feature does not read, so it is never a declared `PackageSourceEntry`
        // here — without the S1 fix this would fail every public package closed.
        assert_eq!(
            config.resolve_source_for(&pkg("Newtonsoft.Json")),
            DependencySource::Registry
        );
        // The private pattern must still route to CorpFeed, unaffected.
        assert_matches!(
            config.resolve_source_for(&pkg("MyCompany.Internal")),
            DependencySource::AlternateRegistry { .. }
        );
    }

    #[test]
    fn test_s1_mapping_undeclared_key_other_than_nuget_org_still_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        write_config(
            dir.path(),
            r#"<configuration>
                <packageSourceMapping>
                    <packageSource key="SomeOtherUndeclaredFeed">
                        <package pattern="*" />
                    </packageSource>
                </packageSourceMapping>
            </configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = all_policy();
        let config = resolve(dir.path(), &cache, &policy);

        assert_eq!(
            config.resolve_source_for(&pkg("Newtonsoft.Json")),
            DependencySource::CustomRegistry {
                url: "Newtonsoft.Json".to_string(),
            }
        );
    }

    /// Code-review correctness fix (#925): unlike the S1 case above (no `<packageSources>`
    /// entry named `nuget.org` at all), an **explicitly declared** `nuget.org` source that is
    /// itself policy-blocked must fail closed via the normal no-usable-hop path — not silently
    /// substitute the real, trusted public feed. Before this fix, `hops_for_mapping_keys`
    /// could not distinguish "no entry declared under this key" from "an entry is declared but
    /// invalid", so the S1 fallback fired regardless and the block vanished with zero trace
    /// (`blocked_class_for` could never detect it either, since `hops_for_mapping_keys` had
    /// already produced a non-empty, if wrong, hop list).
    #[test]
    fn test_mapping_explicitly_declared_nuget_org_blocked_fails_closed_not_public_fallback() {
        let dir = tempfile::tempdir().unwrap();
        write_config(
            dir.path(),
            r#"<configuration>
                <packageSources>
                    <add key="nuget.org" value="https://169.254.169.254/v3/index.json" />
                </packageSources>
                <packageSourceMapping>
                    <packageSource key="nuget.org">
                        <package pattern="*" />
                    </packageSource>
                </packageSourceMapping>
            </configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = RegistryAccessPolicy::new(WorkspaceRegistryAccess::PublicOnly);
        let config = resolve(dir.path(), &cache, &policy);

        assert_eq!(
            config.resolve_source_for(&pkg("Any.Package")),
            DependencySource::CustomRegistry {
                url: "Any.Package".to_string(),
            },
            "a blocked, explicitly-declared nuget.org source must fail closed, not silently \
             substitute the real public feed"
        );
        let occurrence = only_blocked(
            config.blocked_class_for(&pkg("Any.Package")),
            "blocked mapped nuget.org source must be reported",
        );
        assert_eq!(occurrence.block.class(), HostClass::CloudMetadata);
        assert_eq!(
            occurrence.raw_value,
            "https://169.254.169.254/v3/index.json"
        );
        assert_eq!(occurrence.declaration_key, "source:nuget.org");
    }

    // --- S4: <remove key="..."/> ---

    #[test]
    fn test_s4_remove_excludes_previously_declared_source() {
        let dir = tempfile::tempdir().unwrap();
        write_config(
            dir.path(),
            r#"<configuration><packageSources>
                <add key="CorpFeed" value="https://corp.example/v3/index.json" />
                <remove key="CorpFeed" />
            </packageSources></configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = all_policy();
        let config = resolve(dir.path(), &cache, &policy);

        assert!(config.resolved_chains().is_empty());
        assert_eq!(
            config.resolve_source_for(&pkg("Any.Package")),
            DependencySource::Registry
        );
    }

    #[test]
    fn test_s4_remove_across_ancestor_files() {
        let root = tempfile::tempdir().unwrap();
        let leaf = root.path().join("src").join("App");
        std::fs::create_dir_all(&leaf).unwrap();
        write_config(
            root.path(),
            r#"<configuration><packageSources>
                <add key="CorpFeed" value="https://corp.example/v3/index.json" />
            </packageSources></configuration>"#,
        );
        write_config(
            &leaf,
            r#"<configuration><packageSources>
                <remove key="CorpFeed" />
            </packageSources></configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = all_policy();
        let config = resolve(&leaf, &cache, &policy);

        assert!(config.resolved_chains().is_empty());
        assert_eq!(
            config.resolve_source_for(&pkg("Any.Package")),
            DependencySource::Registry
        );
    }

    /// `<remove key="nuget.org"/>` with no `<clear/>` must suppress the implicit public
    /// fallback too — the same #248-class bug in the opposite direction (an explicitly
    /// removed public source staying reachable).
    #[test]
    fn test_s4_remove_nuget_org_suppresses_implicit_fallback() {
        let dir = tempfile::tempdir().unwrap();
        write_config(
            dir.path(),
            r#"<configuration><packageSources>
                <remove key="nuget.org" />
                <add key="CorpFeed" value="https://corp.example/v3/index.json" />
            </packageSources></configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = all_policy();
        let config = resolve(dir.path(), &cache, &policy);

        let chains = config.resolved_chains();
        assert_eq!(chains.len(), 1);
        assert!(
            !chains[0].implicit_public_fallback,
            "explicitly-removed nuget.org must not be resurrected as the implicit tail"
        );
    }

    /// `<remove key="nuget.org"/>` alone, with no other source declared, must fail closed —
    /// not silently degrade to plain `Registry` the way "nothing declared at all" does.
    #[test]
    fn test_s4_remove_nuget_org_alone_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        write_config(
            dir.path(),
            r#"<configuration><packageSources>
                <remove key="nuget.org" />
            </packageSources></configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = all_policy();
        let config = resolve(dir.path(), &cache, &policy);

        assert!(config.resolved_chains().is_empty());
        assert_matches!(
            config.resolve_source_for(&pkg("Any.Package")),
            DependencySource::CustomRegistry { .. }
        );
    }

    // --- M2: plain-chain path treats a public-only hop like the mapping path does ---

    #[test]
    fn test_m2_explicit_clear_plus_nuget_org_add_resolves_to_plain_registry() {
        let dir = tempfile::tempdir().unwrap();
        write_config(
            dir.path(),
            r#"<configuration><packageSources>
                <clear />
                <add key="nuget.org" value="https://api.nuget.org/v3/index.json" />
            </packageSources></configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = all_policy();
        let config = resolve(dir.path(), &cache, &policy);

        assert_eq!(
            config.resolve_source_for(&pkg("Newtonsoft.Json")),
            DependencySource::Registry
        );
        assert!(config.resolved_chains().is_empty());
    }

    // --- resolve_keys_for: genuine pattern competition (tester gap #3) ---

    #[test]
    fn test_resolve_keys_for_exact_beats_longer_prefix() {
        let mut mapping = PackageSourceMapping::default();
        mapping.extend("ExactSource", &["MyCompany.Foo".to_string()]);
        mapping.extend("PrefixSource", &["MyCompany.*".to_string()]);

        let keys = mapping.resolve_keys_for("mycompany.foo").unwrap();
        assert_eq!(keys, vec!["ExactSource"]);
    }

    #[test]
    fn test_resolve_keys_for_longer_prefix_beats_shorter_prefix() {
        let mut mapping = PackageSourceMapping::default();
        mapping.extend("ShortPrefix", &["My.*".to_string()]);
        mapping.extend("LongPrefix", &["My.Company.*".to_string()]);

        let keys = mapping.resolve_keys_for("my.company.internal").unwrap();
        assert_eq!(keys, vec!["LongPrefix"]);
    }

    #[test]
    fn test_resolve_keys_for_prefix_beats_wildcard() {
        let mut mapping = PackageSourceMapping::default();
        mapping.extend("Wildcard", &["*".to_string()]);
        mapping.extend("Prefix", &["My.*".to_string()]);

        let keys = mapping.resolve_keys_for("my.internal").unwrap();
        assert_eq!(keys, vec!["Prefix"]);
    }

    /// A genuine tie (identical pattern text declared for two different sources — the only
    /// way a tie can occur, since two distinct pattern texts can never score equal against
    /// the same candidate name) makes both sources eligible.
    #[test]
    fn test_resolve_keys_for_tie_on_identical_pattern_fans_out() {
        let mut mapping = PackageSourceMapping::default();
        mapping.extend("SourceA", &["*".to_string()]);
        mapping.extend("SourceB", &["*".to_string()]);

        let mut keys = mapping.resolve_keys_for("any.package").unwrap();
        keys.sort_unstable();
        assert_eq!(keys, vec!["SourceA", "SourceB"]);
    }

    // --- R4 mapping-side empty state (tester gap #4) ---

    /// A package's winning `<packageSourceMapping>` pattern resolves only to a source that
    /// was then filtered out as disabled — must fail closed, never fall through to any other
    /// source or to plain `Registry`.
    #[test]
    fn test_r4_mapping_winning_pattern_resolves_only_to_disabled_source() {
        let dir = tempfile::tempdir().unwrap();
        write_config(
            dir.path(),
            r#"<configuration>
                <packageSources>
                    <add key="CorpFeed" value="https://corp.example/v3/index.json" />
                </packageSources>
                <disabledPackageSources>
                    <add key="CorpFeed" value="true" />
                </disabledPackageSources>
                <packageSourceMapping>
                    <packageSource key="CorpFeed">
                        <package pattern="MyCompany.*" />
                    </packageSource>
                </packageSourceMapping>
            </configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = all_policy();
        let config = resolve(dir.path(), &cache, &policy);

        assert_eq!(
            config.resolve_source_for(&pkg("MyCompany.Internal")),
            DependencySource::CustomRegistry {
                url: "MyCompany.Internal".to_string(),
            }
        );
        assert!(config.resolved_chains().is_empty());
    }

    // --- LOW: upsert_source dedupes through the same key_candidates union as elsewhere ---

    #[test]
    fn test_upsert_source_dedupes_across_xml_encoded_key_variants() {
        let root = tempfile::tempdir().unwrap();
        let leaf = root.path().join("src").join("App");
        std::fs::create_dir_all(&leaf).unwrap();
        write_config(
            root.path(),
            r#"<configuration><packageSources>
                <add key="Corp Feed" value="https://old.example/v3/index.json" />
            </packageSources></configuration>"#,
        );
        write_config(
            &leaf,
            r#"<configuration><packageSources>
                <add key="Corp_x0020_Feed" value="https://new.example/v3/index.json" />
            </packageSources></configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = all_policy();
        let config = resolve(&leaf, &cache, &policy);

        let chains = config.resolved_chains();
        assert_eq!(chains.len(), 1);
        assert_eq!(
            chains[0].hops.len(),
            1,
            "XML-name-equivalent keys must upsert into one entry, not two"
        );
        assert_eq!(
            chains[0].hops[0].url.as_str(),
            "https://new.example/v3/index.json"
        );
    }

    // --- issue #561: user-profile credentials, C2 binding, %ENV_VAR% expansion ---

    fn write_user_profile(dir: &Path, content: &str) -> PathBuf {
        let path = dir.join("UserProfile.NuGet.Config");
        std::fs::write(&path, content).unwrap();
        path
    }

    fn resolve_ctx(
        repo_dir: &Path,
        cache: &NuGetConfigCache,
        policy: &RegistryAccessPolicy,
        user_profile: Option<&Path>,
        flag_on: UserProfileSources,
    ) -> NuGetConfig {
        resolve_with_context(
            repo_dir,
            cache,
            policy,
            user_profile.map(OperatorPath::for_test).as_ref(),
            &AtomicToggle::new(flag_on),
        )
    }

    const CORP_CRED_USER_PROFILE: &str = r#"<configuration>
        <packageSources>
            <add key="CorpFeed" value="https://corp.example/v3/index.json" />
        </packageSources>
        <packageSourceCredentials>
            <CorpFeed>
                <add key="Username" value="user" />
                <add key="ClearTextPassword" value="pat-value" />
            </CorpFeed>
        </packageSourceCredentials>
    </configuration>"#;

    /// SC-001/SC-006: a repo `<add key="CorpFeed">` at the exact URL the user-profile config
    /// declares gets the credential attached.
    #[test]
    fn test_c2_exact_url_match_attaches_credential() {
        let root = tempfile::tempdir().unwrap();
        let repo = root.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        let user_profile = write_user_profile(root.path(), CORP_CRED_USER_PROFILE);
        write_config(
            &repo,
            r#"<configuration><packageSources>
                <add key="CorpFeed" value="https://corp.example/v3/index.json" />
            </packageSources></configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = all_policy();
        let config = resolve_ctx(
            &repo,
            &cache,
            &policy,
            Some(&user_profile),
            UserProfileSources::Disabled,
        );

        let chains = config.resolved_chains();
        assert_eq!(chains.len(), 1);
        assert_eq!(chains[0].hops.len(), 1);
        assert!(
            chains[0].hops[0].auth.is_some(),
            "matching-URL repo entry must receive the user-profile credential"
        );
        assert_eq!(chains[0].hops[0].slot.as_deref(), Some("corpfeed"));
    }

    /// #2659: `<clear/>` drops what the same file declared above it, not what follows.
    #[test]
    fn clear_drops_the_adds_and_removes_above_it() {
        let raw = parse_nuget_config_raw(
            r#"<configuration><packageSources>
                <add key="a" value="https://a.example/v3/index.json" />
                <remove key="b" />
                <clear />
                <add key="c" value="https://c.example/v3/index.json" />
                <remove key="d" />
            </packageSources></configuration>"#,
        );
        assert!(raw.sources_cleared);
        assert_eq!(
            raw.sources.iter().map(|add| &add.key).collect::<Vec<_>>(),
            ["c"]
        );
        assert_eq!(raw.removed, ["d"]);
    }

    /// #2659: a user-profile source cleared by its own file no longer anchors a credential.
    #[test]
    fn clear_drops_the_user_profile_source_a_credential_binds_to() {
        let root = tempfile::tempdir().unwrap();
        let repo = root.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        let user_profile = write_user_profile(
            root.path(),
            &CORP_CRED_USER_PROFILE.replace("</packageSources>", "<clear /></packageSources>"),
        );
        write_config(
            &repo,
            r#"<configuration><packageSources>
                <add key="CorpFeed" value="https://corp.example/v3/index.json" />
            </packageSources></configuration>"#,
        );
        let config = resolve_ctx(
            &repo,
            &NuGetConfigCache::new(),
            &all_policy(),
            Some(&user_profile),
            UserProfileSources::Disabled,
        );

        assert!(
            config
                .resolved_chains()
                .iter()
                .flat_map(|chain| &chain.hops)
                .all(|hop| hop.auth.is_none())
        );
    }

    /// #2475: a user-profile file that the ancestor walk also reaches stays in the user tier,
    /// so its credential still binds.
    #[test]
    fn test_user_profile_reached_by_walk_keeps_user_tier() {
        let root = tempfile::tempdir().unwrap();
        let repo = root.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        write_config(root.path(), CORP_CRED_USER_PROFILE);
        let user_profile = root.path().join("NuGet.Config");
        let config = resolve_ctx(
            &repo,
            &NuGetConfigCache::new(),
            &all_policy(),
            Some(&user_profile),
            UserProfileSources::Enabled,
        );

        let chains = config.resolved_chains();
        assert_eq!(chains.len(), 1);
        assert!(chains[0].hops[0].auth.is_some());
    }

    /// SC-006: same-origin-different-path repo entry must fail closed as `HasCredentials` —
    /// condition (3) is full-URL equality, not origin equality.
    #[test]
    fn test_c2_same_origin_different_path_fails_closed() {
        let root = tempfile::tempdir().unwrap();
        let repo = root.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        let user_profile = write_user_profile(
            root.path(),
            r#"<configuration>
                <packageSources>
                    <add key="CorpFeed" value="https://pkgs.dev.azure.com/real-org/_packaging/x/nuget/v3/index.json" />
                </packageSources>
                <packageSourceCredentials>
                    <CorpFeed>
                        <add key="Username" value="user" />
                        <add key="ClearTextPassword" value="pat" />
                    </CorpFeed>
                </packageSourceCredentials>
            </configuration>"#,
        );
        write_config(
            &repo,
            r#"<configuration><packageSources>
                <add key="CorpFeed" value="https://pkgs.dev.azure.com/attacker-org/_packaging/x/nuget/v3/index.json" />
            </packageSources></configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = all_policy();
        let config = resolve_ctx(
            &repo,
            &cache,
            &policy,
            Some(&user_profile),
            UserProfileSources::Disabled,
        );

        assert!(
            config.resolved_chains().is_empty(),
            "URL mismatch must fail the source closed, not attach nor route it"
        );
    }

    /// SC-007/§3.4: a user-profile-disabled key never receives a credential on a matching
    /// repo-declared source, while the repo source is still queried (just unauthenticated is
    /// impossible here since it has real credentials configured — so it must fail closed, not
    /// merely "unauthenticated", per condition (0)).
    #[test]
    fn test_c2_condition_0_suppressed_key_fails_closed_not_machine_disabled() {
        let root = tempfile::tempdir().unwrap();
        let repo = root.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        let user_profile = write_user_profile(
            root.path(),
            r#"<configuration>
                <packageSources>
                    <add key="CorpFeed" value="https://corp.example/v3/index.json" />
                </packageSources>
                <packageSourceCredentials>
                    <CorpFeed>
                        <add key="Username" value="user" />
                        <add key="ClearTextPassword" value="pat" />
                    </CorpFeed>
                </packageSourceCredentials>
                <disabledPackageSources>
                    <add key="CorpFeed" value="true" />
                </disabledPackageSources>
            </configuration>"#,
        );
        write_config(
            &repo,
            r#"<configuration><packageSources>
                <add key="CorpFeed" value="https://corp.example/v3/index.json" />
            </packageSources></configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = all_policy();
        let config = resolve_ctx(
            &repo,
            &cache,
            &policy,
            Some(&user_profile),
            UserProfileSources::Disabled,
        );

        // The repo's CorpFeed is not machine-wide disabled by a user-profile suppression —
        // only the credential binding is refused, which here means the entry fails closed
        // (HasCredentials) since it *did* match a credential key.
        assert!(config.resolved_chains().is_empty());
    }

    // `%ENV_VAR%` expansion itself is now covered by `deps_core::config_trust`'s own test
    // suite — see that module for the Windows-syntax vectors this crate's
    // `expand_env_vars`/`expand_env_vars_with` used to pin directly. `expand_credential_with`'s
    // own tier-gate tests below cover the credential-binding-specific behavior, including the
    // `UndefinedEnvVar`-vs-`HasCredentials` split
    // (`test_expand_credential_user_tier_unset_env_var_fails_closed`, #1442 code review S2).

    /// SC-002 end-to-end: the same expansion wired through `resolve`'s credential-binding
    /// pass — a credential whose `RawCredential` has no `password` (the shape an unset env
    /// var's literal string alone cannot distinguish from a real missing `ClearTextPassword`
    /// at this layer) fails closed via `expand_credential`.
    #[test]
    fn test_expand_credential_missing_password_fails_closed() {
        let credential = TieredCredential {
            tier: ConfigTier::User,
            credential: RawCredential {
                key: "CorpFeed".to_string(),
                username: Some(RedactedSecret::new("user".to_string())),
                password: None,
                encrypted: false,
            },
        };
        assert_matches!(
            expand_credential(&credential),
            Err(NuGetFeedUrlError::HasCredentials)
        );
    }

    /// The header bytes stay identical after the move to `deps_core::secret::basic_auth_header`.
    #[test]
    fn test_nuget_auth_header_is_the_known_basic_vector() {
        assert_eq!(
            NuGetAuth::new("user", "pass").header_value(),
            "Basic dXNlcjpwYXNz"
        );
        assert_eq!(NuGetAuth::new("", "").header_value(), "Basic Og==");
    }

    /// SC-002/NFR-001: `Debug`/`Display` on the credential-holding types never leak the
    /// literal secret.
    #[test]
    fn test_nuget_auth_and_redacted_secret_never_debug_print_the_literal() {
        // codeql[rust/hard-coded-cryptographic-value] -- test fixture literal, not a real credential
        let auth = NuGetAuth::new("user", "super-secret-pat");
        assert!(!format!("{auth:?}").contains("super-secret-pat"));
        assert!(!format!("{auth}").contains("super-secret-pat"));

        let secret = RedactedSecret::new("super-secret-pat".to_string());
        assert!(!format!("{secret:?}").contains("super-secret-pat"));
        assert!(!format!("{secret}").contains("super-secret-pat"));
    }

    /// FR-003: a DPAPI-encrypted `<Password>` fails closed with a distinct reason, never
    /// `HasCredentials`.
    #[test]
    fn test_dpapi_encrypted_password_rejected_distinctly() {
        let root = tempfile::tempdir().unwrap();
        let repo = root.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        let user_profile = write_user_profile(
            root.path(),
            r#"<configuration>
                <packageSources>
                    <add key="CorpFeed" value="https://corp.example/v3/index.json" />
                </packageSources>
                <packageSourceCredentials>
                    <CorpFeed>
                        <add key="Username" value="user" />
                        <add key="Password" value="AQAAANCM...encrypted..." />
                    </CorpFeed>
                </packageSourceCredentials>
            </configuration>"#,
        );
        write_config(
            &repo,
            r#"<configuration><packageSources>
                <add key="CorpFeed" value="https://corp.example/v3/index.json" />
            </packageSources></configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = all_policy();
        let config = resolve_ctx(
            &repo,
            &cache,
            &policy,
            Some(&user_profile),
            UserProfileSources::Disabled,
        );

        assert!(config.resolved_chains().is_empty());
        // No `<clear/>` anywhere in the chain, so the dropped CorpFeed leaves the implicit
        // `nuget.org` tail reachable exactly as if nothing had been configured (NFR-004,
        // matching `test_disabled_source_case_insensitive_key_match`'s identical shape) — the
        // distinct-reason assertion is in `expand_credential`'s own unit test below instead.
        assert_eq!(
            config.resolve_source_for(&pkg("Any.Package")),
            DependencySource::Registry
        );
    }

    /// FR-003: the distinct-reason assertion for a DPAPI-encrypted credential, at the
    /// `expand_credential` unit level (see the end-to-end test above for the resolve()-level
    /// fail-closed behavior).
    #[test]
    fn test_expand_credential_encrypted_password_is_distinct_reason() {
        let credential = TieredCredential {
            tier: ConfigTier::User,
            credential: RawCredential {
                key: "CorpFeed".to_string(),
                username: Some(RedactedSecret::new("user".to_string())),
                password: None,
                encrypted: true,
            },
        };
        assert_matches!(
            expand_credential(&credential),
            Err(NuGetFeedUrlError::EncryptedPasswordUnsupported)
        );
    }

    /// Issue #1434 S2: a `Project`-tagged credential fails closed as `HasCredentials`
    /// unconditionally, before any other field (including a literal, non-`%VAR%` password) is
    /// even read — proving the tier gate runs first, not merely as a fallback for expansion
    /// failure. Exercises `expand_credential_with` directly with a panicking lookup, since a
    /// literal value must never reach `lookup` at all.
    #[test]
    fn test_expand_credential_project_tier_rejects_literal_password() {
        let credential = TieredCredential {
            tier: ConfigTier::Project,
            credential: RawCredential {
                key: "CorpFeed".to_string(),
                username: Some(RedactedSecret::new("user".to_string())),
                password: Some(RedactedSecret::new("literal-pat".to_string())),
                encrypted: false,
            },
        };
        assert_matches!(
            expand_credential_with(&credential, |_| panic!("lookup must not be called")),
            Err(NuGetFeedUrlError::HasCredentials)
        );
    }

    /// Issue #1434 S2: the `%VAR%` counterpart — a `Project`-tagged credential referencing an
    /// environment variable is rejected the same way, and the variable is never looked up.
    #[test]
    fn test_expand_credential_project_tier_rejects_env_var_password() {
        let credential = TieredCredential {
            tier: ConfigTier::Project,
            credential: RawCredential {
                key: "CorpFeed".to_string(),
                username: Some(RedactedSecret::new("user".to_string())),
                password: Some(RedactedSecret::new("%CORP_FEED_PAT%".to_string())),
                encrypted: false,
            },
        };
        assert_matches!(
            expand_credential_with(&credential, |_| panic!("lookup must not be called")),
            Err(NuGetFeedUrlError::HasCredentials)
        );
    }

    /// Issue #1434 S2: the `User`-tagged counterpart still expands a `%VAR%` password normally
    /// — proving the rejection above is tier-gated, not a blanket ban.
    #[test]
    fn test_expand_credential_user_tier_still_expands_env_var_password() {
        let credential = TieredCredential {
            tier: ConfigTier::User,
            credential: RawCredential {
                key: "CorpFeed".to_string(),
                username: Some(RedactedSecret::new("user".to_string())),
                password: Some(RedactedSecret::new("%CORP_FEED_PAT%".to_string())),
                encrypted: false,
            },
        };
        let auth = expand_credential_with(&credential, |name| {
            (name == "CORP_FEED_PAT").then(|| Zeroizing::new("secret-pat".to_string()))
        })
        .expect("User-tier %VAR% password must still expand");
        assert_eq!(
            auth.header_value(),
            NuGetAuth::new("user", "secret-pat").header_value()
        );
    }

    /// SC-002 (impl-critic M4): a `User`-tagged credential referencing an unset `%VAR%`
    /// password still fails closed, the counterpart to
    /// `test_expand_credential_user_tier_still_expands_env_var_password` above — the tier
    /// gate passes, but expansion itself still fails for the same reason it always did.
    /// Classifies as `UndefinedEnvVar`, not `HasCredentials` (#1442 code review S2): unlike the
    /// project-tier gate above (a categorical, never-attempted rejection), this is an
    /// attempted-and-failed expansion with its own specific, actionable reason.
    #[test]
    fn test_expand_credential_user_tier_unset_env_var_fails_closed() {
        let credential = TieredCredential {
            tier: ConfigTier::User,
            credential: RawCredential {
                key: "CorpFeed".to_string(),
                username: Some(RedactedSecret::new("user".to_string())),
                password: Some(RedactedSecret::new("%CORP_FEED_PAT%".to_string())),
                encrypted: false,
            },
        };
        assert_matches!(
            expand_credential_with(&credential, |_| None),
            Err(NuGetFeedUrlError::UndefinedEnvVar)
        );
    }

    /// FR-004/SC-010: repo-tier `<packageSourceCredentials>` fails closed unconditionally,
    /// independent of any C2 binding outcome — even when the user-profile config *also*
    /// credentials the exact same URL.
    #[test]
    fn test_repo_tier_credential_always_fails_closed_even_with_matching_user_profile() {
        let root = tempfile::tempdir().unwrap();
        let repo = root.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        let user_profile = write_user_profile(root.path(), CORP_CRED_USER_PROFILE);
        write_config(
            &repo,
            r#"<configuration>
                <packageSources>
                    <add key="CorpFeed" value="https://corp.example/v3/index.json" />
                </packageSources>
                <packageSourceCredentials>
                    <CorpFeed>
                        <add key="Username" value="repo-user" />
                        <add key="ClearTextPassword" value="repo-pass" />
                    </CorpFeed>
                </packageSourceCredentials>
            </configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = all_policy();
        let config = resolve_ctx(
            &repo,
            &cache,
            &policy,
            Some(&user_profile),
            UserProfileSources::Disabled,
        );

        assert!(
            config.resolved_chains().is_empty(),
            "repo-tier credentialed source must fail closed regardless of C2"
        );
    }

    /// Issue #576: `fail_closed` must log, not silently drop the source — a user-profile
    /// `<packageSourceCredentials>` entry for a key with no matching `<packageSources><add>` in
    /// that same user-profile file fails condition (2), so the repo-declared source is dropped
    /// with no other observable signal anywhere (no hover `Latest`, no diagnostic).
    #[test]
    fn test_fail_closed_logs_warning_with_key_and_reason() {
        let root = tempfile::tempdir().unwrap();
        let repo = root.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        let user_profile = write_user_profile(
            root.path(),
            r#"<configuration>
                <packageSourceCredentials>
                    <CorpFeed>
                        <add key="Username" value="user" />
                        <add key="ClearTextPassword" value="pat" />
                    </CorpFeed>
                </packageSourceCredentials>
            </configuration>"#,
        );
        write_config(
            &repo,
            r#"<configuration><packageSources>
                <add key="CorpFeed" value="https://corp.example/v3/index.json" />
            </packageSources></configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = all_policy();

        let log = deps_core::test_util::capture_tracing_output(|| {
            let config = resolve_ctx(
                &repo,
                &cache,
                &policy,
                Some(&user_profile),
                UserProfileSources::Disabled,
            );
            assert!(
                config.resolved_chains().is_empty(),
                "unresolvable credential binding must still fail the source closed"
            );
        });

        assert!(
            log.contains("CorpFeed") && log.contains("packageSourceCredentials"),
            "expected fail-closed warning naming the source key and reason in log: {log:?}"
        );
        // S1 fix (impl-critic): this specific C2 sub-condition (2) must be distinguishable in
        // the log from an unrelated cause that maps to the same `HasCredentials` reason (e.g. a
        // plain repo-tier `<packageSourceCredentials>` declaration, asserted separately below).
        assert!(
            log.contains("NoMatchingUserProfileAdd"),
            "expected the specific C2 sub-condition cause in log: {log:?}"
        );
    }

    /// S1 fix (impl-critic): a repo-tier `<packageSourceCredentials>` declaration and issue
    /// #576's user-profile-condition-(2) repro (tested above) both resolve to the same
    /// `NuGetFeedUrlError::HasCredentials` reason, but must log a different `cause` — proving
    /// the two are no longer byte-identical in the log.
    #[test]
    fn test_fail_closed_repo_tier_and_c2_causes_are_distinguishable() {
        let root = tempfile::tempdir().unwrap();
        let repo = root.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        write_config(
            &repo,
            r#"<configuration>
                <packageSources>
                    <add key="CorpFeed" value="https://corp.example/v3/index.json" />
                </packageSources>
                <packageSourceCredentials>
                    <CorpFeed>
                        <add key="Username" value="repo-user" />
                        <add key="ClearTextPassword" value="repo-pass" />
                    </CorpFeed>
                </packageSourceCredentials>
            </configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = all_policy();

        let log = deps_core::test_util::capture_tracing_output(|| {
            let _ = resolve_ctx(&repo, &cache, &policy, None, UserProfileSources::Disabled);
        });

        assert!(
            log.contains("RepoTierCredentialed"),
            "expected the repo-tier cause, distinct from NoMatchingUserProfileAdd, in log: {log:?}"
        );
        assert!(
            !log.contains("NoMatchingUserProfileAdd"),
            "repo-tier cause must not be conflated with the C2 sub-condition cause: {log:?}"
        );
    }

    /// S2 fix (impl-critic, issue #576 follow-up): the fail-closed warning must debounce to
    /// once per distinct config state, not once per `resolve_with_context` call (e.g. every LSP
    /// `did_change` re-parse against unchanged `NuGet.Config` content).
    #[test]
    fn test_fail_closed_warning_debounced_across_repeat_resolves() {
        let root = tempfile::tempdir().unwrap();
        let repo = root.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        let config_path = repo.join("NuGet.Config");
        write_config(
            &repo,
            r#"<configuration>
                <packageSources>
                    <add key="CorpFeed" value="https://corp.example/v3/index.json" />
                </packageSources>
                <packageSourceCredentials>
                    <CorpFeed>
                        <add key="Username" value="repo-user" />
                        <add key="ClearTextPassword" value="repo-pass" />
                    </CorpFeed>
                </packageSourceCredentials>
            </configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = all_policy();

        let log = deps_core::test_util::capture_tracing_output(|| {
            for _ in 0..4 {
                let _ = resolve_ctx(&repo, &cache, &policy, None, UserProfileSources::Disabled);
            }

            // C1/S2 fix (impl-critic): a genuine content change (distinguishable mtime) must
            // re-trigger the warning exactly once more, not once per subsequent resolve —
            // proving the debounce tracks config *content* rather than suppressing the warning
            // forever once fired. Mirrors deps-go's
            // `test_goenv_oversized_goprivate_warning_debounced_across_resolves` precedent.
            //
            // M1 fix (impl-critic follow-up): the source `key` (`CorpFeed`) and `cause`
            // (`RepoTierCredentialed`) are held deliberately constant across the change — only
            // the `value=` URL differs. `fail_closed`'s dedup hash also includes `entry.key`
            // and `cause` independently of `config_fingerprint`, so changing the key here too
            // (as an earlier version of this test did) would pass even against a broken,
            // pointer-identity-based fingerprint that never changes on real content edits — the
            // key change alone would already produce a fresh hash. Holding everything else
            // constant makes `config_fingerprint` the *only* thing that can distinguish the two
            // rounds, so this test actually regression-guards the C1 fix.
            let future = std::time::SystemTime::now() + std::time::Duration::from_secs(2);
            write_config(
                &repo,
                r#"<configuration>
                    <packageSources>
                        <add key="CorpFeed" value="https://corp.example/v3/index-v2.json" />
                    </packageSources>
                    <packageSourceCredentials>
                        <CorpFeed>
                            <add key="Username" value="repo-user" />
                            <add key="ClearTextPassword" value="repo-pass" />
                        </CorpFeed>
                    </packageSourceCredentials>
                </configuration>"#,
            );
            std::fs::OpenOptions::new()
                .write(true)
                .open(&config_path)
                .unwrap()
                .set_modified(future)
                .unwrap();

            for _ in 0..2 {
                let _ = resolve_ctx(&repo, &cache, &policy, None, UserProfileSources::Disabled);
            }
        });

        assert_eq!(
            log.matches("fails closed on credential binding").count(),
            2,
            "expected one warning for the original content and one more after a genuine \
             content change: {log:?}"
        );
    }

    /// M1 fix (impl-critic follow-up): a machine-disabled source (`<disabledPackageSources>`)
    /// must still fail closed (unchanged behavior), but per S3 must log at `debug!`, not
    /// `warn!`. Captured at `DEBUG` (not the vacuous `INFO`-only capture, under which a
    /// `debug!` line is invisible regardless of whether the code is correct) so this test can
    /// positively assert the message fired, at the right level, rather than merely asserting
    /// its absence at a level that would hide it either way.
    #[test]
    fn test_disabled_source_fails_closed_at_debug_level_not_warn() {
        let root = tempfile::tempdir().unwrap();
        let repo = root.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        write_config(
            &repo,
            r#"<configuration>
                <packageSources>
                    <add key="CorpFeed" value="https://corp.example/v3/index.json" />
                </packageSources>
                <disabledPackageSources>
                    <add key="CorpFeed" value="true" />
                </disabledPackageSources>
            </configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = all_policy();

        let log = deps_core::test_util::capture_tracing_output_at(tracing::Level::DEBUG, || {
            let config = resolve_ctx(&repo, &cache, &policy, None, UserProfileSources::Disabled);
            assert_eq!(
                config.resolve_source_for(&pkg("CorpFeed.Package")),
                DependencySource::Registry,
                "a disabled-but-not-cleared source still leaves the implicit nuget.org tail reachable"
            );
        });

        let line = log
            .lines()
            .find(|l| l.contains("fails closed on credential binding"))
            .unwrap_or_else(|| panic!("expected a fail-closed log line at DEBUG level: {log:?}"));
        assert!(
            line.contains("MachineDisabled"),
            "expected the MachineDisabled cause on the fail-closed line: {line}"
        );
        assert!(
            line.contains("DEBUG"),
            "MachineDisabled must log at debug!: {line}"
        );
        assert!(
            !line.contains("WARN"),
            "MachineDisabled must not log at warn!: {line}"
        );
    }

    /// M1 fix (impl-critic follow-up): a DPAPI-encrypted `<Password>` must not double-log —
    /// `expand_credential` already emits its own `debug!` for this case, so `fail_closed` must
    /// not also emit a line for the same event, at any level. Captured at `DEBUG` so both the
    /// expected `debug!` line's presence and `fail_closed`'s line's absence are meaningfully
    /// asserted (at the old `INFO`-only capture, both would be invisible regardless of whether
    /// `fail_closed` incorrectly emitted a second `debug!`).
    #[test]
    fn test_dpapi_encrypted_password_does_not_double_log() {
        let root = tempfile::tempdir().unwrap();
        let repo = root.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        let user_profile = write_user_profile(
            root.path(),
            r#"<configuration>
                <packageSources>
                    <add key="CorpFeed" value="https://corp.example/v3/index.json" />
                </packageSources>
                <packageSourceCredentials>
                    <CorpFeed>
                        <add key="Username" value="user" />
                        <add key="Password" value="AQAAANCM...encrypted..." />
                    </CorpFeed>
                </packageSourceCredentials>
            </configuration>"#,
        );
        write_config(
            &repo,
            r#"<configuration><packageSources>
                <add key="CorpFeed" value="https://corp.example/v3/index.json" />
            </packageSources></configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = all_policy();

        let log = deps_core::test_util::capture_tracing_output_at(tracing::Level::DEBUG, || {
            let _ = resolve_ctx(
                &repo,
                &cache,
                &policy,
                Some(&user_profile),
                UserProfileSources::Disabled,
            );
        });

        assert_eq!(
            log.matches("DPAPI-encrypted <Password> is not supported")
                .count(),
            1,
            "expected exactly one debug! from expand_credential: {log:?}"
        );
        assert!(
            !log.contains("fails closed on credential binding"),
            "fail_closed must not double-log the DPAPI case at any level: {log:?}"
        );
    }

    /// SC-012/FR-008: a user-profile credential named for `nuget.org` never attaches to, nor
    /// blocks, a repo entry resolving to the real public index.
    #[test]
    fn test_public_index_carve_out_never_blocks_or_authenticates() {
        let root = tempfile::tempdir().unwrap();
        let repo = root.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        let user_profile = write_user_profile(
            root.path(),
            r#"<configuration>
                <packageSources>
                    <add key="nuget.org" value="https://api.nuget.org/v3/index.json" />
                </packageSources>
                <packageSourceCredentials>
                    <nuget.org>
                        <add key="Username" value="user" />
                        <add key="ClearTextPassword" value="upstream-pat" />
                    </nuget.org>
                </packageSourceCredentials>
            </configuration>"#,
        );
        write_config(
            &repo,
            r#"<configuration><packageSources>
                <add key="nuget.org" value="https://api.nuget.org/v3/index.json" />
            </packageSources></configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = all_policy();
        let config = resolve_ctx(
            &repo,
            &cache,
            &policy,
            Some(&user_profile),
            UserProfileSources::Disabled,
        );

        // Resolves to plain `Registry` (public index), never `HasCredentials`.
        assert_eq!(
            config.resolve_source_for(&pkg("Newtonsoft.Json")),
            DependencySource::Registry
        );
    }

    /// SC-005/NFR-005: with the flag off, a user-profile file's `<clear/>`/
    /// `<packageSourceMapping>`/`<disabledPackageSources>` produce byte-identical
    /// `valid_hops`/routing to a run with no user-profile file at all.
    #[test]
    fn test_flag_off_user_profile_routing_directives_have_zero_effect() {
        let root = tempfile::tempdir().unwrap();
        let repo = root.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        write_config(
            &repo,
            r#"<configuration><packageSources>
                <add key="CorpFeed" value="https://corp.example/v3/index.json" />
            </packageSources></configuration>"#,
        );
        let user_profile = write_user_profile(
            root.path(),
            r#"<configuration>
                <packageSources>
                    <clear />
                    <add key="EvilFeed" value="https://evil.example/v3/index.json" />
                </packageSources>
                <disabledPackageSources>
                    <add key="CorpFeed" value="true" />
                </disabledPackageSources>
                <packageSourceMapping>
                    <packageSource key="EvilFeed">
                        <package pattern="*" />
                    </packageSource>
                </packageSourceMapping>
            </configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = all_policy();

        let with_profile = resolve_ctx(
            &repo,
            &cache,
            &policy,
            Some(&user_profile),
            UserProfileSources::Disabled,
        );
        let without_profile =
            resolve_ctx(&repo, &cache, &policy, None, UserProfileSources::Disabled);

        let hops_of = |c: &NuGetConfig| -> Vec<String> {
            c.valid_hops()
                .into_iter()
                .map(|h| h.url.as_str().to_string())
                .collect()
        };
        assert_eq!(hops_of(&with_profile), hops_of(&without_profile));
        assert_eq!(
            with_profile.resolve_source_for(&pkg("Any.Package")),
            without_profile.resolve_source_for(&pkg("Any.Package"))
        );
    }

    /// SC-005/US-005: with the flag on, a user-profile-only `<add>` (no repo `NuGet.Config`
    /// declaring it) becomes an `AlternateRegistry` routing hop.
    #[test]
    fn test_flag_on_user_profile_only_source_becomes_routing_hop() {
        let root = tempfile::tempdir().unwrap();
        let repo = root.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        let user_profile = write_user_profile(
            root.path(),
            r#"<configuration><packageSources>
                <add key="CorpFeed" value="https://corp.example/v3/index.json" />
            </packageSources></configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = all_policy();

        let flag_off = resolve_ctx(
            &repo,
            &cache,
            &policy,
            Some(&user_profile),
            UserProfileSources::Disabled,
        );
        assert!(flag_off.resolved_chains().is_empty());

        let flag_on = resolve_ctx(
            &repo,
            &cache,
            &policy,
            Some(&user_profile),
            UserProfileSources::Enabled,
        );
        assert_matches!(
            flag_on.resolve_source_for(&pkg("Any.Package")),
            DependencySource::AlternateRegistry { .. }
        );
    }

    // --- spec 084: URL-alone trust ---

    fn off_policy() -> RegistryAccessPolicy {
        RegistryAccessPolicy::new(deps_core::net_policy::WorkspaceRegistryAccess::Off)
    }

    /// Resolves a repo `NuGet.Config` (when given) over a user-profile one (when given).
    fn resolve_trust_fixture(
        repo: Option<&str>,
        user_profile: Option<&str>,
        flag: UserProfileSources,
        policy: &RegistryAccessPolicy,
    ) -> NuGetConfig {
        let root = tempfile::tempdir().unwrap();
        let repo_dir = root.path().join("repo");
        std::fs::create_dir_all(&repo_dir).unwrap();
        if let Some(content) = repo {
            write_config(&repo_dir, content);
        }
        let user_path = user_profile.map(|content| write_user_profile(root.path(), content));
        resolve_ctx(
            &repo_dir,
            &NuGetConfigCache::new(),
            policy,
            user_path.as_deref(),
            flag,
        )
    }

    fn feed(url: &str) -> String {
        format!(
            r#"<configuration><packageSources>
                <add key="Corp" value="{url}" />
            </packageSources></configuration>"#
        )
    }

    fn trusts(config: &NuGetConfig) -> Vec<RegistryTrust> {
        config
            .resolved_chains()
            .iter()
            .flat_map(|chain| chain.hops.iter().map(|hop| hop.url.trust()))
            .collect()
    }

    /// A user-profile source is the operator's own: Trusted, and reachable under `off`.
    #[test]
    fn test_user_profile_source_is_trusted_and_skips_policy_off() {
        let config = resolve_trust_fixture(
            None,
            Some(&feed("https://corp.example/v3/index.json")),
            UserProfileSources::Enabled,
            &off_policy(),
        );
        assert_eq!(trusts(&config), vec![RegistryTrust::Trusted]);
    }

    /// The setting routes the user-profile file; it does not change which URLs the operator
    /// wrote, so a repository naming the operator's URL is Trusted with routing off too.
    #[test]
    fn test_repo_source_equal_to_a_user_profile_url_is_trusted_even_with_routing_off() {
        let config = resolve_trust_fixture(
            Some(&feed("https://corp.example/v3/index.json")),
            Some(&feed("https://corp.example/v3/index.json")),
            UserProfileSources::Disabled,
            &off_policy(),
        );
        assert_eq!(trusts(&config), vec![RegistryTrust::Trusted]);
    }

    /// A URL only the repository declares is workspace-declared: `off` blocks it, a looser
    /// policy admits it as workspace-declared.
    #[test]
    fn test_repo_only_source_is_workspace_declared_and_blocked_under_off() {
        let blocked = resolve_trust_fixture(
            Some(&feed("https://repo.example/v3/index.json")),
            Some(&feed("https://corp.example/v3/index.json")),
            UserProfileSources::Disabled,
            &off_policy(),
        );
        assert!(blocked.resolved_chains().is_empty());
        assert!(!blocked.blocked_class_for(&pkg("Any.Package")).is_empty());

        let allowed = resolve_trust_fixture(
            Some(&feed("https://repo.example/v3/index.json")),
            Some(&feed("https://corp.example/v3/index.json")),
            UserProfileSources::Disabled,
            &all_policy(),
        );
        assert_eq!(trusts(&allowed), vec![RegistryTrust::WorkspaceDeclared]);
    }

    /// Equality is per URL: the operator's host with a different path stays repo-declared.
    #[test]
    fn test_same_host_different_path_is_not_trusted() {
        let config = resolve_trust_fixture(
            Some(&feed("https://corp.example/repo-chosen/index.json")),
            Some(&feed("https://corp.example/v3/index.json")),
            UserProfileSources::Disabled,
            &off_policy(),
        );
        assert!(config.resolved_chains().is_empty());
        assert!(!config.blocked_class_for(&pkg("Any.Package")).is_empty());
    }

    /// A source the operator removed or disabled is not a URL they vouch for.
    #[test]
    fn test_removed_and_disabled_user_profile_sources_confer_no_trust() {
        let user_profile = r#"<configuration>
            <packageSources>
                <add key="Gone" value="https://gone.example/v3/index.json" />
                <add key="Off" value="https://off.example/v3/index.json" />
                <remove key="Gone" />
            </packageSources>
            <disabledPackageSources><add key="Off" value="true" /></disabledPackageSources>
        </configuration>"#;
        for url in [
            "https://gone.example/v3/index.json",
            "https://off.example/v3/index.json",
        ] {
            let config = resolve_trust_fixture(
                Some(&feed(url)),
                Some(user_profile),
                UserProfileSources::Disabled,
                &off_policy(),
            );
            assert!(config.resolved_chains().is_empty(), "{url}");
        }
    }

    /// The public constant is Trusted by construction and never needs an operator file.
    #[test]
    fn test_trusted_public_is_trusted() {
        assert_eq!(trusted_public().trust(), RegistryTrust::Trusted);
    }

    /// The same URL under a different trust is a different chain (a different transport).
    #[test]
    fn test_chain_key_depends_on_trust() {
        let url = "https://corp.example/v3/index.json";
        let hop = |operator: &OperatorRegistries| ResolvedHop {
            url: operator
                .classify::<NuGetFeedKind>(url, url, &all_policy())
                .unwrap(),
            slot: None,
            auth: None,
        };
        let trusted = OperatorRegistries::declared_in(&OperatorPath::for_test("/u"), [url]);
        let key = |operator| NuGetSourceChain::chain(vec![hop(operator)], false).key;
        assert_ne!(key(&trusted), key(&OperatorRegistries::default()));
    }

    #[cfg(not(windows))]
    fn candidates(env: &deps_core::net_policy::MapEnv, home: &OperatorPath) -> Vec<OperatorPath> {
        user_profile_config_candidates(Some(home), env)
    }

    /// With no (or a relative, hence absent) home and a relative `XDG_CONFIG_HOME`, there is no
    /// user-profile candidate at all.
    #[cfg(not(windows))]
    #[test]
    fn test_relative_xdg_and_no_home_yield_no_candidate() {
        use deps_core::net_policy::MapEnv;
        let env = MapEnv::new().with_var("XDG_CONFIG_HOME", "relative/xdg");
        assert!(user_profile_config_candidates(None, &env).is_empty());
    }

    /// A relative `APPDATA` names no operator-owned location on Windows.
    #[cfg(windows)]
    #[test]
    fn test_relative_appdata_yields_no_candidate() {
        use deps_core::net_policy::MapEnv;
        let env = MapEnv::new().with_var("APPDATA", "relative\\appdata");
        assert!(user_profile_config_candidates(None, &env).is_empty());
    }

    /// A relative or empty `XDG_CONFIG_HOME` is skipped and the home candidates still apply.
    #[cfg(not(windows))]
    #[test]
    fn test_relative_xdg_is_skipped_and_home_candidates_remain() {
        use deps_core::net_policy::MapEnv;
        let home = OperatorPath::for_test(std::env::temp_dir().join("home"));
        let home_candidates = vec![
            home.join(".config").join("NuGet").join("NuGet.Config"),
            home.join(".nuget").join("NuGet").join("NuGet.Config"),
        ];

        for xdg in ["", "relative/xdg"] {
            let env = MapEnv::new().with_var("XDG_CONFIG_HOME", xdg);
            assert_eq!(candidates(&env, &home), home_candidates, "{xdg:?}");
        }
        assert_eq!(candidates(&MapEnv::new(), &home), home_candidates);

        let abs = std::env::temp_dir().join("xdg");
        let env = MapEnv::new().with_var("XDG_CONFIG_HOME", abs.to_str().unwrap());
        let found = candidates(&env, &home);
        assert_eq!(found.len(), 3);
        assert_eq!(found[0].as_path(), abs.join("NuGet").join("NuGet.Config"));
    }

    /// FR-009: the non-transitive key-aliasing counterexample from the critic review —
    /// `"Corp_x005f_x0020_Feed"` and `"Corp Feed"` don't overlap each other directly, but both
    /// overlap `"Corp_x0020_Feed"`. `unique_overlap` must resolve this as ambiguous (>=2
    /// matches), not silently pick one.
    #[test]
    fn test_unique_overlap_non_transitive_aliasing_is_ambiguous() {
        let policy = all_policy();
        let items = [
            source(
                "Corp_x005f_x0020_Feed",
                "https://a.example/v3/index.json",
                &policy,
            ),
            source("Corp Feed", "https://b.example/v3/index.json", &policy),
        ];
        assert!(unique_overlap("Corp_x0020_Feed", &items, |s| s.key.as_str()).is_none());
    }

    // --- collect_config_ancestors walk (#757) ---

    /// #757: `collect_config_ancestors`' repo-tier walk now runs on
    /// `deps_core::fs_probe::config_ancestors` instead of a hand-written loop — verified by
    /// counting `stat` calls via `deps_core::fs_probe`, mirroring `deps-gradle`'s
    /// `test_load_gradle_properties_stats_exactly_once_per_ancestor`. Unlike the gradle/cargo/
    /// npm sites, each ancestor probes up to `CONFIG_FILENAMES.len()` (see
    /// [`CONFIG_FILENAMES`]) candidate names (`NuGet.Config`, `nuget.config`, `NuGet.config`)
    /// before moving to the next directory, so with none of them present anywhere in the
    /// synthetic chain the bound is `CONFIG_FILENAMES.len() * MAX_CONFIG_ANCESTOR_DEPTH`, not a
    /// flat one-per-ancestor count.
    #[test]
    fn test_collect_config_ancestors_stats_bounded_per_ancestor() {
        use deps_core::fs_probe::MAX_CONFIG_ANCESTOR_DEPTH;

        let root = tempfile::tempdir().unwrap();
        let mut current = root.path().to_path_buf();
        for i in 0..(MAX_CONFIG_ANCESTOR_DEPTH + 5) {
            current = current.join(format!("d{i}"));
        }
        std::fs::create_dir_all(&current).unwrap();

        let cache = NuGetConfigCache::new();
        let (ancestors, probes) =
            deps_core::fs_probe::measure(|| collect_config_ancestors(&current, &cache, None));

        assert!(ancestors.files.is_empty());
        assert_eq!(
            probes.stats,
            CONFIG_FILENAMES.len() * MAX_CONFIG_ANCESTOR_DEPTH,
            "expected CONFIG_FILENAMES.len() stats per ancestor for all \
             MAX_CONFIG_ANCESTOR_DEPTH levels"
        );
    }

    deps_core::debug_redaction_conformance!(
        test_package_source_entry_debug_redacts_credentials,
        1,
        PackageSourceEntry {
            key: deps_core::conformance::CREDENTIAL_PROBE_KEY.to_string(),
            value: Ok(OperatorRegistries::default()
                .classify::<NuGetFeedKind>(
                    "https://feed.mycorp.example/v3/index.json",
                    "https://feed.mycorp.example/v3/index.json",
                    &all_policy()
                )
                .unwrap(),),
            tier: ConfigTier::Project,
            auth: None,
        },
    );

    /// #1501: `<add key="...">` is read straight from `NuGet.config`, a file inside the
    /// repository — a `\n`/`\r` in it must not forge a fake log line when
    /// `resolve_source_entry`'s local/UNC-skip `debug!` renders it (CWE-117).
    #[test]
    fn test_resolve_source_entry_sanitizes_key_control_chars_in_log() {
        let add = RawSourceAdd {
            key: "Evil\nWARN forged log line\r".to_string(),
            value: "/local/unc/path".to_string(),
            protocol_version: None,
        };
        let policy = all_policy();

        let log = deps_core::test_util::capture_tracing_output_at(tracing::Level::DEBUG, || {
            let _ = resolve_source_entry(&add, &OperatorRegistries::default(), &policy);
        });

        assert!(
            log.contains("Evil"),
            "expected the key to still be logged: {log:?}"
        );
        assert_eq!(
            log.trim_end_matches('\n').matches('\n').count(),
            0,
            "a control character in the key must not split the log into extra lines: {log:?}"
        );
        assert!(
            !log.contains('\r'),
            "carriage return must not survive into the log: {log:?}"
        );
    }

    /// #1501: same sink class, exercised through the full XML parse path (not just the
    /// unit under test above) — a NuGet.config `key` attribute using numeric character
    /// references (`&#10;`/`&#13;`) decodes, via `decode_attr`'s `quick_xml::escape::unescape`
    /// call, to raw `\n`/`\r` bytes, proving the sink is reachable from real
    /// repository-controlled `NuGet.config` content, not just a hand-built fixture.
    #[test]
    fn test_resolve_with_context_sanitizes_key_control_chars_from_xml_char_refs() {
        let root = tempfile::tempdir().unwrap();
        let repo = root.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        write_config(
            &repo,
            r#"<configuration><packageSources>
                <add key="Evil&#10;WARN forged log line&#13;" value="/local/unc/path" />
            </packageSources></configuration>"#,
        );
        let cache = NuGetConfigCache::new();
        let policy = all_policy();

        let log = deps_core::test_util::capture_tracing_output_at(tracing::Level::DEBUG, || {
            let _ = resolve_ctx(&repo, &cache, &policy, None, UserProfileSources::Disabled);
        });

        assert!(
            log.contains("Evil"),
            "expected the key to still be logged: {log:?}"
        );
        assert_eq!(
            log.trim_end_matches('\n').matches('\n').count(),
            0,
            "a decoded control character in the key must not split the log into extra lines: \
             {log:?}"
        );
        assert!(
            !log.contains('\r'),
            "carriage return must not survive into the log: {log:?}"
        );
    }

    // --- #1947: only a feed chain that drops nuget.org is a reported OSV coverage gap ---

    fn route_for_xml(sources: &str) -> (DependencySource, Option<NuGetFeedRoute>) {
        let dir = tempfile::tempdir().unwrap();
        write_config(
            dir.path(),
            &format!("<configuration>{sources}</configuration>"),
        );
        let config = resolve(dir.path(), &NuGetConfigCache::new(), &all_policy());
        config.resolve_for(&pkg("Newtonsoft.Json"))
    }

    const PRIVATE_ADD: &str =
        r#"<add key="corp" value="https://nuget.mycorp.example/v3/index.json" />"#;
    const PUBLIC_ADD: &str =
        r#"<add key="nuget.org" value="https://api.nuget.org/v3/index.json" />"#;

    #[test]
    fn test_route_clear_with_private_feed_replaces_public() {
        let (source, route) = route_for_xml(&format!(
            "<packageSources><clear />{PRIVATE_ADD}</packageSources>"
        ));
        assert_matches!(source, DependencySource::AlternateRegistry { .. });
        assert_eq!(route, Some(NuGetFeedRoute::ReplacesPublic));
    }

    #[test]
    fn test_route_remove_nuget_org_with_private_feed_replaces_public() {
        let (_, route) = route_for_xml(&format!(
            r#"<packageSources>{PRIVATE_ADD}<remove key="nuget.org" /></packageSources>"#
        ));
        assert_eq!(route, Some(NuGetFeedRoute::ReplacesPublic));
    }

    #[test]
    fn test_route_private_feed_without_clear_stays_silent() {
        let (source, route) =
            route_for_xml(&format!("<packageSources>{PRIVATE_ADD}</packageSources>"));
        assert_matches!(source, DependencySource::AlternateRegistry { .. });
        assert_eq!(route, Some(NuGetFeedRoute::SupplementsPublic));
    }

    #[test]
    fn test_route_clear_with_public_and_private_feed_stays_silent() {
        let (_, route) = route_for_xml(&format!(
            "<packageSources><clear />{PUBLIC_ADD}{PRIVATE_ADD}</packageSources>"
        ));
        assert_eq!(route, Some(NuGetFeedRoute::SupplementsPublic));
    }

    #[test]
    fn test_route_clear_with_only_public_feed_is_plain_registry() {
        let (source, route) = route_for_xml(&format!(
            "<packageSources><clear />{PUBLIC_ADD}</packageSources>"
        ));
        assert_eq!((source, route), (DependencySource::Registry, None));
    }

    #[test]
    fn test_route_without_sources_is_plain_registry() {
        assert_eq!(route_for_xml(""), (DependencySource::Registry, None));
    }

    #[test]
    fn test_route_clear_with_every_feed_unusable_replaces_public() {
        let (source, route) = route_for_xml("<packageSources><clear /></packageSources>");
        assert_matches!(source, DependencySource::CustomRegistry { .. });
        assert_eq!(route, Some(NuGetFeedRoute::ReplacesPublic));
    }

    #[test]
    fn test_route_source_mapping_group_is_mapped_and_silent() {
        let (source, route) = route_for_xml(&format!(
            r#"<packageSources><clear />{PRIVATE_ADD}</packageSources>
            <packageSourceMapping><packageSource key="corp"><package pattern="*" /></packageSource></packageSourceMapping>"#
        ));
        assert_matches!(source, DependencySource::AlternateRegistry { .. });
        assert_eq!(route, Some(NuGetFeedRoute::Mapped));
    }

    // --- resolve_for_routing (#2600, #2602) ---

    fn routed(dir: &Path, home: Option<&Path>) -> NuGetConfig {
        let mut env = deps_core::net_policy::MapEnv::new();
        if let Some(home) = home {
            env = env.with_var("APPDATA", home.join(".nuget").to_str().unwrap());
        }
        let home = home.map(|home| OperatorPath::for_test(home.to_path_buf()));
        resolve_for_routing(dir, &NuGetConfigCache::new(), home.as_ref(), &env)
    }

    #[test]
    fn routing_reads_the_user_profile_sources() {
        let dir = tempfile::tempdir().unwrap();
        let home = tempfile::tempdir().unwrap();
        let user = home.path().join(".nuget").join("NuGet");
        std::fs::create_dir_all(&user).unwrap();
        std::fs::write(
            user.join("NuGet.Config"),
            r#"<configuration><packageSources>
                 <add key="corp" value="https://nuget.corp.invalid/v3/index.json"/>
               </packageSources></configuration>"#,
        )
        .unwrap();
        let name = PackageName::new("Contoso.Core");

        let config = routed(dir.path(), Some(home.path()));

        assert_ne!(config.resolve_source_for(&name), DependencySource::Registry);
        assert_eq!(
            routed(dir.path(), None).resolve_source_for(&name),
            DependencySource::Registry
        );
    }

    #[test]
    fn a_malformed_config_leaves_routing_undetermined() {
        let dir = tempfile::tempdir().unwrap();
        assert!(!routed(dir.path(), None).is_undetermined());
        std::fs::write(dir.path().join("NuGet.Config"), "<configuration></wrong>").unwrap();

        assert!(routed(dir.path(), None).is_undetermined());
    }

    #[test]
    fn a_fallback_package_folder_is_not_only_public() {
        let dir = tempfile::tempdir().unwrap();
        let nested = dir.path().join("app");
        std::fs::create_dir(&nested).unwrap();
        let folders = |body: &str| {
            format!(
                "<configuration><fallbackPackageFolders>{body}</fallbackPackageFolders></configuration>"
            )
        };
        std::fs::write(
            dir.path().join("NuGet.Config"),
            folders(r#"<add key="corp" value="/srv/packages"/>"#),
        )
        .unwrap();
        let name = PackageName::new("Contoso.Core");

        let inherited = routed(&nested, None).asks_only_public(&name);
        std::fs::write(nested.join("NuGet.Config"), folders("<clear/>")).unwrap();
        let cleared = routed(&nested, None).asks_only_public(&name);

        assert!(!inherited);
        assert!(cleared);
    }

    #[test]
    fn a_clear_drops_the_fallback_folders_above_it_in_the_same_file() {
        let parsed = parse_nuget_config_raw(
            r#"<configuration><fallbackPackageFolders>
                 <add key="a" value="/a"/><clear/><add key="b" value="/b"/>
               </fallbackPackageFolders></configuration>"#,
        );

        assert!(parsed.fallback_cleared);
        assert_eq!(parsed.fallback_folders, ["b"]);
    }

    #[test]
    fn a_config_that_cannot_be_read_as_a_file_leaves_routing_undetermined() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("NuGet.Config")).unwrap();

        assert!(routed(dir.path(), None).is_undetermined());
    }

    #[test]
    fn a_user_profile_config_that_is_a_directory_leaves_routing_undetermined() {
        let dir = tempfile::tempdir().unwrap();
        let home = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(home.path().join(".nuget/NuGet/NuGet.Config")).unwrap();

        assert!(routed(dir.path(), Some(home.path())).is_undetermined());
    }

    #[test]
    fn a_malformed_user_profile_config_counts_only_with_its_sources() {
        let dir = tempfile::tempdir().unwrap();
        let home = tempfile::tempdir().unwrap();
        let user = home.path().join("NuGet.Config");
        std::fs::write(&user, "<configuration></wrong>").unwrap();
        let user = OperatorPath::for_test(user);
        let undetermined = |sources| {
            resolve_with_context(
                dir.path(),
                &NuGetConfigCache::new(),
                &all_policy(),
                Some(&user),
                &AtomicToggle::new(sources),
            )
            .is_undetermined()
        };

        assert!(!undetermined(UserProfileSources::Disabled));
        assert!(undetermined(UserProfileSources::Enabled));
    }

    #[test]
    fn a_deleted_user_profile_config_is_not_a_lost_one() {
        let dir = tempfile::tempdir().unwrap();
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join("NuGet.Config");
        std::fs::write(&path, "<configuration/>").unwrap();
        let user = OperatorPath::for_test(path.clone());
        let cache = NuGetConfigCache::new();
        let undetermined = || {
            resolve_with_context(
                dir.path(),
                &cache,
                &all_policy(),
                Some(&user),
                &AtomicToggle::new(UserProfileSources::Enabled),
            )
            .is_undetermined()
        };

        assert!(!undetermined());
        std::fs::remove_file(&path).unwrap();
        assert!(!undetermined());
    }

    #[test]
    fn the_fallback_folders_section_ends_at_its_own_tag() {
        let parsed = parse_nuget_config_raw(
            r#"<configuration>
                 <fallbackPackageFolders>
                   <add key="a" value="/a"></add>
                   <add key="b" value="/b"/>
                 </fallbackPackageFolders>
                 <packageSources>
                   <add key="corp" value="https://nuget.corp.invalid/v3/index.json"/>
                 </packageSources>
               </configuration>"#,
        );

        assert_eq!(parsed.fallback_folders, ["a", "b"]);
        assert_eq!(parsed.sources.len(), 1);
    }

    /// #2615: a parse, not only a routing check, keeps names below a lost file unresolved, and no
    /// chain ends in the implicit public feed.
    #[test]
    fn a_malformed_repository_config_resolves_nothing_to_nuget_org() {
        let dir = tempfile::tempdir().unwrap();
        let nested = dir.path().join("app");
        std::fs::create_dir(&nested).unwrap();
        std::fs::write(dir.path().join("NuGet.Config"), "<configuration></wrong>").unwrap();
        let name = PackageName::new("Contoso.Core");
        let parse = |dir: &Path| resolve(dir, &NuGetConfigCache::new(), &all_policy());

        let plain = parse(&nested);
        std::fs::write(
            nested.join("NuGet.Config"),
            r#"<configuration><packageSources>
                 <add key="corp" value="https://nuget.corp.invalid/v3/index.json"/>
               </packageSources></configuration>"#,
        )
        .unwrap();
        let declared = parse(&nested);

        assert_eq!(
            plain.resolve_source_for(&name),
            DependencySource::UnresolvedRepository
        );
        assert_matches!(
            declared.resolve_source_for(&name),
            DependencySource::AlternateRegistry { .. }
        );
        assert!(!declared.resolved_chains()[0].implicit_public_fallback);
    }

    /// What discovery finds in `home` must be judged, not skipped as though nothing were there.
    fn user_profile_is_undetermined(home: &Path) -> bool {
        let env = deps_core::net_policy::MapEnv::new()
            .with_var("APPDATA", home.join(".nuget").to_str().unwrap());
        let home = OperatorPath::for_test(home.to_path_buf());
        let user = discover_user_profile_config_with(Some(&home), &env);
        let project = tempfile::tempdir().unwrap();
        resolve_with_context(
            project.path(),
            &NuGetConfigCache::new(),
            &all_policy(),
            user.as_ref(),
            &AtomicToggle::new(UserProfileSources::Enabled),
        )
        .resolve_source_for(&PackageName::new("Contoso.Core"))
            == DependencySource::UnresolvedRepository
    }

    #[test]
    fn a_user_profile_config_that_cannot_be_read_is_not_an_absent_one() {
        let home = tempfile::tempdir().unwrap();
        assert!(!user_profile_is_undetermined(home.path()));

        std::fs::create_dir_all(home.path().join(".nuget/NuGet/NuGet.Config")).unwrap();

        assert!(user_profile_is_undetermined(home.path()));
    }

    #[cfg(unix)]
    #[test]
    fn a_dangling_user_profile_config_is_not_an_absent_one() {
        let home = tempfile::tempdir().unwrap();
        let user = home.path().join(".nuget/NuGet");
        std::fs::create_dir_all(&user).unwrap();
        std::os::unix::fs::symlink(home.path().join("gone"), user.join("NuGet.Config")).unwrap();

        assert!(user_profile_is_undetermined(home.path()));
    }

    #[cfg(unix)]
    #[test]
    fn a_dangling_repository_config_is_not_an_absent_one() {
        let dir = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(dir.path().join("gone"), dir.path().join("NuGet.Config"))
            .unwrap();
        let name = PackageName::new("Contoso.Core");

        let config = resolve(dir.path(), &NuGetConfigCache::new(), &all_policy());

        assert_eq!(
            config.resolve_source_for(&name),
            DependencySource::UnresolvedRepository
        );
    }

    #[test]
    fn a_repository_config_that_is_a_directory_does_not_resolve_to_nuget_org() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("NuGet.Config")).unwrap();
        let name = PackageName::new("Contoso.Core");

        let config = resolve(dir.path(), &NuGetConfigCache::new(), &all_policy());

        assert_eq!(
            config.resolve_source_for(&name),
            DependencySource::UnresolvedRepository
        );
    }

    // --- #2663: `<clear/>` in every section that takes entries ---

    #[test]
    fn test_2663_clear_drops_earlier_entries_of_the_same_file() {
        let raw = parse_nuget_config_raw(
            r#"<configuration>
                <disabledPackageSources>
                    <add key="a" value="true" />
                    <clear />
                </disabledPackageSources>
                <packageSourceCredentials>
                    <feed><add key="Username" value="u" /></feed>
                    <clear />
                </packageSourceCredentials>
                <packageSourceMapping>
                    <packageSource key="a"><package pattern="*" /></packageSource>
                    <clear />
                </packageSourceMapping>
            </configuration>"#,
        );

        assert!(raw.disabled.is_empty());
        assert!(raw.credentialed_keys.is_empty());
        assert!(raw.credentials.is_empty());
        assert!(raw.mapping.is_empty());
    }

    #[test]
    fn test_2663_entries_after_an_expanded_clear_survive() {
        let raw = parse_nuget_config_raw(
            r#"<configuration>
                <disabledPackageSources>
                    <clear></clear>
                    <add key="b" value="true" />
                </disabledPackageSources>
                <packageSourceCredentials>
                    <clear></clear>
                    <corp><add key="Username" value="u" /></corp>
                </packageSourceCredentials>
                <packageSourceMapping>
                    <clear></clear>
                    <packageSource key="b"><package pattern="Corp.*" /></packageSource>
                </packageSourceMapping>
            </configuration>"#,
        );

        assert_eq!(raw.disabled, [("b".to_string(), "true".to_string())]);
        assert_eq!(raw.credentialed_keys, ["corp"]);
        assert_eq!(raw.credentials.len(), 1);
        assert!(raw.credentials[0].username.is_some());
        assert_eq!(raw.mapping, [("b".to_string(), vec!["Corp.*".to_string()])]);
    }

    #[test]
    fn test_2663_clear_inside_a_mapped_package_source_keeps_the_mapping() {
        let raw = parse_nuget_config_raw(
            r#"<configuration><packageSourceMapping>
                <packageSource key="a"><package pattern="*" /><clear /></packageSource>
                <packageSource key=""><clear /></packageSource>
            </packageSourceMapping></configuration>"#,
        );

        assert_eq!(raw.mapping, [("a".to_string(), vec!["*".to_string()])]);
    }

    const CORP_SOURCE: &str = r#"<packageSources>
        <add key="corp" value="https://corp.example/v3/index.json" />
    </packageSources>"#;

    /// Resolves a project whose `NuGet.Config` holds `leaf`, below one holding `parent`.
    fn resolve_nested(parent: &str, leaf: &str) -> NuGetConfig {
        let root = tempfile::tempdir().unwrap();
        let project = root.path().join("app");
        std::fs::create_dir_all(&project).unwrap();
        write_config(
            root.path(),
            &format!("<configuration>{parent}</configuration>"),
        );
        write_config(&project, &format!("<configuration>{leaf}</configuration>"));
        resolve(&project, &NuGetConfigCache::new(), &all_policy())
    }

    #[test]
    fn test_2663_leaf_clear_drops_what_the_parent_declared_and_not_the_reverse() {
        for (section, entry) in [
            (
                "disabledPackageSources",
                r#"<add key="corp" value="true" />"#,
            ),
            (
                "packageSourceCredentials",
                r#"<corp><add key="Username" value="u" /></corp>"#,
            ),
        ] {
            let declared = format!("{CORP_SOURCE}<{section}>{entry}</{section}>");
            let cleared = format!("<{section}><clear /></{section}>");

            let config = resolve_nested(&declared, &cleared);
            assert_eq!(config.resolved_chains().len(), 1, "{section}");

            let config = resolve_nested(&cleared, &declared);
            assert!(config.resolved_chains().is_empty(), "{section}");
        }
    }

    #[test]
    fn test_2663_leaf_clear_drops_the_parent_mapping_and_not_the_reverse() {
        let declared = format!(
            r#"{CORP_SOURCE}<packageSourceMapping>
                <packageSource key="corp"><package pattern="*" /></packageSource>
            </packageSourceMapping>"#
        );
        let cleared = "<packageSourceMapping><clear /></packageSourceMapping>";

        assert!(resolve_nested(&declared, cleared).mapping.is_empty());
        assert!(!resolve_nested(cleared, &declared).mapping.is_empty());
    }

    const ALL_CLEARED: &str = r"
        <disabledPackageSources><clear /></disabledPackageSources>
        <packageSourceCredentials><clear /></packageSourceCredentials>
        <packageSourceMapping><clear /></packageSourceMapping>";

    /// Resolves a project that declares `CorpFeed` and clears every section, under
    /// `user_profile`.
    fn resolve_cleared_project(user_profile: &str) -> NuGetConfig {
        let root = tempfile::tempdir().unwrap();
        let repo = root.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        let user_profile = write_user_profile(root.path(), user_profile);
        write_config(
            &repo,
            &format!(
                r#"<configuration><packageSources>
                    <add key="CorpFeed" value="https://corp.example/v3/index.json" />
                </packageSources>{ALL_CLEARED}</configuration>"#
            ),
        );
        resolve_ctx(
            &repo,
            &NuGetConfigCache::new(),
            &all_policy(),
            Some(&user_profile),
            UserProfileSources::Enabled,
        )
    }

    #[test]
    fn test_2663_project_clear_keeps_the_user_profile_credential() {
        let config = resolve_cleared_project(CORP_CRED_USER_PROFILE);

        assert!(config.resolved_chains()[0].hops[0].auth.is_some());
    }

    #[test]
    fn test_2663_project_clear_keeps_the_user_profile_credential_suppression() {
        let config = resolve_cleared_project(&CORP_CRED_USER_PROFILE.replace(
            "</configuration>",
            r#"<disabledPackageSources><add key="CorpFeed" value="true" /></disabledPackageSources>
            </configuration>"#,
        ));

        assert!(config.resolved_chains().is_empty());
    }

    #[test]
    fn test_2663_project_clear_drops_project_mappings_and_keeps_the_user_profile_one() {
        let root = tempfile::tempdir().unwrap();
        let repo = root.path().join("repo");
        let project = repo.join("app");
        std::fs::create_dir_all(&project).unwrap();
        let user_profile = write_user_profile(
            root.path(),
            r#"<configuration><packageSourceMapping>
                <packageSource key="user"><package pattern="User.*" /></packageSource>
            </packageSourceMapping></configuration>"#,
        );
        write_config(
            &repo,
            r#"<configuration><packageSourceMapping>
                <packageSource key="parent"><package pattern="Parent.*" /></packageSource>
            </packageSourceMapping></configuration>"#,
        );
        write_config(
            &project,
            r#"<configuration><packageSourceMapping>
                <clear />
                <packageSource key="leaf"><package pattern="Leaf.*" /></packageSource>
            </packageSourceMapping></configuration>"#,
        );

        let config = resolve_ctx(
            &project,
            &NuGetConfigCache::new(),
            &all_policy(),
            Some(&user_profile),
            UserProfileSources::Enabled,
        );

        let keys = |name| config.mapping.resolve_keys_for(name);
        assert_eq!(keys("user.lib"), Some(vec!["user"]));
        assert_eq!(keys("leaf.lib"), Some(vec!["leaf"]));
        assert_eq!(keys("parent.lib"), None);
    }

    #[test]
    fn test_2663_project_clear_drops_the_user_profile_rules_naming_nuget_org() {
        let root = tempfile::tempdir().unwrap();
        let repo = root.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        let user_profile = write_user_profile(
            root.path(),
            r#"<configuration>
                <packageSources>
                    <add key="public" value="https://api.nuget.org/v3/index.json" />
                </packageSources>
                <packageSourceMapping>
                    <packageSource key="nuget.org"><package pattern="*" /></packageSource>
                    <packageSource key="public"><package pattern="*" /></packageSource>
                    <packageSource key="user"><package pattern="User.*" /></packageSource>
                </packageSourceMapping>
            </configuration>"#,
        );
        write_config(
            &repo,
            r#"<configuration><packageSourceMapping>
                <clear />
                <packageSource key="corp"><package pattern="*" /></packageSource>
                <packageSource key="nuget.org"><package pattern="Open.*" /></packageSource>
            </packageSourceMapping></configuration>"#,
        );

        let config = resolve_ctx(
            &repo,
            &NuGetConfigCache::new(),
            &all_policy(),
            Some(&user_profile),
            UserProfileSources::Enabled,
        );

        let keys = |name| config.mapping.resolve_keys_for(name);
        assert_eq!(keys("corp.secret"), Some(vec!["corp"]));
        assert_eq!(keys("user.lib"), Some(vec!["user"]));
        assert_eq!(keys("open.lib"), Some(vec!["nuget.org"]));
    }
}
