//! Wire types for the OSV.dev batch and single-query APIs, and the
//! `deps-lsp`-facing types derived from them.
//!
//! The wire types deliberately mirror OSV's schema sparsely: every optional
//! field uses `#[serde(default)]` because OSV records are sparse and the
//! schema evolves, and a missing field must never fail the whole response
//! (see `architecture.md` §6).

use crate::lsp_helpers::NormalizeName;
use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::ConcreteVersion;
use crate::lsp_helpers::is_safe_version_string;
use crate::pagination::ListCoverage;

/// The `package.ecosystem` value OSV.dev expects for a queried [`crate::EcosystemId`]
/// (`crate::EcosystemId::osv_ecosystem`'s return type).
///
/// An exhaustive enum rather than `&'static str` (project rule: closed value sets are typed,
/// not stringly-typed): the 11 OSV ecosystem names this crate actually queries with. Not every
/// [`crate::EcosystemId`] variant has one — `GitlabCi` maps to `None` in
/// `crate::EcosystemId::osv_ecosystem` — and this enum only enumerates the ones that do.
/// [`Self::as_str`] is the single conversion to OSV's wire spelling, used at request-body
/// construction and inbound `package.ecosystem` string comparisons.
///
/// # Examples
///
/// ```
/// use deps_core::EcosystemId;
/// use deps_core::osv::OsvEcosystem;
///
/// assert_eq!(EcosystemId::Cargo.osv_ecosystem(), Some(OsvEcosystem::CratesIo));
/// assert_eq!(OsvEcosystem::CratesIo.as_str(), "crates.io");
/// ```
///
/// `PartialOrd`/`Ord` are derived (declaration order, which carries no meaning of its own)
/// only because [`crate::osv::OsvClient`]'s `query_cache` key tuple includes an
/// `OsvEcosystem` and its `Ord`-bounded eviction heap (`cache_policy::evict_oldest_batch`)
/// needs *some* total order to break ties — mirroring [`OsvVersion`]'s identical rationale.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum OsvEcosystem {
    /// `crates.io` — Rust/Cargo.
    CratesIo,
    /// `npm` — shared by npm and Deno's `npm:` specifiers.
    Npm,
    /// `PyPI` — Python.
    PyPI,
    /// `Go` — Go modules.
    Go,
    /// `RubyGems` — Bundler.
    RubyGems,
    /// `Pub` — Dart.
    Pub,
    /// `Maven` — shared by Maven and Gradle.
    Maven,
    /// `Packagist` — PHP Composer.
    Packagist,
    /// `SwiftURL` — Swift Package Manager.
    SwiftURL,
    /// `NuGet` — .NET.
    NuGet,
    /// `GitHub Actions` — GitHub Actions workflows.
    GitHubActions,
}

impl OsvEcosystem {
    /// OSV.dev's wire spelling for this ecosystem — the only conversion point to a plain
    /// string, used at the HTTP request-body boundary and for comparing against
    /// `OsvPackage::ecosystem` (a `String` since it is deserialized from arbitrary
    /// OSV-supplied values, not produced from this enum).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CratesIo => "crates.io",
            Self::Npm => "npm",
            Self::PyPI => "PyPI",
            Self::Go => "Go",
            Self::RubyGems => "RubyGems",
            Self::Pub => "Pub",
            Self::Maven => "Maven",
            Self::Packagist => "Packagist",
            Self::SwiftURL => "SwiftURL",
            Self::NuGet => "NuGet",
            Self::GitHubActions => "GitHub Actions",
        }
    }

    /// The ecosystem OSV.dev names `wire`, or `None` when this workspace does not support it.
    pub(super) fn from_wire(wire: &str) -> Option<Self> {
        std::iter::successors(Some(Self::CratesIo), |ecosystem| ecosystem.successor())
            .find(|ecosystem| ecosystem.as_str() == wire)
    }

    /// The next variant in declaration order. The exhaustive match forces a new variant to take
    /// its place in the chain `from_wire` walks.
    const fn successor(self) -> Option<Self> {
        match self {
            Self::CratesIo => Some(Self::Npm),
            Self::Npm => Some(Self::PyPI),
            Self::PyPI => Some(Self::Go),
            Self::Go => Some(Self::RubyGems),
            Self::RubyGems => Some(Self::Pub),
            Self::Pub => Some(Self::Maven),
            Self::Maven => Some(Self::Packagist),
            Self::Packagist => Some(Self::SwiftURL),
            Self::SwiftURL => Some(Self::NuGet),
            Self::NuGet => Some(Self::GitHubActions),
            Self::GitHubActions => None,
        }
    }

    /// How OSV.dev evaluates a queried version for this ecosystem — the single place a new
    /// ecosystem is forced (by exhaustiveness) to declare whether the server can be trusted to
    /// version-match, or whether affected ranges must be matched locally (issue #1675).
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::osv::{OsvEcosystem, VersionMatching};
    ///
    /// assert_eq!(OsvEcosystem::CratesIo.version_matching(), VersionMatching::ServerSide);
    /// assert_eq!(OsvEcosystem::GitHubActions.version_matching(), VersionMatching::LocalUnversioned);
    /// ```
    #[must_use]
    pub const fn version_matching(self) -> VersionMatching {
        match self {
            Self::CratesIo
            | Self::Npm
            | Self::PyPI
            | Self::Go
            | Self::RubyGems
            | Self::Pub
            | Self::Maven
            | Self::Packagist
            | Self::SwiftURL
            | Self::NuGet => VersionMatching::ServerSide,
            Self::GitHubActions => VersionMatching::LocalUnversioned,
        }
    }
}

/// Where an [`OsvEcosystem`]'s queried version is matched against advisory ranges.
///
/// OSV.dev returns `{}` for a `version`-carrying query in the `GitHub Actions` ecosystem even
/// when the version is inside an advisory's affected range (issue #1675), so a versioned query
/// there reads as a false "clean". [`Self::LocalUnversioned`] ecosystems are queried without
/// `version` and matched locally against each record's `affected[].ranges`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VersionMatching {
    /// OSV.dev matches `version` server-side; the query carries it.
    ServerSide,
    /// The query omits `version`; advisory ranges are matched locally against the in-use version.
    LocalUnversioned,
}

/// A version string in OSV.dev's own wire spelling — distinct from [`ConcreteVersion`], the
/// ecosystem-native spelling, so the two can never be silently swapped at a call site
/// (issue #1423).
///
/// The two spellings coincide for every ecosystem except Go, where OSV's SEMVER ranges never
/// carry the mandatory `v` prefix `go.mod` requires — [`crate::lsp_helpers::OsvNaming::osv_version`]
/// and [`crate::lsp_helpers::OsvNaming::osv_version_to_native`] are the only sanctioned
/// conversions between the two.
///
/// # Examples
///
/// ```
/// use deps_core::osv::OsvVersion;
///
/// let version = OsvVersion::new("1.2.3");
/// assert_eq!(version.as_str(), "1.2.3");
/// assert_eq!(version, "1.2.3");
/// ```
///
/// `PartialOrd`/`Ord` are derived (raw byte-string order, unlike sibling newtypes such as
/// [`ConcreteVersion`] or `VulnKey`, which derive neither) only because
/// [`crate::osv::OsvClient`]'s `query_cache` key tuple includes an `OsvVersion` and its
/// `Ord`-bounded eviction heap (`cache_policy::evict_oldest_batch`) needs *some* total order to
/// break ties, not a version-semantic one. Never use this ordering to compare two versions —
/// go through `compare_version_strings` (or an ecosystem's own parser) for that.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct OsvVersion(String);

impl OsvVersion {
    /// Wraps `value` as an `OsvVersion`, unchanged.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::osv::OsvVersion;
    ///
    /// let version = OsvVersion::new(String::from("1.0.0"));
    /// assert_eq!(version.as_str(), "1.0.0");
    /// ```
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Returns the OSV wire version as a string slice.
    ///
    /// Kept `pub` (not narrowed to `pub(crate)`) because a real ecosystem's own
    /// [`crate::lsp_helpers::OsvNaming`] override lives in a *different* crate
    /// (`deps-go::formatter::GoFormatter`) and needs the raw wire text to compute its native
    /// spelling — the same reason [`ConcreteVersion::as_str`] stays `pub`. This does not
    /// reopen the swap risk [`OsvVersion`] exists to close: the type-level distinction
    /// prevents a wire value from being passed where a native one is expected (or vice versa)
    /// at a function boundary; `as_str` only lets already-correctly-typed code read the bytes
    /// it already has, the same escape hatch every string newtype in this crate exposes
    /// (`ConcreteVersion`, `PackageName`, `RedactedUrl`, ...).
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::osv::OsvVersion;
    ///
    /// let version = OsvVersion::new("4.5.6");
    /// assert_eq!(version.as_str(), "4.5.6");
    /// ```
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Consumes the `OsvVersion`, returning the wrapped `String`.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::osv::OsvVersion;
    ///
    /// let version = OsvVersion::new("4.5.6");
    /// let owned: String = version.into_string();
    /// assert_eq!(owned, "4.5.6");
    /// ```
    #[must_use]
    pub fn into_string(self) -> String {
        self.0
    }
}

impl fmt::Display for OsvVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<String> for OsvVersion {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for OsvVersion {
    fn from(value: &str) -> Self {
        Self(value.to_string())
    }
}

impl AsRef<str> for OsvVersion {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl PartialEq<str> for OsvVersion {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl PartialEq<&str> for OsvVersion {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

/// OSV's canonical package name for one dependency — the spelling sent on the wire and matched
/// against `affected[].package.name` in a returned record.
///
/// Distinct from the project-internal lookup key (`VulnKey`) and the ecosystem-native name
/// (`PackageName`): the transform between them is not round-trippable (Swift `owner/repo` ->
/// `github.com/owner/repo`; Composer lowercased), so a bare `String` would let a native name be
/// passed where the wire name is required. Deliberately has no `From<String>`/`From<&str>`:
/// construction goes through [`OsvPackageName::new`] only, so every wrap is greppable, and it
/// rejects an empty name: OSV answers a `querybatch` containing one empty package name with
/// HTTP 400 for the *whole* batch, dropping every sibling's advisories (issue #1678).
///
/// # Examples
///
/// ```
/// use deps_core::osv::OsvPackageName;
///
/// let name = OsvPackageName::new("github.com/apple/swift-nio").unwrap();
/// assert_eq!(name.as_str(), "github.com/apple/swift-nio");
/// assert_eq!(name, "github.com/apple/swift-nio");
/// assert!(OsvPackageName::new("").is_err());
/// ```
///
/// `PartialOrd`/`Ord` are derived (raw byte-string order) only because
/// [`crate::osv::OsvClient`]'s `query_cache` key tuple includes an `OsvPackageName` and its
/// `Ord`-bounded eviction heap needs *some* total order to break ties.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct OsvPackageName(String);

/// Error returned by [`OsvPackageName::new`] for an empty package name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("OSV package name must not be empty")]
pub struct EmptyOsvPackageName;

impl OsvPackageName {
    /// Wraps `value` as an `OsvPackageName`, unchanged.
    ///
    /// # Errors
    ///
    /// Returns [`EmptyOsvPackageName`] if `value` is empty.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::osv::OsvPackageName;
    ///
    /// let name = OsvPackageName::new(String::from("serde")).unwrap();
    /// assert_eq!(name.as_str(), "serde");
    /// assert!(OsvPackageName::new("").is_err());
    /// ```
    pub fn new(value: impl Into<String>) -> Result<Self, EmptyOsvPackageName> {
        let value = value.into();
        if value.is_empty() {
            return Err(EmptyOsvPackageName);
        }
        Ok(Self(value))
    }

    /// Like [`Self::new`], but maps an empty name to `None` after logging that the dependency
    /// is skipped — the shared handling for `DependencyFormatter::osv_package_name` implementations,
    /// so one empty key never poisons a whole batch (issue #1678).
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::osv::OsvPackageName;
    ///
    /// assert!(OsvPackageName::new_or_skip("serde").is_some());
    /// assert!(OsvPackageName::new_or_skip("").is_none());
    /// ```
    #[must_use]
    pub fn new_or_skip(value: impl Into<String>) -> Option<Self> {
        Self::new(value)
            .inspect_err(|e| tracing::warn!(error = %e, "skipping dependency from OSV scan"))
            .ok()
    }

    /// Returns the OSV wire package name as a string slice.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::osv::OsvPackageName;
    ///
    /// assert_eq!(OsvPackageName::new("tokio").unwrap().as_str(), "tokio");
    /// ```
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Consumes the `OsvPackageName`, returning the wrapped `String`.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::osv::OsvPackageName;
    ///
    /// let owned: String = OsvPackageName::new("tokio").unwrap().into_string();
    /// assert_eq!(owned, "tokio");
    /// ```
    #[must_use]
    pub fn into_string(self) -> String {
        self.0
    }
}

impl fmt::Display for OsvPackageName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for OsvPackageName {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl PartialEq<str> for OsvPackageName {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl PartialEq<&str> for OsvPackageName {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

#[cfg(test)]
mod osv_package_name_tests {
    use super::OsvPackageName;

    #[test]
    fn new_rejects_empty_name_and_new_or_skip_maps_it_to_none() {
        assert_eq!(OsvPackageName::new(""), Err(super::EmptyOsvPackageName));
        assert_eq!(OsvPackageName::new_or_skip(""), None);
        assert!(OsvPackageName::new_or_skip("serde").is_some());
    }

    #[test]
    fn test_display_as_ref_and_str_equality() {
        let name = OsvPackageName::new("github.com/apple/swift-nio").unwrap();
        assert_eq!(name.to_string(), "github.com/apple/swift-nio");
        assert_eq!(AsRef::<str>::as_ref(&name), "github.com/apple/swift-nio");
        assert_eq!(name, *"github.com/apple/swift-nio");
        assert_eq!(name, "github.com/apple/swift-nio");
        assert!(name != "other");
    }
}

/// The package name a [`ScanTarget`] is queried under, tagged with how far a *negative* answer
/// for it can be trusted.
///
/// OSV's `GitHub Actions` names are exact-case, so a name that is not confirmed canonical may
/// simply be the wrong spelling: a hit on it is real (OSV matched that exact name), but an empty
/// result proves nothing. Carrying the distinction in the type — with no `AsRef<str>` and no
/// default — forces every producer to state it and every consumer to match on it.
///
/// `Debug` prints the variant and the redacted name.
///
/// # Examples
///
/// ```
/// use deps_core::osv::{OsvPackageName, OsvQueryName};
///
/// let name = OsvPackageName::new("actions/checkout").unwrap();
/// assert_eq!(OsvQueryName::Confirmed(name.clone()).name(), &name);
/// assert_eq!(OsvQueryName::Provisional(name.clone()).name(), &name);
/// ```
#[derive(Clone, PartialEq, Eq)]
pub enum OsvQueryName {
    /// The canonical name; both positive and negative results are authoritative.
    Confirmed(OsvPackageName),
    /// The name as written in the manifest; only a positive result is authoritative, a clean
    /// result stays unchecked.
    Provisional(OsvPackageName),
}

impl OsvQueryName {
    /// The wrapped name, regardless of trust — for the wire, cache keys and advisory matching,
    /// where the result for an exact name is objective.
    #[must_use]
    pub const fn name(&self) -> &OsvPackageName {
        match self {
            Self::Confirmed(name) | Self::Provisional(name) => name,
        }
    }
}

impl fmt::Debug for OsvQueryName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (variant, name) = match self {
            Self::Confirmed(name) => ("Confirmed", name),
            Self::Provisional(name) => ("Provisional", name),
        };
        f.debug_tuple(variant)
            .field(&crate::redact::redact_declaration_key(name.as_str()))
            .finish()
    }
}

/// One dependency to query against OSV.
///
/// Four distinct strings, deliberately: `key` is this project's internal
/// lookup key (`EcosystemFormatter::normalize_package_name`), `osv_name` is
/// OSV's canonical spelling (`EcosystemFormatter::osv_package_name`). The
/// transform from `key` to `osv_name` is not round-trippable (Swift
/// `owner/repo` -> `github.com/owner/repo`; NuGet raw vs Composer lowercased),
/// so the client cannot reconstruct the map key from what it sends on the
/// wire — both must be carried alongside each other.
///
/// `version` and `display_version` are the same split, one level down: `version`
/// is what gets sent on the wire (`EcosystemFormatter::osv_version`), while
/// `display_version` is the ecosystem-native spelling a caller should surface
/// back to the user (e.g. in [`crate::osv::UpgradeStatus`]). They coincide for
/// every ecosystem except Go, where `osv_version` strips the mandatory `v`
/// prefix — a caller that echoed `version` in an upgrade suggestion would show
/// `1.2.3` instead of the `go.mod`-native `v1.2.3`.
///
/// # Examples
///
/// ```
/// use deps_core::ConcreteVersion;
/// use deps_core::osv::{OsvPackageName, OsvQueryName, OsvVersion, ScanTarget};
/// use deps_core::test_util::vuln_key;
///
/// let target = ScanTarget::new(
///     vuln_key("time"),
///     OsvQueryName::Confirmed(OsvPackageName::new("time").unwrap()),
///     OsvVersion::new("0.1.43"),
///     ConcreteVersion::new("0.1.43"),
/// );
/// assert!(*target.osv_name.name() == target.key.as_str());
/// ```
#[non_exhaustive]
#[derive(Clone, PartialEq, Eq, crate::redact_debug::RedactingDebug)]
pub struct ScanTarget {
    /// This project's internal lookup key — used to key [`VulnerabilityMap`].
    #[redact(key)]
    pub key: VulnKey,
    /// The package name to send on the wire, with the trust its negative answer deserves.
    #[raw]
    pub osv_name: OsvQueryName,
    /// Concrete version to query, resolved per the version-selection policy
    /// and rewritten to OSV's wire spelling via
    /// `EcosystemFormatter::osv_version`. Never surface this to the user —
    /// use [`Self::display_version`] instead.
    #[raw]
    pub version: OsvVersion,
    /// The same version in the ecosystem's native spelling (pre-`osv_version`
    /// rewrite), for callers that need to display it back to the user rather
    /// than send it to OSV.
    #[raw]
    pub display_version: ConcreteVersion,
    /// Other release tags naming the same commit as [`Self::version`]; an advisory affecting any
    /// of them affects the dependency. Set only via [`Self::with_siblings`].
    #[raw]
    siblings: Vec<ScanVersion>,
    /// Whether [`Self::siblings`] is the complete list of release tags on the target's commit.
    /// Anything but [`SiblingCoverage::Complete`] makes a clean answer non-authoritative. Set
    /// only via [`Self::with_siblings`].
    #[raw]
    sibling_coverage: SiblingCoverage,
    /// Whether [`Self::version`] is the dependency's own version or a stand-in release. Set
    /// only via [`Self::with_stand_in_primary`].
    #[raw]
    primary_role: PrimaryRole,
    /// Other lock-file entries satisfying the same requirement; an advisory affecting any of
    /// them affects the dependency (#1981). Set only via [`Self::with_lock_alternatives`].
    #[raw]
    lock_alternatives: Vec<ScanVersion>,
    /// Whether [`Self::lock_alternatives`] lists every other satisfying lock entry. Set only via
    /// [`Self::with_lock_alternatives`].
    #[raw]
    alternative_coverage: AlternativeCoverage,
    /// Second spelling of [`Self::osv_name`] to query as well. Set only by
    /// [`Self::from_native`].
    #[raw]
    case_alias: Option<CaseAlias>,
}

/// A [`ScanTarget`]'s case alias, redacted in `Debug` like the name it respells.
#[derive(Clone, PartialEq, Eq)]
struct CaseAlias(OsvPackageName);

impl fmt::Debug for CaseAlias {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&crate::redact::redact_declaration_key(self.0.as_str()), f)
    }
}

/// Whether a [`ScanTarget`]'s primary version is the dependency's own version or a release
/// tag standing in for a floating pin that is not itself queryable (#1719).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrimaryRole {
    /// The primary is the version in use.
    Own,
    /// The primary is the highest queryable full release on the commit a floating pin (`v4`)
    /// resolves to, scanned because `v4` itself cannot be matched. Highest, so a fix is only
    /// proposed when it lies above every release scanned. A match on it is attributed to that
    /// release tag, exactly like a sibling-only match.
    StandIn,
}

/// Whether a scan target's sibling release tags were read from a complete tag list.
///
/// Exhaustive so each consumer decides what every state means: anything but
/// [`Self::Complete`] makes a clean OSV answer non-authoritative, because an advisory against
/// an unlisted sibling would have been missed.
///
/// # Examples
///
/// ```
/// use deps_core::osv::SiblingCoverage;
/// use deps_core::pagination::ListCoverage;
///
/// assert_eq!(SiblingCoverage::from(ListCoverage::Complete), SiblingCoverage::Complete);
/// assert_eq!(SiblingCoverage::from(ListCoverage::Truncated), SiblingCoverage::Truncated);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SiblingCoverage {
    /// The siblings came from a complete tag list, or the version is not a git tag at all.
    Complete,
    /// The tag list is truncated, so a sibling tag naming the commit may be missing.
    Truncated,
    /// The repository's tag list has not been fetched yet (cold cache) or its fetch failed, so
    /// no sibling data exists. Reported again as soon as a later fetch populates the index.
    NotYetIndexed,
}

/// Whether a dependency's lock alternatives list holds every other satisfying lock entry or only
/// the [`crate::osv::MAX_LOCK_ALTERNATIVES`] nearest to the primary (#1997).
///
/// Exhaustive so each consumer decides what truncation means; a truncated list makes a clean
/// OSV answer non-authoritative.
///
/// # Examples
///
/// ```
/// use deps_core::osv::AlternativeCoverage;
///
/// assert_ne!(AlternativeCoverage::Complete, AlternativeCoverage::Truncated);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AlternativeCoverage {
    /// Every other satisfying lock entry is listed.
    Complete,
    /// More satisfying entries exist than are listed.
    Truncated,
}

impl From<ListCoverage> for SiblingCoverage {
    fn from(coverage: ListCoverage) -> Self {
        match coverage {
            ListCoverage::Complete => Self::Complete,
            ListCoverage::Truncated => Self::Truncated,
        }
    }
}

/// One sibling release tag of a [`ScanTarget`]: the same wire/native split as the target's own
/// `version`/`display_version`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanVersion {
    version: OsvVersion,
    display_version: ConcreteVersion,
}

impl ScanVersion {
    /// The version in OSV's wire spelling.
    #[must_use]
    pub const fn version(&self) -> &OsvVersion {
        &self.version
    }

    /// The version in the ecosystem's native spelling, for display.
    #[must_use]
    pub const fn display_version(&self) -> &ConcreteVersion {
        &self.display_version
    }
}

impl ScanTarget {
    /// Constructs a `ScanTarget` from its four fields.
    ///
    /// Needed because [`Self`] is `#[non_exhaustive]`: a struct literal only works inside
    /// this crate, so every other crate must go through this constructor instead.
    ///
    /// Prefer [`Self::from_native`] when `version` is simply `display_version` rewritten via
    /// [`crate::lsp_helpers::OsvNaming::osv_version`] — the common production shape — so the
    /// pair is derived rather than hand-rolled at every call site.
    ///
    /// # Arguments
    ///
    /// * `key` - This project's internal lookup key — used to key [`VulnerabilityMap`],
    ///   **not** what gets sent to OSV
    /// * `osv_name` - OSV's package name for this ecosystem — sent on the wire, distinct from
    ///   `key` because the two do not always round-trip (see [`Self::key`]'s docs) — with its
    ///   trust level
    /// * `version` - Concrete version rewritten to OSV's wire spelling
    ///   (`EcosystemFormatter::osv_version`) — sent to OSV, never shown to the user
    /// * `display_version` - The same version in the ecosystem's native spelling, for
    ///   surfacing back to the user instead of `version`
    ///
    /// The target has no sibling tags and claims a complete sibling list
    /// ([`SiblingCoverage::Complete`]), which is right only for a version that is not a git tag.
    /// A target whose version comes from a tag index must go through [`Self::with_siblings`], which
    /// states the real coverage.
    #[must_use]
    pub fn new(
        key: VulnKey,
        osv_name: OsvQueryName,
        version: OsvVersion,
        display_version: ConcreteVersion,
    ) -> Self {
        Self {
            key,
            osv_name,
            version,
            display_version,
            siblings: Vec::new(),
            sibling_coverage: SiblingCoverage::Complete,
            primary_role: PrimaryRole::Own,
            lock_alternatives: Vec::new(),
            alternative_coverage: AlternativeCoverage::Complete,
            case_alias: None,
        }
    }

    /// The sub-target scanning one lock alternative of this dependency under `key`.
    pub(super) fn lock_alternative_target(&self, key: VulnKey, alternative: &ScanVersion) -> Self {
        Self {
            case_alias: self.case_alias.clone(),
            ..Self::new(
                key,
                self.osv_name.clone(),
                alternative.version.clone(),
                alternative.display_version.clone(),
            )
        }
    }

    /// The spelling [`crate::lsp_helpers::OsvNaming::osv_case_alias`] gave for this target.
    pub(super) fn case_alias(&self) -> Option<&OsvPackageName> {
        self.case_alias.as_ref().map(|CaseAlias(alias)| alias)
    }

    /// The sub-target asking OSV about the spelling `alias` under `key`.
    pub(super) fn case_alias_target(&self, key: VulnKey, alias: OsvPackageName) -> Self {
        Self {
            key,
            osv_name: OsvQueryName::Confirmed(alias),
            case_alias: None,
            lock_alternatives: Vec::new(),
            alternative_coverage: AlternativeCoverage::Complete,
            ..self.clone()
        }
    }

    /// Marks the primary as a stand-in release for a floating pin that cannot be queried
    /// itself, so [`crate::osv::OsvClient`] attributes a match on it to that release tag.
    #[must_use]
    pub const fn with_stand_in_primary(mut self) -> Self {
        self.primary_role = PrimaryRole::StandIn;
        self
    }

    /// Whether the primary is the dependency's own version or a stand-in release.
    #[must_use]
    pub const fn primary_role(&self) -> PrimaryRole {
        self.primary_role
    }

    /// Attaches the lock-file entries of `versions` that also satisfy the dependency's
    /// requirement, deriving each wire version via `naming.osv_version`.
    ///
    /// The lock file cannot say which satisfying entry the package manager installed for this
    /// dependency, so [`crate::osv::OsvClient`] scans each of them (at most
    /// [`crate::osv::MAX_LOCK_ALTERNATIVES`], the nearest to the primary) alongside the target's
    /// own version, and records whether the list was truncated. The target's own `version` and
    /// `display_version` are never touched.
    #[must_use]
    pub fn with_lock_alternatives(
        mut self,
        versions: &crate::lsp_helpers::InUseVersions,
        naming: &dyn crate::lsp_helpers::OsvNaming,
    ) -> Self {
        self.alternative_coverage = versions.alternative_coverage();
        self.lock_alternatives = versions
            .lock_alternatives()
            .iter()
            .map(|native| ScanVersion {
                version: naming.osv_version(native),
                display_version: native.clone(),
            })
            .collect();
        self
    }

    /// The lock-file entries attached via [`Self::with_lock_alternatives`], lowest version first.
    #[must_use]
    pub fn lock_alternatives(&self) -> &[ScanVersion] {
        &self.lock_alternatives
    }

    /// Whether [`Self::lock_alternatives`] lists every other satisfying lock entry.
    #[must_use]
    pub const fn alternative_coverage(&self) -> AlternativeCoverage {
        self.alternative_coverage
    }

    /// Attaches the sibling release tags of `versions`, deriving each wire version via
    /// `naming.osv_version`.
    ///
    /// Taking a sealed [`crate::lsp_helpers::TaggedVersions`] (only
    /// [`crate::lsp_helpers::InUseVersions`] and [`crate::lsp_helpers::CandidateSiblings`]
    /// implement it) keeps arbitrary tags from being attached. The target's own `version` and
    /// `display_version` are never touched. Only [`crate::osv::OsvClient`]'s local-matching path
    /// evaluates siblings; a server-side matched target carrying any is skipped fail-closed.
    /// The sibling list's coverage is taken from `versions`; any state but
    /// [`SiblingCoverage::Complete`] downgrades a clean scan answer to [`SkipReason::SiblingTagsUnknown`].
    #[must_use]
    pub fn with_siblings(
        mut self,
        versions: &impl crate::lsp_helpers::TaggedVersions,
        naming: &dyn crate::lsp_helpers::OsvNaming,
    ) -> Self {
        self.siblings = versions
            .siblings()
            .iter()
            .map(|native| ScanVersion {
                version: naming.osv_version(native),
                display_version: native.clone(),
            })
            .collect();
        self.sibling_coverage = versions.sibling_coverage();
        self
    }

    /// Whether [`Self::siblings`] is the complete list of release tags on the target's commit.
    #[must_use]
    pub const fn sibling_coverage(&self) -> SiblingCoverage {
        self.sibling_coverage
    }

    /// The sibling release tags attached via [`Self::with_siblings`].
    #[must_use]
    pub fn siblings(&self) -> &[ScanVersion] {
        &self.siblings
    }

    /// Constructs a `ScanTarget` from a native (ecosystem-spelled) version, deriving the wire
    /// `version` field via `naming.osv_version(&native)` — so a caller no longer hand-rolls the
    /// `(formatter.osv_version(&v), v)` pair [`Self::new`] would otherwise require.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::ConcreteVersion;
    /// use deps_core::lsp_helpers::{OsvNaming, SourcePolicy};
    /// use deps_core::osv::{OsvPackageName, OsvQueryName, ScanTarget};
    /// use deps_core::test_util::vuln_key;
    ///
    /// struct DefaultFormatter;
    /// impl SourcePolicy for DefaultFormatter {}
    /// impl OsvNaming for DefaultFormatter {}
    ///
    /// let target = ScanTarget::from_native(
    ///     vuln_key("time"),
    ///     OsvQueryName::Confirmed(OsvPackageName::new("time").unwrap()),
    ///     ConcreteVersion::new("0.1.43"),
    ///     &DefaultFormatter,
    /// );
    /// assert_eq!(target.version, "0.1.43");
    /// assert_eq!(target.display_version, "0.1.43");
    /// ```
    #[must_use]
    pub fn from_native(
        key: VulnKey,
        osv_name: OsvQueryName,
        native: ConcreteVersion,
        naming: &dyn crate::lsp_helpers::OsvNaming,
    ) -> Self {
        let version = naming.osv_version(&native);
        let case_alias = naming.osv_case_alias(osv_name.name()).map(CaseAlias);
        Self {
            case_alias,
            ..Self::new(key, osv_name, version, native)
        }
    }
}

#[cfg(test)]
mod scan_target_debug_redaction_tests {
    use super::{CaseAlias, OsvPackageName, OsvQueryName, OsvVersion, ScanTarget, VulnKey};
    use crate::ConcreteVersion;

    crate::debug_redaction_conformance!(
        test_scan_target_debug_redacts_credentials,
        3,
        ScanTarget {
            key: VulnKey(crate::conformance::CREDENTIAL_PROBE_KEY.into()),
            osv_name: OsvQueryName::Confirmed(
                OsvPackageName::new(crate::conformance::CREDENTIAL_PROBE_KEY).unwrap()
            ),
            version: OsvVersion::new("1.0.0"),
            display_version: ConcreteVersion::new("1.0.0"),
            siblings: Vec::new(),
            sibling_coverage: crate::osv::SiblingCoverage::Complete,
            primary_role: crate::osv::PrimaryRole::Own,
            lock_alternatives: Vec::new(),
            alternative_coverage: crate::osv::AlternativeCoverage::Complete,
            case_alias: Some(CaseAlias(
                OsvPackageName::new(crate::conformance::CREDENTIAL_PROBE_KEY).unwrap()
            )),
        },
    );
}

/// Severity bucket derived from an OSV advisory record.
///
/// See `architecture.md` §6 for the precedence rules used to derive this
/// from a raw record, and [`crate::osv::diagnostic_severity_for`] for the mapping to
/// [`crate::diagnostic::Severity`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VulnSeverity {
    /// `database_specific.severity` or `ecosystem_specific.severity` reported `CRITICAL`.
    Critical,
    /// Reported `HIGH`.
    High,
    /// Reported `MODERATE` or `MEDIUM`.
    Medium,
    /// Reported `LOW`.
    Low,
    /// No severity field was present or recognized on the record.
    Unknown,
    /// The advisory's `id`, or any entry in its `aliases`, carries OSV's
    /// `MAL-` prefix, identifying a confirmed-malicious-package record
    /// ingested from the OpenSSF `malicious-packages` feed: this exact
    /// published version is known malware (typically "fully compromised,
    /// rotate all secrets"), not a graded-but-uncertain risk. `MAL-*`
    /// records carry no CVSS-style severity field at all, so without this
    /// variant they would collapse into [`Self::Unknown`] and render
    /// identically to a merely unscored, low-confidence CVE — see the
    /// `MAL-` prefix check (on both `id` and `aliases`) this crate's OSV
    /// severity classification runs before its graded-severity fallback,
    /// and `architecture.md` §6. The `aliases` check matters because OSV
    /// can serve one confirmed-malicious-package event under a non-`MAL-`
    /// primary id, cross-referencing the canonical `MAL-*` id only via
    /// `aliases`. Deliberately not folded into [`Self::Critical`] either: a
    /// confirmed compromise is categorically different from a graded
    /// CVSS-CRITICAL score, and collapsing the two would make them
    /// indistinguishable to a reader.
    Malicious,
    /// A relevant `affected[]` entry carries a non-empty
    /// `database_specific.informational` value (e.g. RUSTSEC's
    /// `"unmaintained"`) and no graded severity was found anywhere on the
    /// record. Distinct from [`Self::Unknown`]: this is not a vulnerability
    /// this crate failed to grade, it is OSV explicitly saying the record is
    /// a maintenance-status notice rather than a security finding — see
    /// `crate::osv::severity::classify`'s two-pass precedence (issue #1007).
    Informational,
}

impl VulnSeverity {
    /// Whether an operator exemption may hide an advisory of this severity.
    ///
    /// Exhaustive on purpose: a new severity forces a decision here. Confirmed malware is
    /// never exemptible.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::osv::VulnSeverity;
    ///
    /// assert!(VulnSeverity::High.is_exemptible());
    /// assert!(!VulnSeverity::Malicious.is_exemptible());
    /// ```
    #[must_use]
    pub const fn is_exemptible(self) -> bool {
        match self {
            Self::Critical
            | Self::High
            | Self::Medium
            | Self::Low
            | Self::Unknown
            | Self::Informational => true,
            Self::Malicious => false,
        }
    }
}

/// A single vulnerability advisory, converted from OSV's wire format at the
/// crate boundary.
///
/// # Examples
///
/// ```
/// use deps_core::osv::{Advisory, OsvVersion, VulnSeverity};
///
/// let advisory = Advisory::new(
///     "RUSTSEC-2020-0071".to_string(),
///     "2023-01-01T00:00:00Z".to_string(),
///     VulnSeverity::High,
/// )
/// .expect("valid osv id")
/// .with_summary("Potential segfault in the time crate".to_string())
/// .with_aliases(vec!["CVE-2020-26235".to_string()])
/// .with_fixed_versions(vec![OsvVersion::new("0.2.23")]);
/// assert_eq!(advisory.fixed_versions.last(), Some(&OsvVersion::new("0.2.23")));
/// ```
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Advisory {
    /// Advisory identifier (e.g. `"RUSTSEC-2020-0071"`, `"GHSA-..."`). Private so the
    /// validated invariant cannot be bypassed by a field write (#1785); read via [`Self::id`].
    id: OsvId,
    /// RFC3339 last-modified timestamp — the [`crate::osv::OsvClient`] record-cache validator.
    pub modified: String,
    /// Human-readable one-line summary, if OSV provided one.
    pub summary: Option<String>,
    /// Alternate identifiers (CVE, GHSA, ...).
    pub aliases: Vec<String>,
    /// Derived severity bucket.
    pub severity: VulnSeverity,
    /// Raw CVSS vector string, shown verbatim in hover but never parsed.
    pub cvss_vector: Option<String>,
    /// All `fixed` events found in the record's ranges, ascending, in OSV's wire spelling —
    /// convert via [`crate::lsp_helpers::OsvNaming::osv_version_to_native`] before showing one
    /// to the user or using it in a manifest edit/registry lookup. May be empty if OSV
    /// recorded no fix. The highest entry is the one to surface as "the fix" — see
    /// `architecture.md` §6 for why the *first* one is not.
    pub fixed_versions: Vec<OsvVersion>,
    /// The record's `affected[]` entries for the package it was parsed for, kept so a caller can
    /// ask whether a version lies outside them; read via [`Self::affected_ranges_for`]. `None`
    /// for an advisory not built from a record, or whose entries were a fallback for a
    /// different package.
    affected: Option<AffectedRanges>,
}

/// Whether a version lies inside an advisory's affected ranges, as answered by
/// [`AffectedRanges::affects`].
///
/// `Unknown` is the fail-closed answer: callers must treat it like `Yes`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AffectsVersion {
    /// The version lies inside an affected range.
    Yes,
    /// The version lies outside every affected range.
    No,
    /// The ranges cannot decide (no ranges kept, a non-SemVer version, a `GIT`-only or
    /// unevaluable range, or the ranges were kept for a different package).
    Unknown,
}

/// The affected ranges one advisory declares for one package, bound to that package's identity.
///
/// One OSV record can describe several packages, and a record shared between them (the raw
/// record cache, the single-flight fetch) carries every package's ranges. Binding the ranges to
/// the `(package, ecosystem)` they were filtered for keeps [`Self::affects`] from answering
/// from another package's ranges; obtain one through [`Advisory::affected_ranges_for`].
///
/// # Examples
///
/// ```
/// use deps_core::osv::{Advisory, AffectsVersion, OsvEcosystem, OsvPackageName, OsvVersion, VulnSeverity};
///
/// let advisory = Advisory::new("GHSA-xxxx".into(), "2023-01-01T00:00:00Z".into(), VulnSeverity::High)
///     .expect("valid id");
/// let name = OsvPackageName::new("lodash").expect("non-empty");
/// // An advisory built without a record keeps no ranges, so nothing can be proven.
/// let ranges = advisory.affected_ranges_for(&name, OsvEcosystem::Npm);
/// assert_eq!(ranges.affects(&OsvVersion::new("4.17.21")), AffectsVersion::Unknown);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AffectedRanges {
    package: OsvPackageName,
    eco: OsvEcosystem,
    entries: Arc<[OsvAffected]>,
}

impl AffectedRanges {
    fn empty(package: OsvPackageName, eco: OsvEcosystem) -> Self {
        Self {
            package,
            eco,
            entries: Arc::from([]),
        }
    }

    /// Whether `version` lies inside the declared ranges.
    ///
    /// [`AffectsVersion::No`] only when every entry evaluates `version` as outside its ranges;
    /// an empty set, a version that is not full SemVer, and any range that cannot be evaluated
    /// give [`AffectsVersion::Unknown`].
    #[must_use]
    pub fn affects(&self, version: &OsvVersion) -> AffectsVersion {
        use super::local_match::{LocalVersion, Verdict, match_affected};

        if self.entries.is_empty() {
            return AffectsVersion::Unknown;
        }
        let Some(local) = LocalVersion::parse(version) else {
            return AffectsVersion::Unknown;
        };
        let entries: Vec<&OsvAffected> = self.entries.iter().collect();
        match match_affected(&entries, &local) {
            Verdict::Affected => AffectsVersion::Yes,
            Verdict::NotAffected => AffectsVersion::No,
            Verdict::Undeterminable => AffectsVersion::Unknown,
        }
    }

    /// Builds the ranges from the JSON of a record's `affected[]` array.
    ///
    /// # Errors
    ///
    /// Returns the parse error when `affected_json` is not a valid `affected[]` array.
    #[cfg(any(test, feature = "test-util"))]
    pub fn from_affected_json_for_test(
        package: OsvPackageName,
        eco: OsvEcosystem,
        affected_json: &str,
    ) -> Result<Self, serde_json::Error> {
        let entries: Vec<OsvAffected> = serde_json::from_str(affected_json)?;
        Ok(Self {
            package,
            eco,
            entries: entries.into(),
        })
    }
}

impl Advisory {
    /// The affected ranges this advisory declares for `package` in `eco`.
    ///
    /// Empty (every [`AffectedRanges::affects`] answer is [`AffectsVersion::Unknown`]) when the
    /// advisory keeps no ranges or keeps them for a different package or ecosystem, so a record
    /// handed out per package by the OSV cache can never vouch for the wrong package.
    #[must_use]
    pub fn affected_ranges_for(
        &self,
        package: &OsvPackageName,
        eco: OsvEcosystem,
    ) -> AffectedRanges {
        match &self.affected {
            Some(kept) if kept.package == *package && kept.eco == eco => kept.clone(),
            Some(_) | None => AffectedRanges::empty(package.clone(), eco),
        }
    }

    /// Constructs an `Advisory` from its required fields, deriving [`Self::url()`] from `id`,
    /// with [`Self::summary`], [`Self::aliases`], [`Self::cvss_vector`], and
    /// [`Self::fixed_versions`] left empty/`None` — chain the corresponding `with_*` setters
    /// to attach them.
    ///
    /// Returns `None` if `id` fails [`OsvId::parse`] — mirrors
    /// `OsvVulnRecord::into_advisory`'s own early return for the same check, so a
    /// caller cannot construct an `Advisory` whose URL [`OsvId::osv_url`] could not
    /// build safely.
    ///
    /// This is the only way to set the URL outside this module: unlike a merely
    /// `#[non_exhaustive]` `pub` field — which still allows a direct field write
    /// (`advisory.url = "...".into()`) from any crate holding an owned value — the private
    /// `url` field makes an unvalidated/unsanitized URL structurally unconstructible from
    /// outside this file (#1271). Mirrors `Diagnostic`'s own private-field-plus-getter
    /// pattern for `message`/`code`, adopted there for the identical reason (closing "a
    /// sanitization-backstop bypass via ... a direct field write").
    ///
    /// Needed because [`Self`] is `#[non_exhaustive]`: a struct literal only works inside
    /// this crate, so every other crate (including test code) must go through this
    /// constructor instead.
    ///
    /// # Arguments
    ///
    /// * `id` - Advisory identifier (e.g. `"RUSTSEC-2020-0071"`, `"GHSA-..."`)
    /// * `modified` - RFC3339 last-modified timestamp — not the advisory's publish date
    /// * `severity` - Derived severity bucket
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::osv::{Advisory, OsvVersion, VulnSeverity};
    ///
    /// let advisory = Advisory::new(
    ///     "RUSTSEC-2020-0071".to_string(),
    ///     "2023-01-01T00:00:00Z".to_string(),
    ///     VulnSeverity::High,
    /// )
    /// .expect("valid osv id")
    /// .with_fixed_versions(vec![OsvVersion::new("0.2.23")]);
    /// assert_eq!(advisory.fixed_versions.last(), Some(&OsvVersion::new("0.2.23")));
    /// ```
    #[must_use]
    pub fn new(id: String, modified: String, severity: VulnSeverity) -> Option<Self> {
        let id = OsvId::parse(&id)?;
        Some(Self {
            id,
            modified,
            summary: None,
            aliases: Vec::new(),
            severity,
            cvss_vector: None,
            fixed_versions: Vec::new(),
            affected: None,
        })
    }

    /// One advisory as recorded under two spellings of a package name, keeping this one's name:
    /// every fix and affected entry of both, the higher severity, and no provable range unless
    /// both records kept theirs.
    pub(super) fn merged_with_spelling(&self, other: &Self) -> Self {
        let mut fixed_versions = self.fixed_versions.clone();
        fixed_versions.extend_from_slice(&other.fixed_versions);
        fixed_versions.sort_by(|a, b| super::compare_version_strings(a.as_str(), b.as_str()));
        fixed_versions.dedup();
        let affected = self
            .affected
            .as_ref()
            .zip(other.affected.as_ref())
            .map(|(own, theirs)| AffectedRanges {
                entries: own
                    .entries
                    .iter()
                    .chain(&*theirs.entries)
                    .cloned()
                    .collect(),
                ..own.clone()
            });
        let severity = if severity_rank(other.severity) > severity_rank(self.severity) {
            other.severity
        } else {
            self.severity
        };
        // Exhaustive literal so a future new field fails to compile here.
        Self {
            id: self.id.clone(),
            modified: self.modified.clone(),
            summary: self.summary.clone(),
            aliases: self.aliases.clone(),
            severity,
            cvss_vector: self.cvss_vector.clone(),
            fixed_versions,
            affected,
        }
    }

    /// Returns the validated advisory identifier.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::osv::{Advisory, VulnSeverity};
    ///
    /// let advisory = Advisory::new(
    ///     "RUSTSEC-2020-0071".to_string(),
    ///     "2023-01-01T00:00:00Z".to_string(),
    ///     VulnSeverity::High,
    /// )
    /// .expect("valid osv id");
    /// assert_eq!(advisory.id().as_str(), "RUSTSEC-2020-0071");
    /// ```
    #[must_use]
    pub const fn id(&self) -> &OsvId {
        &self.id
    }

    /// Returns `https://osv.dev/vulnerability/{id}` — [`Self::id`]'s advisory page on
    /// OSV.dev.
    ///
    /// Derived from [`Self::id`] through [`OsvId::osv_url`] on every call (#1271), so it can never
    /// disagree with the id and is never an arbitrary caller-supplied string.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::osv::{Advisory, VulnSeverity};
    ///
    /// let advisory = Advisory::new(
    ///     "RUSTSEC-2020-0071".to_string(),
    ///     "2023-01-01T00:00:00Z".to_string(),
    ///     VulnSeverity::High,
    /// )
    /// .expect("valid osv id");
    /// assert_eq!(advisory.url(), "https://osv.dev/vulnerability/RUSTSEC-2020-0071");
    /// ```
    #[must_use]
    pub fn url(&self) -> String {
        self.id.osv_url()
    }

    /// Attaches a human-readable one-line summary. See [`Self::summary`].
    #[must_use]
    pub fn with_summary(mut self, summary: impl Into<String>) -> Self {
        self.summary = Some(summary.into());
        self
    }

    /// Attaches alternate identifiers (CVE, GHSA, ...). See [`Self::aliases`].
    #[must_use]
    pub fn with_aliases(mut self, aliases: Vec<String>) -> Self {
        self.aliases = aliases;
        self
    }

    /// Attaches the raw CVSS vector string. See [`Self::cvss_vector`].
    #[must_use]
    pub fn with_cvss_vector(mut self, cvss_vector: impl Into<String>) -> Self {
        self.cvss_vector = Some(cvss_vector.into());
        self
    }

    /// Attaches the `fixed` events found in the record's ranges. See [`Self::fixed_versions`].
    #[must_use]
    pub fn with_fixed_versions(mut self, fixed_versions: Vec<OsvVersion>) -> Self {
        self.fixed_versions = fixed_versions;
        self
    }
}

/// A list that may have been truncated when it was produced, paired with the
/// true count of items that existed at the source.
///
/// Exists so a truncated list can never be silently read as complete: items are
/// only reachable through [`Capped::items`] and the real count only through
/// [`Capped::total`], so `items().len()` is never mistaken for "everything there
/// is". [`DependencyVulnerabilities::advisories`] and [`UpgradeStatus::CandidateVulnerable`]
/// both use it, capped at [`crate::osv::MAX_ADVISORY_RECORDS`]; the render-only view
/// [`DependencyVulnerabilities::advisories_for_display`] returns a further-truncated
/// `Capped` of its own, capped at [`crate::osv::ADVISORY_DISPLAY_CAP`].
///
/// # Examples
///
/// ```
/// use deps_core::osv::Capped;
///
/// let truncated = Capped::new(vec!["A1".to_string(), "A2".to_string()], 5);
/// assert_eq!(truncated.items().len(), 2);
/// assert_eq!(truncated.total(), 5);
/// assert!(!truncated.is_complete());
/// assert_eq!(truncated.remaining(), 3);
///
/// let complete = Capped::new(vec!["A1".to_string()], 1);
/// assert!(complete.is_complete());
/// assert_eq!(complete.remaining(), 0);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capped<T> {
    items: Vec<T>,
    total: usize,
    bound: TotalBound,
}

/// Whether a [`Capped::total`] is the source's real count or only a floor of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TotalBound {
    Exact,
    /// Holds why, when a part of the scan did not answer.
    AtLeast(Option<SkipReason>),
}

impl TotalBound {
    /// The bound of a union: a lower bound wins, and a failed query outranks any other cause.
    pub(super) fn merge(self, other: Self) -> Self {
        match (self, other) {
            (Self::Exact, bound) | (bound, Self::Exact) => bound,
            (Self::AtLeast(a), Self::AtLeast(b)) => {
                let failed = Some(SkipReason::QueryFailed);
                Self::AtLeast(if a == failed || b == failed {
                    failed
                } else {
                    a.or(b)
                })
            }
        }
    }
}

/// The "+N more" count of items a render layer hides, which is only a lower bound when part of
/// the source could not be counted (#1996).
///
/// Exhaustive so every renderer decides how to word each case. Its [`std::fmt::Display`] is the
/// single source of the summary wording.
///
/// # Examples
///
/// ```
/// use deps_core::osv::AdvisoryCount;
///
/// assert_eq!(AdvisoryCount::Exact(3).to_string(), "+3 more advisories");
/// assert_eq!(
///     AdvisoryCount::AtLeast(0).to_string(),
///     "+0 or more advisories; part of the scan did not complete"
/// );
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdvisoryCount {
    /// Exactly this many advisories are hidden.
    Exact(usize),
    /// At least this many are hidden; some query of the scan did not answer in full.
    AtLeast(usize),
}

impl std::fmt::Display for AdvisoryCount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Exact(n) => write!(f, "+{n} more advisories"),
            Self::AtLeast(n) => write!(
                f,
                "+{n} or more advisories; part of the scan did not complete"
            ),
        }
    }
}

impl<T> Capped<T> {
    /// Pairs an already-truncated `items` list with the `total` the source
    /// reported, which may exceed `items.len()`. A `total` below `items.len()` is raised to it,
    /// since the source cannot have reported fewer items than it returned.
    #[must_use]
    pub fn new(items: Vec<T>, total: usize) -> Self {
        let total = total.max(items.len());
        Self {
            items,
            total,
            bound: TotalBound::Exact,
        }
    }

    /// Marks [`Self::total`] as a floor: part of the source could not be counted, so the real
    /// count may be higher. A lower-bound list is never [`Self::is_complete`].
    #[must_use]
    pub fn with_total_as_lower_bound(self) -> Self {
        self.with_bound(TotalBound::AtLeast(None))
    }

    /// Combines `bound` into this list's own.
    pub(super) fn with_bound(mut self, bound: TotalBound) -> Self {
        self.bound = self.bound.merge(bound);
        self
    }

    pub(super) const fn bound(&self) -> TotalBound {
        self.bound
    }

    /// Why a part of the scan behind this list did not answer; `None` when every part did or
    /// no cause is known. [`SkipReason::QueryFailed`] outranks any other cause.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::osv::Capped;
    ///
    /// assert_eq!(Capped::new(vec![1], 1).unanswered(), None);
    /// ```
    #[must_use]
    pub const fn unanswered(&self) -> Option<SkipReason> {
        match self.bound {
            TotalBound::Exact => None,
            TotalBound::AtLeast(reason) => reason,
        }
    }

    /// The summary a renderer shows for the dropped items, `None` when nothing is hidden and
    /// the count is exact. A lower-bound list always reports, even with zero known dropped.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::osv::{AdvisoryCount, Capped};
    ///
    /// assert_eq!(Capped::new(vec![1], 1).overflow(), None);
    /// assert_eq!(Capped::new(vec![1], 4).overflow(), Some(AdvisoryCount::Exact(3)));
    /// assert_eq!(
    ///     Capped::new(vec![1], 1).with_total_as_lower_bound().overflow(),
    ///     Some(AdvisoryCount::AtLeast(0))
    /// );
    /// ```
    #[must_use]
    pub fn overflow(&self) -> Option<AdvisoryCount> {
        let remaining = self.remaining();
        match self.bound {
            TotalBound::Exact => (remaining > 0).then_some(AdvisoryCount::Exact(remaining)),
            TotalBound::AtLeast(_) => Some(AdvisoryCount::AtLeast(remaining)),
        }
    }

    /// The items actually retained — **not necessarily all [`Self::total`] of them**.
    #[must_use]
    pub fn items(&self) -> &[T] {
        &self.items
    }

    /// The count the source reported, independent of how many items were retained.
    #[must_use]
    pub const fn total(&self) -> usize {
        self.total
    }

    /// Whether [`Self::items`] holds everything the source reported.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.bound == TotalBound::Exact && self.items.len() >= self.total
    }

    /// How many items were dropped — the render layer's "+N more" count.
    #[must_use]
    pub fn remaining(&self) -> usize {
        self.total.saturating_sub(self.items.len())
    }
}

#[cfg(test)]
mod capped_tests {
    use super::Capped;

    #[test]
    fn new_raises_a_total_below_the_item_count() {
        let capped = Capped::new(vec!["A1", "A2", "A3"], 1);
        assert_eq!(capped.total(), 3);
        assert_eq!(capped.remaining(), 0);
        assert!(capped.is_complete());
    }

    #[test]
    fn new_exposes_items_and_total_as_given() {
        let capped = Capped::new(vec!["A1", "A2"], 5);
        assert_eq!(capped.items(), ["A1", "A2"]);
        assert_eq!(capped.total(), 5);
    }

    #[test]
    fn is_complete_true_when_items_cover_total() {
        let capped = Capped::new(vec!["A1"], 1);
        assert!(capped.is_complete());
    }

    #[test]
    fn is_complete_false_when_truncated() {
        let capped = Capped::new(vec!["A1"], 2);
        assert!(!capped.is_complete());
    }

    #[test]
    fn remaining_reports_truncated_count() {
        let capped = Capped::new(vec!["A1", "A2"], 5);
        assert_eq!(capped.remaining(), 3);
    }

    #[test]
    fn remaining_is_zero_when_not_truncated() {
        let capped = Capped::new(vec!["A1"], 1);
        assert_eq!(capped.remaining(), 0);
    }

    #[test]
    fn empty_items_with_zero_total_is_complete() {
        let capped: Capped<&str> = Capped::new(vec![], 0);
        assert!(capped.is_complete());
        assert_eq!(capped.remaining(), 0);
    }
}

/// Result of checking whether a recommended upgrade target is itself affected.
///
/// Populated by [`crate::osv::OsvClient::check_candidates`] (phase B, issue #1517: now run for
/// every dependency with a registry-cached latest, not only ones phase A already flagged
/// [`ScanOutcome::Vulnerable`]). Used for both the registry's "latest" candidate (the per-key
/// entry in [`crate::osv::LatestStatusMap`]) and the independently-verified fix target F
/// ([`DependencyVulnerabilities::fix_target_status`]) — see the latter's doc for why F needs its
/// own verification result distinct from latest's.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpgradeStatus {
    /// Phase B has not run for this dependency (phase A found nothing, or
    /// phase B has not completed yet).
    NotChecked,
    /// The candidate upgrade version is not itself affected by any known advisory.
    CandidateClean {
        /// The version that was checked.
        version: ConcreteVersion,
    },
    /// The candidate upgrade version is itself affected.
    CandidateVulnerable {
        /// The version that was checked.
        version: ConcreteVersion,
        /// Advisory IDs that still apply to the candidate version, capped at
        /// [`crate::osv::MAX_ADVISORY_RECORDS`] the same way
        /// [`DependencyVulnerabilities::advisories`] is (#462 critic M1) —
        /// **not necessarily exhaustive**. Check [`Capped::is_complete`] before
        /// treating it as the complete set of advisories still affecting this
        /// candidate; an incomplete list means some are missing, not that none
        /// exist.
        advisory_ids: Capped<OsvId>,
        /// The most severe [`VulnSeverity`] among `advisory_ids`'s full records, or `None` when
        /// no record could be fetched for any of them (issue #1517) — a caller must treat `None`
        /// as blocking (never render this candidate as safe), never as "no advisories". Exists
        /// so an [`VulnSeverity::Informational`]-only advisory that affects every version of a
        /// dependency (common for RUSTSEC-style maintenance notices) does not wrongly suppress
        /// "outdated" status for that dependency's latest — a caller checks this field before
        /// treating [`Self::CandidateVulnerable`] as a hard block.
        worst_severity: Option<VulnSeverity>,
        /// The sibling release tags through which the candidate is affected, `Some` only when
        /// `advisory_ids` is complete and non-empty and every advisory matched through
        /// siblings alone ([`DependencyVulnerabilities::sibling_only_tags`]); otherwise no
        /// claim is made about how the candidate is affected.
        via_sibling_tags: Option<MatchedTags>,
    },
    /// The candidate upgrade version's OSV status could not be determined, but a version was
    /// still attempted or is otherwise known: either the check itself failed (transient — query
    /// failure, timeout, truncation) or the reason is structural but a real candidate version
    /// was already on hand ([`SkipReason::UnmappableName`]/[`SkipReason::UnmappableEcosystem`]
    /// — the registry's "latest" is known, only its OSV mapping is not). See
    /// [`Self::StructurallyUnchecked`] for the case where no version is known at all. A caller
    /// must fail closed (never render this as "verified safe") until a later phase B run
    /// replaces it — [`SkipReason::is_structural`] tells a transient reason apart from a
    /// structural-but-version-known one, which callers treat differently (issue #1517).
    CandidateUnverified {
        /// The version that was attempted.
        version: ConcreteVersion,
        /// Why the check did not produce a definite clean/vulnerable verdict.
        reason: SkipReason,
    },
    /// This dependency's source/ecosystem is never checked against OSV at all, and no candidate
    /// version is known either, so there is nothing to report — unlike
    /// [`Self::CandidateUnverified`], which always names a version even when its reason is also
    /// structural. Only ever holds a [`StructuralSkipReason`] (issue #1624 S1): unlike a bare
    /// [`SkipReason`], which also admits transient reasons like
    /// [`SkipReason::QueryFailed`], this makes "this dependency is never checked, for a
    /// permanent reason" the only state this variant can represent — a caller (e.g.
    /// `crate::lsp_helpers::latest_verdict`) degrades it to "not applicable" rather than
    /// "unverified" (issue #1517).
    StructurallyUnchecked(StructuralSkipReason),
}

/// Vulnerability data for one dependency that OSV reported as non-clean.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct DependencyVulnerabilities {
    /// Advisories fetched in full, capped at [`crate::osv::MAX_ADVISORY_RECORDS`] (invariant 3
    /// in `architecture.md` §8) — the input [`Self::recommended_fix`] and
    /// `lsp_helpers::code_actions::fix_target_is_verified` compute over. The total advisory
    /// count OSV reported is carried alongside via [`Capped::total`], independent of how many
    /// were actually fetched.
    ///
    /// **Not for direct rendering** (#1422): `MAX_ADVISORY_RECORDS` is deliberately larger than
    /// [`crate::osv::ADVISORY_DISPLAY_CAP`], so a hover/diagnostics/`deps-cli` renderer that
    /// iterates this field directly would list far more advisories than the UI is meant to
    /// show. Use [`Self::advisories_for_display`] instead, which truncates to
    /// `ADVISORY_DISPLAY_CAP` and is the source of the render layer's "+N more advisories"
    /// count (`architecture.md` §7).
    pub advisories: Capped<Arc<Advisory>>,
    /// Independent verification of [`Self::recommended_fix`]'s target version F, if F
    /// differs from the "latest" candidate (looked up by the caller from
    /// [`crate::osv::LatestStatusMap`], the single source of truth for phase B's "latest" check —
    /// issue #1517 removed this struct's own parallel `upgrade_status` field). Left at
    /// [`UpgradeStatus::NotChecked`] until [`Self::recommended_fix`] has been computed and F's
    /// status resolved — either reused from the latest-status map entry when F equals latest, or
    /// checked live via [`crate::osv::OsvClient::check_candidates`] otherwise (always live-checked when
    /// F differs from latest: a data-derived shortcut was tried and rejected — see git history
    /// on this field and #462's critique — because it degenerates into checking F against
    /// exactly the advisories it was computed from, proving nothing about an advisory phase
    /// A never fetched at all, which is the actual gap #462 closes). See
    /// `run_osv_phase_b_and_commit` in `deps-lsp` for the resolution order.
    ///
    /// A caller must not treat a bare [`UpgradeStatus::CandidateClean`] check as the only valid
    /// "verified" state: [`UpgradeStatus::CandidateVulnerable`] can also be a legitimate,
    /// presentable fix when every reported id is an advisory [`Self::recommended_fix`] already
    /// declined to claim (excluded via `still_applying`, or never had a known fix) — see
    /// `deps-core`'s `lsp_helpers::code_actions::fix_target_is_verified` (the actual gate
    /// `generate_code_actions` uses) for the full contract, rather than re-deriving it ad hoc.
    pub fix_target_status: UpgradeStatus,
    /// For advisories matched only through a sibling release tag of the scanned commit, which
    /// tags they matched; `None` when no advisory matched that way. Read through
    /// [`Self::sibling_match`].
    pub(crate) sibling_matches: Option<SiblingMatches>,
}

/// Which kind of extra version an advisory matched instead of the scanned primary version.
///
/// Exhaustive so every renderer decides what each origin means.
///
/// # Examples
///
/// ```
/// use deps_core::osv::MatchOrigin;
///
/// assert_ne!(MatchOrigin::ReleaseTag, MatchOrigin::LockEntry);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatchOrigin {
    /// A release tag naming the same commit as the scanned version.
    ReleaseTag,
    /// Another lock-file entry satisfying the dependency's requirement (#1981).
    LockEntry,
}

/// Versions an advisory matched instead of the scanned primary version, never empty by
/// construction.
///
/// Shared (`Arc`) so an `Option<MatchedTags>` field stays pointer-sized in the status types
/// that hold it and rendering a note never copies the tags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchedTags(Arc<NonEmptyTags>);

#[derive(Debug, Clone, PartialEq, Eq)]
struct NonEmptyTags {
    origin: MatchOrigin,
    first: ConcreteVersion,
    rest: Vec<ConcreteVersion>,
}

impl MatchedTags {
    pub(crate) fn from_tags(tags: Vec<ConcreteVersion>) -> Option<Self> {
        Self::from_versions(MatchOrigin::ReleaseTag, tags)
    }

    pub(crate) fn from_versions(
        origin: MatchOrigin,
        versions: Vec<ConcreteVersion>,
    ) -> Option<Self> {
        let mut versions = versions.into_iter();
        let first = versions.next()?;
        Some(Self(Arc::new(NonEmptyTags {
            origin,
            first,
            rest: versions.collect(),
        })))
    }

    /// Builds a [`MatchOrigin::LockEntry`] set from its lowest version and the rest, for tests
    /// of consumers in other crates.
    #[cfg(any(test, feature = "test-util"))]
    #[cfg_attr(docsrs, doc(cfg(feature = "test-util")))]
    #[must_use]
    pub fn lock_entries_for_test(first: ConcreteVersion, rest: Vec<ConcreteVersion>) -> Self {
        Self(Arc::new(NonEmptyTags {
            origin: MatchOrigin::LockEntry,
            first,
            rest,
        }))
    }

    /// What kind of version these are.
    #[must_use]
    pub fn origin(&self) -> MatchOrigin {
        self.0.origin
    }

    /// Builds a [`MatchOrigin::ReleaseTag`] set from its lowest tag and the rest, in ascending
    /// order.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::ConcreteVersion;
    /// use deps_core::osv::MatchedTags;
    ///
    /// let tags = MatchedTags::new(ConcreteVersion::new("v4.9.0"), vec![ConcreteVersion::new("v4.9.1")]);
    /// assert_eq!(tags.iter().count(), 2);
    /// ```
    #[must_use]
    pub fn new(first: ConcreteVersion, rest: Vec<ConcreteVersion>) -> Self {
        Self(Arc::new(NonEmptyTags {
            origin: MatchOrigin::ReleaseTag,
            first,
            rest,
        }))
    }

    /// The matched tags, lowest version first.
    pub fn iter(&self) -> impl Iterator<Item = &ConcreteVersion> {
        std::iter::once(&self.0.first).chain(&self.0.rest)
    }
}

/// Sibling tags matched per advisory id, bound to the scanned primary version.
///
/// Holds only advisories that do not match the primary itself. Built only by
/// [`crate::osv::OsvClient`], so tags can never exist without their primary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiblingMatches {
    primary: OsvVersion,
    tags: HashMap<OsvId, MatchedTags>,
}

impl SiblingMatches {
    pub(crate) fn new(primary: OsvVersion) -> Self {
        Self {
            primary,
            tags: HashMap::new(),
        }
    }

    pub(crate) fn insert(&mut self, id: OsvId, tags: MatchedTags) {
        self.tags.insert(id, tags);
    }

    /// Whether `advisory` matched only through a sibling and its fix does not lie above the
    /// scanned primary version: following it would rewrite the pin to the same or an older release.
    fn fix_is_not_an_upgrade(&self, advisory: &Advisory) -> bool {
        let (Some(fixed), true) = (
            advisory.fixed_versions.last(),
            self.tags.contains_key(&advisory.id),
        ) else {
            return false;
        };
        super::compare_version_strings(fixed.as_str(), self.primary.as_str())
            != std::cmp::Ordering::Greater
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.tags.is_empty()
    }
}

impl DependencyVulnerabilities {
    /// Constructs a `DependencyVulnerabilities` from its fetched advisories, with
    /// [`Self::fix_target_status`] left at [`UpgradeStatus::NotChecked`] — chain
    /// [`Self::with_fix_target_status`] to attach phase B's result.
    ///
    /// Needed because [`Self`] is `#[non_exhaustive]`: a struct literal only works inside
    /// this crate, so every other crate (including test code) must go through this
    /// constructor instead.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::osv::{Capped, DependencyVulnerabilities};
    ///
    /// let dv = DependencyVulnerabilities::new(Capped::new(vec![], 0));
    /// assert!(dv.advisories.items().is_empty());
    /// ```
    #[must_use]
    pub fn new(advisories: Capped<Arc<Advisory>>) -> Self {
        Self {
            advisories,
            fix_target_status: UpgradeStatus::NotChecked,
            sibling_matches: None,
        }
    }

    /// Attaches the sibling-tag matches. See [`Self::sibling_match`].
    #[must_use]
    pub(crate) fn with_sibling_matches(mut self, sibling_matches: SiblingMatches) -> Self {
        self.sibling_matches = Some(sibling_matches);
        self
    }

    /// Attaches sibling-tag matches bound to `primary`, for tests of consumers in other crates
    /// that cannot reach [`crate::osv::OsvClient`]'s own construction path.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::osv::{Capped, DependencyVulnerabilities, MatchedTags, OsvId, OsvVersion};
    /// use deps_core::ConcreteVersion;
    ///
    /// let id = OsvId::parse("RUSTSEC-2024-0001").unwrap();
    /// let dv = DependencyVulnerabilities::new(Capped::new(vec![], 0)).with_sibling_matches_for_test(
    ///     OsvVersion::new("0.9.0"),
    ///     [(id.clone(), MatchedTags::new(ConcreteVersion::new("v4.9.0"), vec![]))],
    /// );
    /// assert!(dv.sibling_match(&id).is_some());
    /// ```
    #[cfg(any(test, feature = "test-util"))]
    #[cfg_attr(docsrs, doc(cfg(feature = "test-util")))]
    #[must_use]
    pub fn with_sibling_matches_for_test(
        self,
        primary: OsvVersion,
        matches: impl IntoIterator<Item = (OsvId, MatchedTags)>,
    ) -> Self {
        let mut sibling_matches = SiblingMatches::new(primary);
        for (id, tags) in matches {
            sibling_matches.insert(id, tags);
        }
        self.with_sibling_matches(sibling_matches)
    }

    /// The sibling release tags advisory `id` matched instead of the scanned primary version;
    /// `None` when it matched the primary version itself.
    #[must_use]
    pub fn sibling_match(&self, id: &OsvId) -> Option<&MatchedTags> {
        self.sibling_matches.as_ref()?.tags.get(id)
    }

    /// Whether any advisory matched only through a sibling release tag.
    #[must_use]
    pub const fn has_sibling_matches(&self) -> bool {
        self.sibling_matches.is_some()
    }

    /// The sibling tags the scanned version is affected through, when that is the whole story:
    /// the union of every advisory's matched tags (lowest version first), `Some` only if the
    /// advisory list is complete, non-empty and every advisory in it matched through siblings
    /// alone. Any advisory matching the scanned version itself, or a list that may hold
    /// advisories this call cannot see, makes no sibling claim.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::osv::{Capped, DependencyVulnerabilities};
    ///
    /// let dv = DependencyVulnerabilities::new(Capped::new(vec![], 0));
    /// assert!(dv.sibling_only_tags().is_none());
    /// ```
    #[must_use]
    pub fn sibling_only_tags(&self) -> Option<MatchedTags> {
        let matches = self.sibling_matches.as_ref()?;
        if self.advisories.items().is_empty() || !self.advisories.is_complete() {
            return None;
        }
        // Release-tag and lock-entry matches never coexist: tag siblings come only from a tag
        // pin and lock alternatives only from a lock-file candidate set.
        let mut origin = None;
        let mut tags = Vec::new();
        for advisory in self.advisories.items() {
            let matched = matches.tags.get(&advisory.id)?;
            origin.get_or_insert(matched.origin());
            tags.extend(matched.iter().cloned());
        }
        tags.sort_by(|a, b| super::compare_version_strings(a.as_str(), b.as_str()));
        tags.dedup();
        MatchedTags::from_versions(origin?, tags)
    }

    /// Whether the "fixed in" version of `advisory` may be shown or followed as an upgrade: false
    /// for an advisory matched only through a sibling whose fix is not newer than the scanned
    /// version, since following it would keep or lower the pin.
    #[must_use]
    pub fn fix_is_upgrade(&self, advisory: &Advisory) -> bool {
        !self
            .sibling_matches
            .as_ref()
            .is_some_and(|m| m.fix_is_not_an_upgrade(advisory))
    }

    /// A copy without the [`VulnSeverity::Informational`] (unmaintained) advisories a
    /// `deprecated` suppression hides, with the total reduced by the ones removed so the
    /// "+N more" count agrees with the list (#1960). Informational advisories that were never
    /// fetched cannot be told apart, so they stay in the total.
    #[must_use]
    pub(crate) fn without_informational(&self) -> Self {
        let (kept, dropped): (Vec<_>, Vec<_>) = self
            .advisories
            .items()
            .iter()
            .cloned()
            .partition(|a| a.severity != VulnSeverity::Informational);
        let mut advisories =
            Capped::new(kept, self.advisories.total().saturating_sub(dropped.len()));
        advisories.bound = self.advisories.bound;
        Self {
            advisories,
            ..self.clone()
        }
    }

    /// A copy without the advisories `exemptions` hides at `now`, plus the ids removed (sorted).
    ///
    /// The total is reduced only by fetched records that matched: records beyond the fetch cap
    /// (or an at-least total) cannot be matched and stay in "+N more", so the overflow entry
    /// keeps flagging them (fail closed).
    #[must_use]
    pub(crate) fn without_exempted(
        &self,
        exemptions: &crate::lsp_helpers::exemption::OperatorExemptions,
        now: crate::PublishTime,
    ) -> (Self, Vec<OsvId>) {
        let (exempted, kept): (Vec<_>, Vec<_>) = self
            .advisories
            .items()
            .iter()
            .cloned()
            .partition(|a| exemptions.exempts(a, now));
        let mut ids: Vec<OsvId> = exempted.iter().map(|a| a.id().clone()).collect();
        ids.sort();
        let mut advisories =
            Capped::new(kept, self.advisories.total().saturating_sub(exempted.len()));
        advisories.bound = self.advisories.bound;
        (
            Self {
                advisories,
                ..self.clone()
            },
            ids,
        )
    }

    /// Attaches the independent verification of the recommended fix target. See
    /// [`Self::fix_target_status`].
    #[must_use]
    pub fn with_fix_target_status(mut self, fix_target_status: UpgradeStatus) -> Self {
        self.fix_target_status = fix_target_status;
        self
    }

    /// Advisories intended for direct rendering (hover footer, diagnostics list, `deps-cli`
    /// report), sorted worst-severity-first (tied by id, mirroring [`Self::recommended_fix`]'s
    /// own [`FixRecommendation::advisory_ids`] ordering) and truncated to
    /// [`crate::osv::ADVISORY_DISPLAY_CAP`] regardless of how many [`Self::advisories`] holds
    /// for fix computation (#1422) — the structural guard against a renderer accidentally
    /// consuming the larger fix-computation set unclipped. [`Capped::total`] still reports
    /// OSV's real advisory count, so the "+N more advisories" hint stays accurate even when
    /// [`Self::advisories`] itself holds more than `ADVISORY_DISPLAY_CAP` entries.
    ///
    /// The sort is deliberate, not cosmetic (#1422 S1): [`Self::advisories`] is populated by a
    /// concurrent, `buffer_unordered` record fetch (`crate::osv::OsvClient::fetch_records`), so
    /// its item order is completion order, not OSV's reported order — a bare `take` would make
    /// which advisories get shown vary run-to-run, and could hide a `Malicious`/`Critical`
    /// advisory behind a lower-severity one that merely finished fetching first. Sorting here
    /// makes the displayed set both stable and always the most severe subset available.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::osv::{
    ///     ADVISORY_DISPLAY_CAP, Advisory, Capped, DependencyVulnerabilities, VulnSeverity,
    /// };
    /// use std::sync::Arc;
    ///
    /// let advisories: Vec<Arc<Advisory>> = (0..ADVISORY_DISPLAY_CAP + 3)
    ///     .map(|i| {
    ///         Arc::new(
    ///             Advisory::new(
    ///                 format!("ADV-{i}"),
    ///                 "2023-01-01T00:00:00Z".to_string(),
    ///                 VulnSeverity::High,
    ///             )
    ///             .expect("valid osv id"),
    ///         )
    ///     })
    ///     .collect();
    /// let dv = DependencyVulnerabilities::new(Capped::new(advisories, ADVISORY_DISPLAY_CAP + 5));
    ///
    /// let display = dv.advisories_for_display();
    /// assert_eq!(display.items().len(), ADVISORY_DISPLAY_CAP);
    /// assert_eq!(display.total(), ADVISORY_DISPLAY_CAP + 5);
    /// ```
    #[must_use]
    pub fn advisories_for_display(&self) -> Capped<Arc<Advisory>> {
        let mut items: Vec<Arc<Advisory>> = self.advisories.items().to_vec();
        items.sort_by(|a, b| {
            severity_rank(b.severity)
                .cmp(&severity_rank(a.severity))
                .then_with(|| a.id.cmp(&b.id))
        });
        items.truncate(super::ADVISORY_DISPLAY_CAP);
        Capped {
            items,
            total: self.advisories.total(),
            bound: self.advisories.bound,
        }
    }
}

/// A single upgrade target recommended by [`DependencyVulnerabilities::recommended_fix`].
///
/// `version` is in OSV's version namespace (see
/// [`crate::lsp_helpers::OsvNaming::osv_version_to_native`] for the
/// conversion callers must apply before using it in a manifest edit or a
/// registry lookup).
///
/// Output-only: constructed internally by [`DependencyVulnerabilities::recommended_fix`],
/// never by external code — no constructor is provided.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixRecommendation {
    /// The highest [`Advisory::fixed_versions`] entry across the advisories
    /// named in `advisory_ids` — the lowest version that resolves everything
    /// this recommendation actually claims to fix.
    pub version: OsvVersion,
    /// Advisory ids this recommendation actually resolves, sorted by
    /// severity descending (worst first) and tied by id — the order a
    /// title should list them in.
    pub advisory_ids: Vec<OsvId>,
}

/// Numeric ranking used only to sort [`FixRecommendation::advisory_ids`],
/// worst severity first.
///
/// `Malicious` ranks above `Critical`: a confirmed-malicious-package finding
/// is more urgent than any graded CVSS score. In practice a `Malicious`
/// advisory rarely reaches this ranking at all, since `recommended_fix` only
/// considers advisories with a known fix and a malicious-package record
/// typically has none.
const fn severity_rank(severity: VulnSeverity) -> u8 {
    match severity {
        VulnSeverity::Malicious => 6,
        VulnSeverity::Critical => 5,
        VulnSeverity::High => 4,
        VulnSeverity::Medium => 3,
        VulnSeverity::Low => 2,
        VulnSeverity::Unknown => 1,
        VulnSeverity::Informational => 0,
    }
}

/// The most severe [`VulnSeverity`] among `advisories`, by [`severity_rank`] — `None` when
/// `advisories` is empty.
///
/// Used by [`crate::osv::OsvClient::check_candidates`] (issue #1517) to populate
/// [`UpgradeStatus::CandidateVulnerable::worst_severity`] so a caller can tell an
/// [`VulnSeverity::Informational`]-only candidate (e.g. a RUSTSEC "unmaintained" notice
/// affecting every version) apart from a genuinely blocking one.
pub(crate) fn worst_severity(advisories: &[Arc<Advisory>]) -> Option<VulnSeverity> {
    advisories
        .iter()
        .map(|a| a.severity)
        .max_by_key(|&s| severity_rank(s))
}

impl DependencyVulnerabilities {
    /// Recommends a single upgrade target that resolves as many of this
    /// dependency's known advisories as possible.
    ///
    /// `advisory_ids` is computed first: every advisory with a known fix,
    /// minus — when phase B ([`UpgradeStatus::CandidateVulnerable`]) reports
    /// that some ids still apply to the checked candidate — those ids,
    /// since claiming a fix for them would be false. `version` is then the
    /// highest [`Advisory::fixed_versions`] entry across only the
    /// *remaining* claimed advisories, not every advisory: computing it over
    /// the full set first would let an advisory this method just excluded
    /// (because its own fix is known not to hold) drag the recommendation
    /// past a lower version that already clears everything actually being
    /// claimed. Returns `None` when no advisory has a claimable fix.
    ///
    /// The subtraction's premise is that the checked candidate is at least
    /// as new as `version`; when phase B checked an older candidate the
    /// subtraction is merely over-conservative (it only ever removes
    /// claims), so this is documented rather than guarded against.
    ///
    /// # Limitations
    ///
    /// `advisories` is capped at fetch time
    /// ([`crate::osv::MAX_ADVISORY_RECORDS`], deliberately larger than the render-only
    /// [`crate::osv::ADVISORY_DISPLAY_CAP`] — see [`Self::advisories_for_display`] — so this
    /// method sees every advisory a renderer would not), so `version` is the max over a
    /// possibly incomplete subset only when a dependency exceeds `MAX_ADVISORY_RECORDS`
    /// advisories — the "+N more advisories" hint already signals that incompleteness, so this
    /// is an accepted under-report, not a bug. `Advisory` also retains only `fixed_versions`, never
    /// `introduced` events, so a version reintroduced above its own last
    /// known fix (and not yet re-fixed) can still be claimed as a fix
    /// whenever phase B has not run for this dependency
    /// ([`UpgradeStatus::NotChecked`]) — the post-edit rescan is what
    /// surfaces that case.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::osv::{
    ///     Advisory, Capped, DependencyVulnerabilities, OsvVersion, UpgradeStatus, VulnSeverity,
    /// };
    /// use std::sync::Arc;
    ///
    /// fn advisory(id: &str, fixed: &str) -> Arc<Advisory> {
    ///     Arc::new(
    ///         Advisory::new(
    ///             id.to_string(),
    ///             "2023-01-01T00:00:00Z".to_string(),
    ///             VulnSeverity::High,
    ///         )
    ///         .expect("valid osv id")
    ///         .with_fixed_versions(vec![OsvVersion::new(fixed)]),
    ///     )
    /// }
    ///
    /// let dv = DependencyVulnerabilities::new(Capped::new(vec![advisory("RUSTSEC-1", "1.2.0")], 1));
    ///
    /// let fix = dv.recommended_fix(None).unwrap();
    /// assert_eq!(fix.version, "1.2.0");
    /// let ids: Vec<&str> = fix.advisory_ids.iter().map(|id| id.as_str()).collect();
    /// assert_eq!(ids, ["RUSTSEC-1"]);
    /// ```
    ///
    /// # Arguments
    ///
    /// * `latest` - This dependency's entry (looked up by the caller via its [`VulnKey`]) in the
    ///   shared [`crate::osv::LatestStatusMap`] phase B's "latest" check populates (issue #1517)
    ///   — `None` when OSV's latest-check never ran for this dependency (matches the previous
    ///   `upgrade_status` field's [`UpgradeStatus::NotChecked`] default).
    #[must_use]
    pub fn recommended_fix(&self, latest: Option<&UpgradeStatus>) -> Option<FixRecommendation> {
        let still_applying: &[OsvId] = match latest {
            Some(UpgradeStatus::CandidateVulnerable { advisory_ids, .. }) => advisory_ids.items(),
            Some(
                UpgradeStatus::NotChecked
                | UpgradeStatus::CandidateClean { .. }
                | UpgradeStatus::CandidateUnverified { .. }
                | UpgradeStatus::StructurallyUnchecked(_),
            )
            | None => &[],
        };

        let mut claimed: Vec<&Advisory> = self
            .advisories
            .items()
            .iter()
            .map(Arc::as_ref)
            .filter(|a| !a.fixed_versions.is_empty())
            .filter(|a| !still_applying.contains(&a.id))
            .filter(|a| self.fix_is_upgrade(a))
            .collect();

        if claimed.is_empty() {
            return None;
        }

        // The minimum version that clears every *claimed* advisory — not the
        // max over every advisory (including ones just excluded above),
        // which could push the recommendation past a version that resolves
        // nothing beyond what a lower, still-claimed fix already covers.
        let version = claimed
            .iter()
            .filter_map(|a| a.fixed_versions.last())
            .max_by(|a, b| super::compare_version_strings(a.as_str(), b.as_str()))?
            .clone();

        claimed.sort_by(|a, b| {
            severity_rank(b.severity)
                .cmp(&severity_rank(a.severity))
                .then_with(|| a.id.cmp(&b.id))
        });

        Some(FixRecommendation {
            version,
            advisory_ids: claimed.into_iter().map(|a| a.id.clone()).collect(),
        })
    }
}

/// Why a dependency produced no advisories.
///
/// Absence from [`VulnerabilityMap`] is never a synonym for "clean" — every
/// input to [`crate::osv::OsvClient::scan`] gets an entry, and every filtered-out or
/// failed path must declare itself as one of these reasons rather than
/// silently vanishing from the map (`architecture.md` §6, §8 invariant 0).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkipReason {
    /// `dep.source()` was not [`crate::parser::DependencySource::Registry`] (§3 step 0).
    NonRegistrySource,
    /// `dep.source()` was not public registry content, but its route is one the ecosystem
    /// marks as an unverified mirror that may proxy public content (an npm `registry=`
    /// override, a Go `GOPROXY` chain with every hop rejected), so it was never queried and the
    /// user is told so (#1917). Unlike [`Self::NonRegistrySource`] this is surfaced, not silent.
    UnverifiedRegistrySource,
    /// `dep.source()` is [`crate::parser::DependencySource::UnresolvedRepository`]: it is bound
    /// to a repository that cannot be queried (unknown location, the local Maven cache, or one an
    /// operator setting redirects to), so it was not queried. Surfaced, not silent.
    UnresolvedRepositorySource,
    /// `dep.source()` is a registry the ecosystem marks as private (a custom or non-mirroring
    /// alternate registry), so it was never queried. Surfaced, not silent (#2423).
    PrivateRegistrySource,
    /// No lockfile-resolved or concrete version was available (§3 steps 1-3).
    NoConcreteVersion,
    /// A tag was resolved (e.g. a SHA pin's hover `**Resolved**` line) but it is a moving
    /// alias or a non-version name, not a full version OSV.dev can be queried with (#1668).
    ResolvedTagNotFullVersion,
    /// `EcosystemFormatter::osv_package_name` returned `None`.
    UnmappableName,
    /// The package name is an unexpanded template placeholder (`${pkg}`, `$(PkgName)`), which
    /// names no real package (#1902).
    TemplatedName,
    /// The OSV package name depends on data (a repository's or Go module's published casing)
    /// that has not been fetched yet, or could not be; a later scan retries it.
    CanonicalNameUnconfirmed,
    /// `EcosystemId::osv_ecosystem` returned `None`.
    UnmappableEcosystem,
    /// The batch or single-package query failed (network error, non-2xx, malformed JSON,
    /// or a chunk whose result count did not match its query count).
    QueryFailed,
    /// The batch result was truncated (`next_page_token` present) and the
    /// bounded individual-requery budget was exhausted before this entry
    /// could be recovered (§8 invariant 2).
    Truncated,
    /// The ecosystem is matched locally ([`OsvEcosystem::version_matching`]) and the in-use
    /// version is not a full SemVer version (a floating `v4` tag, a SHA pin, a branch).
    UnmatchableVersion,
    /// The ecosystem is matched locally and an advisory exists for the package, but its
    /// affected ranges could not be evaluated against the in-use version — possibly vulnerable.
    UnevaluableAdvisoryRange,
    /// The sibling release tags of the version could not be established (truncated tag index,
    /// or a cold or failed tag fetch), so a clean answer for the version alone is not
    /// trustworthy. Phase B reports it for a candidate whose siblings are unknown or
    /// incomplete; phase A reports it when a truncated tag list left the in-use version's
    /// siblings possibly incomplete, or when no tag list has been fetched yet. A failed fetch
    /// (403/404) stays downgraded until a later fetch succeeds, because the tag index is only
    /// populated on success; the LSP rescans as soon as it is.
    SiblingTagsUnknown,
    /// Another lock-file entry satisfies the dependency's requirement and could not be checked:
    /// its scan was skipped for a structural reason, or more entries exist than
    /// [`crate::osv::MAX_LOCK_ALTERNATIVES`]. The dependency's own version came back clean, so
    /// the answer is not authoritative for the entry the package manager installed (#1981).
    LockAlternativesUnchecked,
    /// The declared version is not the version in use: a go.mod `exclude` or `replace` selects
    /// or overrides it (#2234).
    VersionSelector,
    /// The ecosystem is matched locally and OSV.dev lists an advisory with an id that cannot be
    /// fetched, so a clean answer is not possible. A retry does not clear it, unlike
    /// [`Self::QueryFailed`].
    InvalidAdvisoryRecord,
}

/// What a [`SkipReason`] means for someone asking whether to try again.
///
/// # Examples
///
/// ```
/// use deps_core::osv::{SkipReason, UnscannedClass};
///
/// assert_eq!(SkipReason::Truncated.unscanned_class(), UnscannedClass::Transient);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnscannedClass {
    /// A later scan may succeed.
    Transient,
    /// A path, git or similar source.
    NonRegistrySource,
    /// A registry that is never queried.
    PrivateSource,
    /// No version in use is known.
    NoConcreteVersion,
    /// The package name is a template placeholder.
    TemplatedName,
    /// OSV.dev cannot name this package or ecosystem.
    UnsupportedEcosystem,
    /// The scan cannot cover this declaration.
    ScanIncomplete,
}

impl SkipReason {
    /// Sorts this reason by whether, and why not, a retry could clear it. Defined here so a
    /// new variant cannot be classified by a wildcard elsewhere.
    #[must_use]
    pub const fn unscanned_class(self) -> UnscannedClass {
        match self {
            Self::QueryFailed
            | Self::Truncated
            | Self::SiblingTagsUnknown
            | Self::CanonicalNameUnconfirmed => UnscannedClass::Transient,
            Self::NonRegistrySource => UnscannedClass::NonRegistrySource,
            Self::PrivateRegistrySource
            | Self::UnverifiedRegistrySource
            | Self::UnresolvedRepositorySource => UnscannedClass::PrivateSource,
            Self::NoConcreteVersion | Self::ResolvedTagNotFullVersion | Self::VersionSelector => {
                UnscannedClass::NoConcreteVersion
            }
            Self::TemplatedName => UnscannedClass::TemplatedName,
            Self::UnmappableName | Self::UnmappableEcosystem => {
                UnscannedClass::UnsupportedEcosystem
            }
            Self::UnmatchableVersion
            | Self::UnevaluableAdvisoryRange
            | Self::InvalidAdvisoryRecord
            | Self::LockAlternativesUnchecked => UnscannedClass::ScanIncomplete,
        }
    }
}

/// Whether a lock file backed a manifest's version resolution; decides whether
/// [`SkipReason::NoConcreteVersion`] is a coverage gap (#1946).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockPresence {
    /// A lock file was found for the manifest (parsed or not).
    Found,
    /// No lock file exists, so a missing concrete version is expected rather than a gap.
    Absent,
}

/// Whether a lock file is expected to list a dependency (#1946).
///
/// A dependency that is [`Self::NotLocked`] by construction (an npm `peerDependencies` entry,
/// which package managers never write to the lock file) is not a coverage gap when it has no
/// concrete version.
///
/// # Examples
///
/// ```
/// use deps_core::osv::LockResolution;
///
/// assert_ne!(LockResolution::Expected, LockResolution::NotLocked);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockResolution {
    /// The lock file normally lists this dependency.
    Expected,
    /// The dependency is declared in a section package managers never lock.
    NotLocked,
}

/// Why a skipped dependency counts against a strict `--fail-on unchecked` gate (#1946).
///
/// Input-limited skips (a dependency with nothing to query) are deliberately not gaps, or every
/// project without a lock file would fail the gate.
///
/// # Examples
///
/// ```
/// use deps_core::osv::{CoverageGap, LockPresence, SkipReason};
///
/// assert_eq!(
///     SkipReason::UnverifiedRegistrySource.coverage_gap(LockPresence::Absent),
///     Some(CoverageGap::UnverifiedRegistry)
/// );
/// assert_eq!(SkipReason::NonRegistrySource.coverage_gap(LockPresence::Found), None);
/// assert_eq!(
///     SkipReason::QueryFailed.coverage_gap(LockPresence::Found),
///     Some(CoverageGap::QueryFailed)
/// );
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoverageGap {
    /// The route was skipped as an unverified registry mirror.
    UnverifiedRegistry,
    /// The dependency is bound to a private registry, so it was never queried.
    PrivateRegistry,
    /// The scan could not complete for a dependency it should have covered.
    ScanIncomplete,
    /// The dependency is bound to a repository that cannot be queried.
    UnqueryableRepository,
    /// The OSV.dev query for the dependency failed (network error, timeout, server error).
    QueryFailed,
    /// Not every lock-file entry satisfying the requirement was checked.
    LockAlternativesUnchecked,
    /// The advisory source returned a record that cannot be used, a data defect that neither a
    /// retry nor a token clears.
    InvalidAdvisoryRecord,
}

impl CoverageGap {
    /// Every gap in declaration order, so `ALL[gap as usize] == gap` and a consumer can keep
    /// one counter per gap.
    pub const ALL: [Self; 7] = [
        Self::UnverifiedRegistry,
        Self::PrivateRegistry,
        Self::ScanIncomplete,
        Self::UnqueryableRepository,
        Self::QueryFailed,
        Self::LockAlternativesUnchecked,
        Self::InvalidAdvisoryRecord,
    ];
}

impl SkipReason {
    /// The coverage gap this skip represents, or `None` when it is input-limited or not
    /// applicable.
    ///
    /// [`Self::NoConcreteVersion`] is a gap only when `lock` is [`LockPresence::Found`]: a
    /// dependency absent from an existing lock file (a manifest edit that was never relocked)
    /// is unscanned, while a project with no lock file at all has nothing to resolve.
    #[must_use]
    pub const fn coverage_gap(self, lock: LockPresence) -> Option<CoverageGap> {
        match self {
            Self::UnverifiedRegistrySource => Some(CoverageGap::UnverifiedRegistry),
            Self::PrivateRegistrySource => Some(CoverageGap::PrivateRegistry),
            Self::QueryFailed => Some(CoverageGap::QueryFailed),
            Self::UnresolvedRepositorySource => Some(CoverageGap::UnqueryableRepository),
            Self::LockAlternativesUnchecked => Some(CoverageGap::LockAlternativesUnchecked),
            Self::InvalidAdvisoryRecord => Some(CoverageGap::InvalidAdvisoryRecord),
            Self::Truncated
            | Self::CanonicalNameUnconfirmed
            | Self::SiblingTagsUnknown
            | Self::UnevaluableAdvisoryRange => Some(CoverageGap::ScanIncomplete),
            Self::NoConcreteVersion => match lock {
                LockPresence::Found => Some(CoverageGap::ScanIncomplete),
                LockPresence::Absent => None,
            },
            Self::NonRegistrySource
            | Self::ResolvedTagNotFullVersion
            | Self::UnmappableName
            | Self::TemplatedName
            | Self::UnmappableEcosystem
            | Self::UnmatchableVersion
            | Self::VersionSelector => None,
        }
    }

    /// Whether the gap is reported even for a source the server cannot resolve versions for:
    /// the skip is caused by that source, and silence would read as "clean".
    #[cfg(feature = "lsp-responses")]
    pub(crate) const fn is_reported_for_unresolvable_source(self) -> bool {
        match self {
            Self::UnverifiedRegistrySource
            | Self::UnresolvedRepositorySource
            | Self::PrivateRegistrySource => true,
            Self::NonRegistrySource
            | Self::NoConcreteVersion
            | Self::ResolvedTagNotFullVersion
            | Self::UnmappableName
            | Self::TemplatedName
            | Self::CanonicalNameUnconfirmed
            | Self::UnmappableEcosystem
            | Self::QueryFailed
            | Self::Truncated
            | Self::UnmatchableVersion
            | Self::UnevaluableAdvisoryRange
            | Self::InvalidAdvisoryRecord
            | Self::SiblingTagsUnknown
            | Self::LockAlternativesUnchecked
            | Self::VersionSelector => false,
        }
    }

    /// Short tag used in the `info`-level scan summary log line.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::NonRegistrySource => "non-registry-source",
            Self::UnverifiedRegistrySource => "unverified-registry-source",
            Self::UnresolvedRepositorySource => "unresolved-repository-source",
            Self::PrivateRegistrySource => "private-registry-source",
            Self::NoConcreteVersion => "no-concrete-version",
            Self::ResolvedTagNotFullVersion => "resolved-tag-not-full-version",
            Self::UnmappableName => "unmappable-name",
            Self::TemplatedName => "templated-name",
            Self::CanonicalNameUnconfirmed => "canonical-name-unconfirmed",
            Self::UnmappableEcosystem => "unmappable-ecosystem",
            Self::QueryFailed => "query-failed",
            Self::Truncated => "truncated",
            Self::UnmatchableVersion => "unmatchable-version",
            Self::UnevaluableAdvisoryRange => "unevaluable-advisory-range",
            Self::InvalidAdvisoryRecord => "invalid-advisory-record",
            Self::SiblingTagsUnknown => "sibling-tags-unknown",
            Self::LockAlternativesUnchecked => "lock-alternatives-unchecked",
            Self::VersionSelector => "version-selector",
        }
    }

    /// Human-readable clause explaining why vulnerability data was never checked,
    /// for the hover footer and diagnostic notice that surface a [`ScanOutcome::Skipped`]
    /// outcome to the user (issue #1392) — the single source of wording both call sites
    /// share, so the two surfaces never drift into describing the same reason differently.
    ///
    /// `NonRegistrySource` has no entry here: callers gate that case out themselves
    /// (mirroring the pre-existing `resolvable` hover gate), since a source that is
    /// never network-resolved under any setting was never going to be checked
    /// regardless of this feature.
    ///
    /// The two call sites apply different additional filtering on top of this method
    /// (issue #1392 M1): `deps-core::lsp_helpers::hover`'s per-dependency, on-demand
    /// footer shows every reason returned here, but
    /// `deps-core::lsp_helpers::diagnostics`'s file-level, persistent Problems-panel
    /// notice further excludes `UnmappableName`/`UnmappableEcosystem` — those are
    /// structurally permanent for as long as a dependency is declared the way it is
    /// (every `jsr:`-pinned dependency is `UnmappableName` forever, for example), so a
    /// standing diagnostic for them would be unresolvable noise, unlike the transient/
    /// environment-dependent `NoConcreteVersion`/`QueryFailed`/`Truncated`. Wording here
    /// states only the fact, never a remedy (e.g. never "add a lock file to fix this"):
    /// resolving a version does not itself re-run the OSV scan for an already-open
    /// document, so promising that the message clears immediately would overclaim.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::osv::SkipReason;
    ///
    /// assert_eq!(
    ///     SkipReason::NoConcreteVersion.unchecked_reason(),
    ///     Some("no resolved or exact version was available to query")
    /// );
    /// assert_eq!(
    ///     SkipReason::ResolvedTagNotFullVersion.unchecked_reason(),
    ///     Some("the resolved tag is not a full version, so it was not queried")
    /// );
    /// assert_eq!(SkipReason::NonRegistrySource.unchecked_reason(), None);
    /// assert_eq!(
    ///     SkipReason::UnverifiedRegistrySource.unchecked_reason(),
    ///     Some("the registry is not verified as a public mirror, so it was not queried")
    /// );
    /// ```
    #[must_use]
    pub const fn unchecked_reason(self) -> Option<&'static str> {
        match self {
            Self::NonRegistrySource | Self::VersionSelector => None,
            Self::UnverifiedRegistrySource => {
                Some("the registry is not verified as a public mirror, so it was not queried")
            }
            Self::UnresolvedRepositorySource => Some(
                "it is bound to a repository that cannot be queried (unknown location, local \
                 cache, or redirected by an operator setting), so it was not queried",
            ),
            Self::PrivateRegistrySource => {
                Some("it is bound to a private registry, so it was not queried")
            }
            Self::NoConcreteVersion => Some("no resolved or exact version was available to query"),
            Self::ResolvedTagNotFullVersion => {
                Some("the resolved tag is not a full version, so it was not queried")
            }
            Self::UnmappableName => {
                Some("the package name could not be mapped to an OSV.dev ecosystem")
            }
            Self::TemplatedName => Some(
                "the package name is an unexpanded template placeholder, so it was not queried",
            ),
            Self::CanonicalNameUnconfirmed => {
                Some("the repository's canonical name has not been confirmed")
            }
            Self::UnmappableEcosystem => Some("this ecosystem is not supported by OSV.dev"),
            Self::QueryFailed => Some("the OSV.dev query failed"),
            Self::Truncated => Some("the OSV.dev result set was truncated"),
            Self::UnmatchableVersion => {
                Some("the version could not be matched against advisory ranges")
            }
            Self::UnevaluableAdvisoryRange => Some(
                "an advisory exists for this package but its affected range could not be evaluated",
            ),
            Self::InvalidAdvisoryRecord => {
                Some("OSV.dev lists an advisory for this package with an invalid id")
            }
            Self::SiblingTagsUnknown => {
                Some("the release tags sharing this version's commit could not be determined")
            }
            Self::LockAlternativesUnchecked => {
                Some("another lock-file entry satisfying the requirement could not be checked")
            }
        }
    }

    /// Whether this reason is structural — permanent for as long as a dependency is declared
    /// the way it is (a mapping/ecosystem-support gap) — as opposed to transient (a timeout or
    /// a temporary OSV outage, which a retry could resolve).
    ///
    /// Used by callers deciding whether a dependency whose "latest" was never checked (issue
    /// #1517) should be treated as not-applicable (structural) or unverified/fail-closed
    /// (transient) — a [`Self::QueryFailed`]/[`Self::Truncated`]/[`Self::NoConcreteVersion`]
    /// skip must never be silently treated as "this dependency has no latest to verify", since a
    /// retry or a resolved lockfile could turn it into a real, checkable result later.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::osv::SkipReason;
    ///
    /// assert!(SkipReason::UnmappableName.is_structural());
    /// assert!(!SkipReason::QueryFailed.is_structural());
    /// ```
    #[must_use]
    pub const fn is_structural(self) -> bool {
        matches!(
            self,
            Self::NonRegistrySource
                | Self::UnverifiedRegistrySource
                | Self::UnresolvedRepositorySource
                | Self::PrivateRegistrySource
                | Self::UnmappableName
                | Self::TemplatedName
                | Self::UnmappableEcosystem
                | Self::VersionSelector
        )
    }
}

/// The structural [`SkipReason`]s that can be stored in an [`UpgradeStatus`].
///
/// Structural means permanent for as long as a dependency is declared the way it is, never
/// resolved merely by a retry (see [`SkipReason::is_structural`]).
/// [`SkipReason::VersionSelector`] has no counterpart: a selector gets no upgrade check at all,
/// so it never reaches an [`UpgradeStatus`]. The only reasons [`UpgradeStatus::StructurallyUnchecked`] and
/// [`CandidateStatuses::Structural`] can hold, so a transient reason (e.g.
/// [`SkipReason::QueryFailed`]) is structurally impossible to store as "this dependency is
/// never checked against OSV" (issue #1624) — unlike a bare `SkipReason` payload, which would
/// let a future producer bug (or test fixture) construct e.g. `StructurallyUnchecked(QueryFailed)`
/// and have it silently resolve to `NotApplicable` (fail-open) instead of `Unverified`, since
/// nothing but an unenforced runtime `is_structural()` check would catch it.
///
/// # Examples
///
/// ```
/// use deps_core::osv::{SkipReason, StructuralSkipReason};
///
/// assert_eq!(
///     StructuralSkipReason::NonRegistrySource.as_skip_reason(),
///     SkipReason::NonRegistrySource
/// );
/// assert_eq!(
///     SkipReason::from(StructuralSkipReason::UnmappableName),
///     SkipReason::UnmappableName
/// );
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StructuralSkipReason {
    /// See [`SkipReason::NonRegistrySource`].
    NonRegistrySource,
    /// See [`SkipReason::UnverifiedRegistrySource`].
    UnverifiedRegistrySource,
    /// See [`SkipReason::UnresolvedRepositorySource`].
    UnresolvedRepositorySource,
    /// See [`SkipReason::PrivateRegistrySource`].
    PrivateRegistrySource,
    /// See [`SkipReason::UnmappableName`].
    UnmappableName,
    /// See [`SkipReason::TemplatedName`].
    TemplatedName,
    /// See [`SkipReason::UnmappableEcosystem`].
    UnmappableEcosystem,
}

impl StructuralSkipReason {
    /// Widens to the full [`SkipReason`] enum, e.g. to reuse
    /// [`SkipReason::unchecked_reason`]/`SkipReason::as_str` for rendering or logging.
    #[must_use]
    pub const fn as_skip_reason(self) -> SkipReason {
        match self {
            Self::NonRegistrySource => SkipReason::NonRegistrySource,
            Self::UnverifiedRegistrySource => SkipReason::UnverifiedRegistrySource,
            Self::UnresolvedRepositorySource => SkipReason::UnresolvedRepositorySource,
            Self::PrivateRegistrySource => SkipReason::PrivateRegistrySource,
            Self::UnmappableName => SkipReason::UnmappableName,
            Self::TemplatedName => SkipReason::TemplatedName,
            Self::UnmappableEcosystem => SkipReason::UnmappableEcosystem,
        }
    }

    /// Whether this skip was decided from the dependency's *source*, so a cached entry goes
    /// stale when that source later becomes public registry content (issue #1531).
    #[must_use]
    pub const fn depends_on_source(self) -> bool {
        match self {
            Self::NonRegistrySource
            | Self::UnverifiedRegistrySource
            | Self::UnresolvedRepositorySource
            | Self::PrivateRegistrySource => true,
            Self::UnmappableName | Self::TemplatedName | Self::UnmappableEcosystem => false,
        }
    }
}

/// How an ecosystem classifies a dependency whose source is not public registry content
/// (see [`crate::lsp_helpers::DependencyFormatter::non_public_route`]).
///
/// Exhaustive on purpose: adding a variant forces every `match` to decide how it surfaces.
///
/// # Examples
///
/// ```
/// use deps_core::osv::NonPublicRoute;
///
/// assert_ne!(NonPublicRoute::Private, NonPublicRoute::UnverifiedMirror);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NonPublicRoute {
    /// A private, local or user-declared "do not verify" route: reported as
    /// [`StructuralSkipReason::PrivateRegistrySource`] when the source is a registry, silent
    /// otherwise (see [`crate::osv::non_public_skip_reason`]).
    Private,
    /// A route that plausibly proxies public content but cannot be verified as doing so:
    /// skipped, and reported as [`StructuralSkipReason::UnverifiedRegistrySource`].
    UnverifiedMirror,
}

impl From<StructuralSkipReason> for SkipReason {
    fn from(value: StructuralSkipReason) -> Self {
        value.as_skip_reason()
    }
}

#[cfg(test)]
mod skip_reason_unchecked_reason_tests {
    use super::{CoverageGap, LockPresence, SkipReason};

    /// A dependency whose repository is unknown counts against `--fail-on unchecked`.
    #[test]
    fn unresolved_repository_skip_is_a_surfaced_coverage_gap() {
        let reason = SkipReason::UnresolvedRepositorySource;

        assert_eq!(
            reason.coverage_gap(LockPresence::Absent),
            Some(CoverageGap::UnqueryableRepository)
        );
        assert!(reason.unchecked_reason().is_some());
        assert!(reason.is_structural());
    }

    /// Table-driven coverage for every `SkipReason` variant (issue #1392 tester gap 2) —
    /// the doctest on `unchecked_reason` only asserts `NoConcreteVersion`/`NonRegistrySource`.
    #[test]
    fn unchecked_reason_covers_every_variant() {
        let cases: &[(SkipReason, Option<&str>)] = &[
            (SkipReason::NonRegistrySource, None),
            (
                SkipReason::UnverifiedRegistrySource,
                Some("the registry is not verified as a public mirror, so it was not queried"),
            ),
            (
                SkipReason::PrivateRegistrySource,
                Some("it is bound to a private registry, so it was not queried"),
            ),
            (
                SkipReason::NoConcreteVersion,
                Some("no resolved or exact version was available to query"),
            ),
            (
                SkipReason::UnmappableName,
                Some("the package name could not be mapped to an OSV.dev ecosystem"),
            ),
            (
                SkipReason::TemplatedName,
                Some(
                    "the package name is an unexpanded template placeholder, so it was not queried",
                ),
            ),
            (
                SkipReason::UnmappableEcosystem,
                Some("this ecosystem is not supported by OSV.dev"),
            ),
            (
                SkipReason::ResolvedTagNotFullVersion,
                Some("the resolved tag is not a full version, so it was not queried"),
            ),
            (
                SkipReason::CanonicalNameUnconfirmed,
                Some("the repository's canonical name has not been confirmed"),
            ),
            (SkipReason::QueryFailed, Some("the OSV.dev query failed")),
            (
                SkipReason::Truncated,
                Some("the OSV.dev result set was truncated"),
            ),
            (
                SkipReason::UnmatchableVersion,
                Some("the version could not be matched against advisory ranges"),
            ),
            (
                SkipReason::UnevaluableAdvisoryRange,
                Some(
                    "an advisory exists for this package but its affected range could not be evaluated",
                ),
            ),
            (
                SkipReason::InvalidAdvisoryRecord,
                Some("OSV.dev lists an advisory for this package with an invalid id"),
            ),
            (
                SkipReason::SiblingTagsUnknown,
                Some("the release tags sharing this version's commit could not be determined"),
            ),
            (
                SkipReason::LockAlternativesUnchecked,
                Some("another lock-file entry satisfying the requirement could not be checked"),
            ),
        ];
        for (reason, expected) in cases {
            assert_eq!(
                reason.unchecked_reason(),
                *expected,
                "unexpected text for {reason:?}"
            );
        }
    }

    /// #2487: consumers index their counters by `gap as usize`.
    #[test]
    fn coverage_gap_all_is_in_declaration_order() {
        for (index, gap) in CoverageGap::ALL.into_iter().enumerate() {
            assert_eq!(gap as usize, index, "{gap:?}");
        }
    }

    /// #1727: unknown candidate sibling tags are transient and never storable as structural.
    #[test]
    fn sibling_tags_unknown_is_transient() {
        let reason = SkipReason::SiblingTagsUnknown;
        assert!(!reason.is_structural());
        assert_eq!(reason.as_str(), "sibling-tags-unknown");
    }

    /// #2587, #2658: a data defect is not a failed query, yet still trips the strict gate with a
    /// gap of its own.
    #[test]
    fn invalid_advisory_record_is_its_own_gap_not_a_failed_query() {
        use super::{CoverageGap, LockPresence, UnscannedClass};

        let reason = SkipReason::InvalidAdvisoryRecord;
        assert!(!reason.is_structural());
        assert_eq!(reason.as_str(), "invalid-advisory-record");
        assert_eq!(reason.unscanned_class(), UnscannedClass::ScanIncomplete);
        assert_eq!(
            reason.coverage_gap(LockPresence::Absent),
            Some(CoverageGap::InvalidAdvisoryRecord)
        );
    }

    /// #1981: an unchecked lock alternative is transient and trips the strict gate.
    #[test]
    fn lock_alternatives_unchecked_is_its_own_gap() {
        use super::{CoverageGap, LockPresence};

        let reason = SkipReason::LockAlternativesUnchecked;
        assert!(!reason.is_structural());
        assert_eq!(reason.as_str(), "lock-alternatives-unchecked");
        for lock in [LockPresence::Found, LockPresence::Absent] {
            assert_eq!(
                reason.coverage_gap(lock),
                Some(CoverageGap::LockAlternativesUnchecked)
            );
        }
    }

    /// #1683: the unconfirmed-name skip is transient and never storable as structural.
    #[test]
    fn canonical_name_unconfirmed_is_transient() {
        let reason = SkipReason::CanonicalNameUnconfirmed;
        assert!(!reason.is_structural());
        assert_eq!(reason.as_str(), "canonical-name-unconfirmed");
    }

    /// None of the wordings promise an immediate remedy (issue #1392 S1: resolving a
    /// version does not itself re-run the OSV scan for an already-open document, so
    /// claiming a fix would overclaim).
    #[test]
    fn unchecked_reason_never_promises_a_remedy() {
        for reason in [
            SkipReason::NoConcreteVersion,
            SkipReason::ResolvedTagNotFullVersion,
            SkipReason::UnmappableName,
            SkipReason::TemplatedName,
            SkipReason::UnmappableEcosystem,
            SkipReason::CanonicalNameUnconfirmed,
            SkipReason::QueryFailed,
            SkipReason::Truncated,
            SkipReason::LockAlternativesUnchecked,
        ] {
            let lower = reason.unchecked_reason().expect("has text").to_lowercase();
            for forbidden in ["fix", "lockfile", "lock file", "resolve this", "add a"] {
                assert!(
                    !lower.contains(forbidden),
                    "{reason:?}'s text must state only the fact, not a remedy \
                     (found {forbidden:?} in {lower:?})"
                );
            }
        }
    }
}

/// Outcome of scanning one dependency.
///
/// The three variants are mutually exclusive and collectively exhaustive for
/// every dependency passed to [`crate::osv::OsvClient::scan`] — see `architecture.md` §6 for
/// why this must never collapse back to `Option<DependencyVulnerabilities>`.
// Exhaustive: deliberate trichotomy per the doc above — a new "no data" case becomes a new
// `SkipReason` variant, never a 4th `ScanOutcome` variant (issue #769).
#[derive(Debug, Clone)]
pub enum ScanOutcome {
    /// Never queried, or the query could not be resolved — say nothing about it.
    Skipped(SkipReason),
    /// Queried; OSV reported no advisories.
    Clean,
    /// Queried; OSV reported one or more advisories.
    Vulnerable(DependencyVulnerabilities),
}

/// Per-scan result map, keyed by [`VulnKey`].
///
/// See [`vulnerability_keys`] for how a key is derived — normally the normalized dependency
/// name, but version-qualified for a duplicated dependency name's ambiguous occurrences.
pub type VulnerabilityMap = HashMap<VulnKey, ScanOutcome>;

/// Per-key "latest"-check result map (issue #1517).
///
/// The single source of truth for every renderer (hover, diagnostics, code actions, code lens,
/// inlay hints, completion) and `deps-cli update`/`check` deciding whether a dependency's
/// recommended upgrade target is itself safe to adopt.
///
/// Unlike [`VulnerabilityMap`] (populated for every dependency phase A considered, vulnerable or
/// not), this map is populated only for dependencies that have a registry-cached "latest" to
/// check — see `deps_engine::classify::osv::build_latest_check_targets` for how entries are
/// built, including the structural [`UpgradeStatus::CandidateUnverified`] entries for a
/// dependency whose source/ecosystem is never checked against OSV at all. A key absent from this
/// map (as opposed to present with [`UpgradeStatus::NotChecked`]/
/// [`UpgradeStatus::CandidateUnverified`]) means OSV checking is disabled or offline for this
/// scan entirely — `crate::lsp_helpers::latest_verdict` treats the two differently.
pub type LatestStatusMap = HashMap<VulnKey, UpgradeStatus>;

/// A dependency's phase B candidate-check result set (#1524, issue #1624).
///
/// Replaces an earlier design that recorded a structural skip under an empty-string sentinel
/// key inside the per-version map — a shape that let "structurally skipped" and "has real
/// per-version data" coexist for the same dependency, which is meaningless. This enum makes
/// that state unrepresentable: a dependency is either structurally unchecked as a whole, or has
/// zero or more real per-version verdicts, never both.
///
/// Deliberately not `#[non_exhaustive]` (project rule, #1624 critique S2): every match site
/// across the workspace is compiler-forced to handle a new variant, rather than one crate's
/// `#[non_exhaustive]`-mandated wildcard silently swallowing it (as the old `if let PerVersion`
/// in `deps-lsp`'s B.1b round-merge would have).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CandidateStatuses {
    /// This dependency's source/ecosystem is never checked against OSV at all — applies to
    /// every candidate version alike, so no per-version map is kept. Only ever holds a
    /// [`StructuralSkipReason`], not a bare [`SkipReason`], for the same reason
    /// [`UpgradeStatus::StructurallyUnchecked`] does (issue #1624 S1).
    Structural(StructuralSkipReason),
    /// Per-candidate verdicts from phase B's candidate-check rounds, keyed by the exact
    /// ecosystem-native version a candidate-offering surface (code actions' "update to X"
    /// list, completion's version items) is about to display — one entry per version phase B's
    /// candidate-check round actually covered for this dependency.
    PerVersion(HashMap<ConcreteVersion, UpgradeStatus>),
}

/// Per-dependency, per-candidate-version OSV verdict (#1524).
///
/// The sibling of [`LatestStatusMap`] for callers that need more than one candidate version's
/// own status, not only the registry's single "latest" pick. See [`CandidateStatuses`] for what
/// a single entry can hold.
///
/// A dependency entirely absent from this map means phase B's candidate-check round simply
/// never covered it yet — [`crate::lsp_helpers::candidate_verdict`] treats that the same as an
/// unchecked version: [`crate::lsp_helpers::LatestVerdict::Unverified`], never silently safe.
pub type CandidateStatusMap = HashMap<VulnKey, CandidateStatuses>;

/// A single occurrence's [`VulnerabilityMap`] lookup key, as computed by [`vulnerability_keys`]
/// or [`vuln_key_for`].
///
/// A newtype rather than a bare `String` so a key value is never silently interchangeable
/// with a plain declared or normalized package name at a call site — see [`VulnKeys`] for why
/// that distinction is the point of this whole type pair. Deliberately has no `Borrow<str>`
/// impl: that would let a caller look `VulnerabilityMap` up by a raw `&str`, reopening the
/// exact bug class this type closes (#1413).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct VulnKey(String);

impl VulnKey {
    /// Borrows the key as a string slice, e.g. to look it up in a [`VulnerabilityMap`].
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether this key belongs to the dependency with this normalized name — either the plain
    /// name key or a version-qualified key [`vulnerability_keys`] derives for a duplicated name.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::NormalizedName;
    /// use deps_core::test_util::vuln_key;
    ///
    /// let serde = NormalizedName::for_test("serde");
    /// assert!(vuln_key("serde").is_for_name(&serde));
    /// assert!(!vuln_key("serde_json").is_for_name(&serde));
    /// assert!(vuln_key("serde\u{0}v:1.0").is_for_name(&serde));
    /// ```
    #[must_use]
    pub fn is_for_name(&self, name: &crate::NormalizedName) -> bool {
        self.0
            .split_once(VERSION_QUALIFIER_SEPARATOR)
            .map_or(self.0.as_str(), |(name, _)| name)
            == name.as_str()
    }

    /// Builds the plain key for an already-normalized name, for `deps-core`-internal fallback
    /// construction (e.g. [`crate::lsp_helpers::resolve_scan_outcome`]'s normalized-name
    /// lookup) where going through [`vuln_key_for`] would require a full [`crate::Dependency`].
    pub(crate) fn from_name(name: &crate::NormalizedName) -> Self {
        Self(name.as_str().to_string())
    }

    /// The internal key of this key's `index`th lock-alternative sub-scan; never escapes
    /// [`crate::osv::OsvClient`] and cannot collide with a [`vulnerability_keys`] signature.
    pub(crate) fn lock_alternative(&self, index: usize) -> Self {
        Self(format!(
            "{}{VERSION_QUALIFIER_SEPARATOR}lock:{index}",
            self.0
        ))
    }

    /// The internal key of this key's `index`th case-alias sub-scan; never escapes
    /// [`crate::osv::OsvClient`] and cannot collide with a [`vulnerability_keys`] signature.
    pub(crate) fn case_alias(&self, index: usize) -> Self {
        Self(format!(
            "{}{VERSION_QUALIFIER_SEPARATOR}case-alias:{index}",
            self.0
        ))
    }

    /// A key spelled as given, for fixtures that stand in for a derived key.
    #[cfg(any(test, feature = "test-util"))]
    pub(crate) fn from_spelling(spelling: String) -> Self {
        Self(spelling)
    }
}

impl AsRef<str> for VulnKey {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for VulnKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Sanitizes only for rendering (CWE-117, #1501) — the stored string is left untouched
        // so the `\u{0}` name/signature separator `vulnerability_keys` relies on for
        // disambiguation keeps working as a `HashMap` key.
        f.write_str(&crate::redact::sanitize_invisible(&self.0))
    }
}

/// Separates the normalized name from the version signature in a duplicated dependency's key.
const VERSION_QUALIFIER_SEPARATOR: char = '\u{0}';

/// Where one declaration sits: the spans of its name and of its version, plus its package
/// name and declared requirement.
///
/// The spans alone do not identify an occurrence: several constraints of one package can share a
/// name span (Poetry multiple constraints), and transitive pins anchored on a shared direct site
/// share both spans with different packages or requirements (#2512).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct OccurrenceSpan {
    name: crate::position::Range,
    version: Option<crate::position::Range>,
    package: crate::PackageName,
    requirement: Option<crate::VersionReq>,
}

impl OccurrenceSpan {
    fn of(dep: &dyn crate::Dependency) -> Self {
        Self {
            name: dep.name_range(),
            version: dep.version_range(),
            package: dep.name().clone(),
            requirement: dep.version_requirement().cloned(),
        }
    }
}

/// Per-occurrence [`VulnKey`]s for one document, keyed by each declaration's name and version
/// spans — returned by [`vulnerability_keys`].
///
/// Deliberately exposes no public lookup: only
/// [`vuln_key_for`] and [`crate::lsp_helpers::resolve_scan_outcome`] may read an entry, which
/// makes a forgotten normalized-name/declared-name fallback impossible for any caller outside
/// `deps-core` — the exact bug class (four independently hand-written copies of the same
/// 3-step chain) issue #1400 closes on the read-by-occurrence side. Combined with
/// [`VulnerabilityMap`] itself being keyed by `VulnKey` (#1413), a producer or consumer can no
/// longer bypass [`vuln_key_for`]/[`crate::lsp_helpers::resolve_scan_outcome`] with a raw
/// string insert/lookup — the type system rejects it at the call site.
///
/// One caveat survives the re-key: a dependency with a synthetic
/// [`name_range`](crate::Dependency::name_range) has no entry here — [`vulnerability_keys`]
/// excludes it deliberately, since a synthetic range is not a stable per-occurrence position —
/// so it falls back to [`vuln_key_for`]'s plain normalized-name key. Two or more synthetic-range
/// occurrences that share a name therefore still share one [`VulnerabilityMap`] entry.
#[derive(Debug, Clone, Default)]
pub struct VulnKeys(HashMap<OccurrenceSpan, VulnKey>);

impl VulnKeys {
    /// Looks up the [`VulnKey`] of one declaration — `pub(crate)` only: the
    /// public entry points are [`vuln_key_for`] (produces a key, falling back to the
    /// normalized name) and [`crate::lsp_helpers::resolve_scan_outcome`] (looks an outcome
    /// up by that key).
    pub(crate) fn get(&self, dep: &dyn crate::Dependency) -> Option<&VulnKey> {
        self.0.get(&OccurrenceSpan::of(dep))
    }
}

/// Returns the [`VulnKey`] `dep`'s occurrence should be scanned/looked-up under.
///
/// Prefers `keys`' version-qualified entry for `dep`'s own declaration (see
/// [`vulnerability_keys`]); falls back to
/// `formatter`'s ecosystem-normalized name when `keys` is `None` (a caller with no
/// [`EcosystemId`](crate::EcosystemId) to give `vulnerability_keys`, e.g. most test fixtures)
/// or has no entry for this occurrence (e.g. a synthetic name range, which
/// [`vulnerability_keys`] deliberately excludes).
///
/// # Examples
///
/// ```
/// use deps_core::lsp_helpers::{
///     DiagnosticMessages, DiagnosticPolicy, OsvNaming, PackageNaming, PackageRendering,
///     RequirementResolution, SourcePolicy,
/// };
/// use deps_core::osv::vuln_key_for;
/// use deps_core::position::{Position, Range};
/// use deps_core::{ConcreteVersion, Dependency, PackageName, VersionReq};
/// use std::any::Any;
///
/// struct SimpleDep {
///     name: PackageName,
///     name_range: Range,
/// }
///
/// impl Dependency for SimpleDep {
///     fn name(&self) -> &PackageName {
///         &self.name
///     }
///     fn name_range(&self) -> Range {
///         self.name_range
///     }
///     fn version_requirement(&self) -> Option<&VersionReq> {
///         None
///     }
///     fn version_range(&self) -> Option<Range> {
///         None
///     }
///     fn source(&self) -> deps_core::parser::DependencySource {
///         deps_core::parser::DependencySource::Registry
///     }
/// }
///
/// struct SimpleFormatter;
/// impl PackageNaming for SimpleFormatter {}
/// impl PackageRendering for SimpleFormatter {
///     fn format_version_for_text_edit(&self, version: &ConcreteVersion) -> String {
///         version.to_string()
///     }
///     fn package_url(&self, name: &PackageName) -> String {
///         name.as_str().to_string()
///     }
/// }
/// impl RequirementResolution for SimpleFormatter {}
/// impl DiagnosticMessages for SimpleFormatter {}
/// impl DiagnosticPolicy for SimpleFormatter {}
/// impl SourcePolicy for SimpleFormatter {}
/// impl OsvNaming for SimpleFormatter {}
///
/// let dep = SimpleDep {
///     name: PackageName::new("time"),
///     name_range: Range::new(Position::new(0, 0), Position::new(0, 4)).into(),
/// };
///
/// // No `VulnKeys` map (e.g. no `EcosystemId` available) falls back to the normalized name.
/// let key = vuln_key_for(&dep, None, &SimpleFormatter);
/// assert_eq!(key.as_str(), "time");
/// ```
#[must_use]
pub fn vuln_key_for(
    dep: &dyn crate::Dependency,
    keys: Option<&VulnKeys>,
    formatter: &dyn crate::lsp_helpers::EcosystemFormatter,
) -> VulnKey {
    keys.and_then(|k| k.get(dep).cloned())
        .unwrap_or_else(|| VulnKey(formatter.normalize_package_name(dep.name()).into_string()))
}

/// Computes the [`VulnerabilityMap`] key each occurrence in `parse_result`
/// should be scanned/looked-up under.
///
/// Keyed by each declaration's name and version spans — unique per occurrence within one
/// document, so callers holding a specific `dep` (not just its name) can look their own key up
/// directly.
///
/// Normally an occurrence's key is just its normalized name (the common
/// case, and the only form most `VulnerabilityMap` test fixtures use). When
/// two or more occurrences of the *same* name resolve to different signatures
/// — e.g. the same crate under `[dependencies]` and `[dev-dependencies]`, or
/// multiple `[target.'cfg(...)'.dependencies]` blocks (#394), pinned to
/// different versions, or mixing a registry source with a git/path fork —
/// each such occurrence's key is instead qualified with a signature specific
/// to it, so their OSV results can never collide in the shared map.
/// Occurrences that share both a name and an identical signature
/// (registry-source, same in-use version) intentionally keep the plain,
/// shared key and get scanned once: the OSV result would be identical
/// either way, so collapsing them is a dedup, not a gap.
///
/// Every caller that builds or looks up a `VulnerabilityMap` entry for a
/// *specific* dependency occurrence — `deps-lsp`'s `build_scan_targets`,
/// and the vulnerability lookups in `generate_diagnostics_from_cache`,
/// `generate_hover`, and `generate_code_actions` — must go through this
/// function so key construction never drifts out of sync between producer
/// and consumer. A caller with no [`EcosystemId`](crate::EcosystemId) to
/// give (most test fixtures) skips this and falls back to the plain
/// normalized name, which still finds any entry a test inserted under that
/// name directly.
///
/// # Examples
///
/// ```
/// use deps_core::lsp_helpers::{
///     DependencyFormatter, DiagnosticMessages, DiagnosticPolicy, OsvNaming, PackageNaming,
///     PackageRendering, RequirementResolution, SourcePolicy,
/// };
/// use deps_core::osv::vulnerability_keys;
/// use deps_core::position::{Position, Range};
/// use deps_core::{
///     ConcreteVersion, Dependency, EcosystemId, NormalizedName, PackageName, ParseResult,
///     TypedParseResult, VersionReq,
/// };
/// use std::collections::HashMap;
/// use url::Url;
///
/// struct SimpleDep {
///     name: PackageName,
///     version_req: Option<VersionReq>,
///     name_range: Range,
/// }
///
/// # deps_core::impl_unprobed_dependency!(SimpleDep);
/// impl Dependency for SimpleDep {
///     fn name(&self) -> &PackageName {
///         &self.name
///     }
///     fn name_range(&self) -> Range {
///         self.name_range
///     }
///     fn version_requirement(&self) -> Option<&VersionReq> {
///         self.version_req.as_ref()
///     }
///     fn version_range(&self) -> Option<Range> {
///         None
///     }
///     fn source(&self) -> deps_core::parser::DependencySource {
///         deps_core::parser::DependencySource::Registry
///     }
/// }
///
/// struct SimpleParseResult {
///     deps: Vec<SimpleDep>,
///     uri: Url,
/// }
///
/// impl ParseResult for SimpleParseResult {
///     fn dependencies(&self) -> Vec<&dyn Dependency> {
///         self.deps.iter().map(|d| d as &dyn Dependency).collect()
///     }
///     fn workspace_root(&self) -> Option<&std::path::Path> {
///         None
///     }
///     fn uri(&self) -> &Url {
///         &self.uri
///     }
/// }
///
/// impl TypedParseResult for SimpleParseResult {
///     type Dep = SimpleDep;
///     fn own_dependencies(&self) -> &[SimpleDep] {
///         &self.deps
///     }
/// }
///
/// struct SimpleFormatter;
/// impl PackageNaming for SimpleFormatter {}
/// impl PackageRendering for SimpleFormatter {
///     fn format_version_for_text_edit(&self, version: &ConcreteVersion) -> String {
///         version.to_string()
///     }
///     fn package_url(&self, name: &PackageName) -> String {
///         name.as_str().to_string()
///     }
/// }
/// impl RequirementResolution for SimpleFormatter {}
/// impl DiagnosticMessages for SimpleFormatter {}
/// impl DiagnosticPolicy for SimpleFormatter {}
/// impl SourcePolicy for SimpleFormatter {}
/// impl OsvNaming for SimpleFormatter {}
/// impl DependencyFormatter for SimpleFormatter {
///     type Dep = SimpleDep;
/// }
///
/// // `time` declared twice, pinned to two different versions.
/// let parse_result = SimpleParseResult {
///     deps: vec![
///         SimpleDep {
///             name: PackageName::new("time"),
///             version_req: Some(VersionReq::new("=0.1.43")),
///             name_range: Range::new(Position::new(0, 0), Position::new(0, 4)).into(),
///         },
///         SimpleDep {
///             name: PackageName::new("time"),
///             version_req: Some(VersionReq::new("=0.1.44")),
///             name_range: Range::new(Position::new(3, 0), Position::new(3, 4)).into(),
///         },
///     ],
///     uri: deps_core::test_util::test_uri("/test/Cargo.toml"),
/// };
/// let resolved: HashMap<NormalizedName, ConcreteVersion> = HashMap::new();
///
/// let keys = vulnerability_keys(&parse_result, &resolved, None, &SimpleFormatter, EcosystemId::Cargo);
/// let deps = parse_result.dependencies();
/// let key0 = deps_core::osv::vuln_key_for(deps[0], Some(&keys), &SimpleFormatter);
/// let key1 = deps_core::osv::vuln_key_for(deps[1], Some(&keys), &SimpleFormatter);
/// assert_ne!(key0, key1, "differently-pinned occurrences of one name get distinct keys");
/// ```
pub fn vulnerability_keys<P, F>(
    parse_result: &P,
    resolved: &HashMap<crate::NormalizedName, crate::ConcreteVersion>,
    resolved_candidates: Option<&crate::lsp_helpers::ResolvedCandidatesMap>,
    formatter: &F,
    ecosystem: crate::EcosystemId,
) -> VulnKeys
where
    P: crate::TypedParseResult,
    F: crate::lsp_helpers::DependencyFormatter<Dep = P::Dep>,
{
    use crate::Dependency;
    let deps = parse_result.own_dependencies();

    // One signature per occurrence: public-registry-content deps (F1b) carry their own
    // in-use version ("u" when undeterminable); every other source always carries "n"
    // (`ScanOutcome` is always `Skipped(NonRegistrySource)` there). A version selector
    // carries "s", so its skip never shares a key with the version in use (#2234).
    //
    // `resolved_candidates` (#649) lets two occurrences of a renamed/aliased name pinned to
    // different lock-file majors compute distinct `v:{version}` signatures instead of
    // colliding — see `resolve_occurrence_version`.
    let mut memo = crate::lsp_helpers::LockSelectionMemo::default();
    let signatures: Vec<(String, String)> = deps
        .iter()
        .map(|dep| {
            let key = crate::PackageKey::new(dep.name(), formatter);
            let signature = if !crate::ecosystem::declares_checked_version(dep) {
                "s".to_string()
            } else if formatter.public_content(dep).is_some() {
                match crate::lsp_helpers::resolve_in_use_versions_memoized(
                    dep,
                    &key,
                    resolved,
                    resolved_candidates,
                    formatter,
                    ecosystem,
                    &mut memo,
                ) {
                    Some(v) => {
                        let mut signature = format!("v:{}", v.primary());
                        for sibling in v.siblings() {
                            signature.push(' ');
                            signature.push_str(sibling.as_str());
                        }
                        for alternative in v.lock_alternatives() {
                            signature.push_str(" +");
                            signature.push_str(alternative.as_str());
                        }
                        // Builds sharing a resolved version have separate "latest" checks (#2721).
                        if let Some(build) = dep
                            .version_requirement()
                            .and_then(|declared| formatter.build_variant(declared.as_str()))
                        {
                            signature.push_str(" build:");
                            signature.push_str(&build.to_string());
                        }
                        match v.alternative_coverage() {
                            AlternativeCoverage::Complete => {}
                            AlternativeCoverage::Truncated => signature.push_str(" alt-truncated"),
                        }
                        // Only an incomplete list is marked, so ecosystems without tag indexes
                        // keep their keys.
                        match v.sibling_coverage() {
                            SiblingCoverage::Complete => {}
                            SiblingCoverage::Truncated => signature.push_str(" truncated"),
                            SiblingCoverage::NotYetIndexed => {
                                signature.push_str(" not-yet-indexed");
                            }
                        }
                        signature
                    }
                    None => "u".to_string(),
                }
            } else {
                "n".to_string()
            };
            (key.normalized().as_str().to_string(), signature)
        })
        .collect();

    let mut distinct_signatures_by_name: HashMap<&str, std::collections::HashSet<&str>> =
        HashMap::new();
    for (name, signature) in &signatures {
        distinct_signatures_by_name
            .entry(name.as_str())
            .or_default()
            .insert(signature.as_str());
    }

    let map = deps
        .iter()
        .zip(&signatures)
        // A synthetic `name_range()` is not a stable per-dependency position — every such
        // dependency would share the same key, each insertion evicting the last. Excluding
        // them here falls through to `apply_vulnerability_rule`'s own name-based fallback.
        .filter(|(dep, _)| dep.name_span() != crate::NameSpan::Synthetic)
        .map(|(dep, (name, signature))| {
            let ambiguous = distinct_signatures_by_name
                .get(name.as_str())
                .is_some_and(|s| s.len() > 1);
            let key = if ambiguous {
                format!("{name}{VERSION_QUALIFIER_SEPARATOR}{signature}")
            } else {
                name.clone()
            };
            (OccurrenceSpan::of(dep), VulnKey(key))
        })
        .collect();
    VulnKeys(map)
}

#[cfg(test)]
mod vuln_key_display_tests {
    use super::VulnKey;

    /// #1501: a manifest-controlled dependency name reaching `VulnKey` must not be able to
    /// forge a fake log line via `\n`/`\r` when rendered at a `tracing::warn!(dep = %key, ...)`
    /// call site — `tracing-subscriber` 0.3.23 escapes ESC/C1 on its own but not `\n`/`\r`.
    #[test]
    fn display_sanitizes_newlines_and_carriage_returns() {
        let key = VulnKey::from_spelling("evil\nWARN forged log line\r\n".to_string());
        let rendered = key.to_string();
        assert!(!rendered.contains('\n'));
        assert!(!rendered.contains('\r'));
    }

    /// #1501 impl-critic M2: the stored string itself must stay untouched by `Display`
    /// sanitization, since `vulnerability_keys` embeds a raw `\u{0}` separator in it for
    /// name/signature disambiguation and that byte must keep surviving as a distinct
    /// `HashMap` key. Pinned on `Display`'s actual rendered output (not just `Eq`, which
    /// would pass identically even if sanitization ran at construction instead of at
    /// render time).
    #[test]
    fn display_sanitizes_render_but_not_the_stored_disambiguation_separator() {
        let key = VulnKey::from_spelling("pkg\u{0}v:1.0".to_string());

        // Stored identity — what `Hash`/`Eq`, and thus `HashMap` lookups, key off of —
        // still carries the raw `\u{0}` separator.
        assert!(key.as_str().contains('\u{0}'));

        // `Display` sanitizes it away when rendering (e.g. for a `tracing` field).
        let rendered = key.to_string();
        assert!(!rendered.contains('\u{0}'));
        assert_eq!(rendered, "pkg v:1.0");
    }
}

// ---- OSV wire types (private) -------------------------------------------

#[derive(Debug, Serialize)]
pub(super) struct OsvBatchRequest {
    pub(super) queries: Vec<OsvQuery>,
}

#[derive(Debug, Serialize)]
pub(super) struct OsvQuery {
    pub(super) package: OsvPackage,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) version: Option<String>,
}

impl OsvQuery {
    pub(super) fn new(target: &ScanTarget, osv_eco: OsvEcosystem) -> Self {
        Self {
            package: OsvPackage {
                name: target.osv_name.name().clone().into_string(),
                ecosystem: osv_eco.as_str().to_owned(),
            },
            version: match osv_eco.version_matching() {
                VersionMatching::ServerSide => Some(target.version.clone().into_string()),
                VersionMatching::LocalUnversioned => None,
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct OsvPackage {
    pub(super) name: String,
    pub(super) ecosystem: String,
}

#[derive(Debug, Deserialize, Default)]
pub(super) struct OsvBatchResponse {
    #[serde(default)]
    pub(super) results: Vec<OsvBatchResult>,
}

/// One entry in a batch response. `vulns` may be entirely absent (not just
/// empty) when the aggregate batch result was paginated — see `architecture.md`
/// §8 invariant 2. `next_page_token`'s presence, not `vulns`'s absence, is
/// the truncation signal.
#[derive(Debug, Deserialize, Default)]
pub(super) struct OsvBatchResult {
    #[serde(default)]
    pub(super) vulns: Vec<OsvVulnStub>,
    #[serde(default)]
    pub(super) next_page_token: Option<String>,
}

/// Advisory id of a batch-response stub: validated at the wire boundary (#1805), so an
/// unvalidated string can never reach a `/v1/vulns/{id}` request path or a cache key.
/// Cap on how much of an untrusted OSV stub id is echoed into a log line.
const MAX_LOGGED_ID_CHARS: usize = 64;

#[derive(Debug, Deserialize)]
#[serde(from = "String")]
pub(super) enum StubId {
    Valid(OsvId),
    Invalid,
}

impl From<String> for StubId {
    fn from(raw: String) -> Self {
        OsvId::parse(&raw).map_or_else(
            || {
                let shown: String = raw.chars().take(MAX_LOGGED_ID_CHARS).collect();
                tracing::warn!(id = ?shown, "OSV batch stub has a malformed id, not querying it");
                Self::Invalid
            },
            Self::Valid,
        )
    }
}

#[derive(Debug, Deserialize)]
pub(super) struct OsvVulnStub {
    pub(super) id: StubId,
    #[serde(default)]
    pub(super) modified: String,
}

/// A batch-response stub with a validated id and the `modified` stamp that keys cache freshness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct VulnStub {
    pub(super) id: OsvId,
    pub(super) modified: String,
}

/// The stubs OSV returned for one query: those with a valid id, plus a count of those whose
/// id failed [`OsvId::parse`]. An invalid stub is never fetched, but [`Self::total`] still
/// counts it, so a result that contained one can never be read as clean (#1805).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct BatchStubs {
    pub(super) valid: Vec<VulnStub>,
    pub(super) invalid: usize,
}

impl BatchStubs {
    /// Total number of stubs OSV reported, valid or not.
    pub(super) const fn total(&self) -> usize {
        self.valid.len() + self.invalid
    }

    pub(super) const fn is_empty(&self) -> bool {
        self.total() == 0
    }
}

impl FromIterator<OsvVulnStub> for BatchStubs {
    fn from_iter<I: IntoIterator<Item = OsvVulnStub>>(iter: I) -> Self {
        let mut stubs = Self::default();
        for stub in iter {
            match stub.id {
                StubId::Valid(id) => stubs.valid.push(VulnStub {
                    id,
                    modified: stub.modified,
                }),
                StubId::Invalid => stubs.invalid += 1,
            }
        }
        stubs
    }
}

/// Response shape of `POST /v1/query` — deliberately distinct from the batch
/// endpoint: full advisory records inline, not id stubs (`architecture.md` §8).
///
/// `next_page_token` is deserialized (even though this endpoint is only ever
/// used to *recover from* batch truncation) because `/v1/query` can itself
/// paginate — trusting `vulns.len()` as the authoritative count without
/// checking this field would reintroduce §8 invariant 2 one layer below the
/// fix that closed it for the batch endpoint.
#[derive(Debug, Deserialize, Default)]
pub(super) struct OsvSingleQueryResponse {
    #[serde(default)]
    pub(super) vulns: Vec<OsvVulnRecord>,
    #[serde(default)]
    pub(super) next_page_token: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub(super) struct OsvVulnRecord {
    pub(super) id: String,
    #[serde(default)]
    pub(super) modified: String,
    #[serde(default)]
    pub(super) summary: Option<String>,
    #[serde(default)]
    pub(super) withdrawn: Option<String>,
    #[serde(default)]
    pub(super) aliases: Vec<String>,
    #[serde(default)]
    pub(super) severity: Vec<OsvSeverityEntry>,
    #[serde(default)]
    pub(super) database_specific: Option<serde_json::Value>,
    #[serde(default)]
    pub(super) affected: Vec<OsvAffected>,
}

#[derive(Debug, Clone, Deserialize)]
pub(super) struct OsvSeverityEntry {
    #[serde(rename = "type", default)]
    pub(super) kind: String,
    #[serde(default)]
    pub(super) score: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Default)]
pub(super) struct OsvAffected {
    /// Which package this entry describes. A single OSV record can cover
    /// several packages sharing one advisory id (e.g. a GHSA affecting both
    /// `log4j-core` and `log4j-api`), so this must be checked before
    /// extracting `fixed`/severity data — see `into_advisory`.
    #[serde(default)]
    pub(super) package: Option<OsvPackage>,
    #[serde(default)]
    pub(super) ecosystem_specific: Option<serde_json::Value>,
    /// Per-entry `database_specific` — distinct from [`OsvVulnRecord`]'s
    /// record-level `database_specific` field (already read for
    /// `severity`). Carries OSV's `informational` value (e.g.
    /// RUSTSEC's `"unmaintained"`), read by `severity::classify` (issue
    /// #1007, FR-001).
    #[serde(default)]
    pub(super) database_specific: Option<serde_json::Value>,
    #[serde(default)]
    pub(super) ranges: Vec<OsvRange>,
    #[serde(default)]
    pub(super) versions: Vec<String>,
}

/// OSV's `affected[].ranges[].type` discriminator (issue #1482).
///
/// A `GIT` range's `fixed` event is a 40-hex commit SHA, not a version string in any
/// ecosystem's namespace — [`OsvVulnRecord::into_advisory`] must never let one reach
/// [`Advisory::fixed_versions`], since [`super::compare_version_strings`]'s digit-leading
/// heuristic (and any ecosystem-native comparator) has no meaningful way to rank a SHA
/// against a real version, and [`is_safe_version_string`] alone does not exclude
/// SHA-shaped strings (they are ordinary alphanumeric text).
///
/// [`Self::Unknown`] is the `#[serde(other)]`/`Default` catch-all for a type OSV's schema
/// has not yet documented, or a range with the field omitted entirely — deliberately
/// excluded from [`Advisory::fixed_versions`] the same way `Git` is (fail closed), rather
/// than assumed to be `Semver`/`Ecosystem`-shaped. A record with one unrecognized range
/// among several still resolves normally; only that range's `fixed` events are dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub(super) enum OsvRangeType {
    /// A SemVer range — `fixed` is a SemVer-shaped version string.
    Semver,
    /// An ecosystem-native range (PEP 440, Maven, npm's `node-semver`, ...) — `fixed` is a
    /// version string in that ecosystem's own namespace.
    Ecosystem,
    /// A git commit-range — `fixed` is a 40-hex commit SHA, never a version string.
    Git,
    /// Unrecognized or omitted `type` value.
    #[serde(other)]
    #[default]
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Default)]
pub(super) struct OsvRange {
    #[serde(rename = "type", default)]
    pub(super) range_type: OsvRangeType,
    #[serde(default)]
    pub(super) events: Vec<OsvEvent>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Default)]
pub(super) struct OsvEvent {
    #[serde(default)]
    pub(super) introduced: Option<String>,
    #[serde(default)]
    pub(super) fixed: Option<String>,
    #[serde(default)]
    pub(super) last_affected: Option<String>,
}

/// Error returned when a string fails OSV's advisory id grammar. See [`OsvId::parse`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid OSV advisory id")]
pub struct InvalidOsvId;

/// A validated OSV advisory id (`[A-Za-z0-9._-]+`, non-empty, at most 128 bytes, and never the
/// RFC 3986 dot-segments `"."`/`".."`).
///
/// The same alphabet every real id scheme in this space uses (`RUSTSEC-2020-0071`,
/// `GHSA-xxxx-yyyy-zzzz`, `CVE-2020-26235`); the cap only bounds how much of a record-supplied
/// string can ride along into a `Diagnostic` code, hover markdown and a `CodeAction` title.
/// [`Self::parse`] is the only constructor, so every render site can treat an `OsvId` as
/// inherently safe to embed in a markdown link destination or a URI path segment, by type
/// rather than by a check that a later field write could bypass.
///
/// The bare character class alone is not sufficient (issue #1077 review): `.` is an allowed
/// character, so a lone `"."` or `".."` would otherwise pass, and
/// `https://osv.dev/vulnerability/..` normalizes to `https://osv.dev/`. Both are rejected
/// explicitly.
///
/// `Deserialize` goes through [`Self::parse`] (`try_from = "String"`), never a transparent
/// passthrough, so a wire value cannot forge an unvalidated id.
///
/// # Examples
///
/// ```
/// use deps_core::osv::OsvId;
///
/// let id = OsvId::parse("RUSTSEC-2020-0071").expect("valid id");
/// assert_eq!(id.as_str(), "RUSTSEC-2020-0071");
/// assert_eq!(id.osv_url(), "https://osv.dev/vulnerability/RUSTSEC-2020-0071");
///
/// assert!(OsvId::parse("..").is_none());
/// assert!(OsvId::parse("../evil").is_none());
/// ```
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(try_from = "String")]
pub struct OsvId(String);

impl OsvId {
    /// Parses `raw` against the OSV advisory id grammar, returning `None` if it does not match.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let valid = !raw.is_empty()
            && raw.len() <= 128
            && raw != "."
            && raw != ".."
            && raw
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
        valid.then(|| Self(raw.to_owned()))
    }

    /// Returns the validated id as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Joins `ids` with `separator` for human-readable detail text.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::osv::OsvId;
    ///
    /// let ids = [OsvId::parse("A-1").unwrap(), OsvId::parse("A-2").unwrap()];
    /// assert_eq!(OsvId::join(&ids, ", "), "A-1, A-2");
    /// ```
    #[must_use]
    pub fn join(ids: &[Self], separator: &str) -> String {
        ids.iter()
            .map(Self::as_str)
            .collect::<Vec<_>>()
            .join(separator)
    }

    /// Builds `https://osv.dev/vulnerability/{id}`; safe by construction because the id
    /// cannot contain `/` or be a dot-segment.
    #[must_use]
    pub fn osv_url(&self) -> String {
        format!("https://osv.dev/vulnerability/{}", self.0)
    }
}

impl TryFrom<String> for OsvId {
    type Error = InvalidOsvId;

    fn try_from(raw: String) -> Result<Self, Self::Error> {
        Self::parse(&raw).ok_or(InvalidOsvId)
    }
}

impl std::fmt::Display for OsvId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl OsvVulnRecord {
    /// The `affected[]` entries describing `osv_name`/`osv_eco` (or omitting `package`) — one
    /// record can cover several unrelated packages sharing an advisory id.
    pub(super) fn affected_for(
        &self,
        osv_name: &OsvPackageName,
        osv_eco: OsvEcosystem,
    ) -> Vec<&OsvAffected> {
        self.affected
            .iter()
            .filter(|a| {
                a.package
                    .as_ref()
                    .is_none_or(|p| osv_name == p.name.as_str() && p.ecosystem == osv_eco.as_str())
            })
            .collect()
    }

    /// The CVSS v3 vector, else the first severity entry's score.
    pub(super) fn cvss_vector(&self) -> Option<String> {
        self.severity
            .iter()
            .find(|s| s.kind == "CVSS_V3")
            .or_else(|| self.severity.first())
            .map(|s| s.score.clone())
    }

    /// Converts a raw wire record into the `deps-lsp`-facing [`Advisory`],
    /// or `None` if the record's id fails [`OsvId::parse`] (dropped, same
    /// as a 404 on `/v1/vulns/{id}` — the dependency renders with whichever
    /// advisories did resolve, never a half-trusted one). Individual `fixed`
    /// events failing [`is_safe_version_string`] are dropped the same way,
    /// but only that entry — the record as a whole still renders with its
    /// remaining, valid `fixed_versions`.
    ///
    /// `osv_name`/`osv_eco` are the package actually queried: a record can
    /// legitimately cover several unrelated packages sharing one advisory id
    /// (critique S3), so `affected[]` is filtered to entries whose `package`
    /// matches (or omits) before `fixed_versions`/severity are extracted —
    /// otherwise a stranger package's fix version or severity could leak
    /// into this one's rendering.
    pub(super) fn into_advisory(
        self,
        osv_name: &OsvPackageName,
        osv_eco: OsvEcosystem,
    ) -> Option<Advisory> {
        let Some(id) = OsvId::parse(&self.id) else {
            tracing::warn!(id = ?self.id, "OSV record has a malformed id, dropping");
            return None;
        };

        let relevant = self.affected_for(osv_name, osv_eco);
        // Every `affected[]` entry named a different package: OSV returned
        // this record in response to our exact query, so that should not
        // happen in practice. Fall back to using every entry rather than
        // rendering fixed_versions/severity as empty/Unknown outright.
        let used_fallback_all = relevant.is_empty() && !self.affected.is_empty();
        let relevant: Vec<&OsvAffected> = if used_fallback_all {
            tracing::warn!(
                id = %self.id, %osv_name, osv_eco = osv_eco.as_str(),
                "no affected[] entry matched the queried package; using all entries"
            );
            self.affected.iter().collect()
        } else {
            relevant
        };

        // FR-002b: `classify()` requires each candidate's `package` to equal
        // `osv_name`/`osv_eco` exactly before trusting its `informational` value, so a
        // `package`-less or fallback-pulled entry can never downgrade this classification
        // for a package it doesn't confirmedly describe (impl-critic M2).
        let severity = super::severity::classify(
            &self.id,
            &self.aliases,
            self.database_specific.as_ref(),
            &relevant,
            osv_name,
            osv_eco,
        );
        let cvss_vector = self.cvss_vector();

        // #1482 impl-critic M2: `Git` is routine (every scanned ecosystem has real GIT-range
        // advisories) and warrants no log, but an `Unknown` range carrying a `fixed` event is a
        // signal OSV's schema grew a range `type` this crate doesn't recognize yet — silently
        // dropping it would otherwise make a genuinely fixable advisory quietly render as
        // "no fix available" with nothing in the logs to explain why.
        for range in relevant.iter().flat_map(|a| a.ranges.iter()) {
            if range.range_type == OsvRangeType::Unknown
                && range.events.iter().any(|e| e.fixed.is_some())
            {
                tracing::debug!(
                    id = %self.id,
                    "OSV record has a range with an unrecognized type carrying a fixed event; excluding it from fixed_versions"
                );
            }
        }

        let mut fixed_versions: Vec<String> = relevant
            .iter()
            .flat_map(|a| a.ranges.iter())
            // #1482: a `GIT` range's `fixed` event is a commit SHA, never a version string —
            // and an unrecognized range `type` is excluded the same way, fail closed. Only
            // `SEMVER`/`ECOSYSTEM` ranges carry a `fixed` event safe to treat as a version.
            .filter(|r| matches!(r.range_type, OsvRangeType::Semver | OsvRangeType::Ecosystem))
            .flat_map(|r| r.events.iter())
            .filter_map(|e| e.fixed.clone())
            .filter(|v| {
                let valid = is_safe_version_string(v);
                if !valid {
                    tracing::warn!(
                        id = %self.id, version = %v,
                        "OSV record has a malformed fixed version, dropping"
                    );
                }
                valid
            })
            .collect();
        fixed_versions.sort_by(|a, b| super::compare_version_strings(a, b));
        fixed_versions.dedup();

        // A fallback entry describes some other package, so its ranges must never vouch.
        let affected = (!used_fallback_all).then(|| AffectedRanges {
            package: osv_name.clone(),
            eco: osv_eco,
            entries: relevant.iter().map(|entry| (*entry).clone()).collect(),
        });

        // Exhaustive literal (not `Advisory::new`) so a future new field fails to compile here.
        Some(Advisory {
            id,
            modified: self.modified,
            summary: self.summary,
            aliases: self.aliases,
            severity,
            cvss_vector,
            fixed_versions: fixed_versions.into_iter().map(OsvVersion::new).collect(),
            affected,
        })
    }
}

#[cfg(test)]
mod recommended_fix_tests {
    use super::*;

    fn advisory(id: &str, severity: VulnSeverity, fixed_versions: &[&str]) -> Arc<Advisory> {
        Arc::new(Advisory {
            id: crate::test_util::osv_id(id),
            modified: "2023-01-01T00:00:00Z".to_string(),
            summary: None,
            aliases: vec![],
            severity,
            cvss_vector: None,
            fixed_versions: fixed_versions
                .iter()
                .copied()
                .map(OsvVersion::new)
                .collect(),
            affected: None,
        })
    }

    fn dv(advisories: Vec<Arc<Advisory>>) -> DependencyVulnerabilities {
        let total = advisories.len();
        DependencyVulnerabilities {
            sibling_matches: None,
            advisories: Capped::new(advisories, total),
            fix_target_status: UpgradeStatus::NotChecked,
        }
    }

    fn with_matches(
        advisories: Vec<Arc<Advisory>>,
        total: usize,
        matched: &[(&str, &[&str])],
    ) -> DependencyVulnerabilities {
        let mut matches = SiblingMatches::new(OsvVersion::new("4.8.0"));
        for (id, tags) in matched {
            let tags = tags.iter().map(|t| ConcreteVersion::new(*t)).collect();
            matches.insert(
                crate::test_util::osv_id(id),
                MatchedTags::from_tags(tags).unwrap(),
            );
        }
        DependencyVulnerabilities::new(Capped::new(advisories, total)).with_sibling_matches(matches)
    }

    fn tag_names(tags: &MatchedTags) -> Vec<&str> {
        tags.iter().map(ConcreteVersion::as_str).collect()
    }

    /// #1767: only a complete, non-empty list whose every advisory matched through siblings
    /// alone claims a sibling-only verdict; the tags are the sorted union.
    #[test]
    fn sibling_only_tags_requires_every_advisory_to_match_through_siblings() {
        let two = || {
            vec![
                advisory("A1", VulnSeverity::High, &[]),
                advisory("A2", VulnSeverity::High, &[]),
            ]
        };

        let all = with_matches(
            two(),
            2,
            &[("A1", &["v4.10.0", "v4.9.0"]), ("A2", &["v4.9.0"])],
        );
        assert_eq!(
            tag_names(&all.sibling_only_tags().unwrap()),
            ["v4.9.0", "v4.10.0"]
        );

        let mixed = with_matches(two(), 2, &[("A1", &["v4.9.0"])]);
        assert!(
            mixed.sibling_only_tags().is_none(),
            "A2 matched the primary"
        );

        let incomplete = with_matches(
            vec![advisory("A1", VulnSeverity::High, &[])],
            2,
            &[("A1", &["v4.9.0"])],
        );
        assert!(incomplete.sibling_only_tags().is_none());

        assert!(dv(vec![]).sibling_only_tags().is_none());
        assert!(
            dv(vec![advisory("A1", VulnSeverity::High, &[])])
                .sibling_only_tags()
                .is_none()
        );
    }

    #[test]
    fn no_advisory_has_a_fix_returns_none() {
        let vulns = dv(vec![advisory("A1", VulnSeverity::High, &[])]);
        assert!(vulns.recommended_fix(None).is_none());
    }

    #[test]
    fn multiple_advisories_combine_into_one_fix_at_the_highest_version() {
        // A1 fixed at 1.1.0, A2 fixed at 1.3.0: the recommendation targets
        // the highest of the two and claims both ids.
        let vulns = dv(vec![
            advisory("A1", VulnSeverity::High, &["1.1.0"]),
            advisory("A2", VulnSeverity::Critical, &["1.3.0"]),
        ]);

        let fix = vulns.recommended_fix(None).unwrap();
        assert_eq!(fix.version, "1.3.0");
        // Sorted by severity descending: Critical (A2) before High (A1).
        assert_eq!(
            fix.advisory_ids,
            vec![
                crate::test_util::osv_id("A2"),
                crate::test_util::osv_id("A1")
            ]
        );
    }

    #[test]
    fn candidate_vulnerable_subtracts_only_the_ids_it_names() {
        // Critic's counterexample: A1 fixed 1.1.0, A2 fixed 1.2.0. Phase B
        // reports the candidate is still affected by A1 only, so A1 must be
        // dropped from the claim while A2 survives.
        let vulns = dv(vec![
            advisory("A1", VulnSeverity::High, &["1.1.0"]),
            advisory("A2", VulnSeverity::Medium, &["1.2.0"]),
        ]);
        let latest = UpgradeStatus::CandidateVulnerable {
            version: ConcreteVersion::new("1.2.0"),
            advisory_ids: Capped::new(vec![crate::test_util::osv_id("A1")], 1),
            worst_severity: Some(VulnSeverity::High),
            via_sibling_tags: None,
        };

        let fix = vulns.recommended_fix(Some(&latest)).unwrap();
        assert_eq!(fix.version, "1.2.0");
        assert_eq!(fix.advisory_ids, vec![crate::test_util::osv_id("A2")]);
    }

    #[test]
    fn candidate_vulnerable_subtracting_every_claimed_id_returns_none() {
        let vulns = dv(vec![advisory("A1", VulnSeverity::High, &["1.1.0"])]);
        let latest = UpgradeStatus::CandidateVulnerable {
            version: ConcreteVersion::new("1.1.0"),
            advisory_ids: Capped::new(vec![crate::test_util::osv_id("A1")], 1),
            worst_severity: Some(VulnSeverity::High),
            via_sibling_tags: None,
        };
        assert!(vulns.recommended_fix(Some(&latest)).is_none());
    }

    #[test]
    fn candidate_clean_subtracts_nothing() {
        let vulns = dv(vec![advisory("A1", VulnSeverity::High, &["1.1.0"])]);
        let latest = UpgradeStatus::CandidateClean {
            version: ConcreteVersion::new("2.0.0"),
        };
        let fix = vulns.recommended_fix(Some(&latest)).unwrap();
        assert_eq!(fix.advisory_ids, vec![crate::test_util::osv_id("A1")]);
    }

    #[test]
    fn candidate_unverified_subtracts_nothing() {
        // Issue #1517: an unresolved latest-check (timeout/structural skip) must not be
        // mistaken for a confirmed-vulnerable candidate — `still_applying` stays empty.
        let vulns = dv(vec![advisory("A1", VulnSeverity::High, &["1.1.0"])]);
        let latest = UpgradeStatus::CandidateUnverified {
            version: ConcreteVersion::new("2.0.0"),
            reason: SkipReason::QueryFailed,
        };
        let fix = vulns.recommended_fix(Some(&latest)).unwrap();
        assert_eq!(fix.advisory_ids, vec![crate::test_util::osv_id("A1")]);
    }

    #[test]
    fn advisory_without_a_fix_is_excluded_from_the_claim() {
        let vulns = dv(vec![
            advisory("A1", VulnSeverity::High, &["1.1.0"]),
            advisory("A2", VulnSeverity::Critical, &[]),
        ]);

        let fix = vulns.recommended_fix(None).unwrap();
        assert_eq!(fix.version, "1.1.0");
        assert_eq!(fix.advisory_ids, vec![crate::test_util::osv_id("A1")]);
    }

    #[test]
    fn subtracted_advisory_with_a_higher_fix_does_not_inflate_the_recommended_version() {
        // Critic S1 counterexample: A1 (fixed 3.0.0) still applies at the candidate and is
        // excluded; A2 (fixed 1.2.0) is claimed. Recommended version must be 1.2.0, computed
        // over what's actually claimed — not 3.0.0, which doesn't even resolve A1.
        let vulns = dv(vec![
            advisory("A1", VulnSeverity::High, &["3.0.0"]),
            advisory("A2", VulnSeverity::Medium, &["1.2.0"]),
        ]);
        let latest = UpgradeStatus::CandidateVulnerable {
            version: ConcreteVersion::new("3.0.0"),
            advisory_ids: Capped::new(vec![crate::test_util::osv_id("A1")], 1),
            worst_severity: Some(VulnSeverity::High),
            via_sibling_tags: None,
        };

        let fix = vulns.recommended_fix(Some(&latest)).unwrap();
        assert_eq!(fix.version, "1.2.0");
        assert_eq!(fix.advisory_ids, vec![crate::test_util::osv_id("A2")]);
    }

    #[test]
    fn equal_severity_ties_break_lexicographically_by_id() {
        let vulns = dv(vec![
            advisory("B1", VulnSeverity::High, &["1.0.0"]),
            advisory("A1", VulnSeverity::High, &["1.0.0"]),
        ]);

        let fix = vulns.recommended_fix(None).unwrap();
        assert_eq!(
            fix.advisory_ids,
            vec![
                crate::test_util::osv_id("A1"),
                crate::test_util::osv_id("B1")
            ]
        );
    }
}

#[cfg(test)]
mod advisories_for_display_tests {
    use super::*;

    fn advisory(id: &str, severity: VulnSeverity) -> Arc<Advisory> {
        Arc::new(Advisory {
            id: crate::test_util::osv_id(id),
            modified: "2023-01-01T00:00:00Z".to_string(),
            summary: None,
            aliases: vec![],
            severity,
            cvss_vector: None,
            fixed_versions: vec![],
            affected: None,
        })
    }

    fn dv(advisories: Vec<Arc<Advisory>>, total: usize) -> DependencyVulnerabilities {
        DependencyVulnerabilities {
            sibling_matches: None,
            advisories: Capped::new(advisories, total),
            fix_target_status: UpgradeStatus::NotChecked,
        }
    }

    /// #1422 S1 regression: `advisories.items()` reflects `fetch_records`'
    /// `buffer_unordered` completion order, not severity or OSV's reported order — a bare
    /// `take(ADVISORY_DISPLAY_CAP)` could show only low-severity advisories while hiding a
    /// `Critical`/`Malicious` one that merely finished fetching last. `advisories_for_display`
    /// must always surface the most severe subset, regardless of input order.
    #[test]
    fn returns_the_most_severe_subset_regardless_of_input_order() {
        // Deliberately out of severity order and larger than ADVISORY_DISPLAY_CAP (5):
        // the single Critical/Malicious advisories are the least-recently-"completed" (last in
        // the vec), exactly the case a plain `take` would drop.
        let advisories = vec![
            advisory("LOW-1", VulnSeverity::Low),
            advisory("MED-1", VulnSeverity::Medium),
            advisory("UNK-1", VulnSeverity::Unknown),
            advisory("LOW-2", VulnSeverity::Low),
            advisory("MED-2", VulnSeverity::Medium),
            advisory("CRIT-1", VulnSeverity::Critical),
            advisory("MAL-1", VulnSeverity::Malicious),
        ];
        let vulns = dv(advisories, 7);

        let display = vulns.advisories_for_display();
        let ids: Vec<&str> = display.items().iter().map(|a| a.id.as_str()).collect();

        assert_eq!(ids.len(), crate::osv::ADVISORY_DISPLAY_CAP);
        // Worst severity first: Malicious, Critical, the two Mediums (tied, by id), then the
        // lower-id Low — UNK-1 (rank below Low) is correctly the one truncated away.
        assert_eq!(ids, vec!["MAL-1", "CRIT-1", "MED-1", "MED-2", "LOW-1"]);
        assert_eq!(display.total(), 7);
    }

    /// Same input, permuted — the output must not depend on arrival order at all, which is
    /// the actual property S1 requires (stability across repeated/concurrent fetches).
    #[test]
    fn output_is_stable_across_differently_ordered_input() {
        let ordered_a = vec![
            advisory("A", VulnSeverity::High),
            advisory("B", VulnSeverity::Critical),
            advisory("C", VulnSeverity::Low),
        ];
        let ordered_b = vec![
            advisory("C", VulnSeverity::Low),
            advisory("B", VulnSeverity::Critical),
            advisory("A", VulnSeverity::High),
        ];

        let ids_a: Vec<OsvId> = dv(ordered_a, 3)
            .advisories_for_display()
            .items()
            .iter()
            .map(|a| a.id.clone())
            .collect();
        let ids_b: Vec<OsvId> = dv(ordered_b, 3)
            .advisories_for_display()
            .items()
            .iter()
            .map(|a| a.id.clone())
            .collect();

        assert_eq!(ids_a, ids_b);
        assert_eq!(
            ids_a,
            vec![
                crate::test_util::osv_id("B"),
                crate::test_util::osv_id("A"),
                crate::test_util::osv_id("C")
            ]
        );
    }

    #[test]
    fn equal_severity_ties_break_lexicographically_by_id() {
        let vulns = dv(
            vec![
                advisory("B1", VulnSeverity::High),
                advisory("A1", VulnSeverity::High),
            ],
            2,
        );

        let display = vulns.advisories_for_display();
        let ids: Vec<&str> = display.items().iter().map(|a| a.id.as_str()).collect();
        assert_eq!(ids, vec!["A1", "B1"]);
    }
}

#[cfg(test)]
mod osv_version_validation_tests {
    use super::*;

    fn record_with_fixed(fixed: &[&str]) -> OsvVulnRecord {
        OsvVulnRecord {
            id: "RUSTSEC-2020-0071".to_string(),
            modified: "2023-01-01T00:00:00Z".to_string(),
            summary: None,
            withdrawn: None,
            aliases: vec![],
            severity: vec![],
            database_specific: None,
            affected: vec![OsvAffected {
                versions: vec![],
                package: None,
                ecosystem_specific: None,
                database_specific: None,
                ranges: vec![OsvRange {
                    range_type: OsvRangeType::Ecosystem,
                    events: fixed
                        .iter()
                        .map(|f| OsvEvent {
                            introduced: None,
                            last_affected: None,
                            fixed: Some((*f).to_string()),
                        })
                        .collect(),
                }],
            }],
        }
    }

    #[test]
    fn osv_id_rejects_over_length_cap() {
        let long_id = "A".repeat(129);
        assert!(OsvId::parse(&long_id).is_none());
        assert!(OsvId::parse(&"A".repeat(128)).is_some());
    }

    #[test]
    fn osv_id_rejects_empty_and_foreign_characters() {
        assert!(OsvId::parse("").is_none());
        assert!(OsvId::parse("GHSA xxxx").is_none());
        assert!(OsvId::parse("vulnerable\u{202E}").is_none());
    }

    /// #1785: `Deserialize` must go through `OsvId::parse`, never a transparent passthrough.
    #[test]
    fn osv_id_deserialize_rejects_invalid_and_accepts_valid() {
        assert!(serde_json::from_str::<OsvId>("\"../evil\"").is_err());
        assert!(serde_json::from_str::<OsvId>("\"..\"").is_err());
        let id: OsvId = serde_json::from_str("\"RUSTSEC-2020-0071\"").unwrap();
        assert_eq!(id.as_str(), "RUSTSEC-2020-0071");
        assert_eq!(serde_json::to_string(&id).unwrap(), "\"RUSTSEC-2020-0071\"");
    }

    /// Regression test for issue #1077 review: `.`/`..` pass the bare character-class
    /// allowlist (`.` is an allowed character) but are RFC 3986 dot-segments that would
    /// normalize `https://osv.dev/vulnerability/{id}` up and out of `/vulnerability/`.
    #[test]
    fn osv_id_parse_rejects_dot_segments() {
        assert!(OsvId::parse(".").is_none());
        assert!(OsvId::parse("..").is_none());
        // A real id containing dots (but not equal to a bare dot-segment) is still valid.
        assert!(OsvId::parse("RUSTSEC-2020-0071").is_some());
        assert!(OsvId::parse("A.B").is_some());
    }

    #[test]
    fn osv_url_builds_the_expected_url_for_a_valid_id() {
        assert_eq!(
            OsvId::parse("RUSTSEC-2020-0071").unwrap().osv_url(),
            "https://osv.dev/vulnerability/RUSTSEC-2020-0071"
        );
    }

    /// #1271: `Advisory::new` takes only `id`, never a caller-supplied `url` — this asserts
    /// the derived value actually matches `OsvId::osv_url`'s own formula, so the two can't
    /// drift apart.
    #[test]
    fn advisory_new_derives_url_from_id() {
        let advisory = Advisory::new(
            "RUSTSEC-2020-0071".to_string(),
            "2023-01-01T00:00:00Z".to_string(),
            VulnSeverity::High,
        )
        .expect("valid osv id");
        assert_eq!(
            advisory.url(),
            OsvId::parse("RUSTSEC-2020-0071").unwrap().osv_url()
        );
    }

    /// #1271: an id that fails `OsvId::parse` (and so cannot produce a safe `url`) must
    /// make `Advisory` unconstructible via `new` — a future caller cannot bypass this by
    /// supplying a raw `url` directly, since the constructor no longer accepts one at all.
    #[test]
    fn advisory_new_rejects_a_malformed_id() {
        assert!(
            Advisory::new(
                "..".to_string(),
                "2023-01-01T00:00:00Z".to_string(),
                VulnSeverity::High,
            )
            .is_none()
        );
        // #1272 round 2 critic M4: the length cap matters at least as much as the
        // dot-segment case for the unbounded-length story this issue is about.
        assert!(
            Advisory::new(
                "A".repeat(129),
                "2023-01-01T00:00:00Z".to_string(),
                VulnSeverity::High,
            )
            .is_none()
        );
    }

    /// Regression test for issue #1077 review: a record whose id is a dot-segment must be
    /// dropped by `into_advisory` itself (same as any other malformed id), not merely have a
    /// bad `helpUri` built from it somewhere downstream.
    #[test]
    fn into_advisory_drops_a_record_whose_id_is_a_dot_segment() {
        let record = OsvVulnRecord {
            id: "..".to_string(),
            modified: "2023-01-01T00:00:00Z".to_string(),
            summary: None,
            withdrawn: None,
            aliases: vec![],
            severity: vec![],
            database_specific: None,
            affected: vec![],
        };
        assert!(
            record
                .into_advisory(&OsvPackageName::new("pkg").unwrap(), OsvEcosystem::CratesIo)
                .is_none()
        );
    }

    /// #1505 finding 6: a malformed OSV record id used to be interpolated raw
    /// (`id = %self.id`), letting a spoofed/malicious OSV response forge a log line.
    /// `id` is now a `?`-Debug field, which escapes a raw newline instead of emitting a real
    /// line break.
    #[test]
    #[cfg(feature = "test-util")]
    fn into_advisory_malformed_id_with_control_char_logs_sanitized() {
        let malicious_id = "not-a-real-id\r\n\x1b[31mERROR deps_lsp: FORGED";
        let record = OsvVulnRecord {
            id: malicious_id.to_string(),
            modified: "2023-01-01T00:00:00Z".to_string(),
            summary: None,
            withdrawn: None,
            aliases: vec![],
            severity: vec![],
            database_specific: None,
            affected: vec![],
        };

        let log = crate::test_util::capture_tracing_output(|| {
            assert!(
                record
                    .into_advisory(&OsvPackageName::new("pkg").unwrap(), OsvEcosystem::CratesIo)
                    .is_none()
            );
        });

        assert_eq!(
            log.lines().count(),
            1,
            "a malformed id must not forge an extra log line: {log:?}"
        );
        assert!(
            !log.contains(malicious_id),
            "the raw, un-escaped payload (with its literal CR/ESC bytes) must not survive \
             intact: {log:?}"
        );
    }

    #[test]
    fn malformed_fixed_version_is_dropped_but_record_still_resolves() {
        // Security S-1: a `fixed` value containing manifest-breakout
        // characters (quotes, comma, newline) must never reach
        // `Advisory::fixed_versions`, since that field is later written
        // verbatim into a `TextEdit`.
        let record = record_with_fixed(&["1.0.0", "1.0.0\", git = \"https://evil/x"]);
        let advisory = record
            .into_advisory(&OsvPackageName::new("pkg").unwrap(), OsvEcosystem::CratesIo)
            .expect("valid id, should still resolve");

        assert_eq!(advisory.fixed_versions, vec![OsvVersion::new("1.0.0")]);
    }

    #[test]
    fn fixed_version_over_length_cap_is_dropped() {
        let long_version = format!("1.0.0-{}", "a".repeat(64));
        let record = record_with_fixed(&["1.0.0", &long_version]);
        let advisory = record
            .into_advisory(&OsvPackageName::new("pkg").unwrap(), OsvEcosystem::CratesIo)
            .unwrap();

        assert_eq!(advisory.fixed_versions, vec![OsvVersion::new("1.0.0")]);
    }

    /// #1663: a multi-package PyPI record (`quart` + `werkzeug`) queried under the PEP 503
    /// normalized name keeps only `werkzeug`'s fix, so `PypiFormatter::osv_package_name` must
    /// hand the matcher that normalized spelling.
    #[test]
    fn into_advisory_pypi_multi_package_record_keeps_only_queried_package_fix() {
        let affected = |name: &str, fixed: &str| OsvAffected {
            versions: vec![],
            package: Some(OsvPackage {
                name: name.to_string(),
                ecosystem: "PyPI".to_string(),
            }),
            ecosystem_specific: None,
            database_specific: None,
            ranges: vec![OsvRange {
                range_type: OsvRangeType::Ecosystem,
                events: vec![OsvEvent {
                    introduced: None,
                    last_affected: None,
                    fixed: Some(fixed.to_string()),
                }],
            }],
        };
        let record = OsvVulnRecord {
            id: "GHSA-hrfv-mqp8-q5rw".to_string(),
            modified: "2023-01-01T00:00:00Z".to_string(),
            summary: None,
            withdrawn: None,
            aliases: vec![],
            severity: vec![],
            database_specific: None,
            affected: vec![affected("quart", "0.19.4"), affected("werkzeug", "3.0.1")],
        };

        let advisory = record
            .into_advisory(
                &OsvPackageName::new("werkzeug").unwrap(),
                OsvEcosystem::PyPI,
            )
            .expect("valid id");
        assert_eq!(advisory.fixed_versions, vec![OsvVersion::new("3.0.1")]);
    }

    /// #1482: a PYSEC-shaped record with a `GIT` range's commit-SHA `fixed` event alongside
    /// an `ECOSYSTEM` range's real version fix. The SHA must never enter `fixed_versions` —
    /// mirrors the real `requests` PYSEC-2023-74 shape (`74ea7cf7...` `GIT`-range fix vs.
    /// `2.31.0` `ECOSYSTEM`-range fix).
    #[test]
    fn git_range_fixed_sha_is_excluded_but_ecosystem_range_fix_survives() {
        let record = OsvVulnRecord {
            id: "PYSEC-2023-74".to_string(),
            modified: "2023-01-01T00:00:00Z".to_string(),
            summary: None,
            withdrawn: None,
            aliases: vec![],
            severity: vec![],
            database_specific: None,
            affected: vec![OsvAffected {
                versions: vec![],
                package: None,
                ecosystem_specific: None,
                database_specific: None,
                ranges: vec![
                    OsvRange {
                        range_type: OsvRangeType::Git,
                        events: vec![OsvEvent {
                            introduced: None,
                            last_affected: None,
                            fixed: Some("74ea7cf7b6a3e2ff56cd76ce0d7bfa7ddd7bcaba".to_string()),
                        }],
                    },
                    OsvRange {
                        range_type: OsvRangeType::Ecosystem,
                        events: vec![OsvEvent {
                            introduced: None,
                            last_affected: None,
                            fixed: Some("2.31.0".to_string()),
                        }],
                    },
                ],
            }],
        };

        let advisory = record
            .into_advisory(
                &OsvPackageName::new("requests").unwrap(),
                OsvEcosystem::PyPI,
            )
            .expect("valid id, should resolve");

        assert_eq!(advisory.fixed_versions, vec![OsvVersion::new("2.31.0")]);
    }

    /// #1482 end-to-end: the GIT-range SHA must never win `recommended_fix()` over the real
    /// ECOSYSTEM-range fix — the actual degradation this issue reports (a genuinely fixable
    /// vulnerability collapsing to "no fix available", or recommending an unusable SHA as the
    /// upgrade target).
    #[test]
    fn recommended_fix_never_targets_a_git_range_sha() {
        let record = OsvVulnRecord {
            id: "PYSEC-2023-74".to_string(),
            modified: "2023-01-01T00:00:00Z".to_string(),
            summary: None,
            withdrawn: None,
            aliases: vec![],
            severity: vec![],
            database_specific: None,
            affected: vec![OsvAffected {
                versions: vec![],
                package: None,
                ecosystem_specific: None,
                database_specific: None,
                ranges: vec![
                    OsvRange {
                        range_type: OsvRangeType::Git,
                        events: vec![OsvEvent {
                            introduced: None,
                            last_affected: None,
                            fixed: Some("74ea7cf7b6a3e2ff56cd76ce0d7bfa7ddd7bcaba".to_string()),
                        }],
                    },
                    OsvRange {
                        range_type: OsvRangeType::Ecosystem,
                        events: vec![OsvEvent {
                            introduced: None,
                            last_affected: None,
                            fixed: Some("2.31.0".to_string()),
                        }],
                    },
                ],
            }],
        };
        let advisory = Arc::new(
            record
                .into_advisory(
                    &OsvPackageName::new("requests").unwrap(),
                    OsvEcosystem::PyPI,
                )
                .expect("valid id, should resolve"),
        );
        let dv = DependencyVulnerabilities::new(Capped::new(vec![advisory], 1));

        let fix = dv.recommended_fix(None).expect("a fix must be recommended");
        assert_eq!(fix.version, "2.31.0");
    }

    /// Tester gap: every prior GIT-range test pairs the SHA with an ECOSYSTEM/SEMVER fix in
    /// the same record. When a record's `affected[].ranges` are *all* `GIT`-typed — no
    /// verified fix exists at all — `fixed_versions` must end up empty and `recommended_fix()`
    /// must return `None`, not silently fall back to treating the SHA as usable.
    #[test]
    fn all_git_range_record_has_no_fixed_versions_and_no_recommended_fix() {
        let record = OsvVulnRecord {
            id: "GHSA-all-git".to_string(),
            modified: "2023-01-01T00:00:00Z".to_string(),
            summary: None,
            withdrawn: None,
            aliases: vec![],
            severity: vec![],
            database_specific: None,
            affected: vec![OsvAffected {
                versions: vec![],
                package: None,
                ecosystem_specific: None,
                database_specific: None,
                ranges: vec![OsvRange {
                    range_type: OsvRangeType::Git,
                    events: vec![OsvEvent {
                        introduced: None,
                        last_affected: None,
                        fixed: Some("74ea7cf7b6a3e2ff56cd76ce0d7bfa7ddd7bcaba".to_string()),
                    }],
                }],
            }],
        };
        let advisory = record
            .into_advisory(&OsvPackageName::new("pkg").unwrap(), OsvEcosystem::CratesIo)
            .expect("valid id, should resolve");
        assert!(
            advisory.fixed_versions.is_empty(),
            "an all-GIT-range record has no verified fix"
        );

        let dv = DependencyVulnerabilities::new(Capped::new(vec![Arc::new(advisory)], 1));
        assert!(
            dv.recommended_fix(None).is_none(),
            "recommended_fix must return None when no advisory has a claimable fix"
        );
    }

    /// #1482: a range whose `type` OSV has not documented (or that is malformed) must be
    /// excluded the same way `GIT` is — fail closed rather than assumed usable.
    #[test]
    fn unrecognized_range_type_is_excluded() {
        let record = OsvVulnRecord {
            id: "GHSA-unknown-type".to_string(),
            modified: "2023-01-01T00:00:00Z".to_string(),
            summary: None,
            withdrawn: None,
            aliases: vec![],
            severity: vec![],
            database_specific: None,
            affected: vec![OsvAffected {
                versions: vec![],
                package: None,
                ecosystem_specific: None,
                database_specific: None,
                ranges: vec![OsvRange {
                    range_type: OsvRangeType::Unknown,
                    events: vec![OsvEvent {
                        introduced: None,
                        last_affected: None,
                        fixed: Some("1.2.3".to_string()),
                    }],
                }],
            }],
        };

        let advisory = record
            .into_advisory(&OsvPackageName::new("pkg").unwrap(), OsvEcosystem::CratesIo)
            .expect("valid id, should resolve");

        assert!(advisory.fixed_versions.is_empty());
    }

    /// A range's `type` field missing entirely from the wire JSON must deserialize as
    /// [`OsvRangeType::Unknown`] (fail closed), not silently default to `Semver`/`Ecosystem`.
    #[test]
    fn range_type_defaults_to_unknown_when_field_is_absent() {
        let json = r#"{"events":[{"fixed":"1.2.3"}]}"#;
        let range: OsvRange = serde_json::from_str(json).unwrap();
        assert_eq!(range.range_type, OsvRangeType::Unknown);
    }

    #[test]
    fn range_type_deserializes_known_variants() {
        for (wire, expected) in [
            (r#""SEMVER""#, OsvRangeType::Semver),
            (r#""ECOSYSTEM""#, OsvRangeType::Ecosystem),
            (r#""GIT""#, OsvRangeType::Git),
            (r#""SOME-FUTURE-TYPE""#, OsvRangeType::Unknown),
        ] {
            let got: OsvRangeType = serde_json::from_str(wire).unwrap();
            assert_eq!(got, expected, "unexpected mapping for {wire}");
        }
    }

    #[test]
    fn every_fixed_version_malformed_yields_empty_fixed_versions_not_a_dropped_advisory() {
        let record = record_with_fixed(&["1.0.0\nEvil"]);
        let advisory = record
            .into_advisory(&OsvPackageName::new("pkg").unwrap(), OsvEcosystem::CratesIo)
            .expect("the advisory itself is still valid, just with no usable fix");

        assert!(advisory.fixed_versions.is_empty());
    }

    #[test]
    fn realistic_version_syntax_is_accepted() {
        // SemVer, PEP 440 pre/post-release segments, Go's `+incompatible`.
        for v in [
            "1.2.3",
            "1.2.3-alpha.1",
            "1.2.3+incompatible",
            "1.2.3.post1",
        ] {
            assert!(is_safe_version_string(v), "expected {v:?} to be valid");
        }
    }

    #[test]
    fn manifest_breakout_characters_are_rejected() {
        for v in ["1.0.0\", git = \"evil", "1.0.0,2.0.0", "1.0.0\nEvil", ""] {
            assert!(!is_safe_version_string(v), "expected {v:?} to be rejected");
        }
    }
}

/// Issue #1007: `into_advisory` end-to-end against the exact live-verified OSV wire
/// shape for `RUSTSEC-2024-0320` (`yaml-rust`) — re-queried 2026-09-14 via
/// `POST https://api.osv.dev/v1/query {"package":{"name":"yaml-rust","ecosystem":"crates.io"},
/// "version":"0.4.5"}`. Captured as a fixture rather than a live HTTP call per the
/// project's existing `mockito`-based test convention.
#[cfg(test)]
mod informational_record_tests {
    use super::*;

    const YAML_RUST_RUSTSEC_2024_0320: &str = r#"{
        "id": "RUSTSEC-2024-0320",
        "summary": "yaml-rust is unmaintained.",
        "modified": "2024-11-01T12:31:51Z",
        "database_specific": { "license": "CC0-1.0" },
        "affected": [
            {
                "package": {
                    "name": "yaml-rust",
                    "ecosystem": "crates.io",
                    "purl": "pkg:cargo/yaml-rust"
                },
                "ranges": [
                    { "type": "SEMVER", "events": [{ "introduced": "0.0.0-0" }] }
                ],
                "ecosystem_specific": {
                    "affects": { "arch": [], "functions": [], "os": [] },
                    "affected_functions": null
                },
                "database_specific": {
                    "categories": [],
                    "cvss": null,
                    "informational": "unmaintained",
                    "source": "https://github.com/rustsec/advisory-db/blob/osv/crates/RUSTSEC-2024-0320.json"
                }
            }
        ],
        "schema_version": "1.7.3"
    }"#;

    #[test]
    fn live_yaml_rust_unmaintained_record_classifies_as_informational() {
        let record: OsvVulnRecord = serde_json::from_str(YAML_RUST_RUSTSEC_2024_0320).unwrap();
        let advisory = record
            .into_advisory(
                &OsvPackageName::new("yaml-rust").unwrap(),
                OsvEcosystem::CratesIo,
            )
            .expect("valid id, should resolve");

        assert_eq!(advisory.severity, VulnSeverity::Informational);
        assert!(
            advisory.fixed_versions.is_empty(),
            "an unmaintained notice has no fixed version"
        );
        assert_eq!(
            advisory.summary.as_deref(),
            Some("yaml-rust is unmaintained.")
        );
    }

    /// M3 (impl-critic): confirms `into_advisory` itself computes the
    /// genuine-match signal end-to-end — not just that `classify()` respects
    /// a pre-computed flag handed to it directly. Queries a *different*
    /// package than the record's sole `affected[]` entry names, so
    /// `into_advisory` falls back to its "no entry matched; using all
    /// entries" path (FR-002b) — the `informational` value on that stranger
    /// entry must not classify the record as `Informational`.
    #[test]
    fn into_advisory_rejects_informational_from_fallback_all_entries() {
        let record: OsvVulnRecord = serde_json::from_str(YAML_RUST_RUSTSEC_2024_0320).unwrap();
        let advisory = record
            .into_advisory(
                &OsvPackageName::new("some-other-crate").unwrap(),
                OsvEcosystem::CratesIo,
            )
            .expect("valid id, should resolve");

        assert_ne!(advisory.severity, VulnSeverity::Informational);
    }

    /// M2/M3 (impl-critic): an `affected[]` entry with no `package` field at
    /// all is lenient-matched into `into_advisory`'s `relevant` set (not the
    /// fallback-all path — see the existing `is_none_or` filter), but must
    /// still not count as a genuine per-package match for the informational
    /// check specifically.
    #[test]
    fn into_advisory_rejects_informational_from_package_less_entry() {
        let json = r#"{
            "id": "RUSTSEC-2020-0071",
            "modified": "2023-01-01T00:00:00Z",
            "affected": [
                { "database_specific": { "informational": "unmaintained" } }
            ]
        }"#;
        let record: OsvVulnRecord = serde_json::from_str(json).unwrap();
        let advisory = record
            .into_advisory(
                &OsvPackageName::new("yaml-rust").unwrap(),
                OsvEcosystem::CratesIo,
            )
            .expect("valid id, should resolve");

        assert_ne!(advisory.severity, VulnSeverity::Informational);
    }

    /// H1 (security): RUSTSEC's `"unsound"` category (live-verified shape,
    /// e.g. `RUSTSEC-2021-0145`/`atty`) is a real memory-safety/UB finding,
    /// not a maintenance-status notice — `into_advisory` must never classify
    /// it as `Informational`.
    #[test]
    fn into_advisory_rejects_unsound_value() {
        let json = r#"{
            "id": "RUSTSEC-2021-0145",
            "modified": "2021-07-06T00:00:00Z",
            "affected": [
                {
                    "package": { "name": "atty", "ecosystem": "crates.io" },
                    "database_specific": { "informational": "unsound" }
                }
            ]
        }"#;
        let record: OsvVulnRecord = serde_json::from_str(json).unwrap();
        let advisory = record
            .into_advisory(
                &OsvPackageName::new("atty").unwrap(),
                OsvEcosystem::CratesIo,
            )
            .expect("valid id, should resolve");

        assert_ne!(
            advisory.severity,
            VulnSeverity::Informational,
            "an unsound (UB/memory-safety) advisory must never be downgraded to Informational"
        );
    }

    /// M4 (impl-critic, low): a non-object `database_specific` and a
    /// non-string `informational` value must never panic — both guard
    /// chains (`.as_object()`-free `.get()`/`.as_str()`) already handle
    /// this by returning `None`, this pins that behavior.
    #[test]
    fn into_advisory_does_not_panic_on_non_object_database_specific_or_non_string_informational() {
        let json = r#"{
            "id": "RUSTSEC-2020-0071",
            "modified": "2023-01-01T00:00:00Z",
            "affected": [
                {
                    "package": { "name": "yaml-rust", "ecosystem": "crates.io" },
                    "database_specific": "not-an-object"
                },
                {
                    "package": { "name": "yaml-rust", "ecosystem": "crates.io" },
                    "database_specific": { "informational": 12345 }
                }
            ]
        }"#;
        let record: OsvVulnRecord = serde_json::from_str(json).unwrap();
        let advisory = record
            .into_advisory(
                &OsvPackageName::new("yaml-rust").unwrap(),
                OsvEcosystem::CratesIo,
            )
            .expect("valid id, should resolve");

        assert_eq!(advisory.severity, VulnSeverity::Unknown);
    }
}

/// Issue #649 FR-004: `vulnerability_keys` with a populated `resolved_candidates` map, the
/// exact call shape `deps-lsp`'s `build_scan_targets`/phase A OSV scan use. Every production
/// `vulnerability_keys` call site was migrated to accept this parameter, but per the
/// pre-review test-coverage audit, every *test* call site only ever passed `None` — this
/// closes that direct-coverage gap.
#[cfg(test)]
mod vulnerability_keys_candidates_tests {
    use super::*;
    use crate::lsp_helpers::test_support::{MOCK_FORMATTER, MockDep};
    use crate::position::{Position, Range};
    use crate::{
        ConcreteVersion, EcosystemId, NormalizedName, PackageName, ParseResult, VersionReq,
    };
    use std::assert_matches;

    #[test]
    fn distinct_signatures_for_two_occurrences_resolving_to_different_candidates() {
        // The serde/serde_old shape from issue #649: one plain occurrence pinned to the
        // current major, one renamed occurrence pinned to an older major, both sharing the
        // resolved package name `serde`.
        let current_major = MockDep {
            name: PackageName::new("serde"),
            version_req: VersionReq::new("1.0"),
            version_range: Range::new(Position::new(0, 0), Position::new(0, 4)),
            name_range: Range::new(Position::new(0, 0), Position::new(0, 5)),
        };
        let renamed_old_major = MockDep {
            name: PackageName::new("serde"),
            version_req: VersionReq::new("0.9"),
            version_range: Range::new(Position::new(1, 0), Position::new(1, 4)),
            name_range: Range::new(Position::new(1, 0), Position::new(1, 9)),
        };

        struct TwoOccurrenceParseResult {
            deps: Vec<MockDep>,
            uri: url::Url,
        }
        impl crate::ParseResult for TwoOccurrenceParseResult {
            fn dependencies(&self) -> Vec<&dyn crate::Dependency> {
                self.deps
                    .iter()
                    .map(|d| d as &dyn crate::Dependency)
                    .collect()
            }
            fn workspace_root(&self) -> Option<&std::path::Path> {
                None
            }
            fn uri(&self) -> &url::Url {
                &self.uri
            }
        }
        impl crate::TypedParseResult for TwoOccurrenceParseResult {
            type Dep = MockDep;
            fn own_dependencies(&self) -> &[MockDep] {
                &self.deps
            }
        }

        let parse_result = TwoOccurrenceParseResult {
            deps: vec![current_major, renamed_old_major],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };

        let mut resolved = std::collections::HashMap::new();
        resolved.insert(
            NormalizedName::for_test("serde"),
            ConcreteVersion::from("1.0.219"),
        );
        let mut candidates = std::collections::HashMap::new();
        candidates.insert(
            NormalizedName::for_test("serde"),
            crate::lsp_helpers::LockCandidates::from(vec![
                ConcreteVersion::from("0.9.15"),
                ConcreteVersion::from("1.0.219"),
            ]),
        );

        let keys = vulnerability_keys(
            &parse_result,
            &resolved,
            Some(&candidates),
            &MOCK_FORMATTER,
            EcosystemId::Cargo,
        );
        let deps = parse_result.dependencies();
        let current_key = keys.get(deps[0]).unwrap();
        let renamed_key = keys.get(deps[1]).unwrap();

        assert_ne!(
            current_key, renamed_key,
            "the current-major and renamed-old-major occurrences must not share an OSV key"
        );
        assert!(
            current_key.as_str().ends_with("v:1.0.219"),
            "current-major occurrence's key must carry its own resolved version: {current_key}"
        );
        assert!(
            renamed_key.as_str().ends_with("v:0.9.15"),
            "renamed occurrence's key must carry its own resolved version, not the collapsed \
             1.0.219: {renamed_key}"
        );
    }

    /// Critic finding S1 (#905): a dependency with a synthetic `name_range()` (e.g.
    /// `deps-dart`'s container-anchor alias resolution) must not get an entry in this map —
    /// every such dependency in one document would share the exact same key
    /// (`Range::default()`), each insertion silently evicting the last, so a real dependency
    /// that happens to collide with that same sentinel (a pre-existing, rarer miss case on
    /// other ecosystems) could otherwise be handed an unrelated package's OSV lookup key.
    #[test]
    fn vulnerability_keys_excludes_synthetic_range_dependencies() {
        use crate::lsp_helpers::test_support::{MockMixedParseResult, MockSyntheticRangeDep};

        let parse_result = MockMixedParseResult {
            deps: vec![
                Box::new(MockSyntheticRangeDep {
                    name: PackageName::new("synthetic-pkg"),
                }),
                Box::new(MockDep {
                    name: PackageName::new("real-pkg"),
                    version_req: VersionReq::new("1.0.0"),
                    version_range: Range::new(Position::new(0, 10), Position::new(0, 20)),
                    name_range: Range::new(Position::new(0, 0), Position::new(0, 8)),
                }),
            ],
            uri: crate::test_util::test_uri("/test/pubspec.yaml"),
        };

        let resolved = std::collections::HashMap::new();
        let keys = vulnerability_keys(
            &parse_result,
            &resolved,
            None,
            &MOCK_FORMATTER.for_dependency(),
            EcosystemId::Cargo,
        );

        let deps = parse_result.dependencies();
        assert!(
            keys.get(deps[0]).is_none(),
            "the synthetic-range dependency must not be keyed"
        );
        assert!(
            keys.get(deps[1]).is_some(),
            "the real dependency's own range must still be present"
        );
    }

    /// A declaration whose name span is `name_line` and whose version span is on `line`, the
    /// shape of one element of a Poetry multiple-constraints array.
    fn constraint(req: &str, name_line: u32, line: u32) -> MockDep {
        MockDep {
            name: PackageName::new("serde"),
            version_req: VersionReq::new(req),
            version_range: Range::new(Position::new(line, 10), Position::new(line, 14)),
            name_range: Range::new(Position::new(name_line, 0), Position::new(name_line, 5)),
        }
    }

    /// The keys of `deps`, against a lock file retaining `0.9.15` and `1.0.219` of `serde`.
    fn keys_of(deps: Vec<Box<dyn crate::Dependency>>) -> Vec<VulnKey> {
        use crate::lsp_helpers::test_support::MockMixedParseResult;

        let parse_result = MockMixedParseResult {
            deps,
            uri: crate::test_util::test_uri("/test/pyproject.toml"),
        };
        let serde = NormalizedName::for_test("serde");
        let resolved =
            std::collections::HashMap::from([(serde.clone(), ConcreteVersion::from("1.0.219"))]);
        let candidates = std::collections::HashMap::from([(
            serde,
            crate::lsp_helpers::LockCandidates::from(vec![
                ConcreteVersion::from("0.9.15"),
                ConcreteVersion::from("1.0.219"),
            ]),
        )]);
        let formatter = MOCK_FORMATTER.for_dependency();
        let keys = vulnerability_keys(
            &parse_result,
            &resolved,
            Some(&candidates),
            &formatter,
            EcosystemId::Cargo,
        );
        crate::ParseResult::dependencies(&parse_result)
            .into_iter()
            .map(|dep| vuln_key_for(dep, Some(&keys), &formatter))
            .collect()
    }

    /// #2196: constraints sharing one name span keep their own verdicts, in either order.
    #[test]
    fn constraints_sharing_a_name_span_keep_distinct_keys_and_verdicts() {
        for [first, second] in [["1.0", "0.9"], ["0.9", "1.0"]] {
            let keys = keys_of(vec![
                Box::new(constraint(first, 0, 1)),
                Box::new(constraint(second, 0, 2)),
            ]);

            assert_ne!(keys[0], keys[1], "{first} then {second}");
            for (key, requirement) in keys.iter().zip([first, second]) {
                let pinned = if requirement == "1.0" {
                    "v:1.0.219"
                } else {
                    "v:0.9.15"
                };
                assert!(key.as_str().ends_with(pinned), "{requirement}: {key}");
            }
            let map = VulnerabilityMap::from([
                (keys[0].clone(), ScanOutcome::Clean),
                (
                    keys[1].clone(),
                    ScanOutcome::Skipped(SkipReason::NonRegistrySource),
                ),
            ]);
            assert_matches!(map.get(&keys[0]), Some(ScanOutcome::Clean));
            assert_matches!(map.get(&keys[1]), Some(ScanOutcome::Skipped(_)));
        }
    }

    /// #2196: a git element of the same array is keyed as a non-registry one, not under its
    /// registry sibling's pin.
    #[test]
    fn git_constraint_sharing_a_name_span_gets_its_own_key() {
        use crate::lsp_helpers::test_support::MockSourcedDep;

        let git = || MockSourcedDep {
            inner: constraint("1.0", 0, 2),
            source: crate::parser::DependencySource::Git {
                url: "https://example.com/serde".to_string(),
                rev: None,
            },
        };
        let registry = || constraint("1.0", 0, 1);

        let registry_first = keys_of(vec![Box::new(registry()), Box::new(git())]);
        let git_first = keys_of(vec![Box::new(git()), Box::new(registry())]);

        assert!(registry_first[0].as_str().ends_with("v:1.0.219"));
        assert!(registry_first[1].as_str().ends_with("\u{0}n"));
        assert_eq!(
            git_first,
            [registry_first[1].clone(), registry_first[0].clone()]
        );
    }

    /// The same package in two dependency groups: distinct pins stay apart and equal pins
    /// share one scan key.
    #[test]
    fn two_groups_keep_distinct_pins_apart_and_share_equal_ones() {
        let distinct = keys_of(vec![
            Box::new(constraint("1.0", 0, 0)),
            Box::new(constraint("0.9", 3, 3)),
        ]);
        assert_ne!(distinct[0], distinct[1]);

        let equal = keys_of(vec![
            Box::new(constraint("1.0", 0, 0)),
            Box::new(constraint("1.0", 3, 3)),
        ]);
        assert_eq!(equal[0], equal[1]);
        assert_eq!(equal[0].as_str(), "serde");
    }

    /// Resolves each occurrence's `version_requirement()` text to a fixed tag set on one commit.
    struct PinByRequirementFormatter<D>(std::marker::PhantomData<fn() -> D>);

    impl<D> PinByRequirementFormatter<D> {
        const NEW: Self = Self(std::marker::PhantomData);
    }

    impl<D: 'static> crate::lsp_helpers::PackageNaming for PinByRequirementFormatter<D> {}
    impl<D: 'static> crate::lsp_helpers::PackageRendering for PinByRequirementFormatter<D> {
        fn format_version_for_text_edit(&self, version: &ConcreteVersion) -> String {
            version.to_string()
        }
        fn package_url(&self, name: &PackageName) -> String {
            name.as_str().to_string()
        }
    }
    impl<D: 'static> crate::lsp_helpers::RequirementResolution for PinByRequirementFormatter<D> {}
    impl<D: 'static> crate::lsp_helpers::DiagnosticMessages for PinByRequirementFormatter<D> {}
    impl<D: 'static> crate::lsp_helpers::DiagnosticPolicy for PinByRequirementFormatter<D> {}
    impl<D: 'static> crate::lsp_helpers::SourcePolicy for PinByRequirementFormatter<D> {}
    impl<D: 'static> crate::lsp_helpers::OsvNaming for PinByRequirementFormatter<D> {}
    impl<D: crate::lsp_helpers::ProbeDependency + 'static> crate::lsp_helpers::DependencyFormatter
        for PinByRequirementFormatter<D>
    {
        type Dep = D;

        fn resolved_pin_version(&self, dep: &D) -> crate::lsp_helpers::PinResolution {
            let Some(req) = dep.version_requirement() else {
                return crate::lsp_helpers::PinResolution::Unresolved;
            };
            if req.as_str() == "v4.8.0" {
                return crate::lsp_helpers::PinResolution::NotYetIndexed;
            }
            let tags: &[&str] = match req.as_str() {
                "with-sibling" => &["v4.8.0", "v4.9.0"],
                _ => &["v4.8.0"],
            };
            let coverage = if req.as_str() == "truncated" {
                ListCoverage::Truncated
            } else {
                ListCoverage::Complete
            };
            let sha = crate::lsp_helpers::CommitSha::parse(&"a".repeat(40)).unwrap();
            let index = crate::lsp_helpers::TagIndex::from_tags(tags.iter().map(|t| (*t, &sha)))
                .with_coverage(coverage);
            index.pin_resolution(&sha, None)
        }
    }

    /// #1709 (M6): synthetic-range occurrences of one name have no per-occurrence key, so they
    /// share the plain normalized-name key however their sibling sets differ (known caveat).
    #[test]
    fn synthetic_range_occurrences_share_the_plain_key() {
        use crate::lsp_helpers::test_support::{MockMixedParseResult, MockSyntheticRangeDep};

        let parse_result = MockMixedParseResult {
            deps: vec![
                Box::new(MockSyntheticRangeDep {
                    name: PackageName::new("actions/checkout"),
                }),
                Box::new(MockSyntheticRangeDep {
                    name: PackageName::new("actions/checkout"),
                }),
            ],
            uri: crate::test_util::test_uri("/test/workflow.yml"),
        };
        let keys = vulnerability_keys(
            &parse_result,
            &std::collections::HashMap::new(),
            None,
            &PinByRequirementFormatter::<Box<dyn crate::Dependency>>::NEW,
            EcosystemId::GithubActions,
        );
        let deps = parse_result.dependencies();
        let key = |i: usize| {
            vuln_key_for(
                deps[i],
                Some(&keys),
                &PinByRequirementFormatter::<Box<dyn crate::Dependency>>::NEW,
            )
        };
        assert_eq!(key(0), key(1));
        assert_eq!(key(0).as_str(), "actions/checkout");
    }

    /// #1709: two occurrences sharing a primary tag but not their sibling sets must not share a
    /// key, or the dedup in `build_scan_targets` would drop the one carrying siblings.
    #[test]
    fn vulnerability_keys_differ_when_only_the_sibling_set_differs() {
        use crate::lsp_helpers::test_support::MockParseResult;

        let dep = |requirement: &str, line: u32| MockDep {
            name: PackageName::new("actions/checkout"),
            version_req: VersionReq::new(requirement),
            version_range: Range::new(Position::new(line, 10), Position::new(line, 20)),
            name_range: Range::new(Position::new(line, 0), Position::new(line, 8)),
        };
        let parse_result = MockParseResult {
            deps: vec![dep("with-sibling", 0), dep("alone", 1)],
            uri: crate::test_util::test_uri("/test/workflow.yml"),
        };

        let keys = vulnerability_keys(
            &parse_result,
            &std::collections::HashMap::new(),
            None,
            &PinByRequirementFormatter::NEW,
            EcosystemId::GithubActions,
        );
        let deps = parse_result.dependencies();
        assert_ne!(keys.get(deps[0]), keys.get(deps[1]));
    }

    /// #1981: two occurrences of one name with the same primary but different lock alternatives
    /// (an exact pin and a range over the same entries) must not share a key, or the dedup in
    /// `OsvClient::resolve` would give both whichever target came first.
    #[test]
    fn vulnerability_keys_differ_when_only_the_lock_alternatives_differ() {
        use crate::lsp_helpers::test_support::{MockParseResult, StrictSemverFormatter};

        let dep = |requirement: &str, line: u32| MockDep {
            name: PackageName::new("minimist"),
            version_req: VersionReq::new(requirement),
            version_range: Range::new(Position::new(line, 10), Position::new(line, 20)),
            name_range: Range::new(Position::new(line, 0), Position::new(line, 8)),
        };
        let parse_result = MockParseResult {
            deps: vec![dep("=1.2.8", 0), dep("^1.2.0", 1)],
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };
        let name = crate::NormalizedName::for_test("minimist");
        let resolved =
            std::collections::HashMap::from([(name.clone(), ConcreteVersion::new("1.2.8"))]);
        let candidates = std::collections::HashMap::from([(
            name,
            vec![ConcreteVersion::new("1.2.5"), ConcreteVersion::new("1.2.8")].into(),
        )]);

        let keys = vulnerability_keys(
            &parse_result,
            &resolved,
            Some(&candidates),
            &StrictSemverFormatter,
            EcosystemId::Cargo,
        );
        let deps = parse_result.dependencies();
        assert_ne!(keys.get(deps[0]), keys.get(deps[1]));

        let ranged = crate::lsp_helpers::resolve_in_use_versions(
            &parse_result.deps[1],
            &crate::test_util::package_key("minimist"),
            &resolved,
            Some(&candidates),
            &StrictSemverFormatter,
            EcosystemId::Cargo,
        )
        .unwrap();
        assert_eq!(
            ranged.lock_alternatives(),
            [ConcreteVersion::new("1.2.5")].as_slice()
        );

        let target = |in_use: &crate::lsp_helpers::InUseVersions| {
            ScanTarget::from_native(
                crate::test_util::vuln_key("minimist"),
                OsvQueryName::Confirmed(OsvPackageName::new("minimist").unwrap()),
                in_use.primary().clone(),
                &StrictSemverFormatter,
            )
            .with_lock_alternatives(in_use, &StrictSemverFormatter)
        };
        let alternatives = |target: &ScanTarget| {
            target
                .lock_alternatives()
                .iter()
                .map(|a| a.display_version().as_str().to_string())
                .collect::<Vec<_>>()
        };
        let exact = crate::lsp_helpers::resolve_in_use_versions(
            &parse_result.deps[0],
            &crate::test_util::package_key("minimist"),
            &resolved,
            Some(&candidates),
            &StrictSemverFormatter,
            EcosystemId::Cargo,
        )
        .unwrap();
        assert_eq!(alternatives(&target(&ranged)), ["1.2.5"]);
        assert!(alternatives(&target(&exact)).is_empty());
    }

    /// Counts requirement compilations and per-candidate matches, so a test can bound the work
    /// of lock selection without timing it.
    struct CountingFormatter {
        compiled: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        matched: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    struct MatchEverything(std::sync::Arc<std::sync::atomic::AtomicUsize>);

    impl crate::lsp_helpers::RequirementMatcher for MatchEverything {
        fn matches(&self, _version: &ConcreteVersion) -> Option<bool> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Some(true)
        }

        fn strict_prerelease_exclusion(&self) -> bool {
            false
        }
    }

    impl crate::lsp_helpers::PackageNaming for CountingFormatter {}
    impl crate::lsp_helpers::PackageRendering for CountingFormatter {
        fn format_version_for_text_edit(&self, version: &ConcreteVersion) -> String {
            version.to_string()
        }
        fn package_url(&self, name: &PackageName) -> String {
            name.as_str().to_string()
        }
    }
    impl crate::lsp_helpers::RequirementResolution for CountingFormatter {
        fn compile_bounded_requirement(
            &self,
            _requirement: crate::lsp_helpers::BoundedVersionReq<'_>,
        ) -> Option<Box<dyn crate::lsp_helpers::RequirementMatcher>> {
            self.compiled
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Some(Box::new(MatchEverything(std::sync::Arc::clone(
                &self.matched,
            ))))
        }
    }
    impl crate::lsp_helpers::DiagnosticMessages for CountingFormatter {}
    impl crate::lsp_helpers::DiagnosticPolicy for CountingFormatter {}
    impl crate::lsp_helpers::SourcePolicy for CountingFormatter {}
    impl crate::lsp_helpers::OsvNaming for CountingFormatter {}
    impl crate::lsp_helpers::DependencyFormatter for CountingFormatter {
        type Dep = MockDep;
    }

    const MANY_ENTRIES: usize = 3000;
    const MANY_OCCURRENCES: u32 = 400;

    fn many_candidates() -> crate::lsp_helpers::ResolvedCandidatesMap {
        std::collections::HashMap::from([(
            NormalizedName::for_test("itoa"),
            (0..MANY_ENTRIES)
                .map(|n| ConcreteVersion::new(format!("1.0.{n}")))
                .collect::<Vec<_>>()
                .into(),
        )])
    }

    fn many_resolved() -> std::collections::HashMap<NormalizedName, ConcreteVersion> {
        std::collections::HashMap::from([(
            NormalizedName::for_test("itoa"),
            ConcreteVersion::new(format!("1.0.{}", MANY_ENTRIES - 1)),
        )])
    }

    fn counting_formatter() -> CountingFormatter {
        CountingFormatter {
            compiled: std::sync::Arc::default(),
            matched: std::sync::Arc::default(),
        }
    }

    /// #1981 (security re-audit): many occurrences of one name against a lock file with
    /// thousands of entries must cost one requirement compile and one pass over the entries
    /// per distinct `(name, requirement)`, not per occurrence.
    #[test]
    fn vulnerability_keys_select_once_per_distinct_name_and_requirement() {
        use crate::lsp_helpers::test_support::MockParseResult;
        use std::sync::atomic::Ordering;

        let occurrence = |line: u32| MockDep {
            name: PackageName::new("itoa"),
            version_req: VersionReq::new("*"),
            version_range: Range::new(Position::new(line, 10), Position::new(line, 20)),
            name_range: Range::new(Position::new(line, 0), Position::new(line, 8)),
        };
        let parse_result = MockParseResult {
            deps: (0..MANY_OCCURRENCES).map(occurrence).collect(),
            uri: crate::test_util::test_uri("/test/Cargo.toml"),
        };
        let formatter = counting_formatter();

        let _keys = vulnerability_keys(
            &parse_result,
            &many_resolved(),
            Some(&many_candidates()),
            &formatter,
            EcosystemId::Cargo,
        );

        assert_eq!(formatter.compiled.load(Ordering::Relaxed), 1);
        assert_eq!(formatter.matched.load(Ordering::Relaxed), MANY_ENTRIES);
    }

    /// The alternatives kept are the `MAX_LOCK_ALTERNATIVES` distinct versions nearest the
    /// primary, ascending, so the signature and the scan stay bounded however many entries the
    /// lock file holds, and the truncation is part of the signature.
    #[test]
    fn lock_alternatives_keep_only_the_cap_nearest_the_primary() {
        let dep = MockDep {
            name: PackageName::new("itoa"),
            version_req: VersionReq::new("*"),
            version_range: Range::default(),
            name_range: Range::default(),
        };

        let in_use = crate::lsp_helpers::resolve_in_use_versions(
            &dep,
            &crate::test_util::package_key("itoa"),
            &many_resolved(),
            Some(&many_candidates()),
            &counting_formatter(),
            EcosystemId::Cargo,
        )
        .unwrap();

        let expected: Vec<String> = (MANY_ENTRIES - 1 - crate::osv::MAX_LOCK_ALTERNATIVES
            ..MANY_ENTRIES - 1)
            .map(|n| format!("1.0.{n}"))
            .collect();
        assert_eq!(
            in_use.alternative_coverage(),
            AlternativeCoverage::Truncated
        );
        let kept: Vec<&str> = in_use
            .lock_alternatives()
            .iter()
            .map(|v| v.as_str())
            .collect();
        assert_eq!(kept, expected);
        assert_eq!(
            in_use.primary().as_str(),
            format!("1.0.{}", MANY_ENTRIES - 1)
        );
    }

    /// #1769: a truncated sibling list scans differently from a complete one with the same tags,
    /// so the two must not share a key; a complete list keeps the unmarked key.
    #[test]
    fn vulnerability_keys_differ_when_only_the_sibling_coverage_differs() {
        use crate::lsp_helpers::test_support::MockParseResult;

        let dep = |requirement: &str, line: u32| MockDep {
            name: PackageName::new("actions/checkout"),
            version_req: VersionReq::new(requirement),
            version_range: Range::new(Position::new(line, 10), Position::new(line, 20)),
            name_range: Range::new(Position::new(line, 0), Position::new(line, 8)),
        };
        let parse_result = MockParseResult {
            deps: vec![dep("alone", 0), dep("truncated", 1)],
            uri: crate::test_util::test_uri("/test/workflow.yml"),
        };

        let keys = vulnerability_keys(
            &parse_result,
            &std::collections::HashMap::new(),
            None,
            &PinByRequirementFormatter::NEW,
            EcosystemId::GithubActions,
        );
        let deps = parse_result.dependencies();
        let complete = keys.get(deps[0]).unwrap();
        let truncated = keys.get(deps[1]).unwrap();
        assert_ne!(complete, truncated);
        assert!(!complete.as_str().ends_with("truncated"));
        assert!(truncated.as_str().ends_with("truncated"));
    }
    /// #1780: a cold tag cache scans differently from a complete one, so it gets its own key.
    #[test]
    fn vulnerability_keys_differ_when_the_tag_index_is_not_yet_populated() {
        use crate::lsp_helpers::test_support::MockParseResult;

        let dep = |requirement: &str, line: u32| MockDep {
            name: PackageName::new("actions/checkout"),
            version_req: VersionReq::new(requirement),
            version_range: Range::new(Position::new(line, 10), Position::new(line, 20)),
            name_range: Range::new(Position::new(line, 0), Position::new(line, 8)),
        };
        let parse_result = MockParseResult {
            deps: vec![dep("alone", 0), dep("v4.8.0", 1)],
            uri: crate::test_util::test_uri("/test/workflow.yml"),
        };

        let keys = vulnerability_keys(
            &parse_result,
            &std::collections::HashMap::new(),
            None,
            &PinByRequirementFormatter::NEW,
            EcosystemId::GithubActions,
        );
        let deps = parse_result.dependencies();
        let cold = keys.get(deps[1]).unwrap();
        assert_ne!(keys.get(deps[0]).unwrap(), cold);
        assert!(cold.as_str().ends_with("not-yet-indexed"));
    }

    /// #2512: transitive pins anchored on the same direct `name_range` with `version_range: None`
    /// must not collide in `VulnKeys` when their package name or requirement differs.
    #[test]
    fn shared_name_range_without_version_range_does_not_collide_in_vuln_keys() {
        struct AnchoredDep {
            name: PackageName,
            version_req: VersionReq,
            name_range: Range,
        }
        crate::impl_unprobed_dependency!(AnchoredDep);
        impl crate::Dependency for AnchoredDep {
            fn name(&self) -> &PackageName {
                &self.name
            }
            fn name_range(&self) -> Range {
                self.name_range
            }
            fn version_requirement(&self) -> Option<&VersionReq> {
                Some(&self.version_req)
            }
            fn version_range(&self) -> Option<Range> {
                None
            }
            fn source(&self) -> crate::parser::DependencySource {
                crate::parser::DependencySource::Registry
            }
        }
        struct AnchoredParseResult {
            deps: Vec<AnchoredDep>,
            uri: url::Url,
        }
        impl crate::ParseResult for AnchoredParseResult {
            fn dependencies(&self) -> Vec<&dyn crate::Dependency> {
                self.deps
                    .iter()
                    .map(|d| d as &dyn crate::Dependency)
                    .collect()
            }
            fn workspace_root(&self) -> Option<&std::path::Path> {
                None
            }
            fn uri(&self) -> &url::Url {
                &self.uri
            }
        }
        impl crate::TypedParseResult for AnchoredParseResult {
            type Dep = AnchoredDep;
            fn own_dependencies(&self) -> &[AnchoredDep] {
                &self.deps
            }
        }

        let shared_anchor = Range::new(Position::new(5, 14), Position::new(5, 35));
        let parse_result = AnchoredParseResult {
            deps: vec![
                AnchoredDep {
                    name: PackageName::new("org/transitive-a"),
                    version_req: VersionReq::new("alone"),
                    name_range: shared_anchor,
                },
                AnchoredDep {
                    name: PackageName::new("org/transitive-b"),
                    version_req: VersionReq::new("alone"),
                    name_range: shared_anchor,
                },
                AnchoredDep {
                    name: PackageName::new("org/transitive-a"),
                    version_req: VersionReq::new("with-sibling"),
                    name_range: shared_anchor,
                },
            ],
            uri: crate::test_util::test_uri("/test/.github/workflows/ci.yml"),
        };

        let keys = vulnerability_keys(
            &parse_result,
            &std::collections::HashMap::new(),
            None,
            &PinByRequirementFormatter::NEW,
            EcosystemId::GithubActions,
        );
        let deps = parse_result.dependencies();
        assert_eq!(keys.0.len(), 3);
        let k0 = keys.get(deps[0]).unwrap();
        let k1 = keys.get(deps[1]).unwrap();
        let k2 = keys.get(deps[2]).unwrap();
        assert_ne!(k0, k1);
        assert_ne!(k0, k2);
        assert_ne!(k1, k2);
    }
}

#[cfg(test)]
mod affected_ranges_tests {
    use super::*;

    fn name(raw: &str) -> OsvPackageName {
        OsvPackageName::new(raw).expect("non-empty name")
    }

    fn record_for(package: &str, ranges: &str) -> OsvVulnRecord {
        serde_json::from_str(&format!(
            r#"{{"id":"GHSA-test","modified":"2023-01-01T00:00:00Z","affected":[{{"package":{{"name":"{package}","ecosystem":"npm"}},"ranges":[{ranges}]}}]}}"#
        ))
        .expect("record JSON")
    }

    fn advisory_of(package: &str, ranges: &str) -> Advisory {
        record_for(package, ranges)
            .into_advisory(&name(package), OsvEcosystem::Npm)
            .expect("advisory")
    }

    const FIXED_THEN_REINTRODUCED: &str = r#"{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.2.6"},{"introduced":"1.3.0"},{"fixed":"1.3.4"}]}"#;

    fn verdict(ranges: &AffectedRanges, version: &str) -> AffectsVersion {
        ranges.affects(&OsvVersion::new(version))
    }

    #[test]
    fn version_above_every_fixed_event_is_not_affected() {
        let advisory = advisory_of("minimist", FIXED_THEN_REINTRODUCED);
        let ranges = advisory.affected_ranges_for(&name("minimist"), OsvEcosystem::Npm);
        assert_eq!(verdict(&ranges, "1.3.4"), AffectsVersion::No);
        assert_eq!(verdict(&ranges, "2.0.0"), AffectsVersion::No);
    }

    #[test]
    fn version_inside_a_later_introduced_range_is_affected() {
        let advisory = advisory_of("minimist", FIXED_THEN_REINTRODUCED);
        let ranges = advisory.affected_ranges_for(&name("minimist"), OsvEcosystem::Npm);
        assert_eq!(verdict(&ranges, "1.3.1"), AffectsVersion::Yes);
        assert_eq!(verdict(&ranges, "1.2.5"), AffectsVersion::Yes);
    }

    #[test]
    fn version_between_fixed_and_the_next_introduced_is_not_affected() {
        let advisory = advisory_of("minimist", FIXED_THEN_REINTRODUCED);
        let ranges = advisory.affected_ranges_for(&name("minimist"), OsvEcosystem::Npm);
        assert_eq!(verdict(&ranges, "1.2.8"), AffectsVersion::No);
    }

    #[test]
    fn git_only_ranges_cannot_decide() {
        let advisory = advisory_of(
            "minimist",
            r#"{"type":"GIT","events":[{"introduced":"0"},{"fixed":"abcdef0123456789abcdef0123456789abcdef01"}]}"#,
        );
        let ranges = advisory.affected_ranges_for(&name("minimist"), OsvEcosystem::Npm);
        assert_eq!(verdict(&ranges, "1.2.8"), AffectsVersion::Unknown);
    }

    #[test]
    fn ranges_asked_for_another_package_or_ecosystem_cannot_decide() {
        let advisory = advisory_of("minimist", FIXED_THEN_REINTRODUCED);
        let other_package = advisory.affected_ranges_for(&name("lodash"), OsvEcosystem::Npm);
        let other_eco = advisory.affected_ranges_for(&name("minimist"), OsvEcosystem::PyPI);
        assert_eq!(verdict(&other_package, "1.3.4"), AffectsVersion::Unknown);
        assert_eq!(verdict(&other_eco, "1.3.4"), AffectsVersion::Unknown);
    }

    #[test]
    fn advisory_without_a_record_keeps_no_ranges() {
        let advisory = Advisory::new(
            "GHSA-test".into(),
            "2023-01-01T00:00:00Z".into(),
            VulnSeverity::High,
        )
        .expect("valid id");
        let ranges = advisory.affected_ranges_for(&name("minimist"), OsvEcosystem::Npm);
        assert_eq!(verdict(&ranges, "1.3.4"), AffectsVersion::Unknown);
    }

    #[test]
    fn non_semver_version_cannot_decide() {
        let advisory = advisory_of("minimist", FIXED_THEN_REINTRODUCED);
        let ranges = advisory.affected_ranges_for(&name("minimist"), OsvEcosystem::Npm);
        assert_eq!(verdict(&ranges, "4"), AffectsVersion::Unknown);
    }

    #[test]
    fn fallback_entries_for_another_package_are_not_kept() {
        let record: OsvVulnRecord = serde_json::from_str(&format!(
            r#"{{"id":"GHSA-test","modified":"2023-01-01T00:00:00Z","affected":[{{"package":{{"name":"stranger","ecosystem":"npm"}},"ranges":[{FIXED_THEN_REINTRODUCED}]}}]}}"#
        ))
        .expect("record JSON");
        let advisory = record
            .into_advisory(&name("minimist"), OsvEcosystem::Npm)
            .expect("advisory");
        let ranges = advisory.affected_ranges_for(&name("minimist"), OsvEcosystem::Npm);
        assert_eq!(verdict(&ranges, "1.3.4"), AffectsVersion::Unknown);
    }
}
