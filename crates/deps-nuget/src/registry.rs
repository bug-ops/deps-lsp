//! NuGet V3 registry client.
//!
//! NuGet base URLs are not hardcodable: the service index
//! (`https://api.nuget.org/v3/index.json`) must be resolved first, then consulted for the
//! flat-container ("PackageBaseAddress"), search ("SearchQueryService"), and registration
//! ("RegistrationsBaseUrl") resource URLs — the last one backs both publish-time freshness
//! and [`NuGetRegistry::unlisted_versions`]'s hover-only unlisted enrichment (D1).

use crate::config::{NuGetAuth, NuGetSourceChain, ResolvedHop};
use crate::types::{NuGetVersion, PackageInfo};
use crate::version::{ParsedVersion, compare_versions};
use dashmap::DashMap;
use deps_core::net_policy::{PolicyGate, RegistryAccessPolicy, RegistryTrust, TrustedPrefix};
use deps_core::parser::DependencySource;
#[cfg(test)]
use deps_core::registry::MAX_ALTERNATE_REGISTRIES;
use deps_core::registry::{KeyShape, register_capped_with_occupied};
use deps_core::{
    ChainNotFound, CredentialHeader, DepsError, EcosystemId, EgressTier, HOVER_RECENT_VERSIONS,
    HttpCache, PublishTime, RegistryEndpoint, RequestAuth, Result, SafePathSegment,
};
use serde::Deserialize;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::sync::Arc;
use tokio::sync::OnceCell;

/// A chain-wide digest over every hop's `(url, auth)` pair, in order (issue #561, S3) — used
/// only by `NuGetRegistry::register_alternate` to detect whether *any* hop's credential in a
/// re-resolved chain differs from what is currently registered, never as a per-request
/// `auth_id` (see [`deps_core::secret::auth_digest`] for that, distinct, purpose).
fn chain_auth_digest(hops: &[ResolvedHop]) -> u64 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    deps_core::secret::digest_salt().hash(&mut hasher);
    for hop in hops {
        hop.url.as_str().hash(&mut hasher);
        match &hop.auth {
            Some(auth) => {
                1u8.hash(&mut hasher);
                auth.header_value().hash(&mut hasher);
            }
            None => 0u8.hash(&mut hasher),
        }
    }
    hasher.finish()
}

/// `Url::parse(s).ok().map(|u| u.origin().ascii_serialization() + "/")` (issue #561, §3.1/M1)
/// — derives a normalized origin string (always carrying a root `/` path) for
/// [`NuGetRegistry::declared_origin`] and other origin-only contexts. Normalization-immune
/// (host case, default port, IDN) — a plain string `starts_with` against a feed-supplied,
/// un-reparsed value is not sufficient, and would not defeat a suffix trick like
/// `https://pkgs.dev.azure.com.evil.test/`. [`NuGetRegistry::fetch`]'s own origin-binding
/// decision no longer compares these strings directly — it parses `declared_origin` once and
/// checks [`TrustedPrefix::permits`] instead (issue #795 S2 follow-up), the same predicate every
/// other origin/prefix-trust decision in this codebase uses. A parse failure here is `None`,
/// which callers treat as a mismatch — fail closed, never an error.
fn origin_of(s: &str) -> Option<String> {
    url::Url::parse(s)
        .ok()
        .map(|u| format!("{}/", u.origin().ascii_serialization()))
}

/// The declared source origin of `service_index_url` as a [`TrustedPrefix`], or `None` when it
/// does not parse (fail closed, see [`NuGetRegistry::declared_origin`]).
fn declared_origin_of(service_index_url: &str) -> Option<TrustedPrefix> {
    TrustedPrefix::parse(&origin_of(service_index_url)?).ok()
}

/// The real public NuGet service index — used both as the default root registry's own feed
/// and, via [`is_public_registry_url`], to identify "the nuget.org source" by normalized URL
/// rather than by a source's configured `key` (issue #523, R3: a hostile config can name a
/// private feed `"nuget.org"`).
pub(crate) const NUGET_ORG_INDEX_URL: &str = "https://api.nuget.org/v3/index.json";

/// Default registry base URLs this crate fetches from.
///
/// Pinned by the `deps-engine` `persist_hosts` test against the disk-cache host allow-list, so a
/// new default host cannot silently miss (or wrongly gain) persistence (#2140).
#[doc(hidden)]
pub const DEFAULT_REGISTRY_BASES: &[&str] = &[NUGET_ORG_INDEX_URL];

/// Safety bound on external (non-inline) registration page fetches per `get_versions_with`
/// call. Real packages need at most one (§1.1); this only guards a pathological feed.
const MAX_EXTERNAL_PAGE_FETCHES: usize = 2;

/// Display name for NuGet used in not-found and API-response error messages.
pub const REGISTRY: &str = "NuGet";

/// Returns `true` when `url` (an already-`NuGetFeedUrl`-normalized string) is the real
/// public NuGet service index — never true for a source merely *named* `"nuget.org"` (issue
/// #523, R3). Used to decide whether a `<packageSourceMapping>` group that resolves to exactly
/// this one source should keep plain [`DependencySource::Registry`] (and so the
/// OSV/deps.dev/hover-trust signal `SourcePolicy::source_is_public_registry_content` gates).
pub(crate) fn is_public_registry_url(url: &str) -> bool {
    url == NUGET_ORG_INDEX_URL
}

/// Which transport a [`NuGetRegistry`] instance fetches through (issue #523, mirrors
/// `deps-pypi`'s/`deps-npm`'s identical tier split).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NuGetRegistryTier {
    /// `api.nuget.org` (or a test override) — `HttpCache::get_cached`, today's path,
    /// unchanged, `PolicyGate::Skip`.
    Public,
    /// A `NuGet.Config`-declared feed. A [`RegistryTrust::WorkspaceDeclared`] one is fetched
    /// through the origin-pinned guarded transport, so every redirect hop is re-classified
    /// against the live [`RegistryAccessPolicy`], and each service-index resource `@id` is
    /// validated with `PolicyGate::Enforce` before being trusted. A [`RegistryTrust::Trusted`]
    /// one (equal to a URL the operator's user-profile file declares) is fetched like the public
    /// registry: origin-confined on the Baseline egress, with no policy gate.
    Declared(RegistryTrust),
}

/// One in-flight registration walk shared by concurrent callers; `None` when the index fetch
/// failed.
type RegistrationFlight = OnceCell<Option<Arc<RegistrationEnrichment>>>;

/// The transport [`NuGetRegistry::fetch`] sends one request through, decided once per request
/// so the request path and the breaker identity's egress cannot disagree. Trust picks the
/// transport; the credential (when the request may carry one) rides on either.
enum NuGetTransport<'a> {
    /// Origin-pinned and policy-guarded (`get_cached_pinned`), for a workspace-declared feed.
    Pinned(Option<&'a NuGetAuth>),
    /// Origin-confined on the Baseline egress (`get_cached_trusted_origin`), for the public
    /// registry and a feed the operator declared.
    TrustedOrigin(Option<&'a NuGetAuth>),
}

impl NuGetTransport<'_> {
    const fn egress(&self) -> EgressTier {
        match self {
            Self::Pinned(_) => EgressTier::Guarded,
            Self::TrustedOrigin(_) => EgressTier::Baseline,
        }
    }
}

/// The request authentication for a hop's credential, bound to `prefix`; anonymous without one.
fn request_auth<'a>(
    credential: Option<&'a NuGetAuth>,
    prefix: &'a TrustedPrefix,
) -> RequestAuth<'a> {
    credential.map_or(RequestAuth::ANONYMOUS, |auth| {
        RequestAuth::credential(
            CredentialHeader::Authorization(auth.as_authorization()),
            prefix,
        )
    })
}

/// Where a dependency source is fetched from: the single dispatch decision shared by version
/// lookups, the unlisted-versions decoration and
/// [`Registry::endpoint_for`](deps_core::Registry::endpoint_for), so they cannot drift apart.
pub(crate) enum NuGetRoute {
    Public,
    Chain(Arc<NuGetRegistry>),
    /// An alternate feed with no registered chain. It never falls back to api.nuget.org: that
    /// would send a private package name to the public registry.
    Unregistered,
}

#[derive(Debug, Deserialize)]
struct ServiceIndexResponse {
    /// A malformed feed may send a non-array `resources` value (or omit it) — both must
    /// degrade to "no resources" rather than failing the whole document (issue #523, M1: R5
    /// was originally half-implemented, covering only `@type`/`@id`'s *entry-level* shapes).
    /// Also filters out any individual resource entry that fails to deserialize at all
    /// (`serde_json::from_value(..).ok()`), rather than failing the whole array for one bad
    /// entry.
    #[serde(default, deserialize_with = "deserialize_resources")]
    resources: Vec<ServiceResource>,
}

#[derive(Debug, Deserialize)]
struct ServiceResource {
    /// A malformed feed may send a non-string `@id` (e.g. `123`) — must degrade to "this
    /// resource cannot be picked" rather than failing deserialization of the *entire*
    /// document (issue #523, M1: `Option<String>` alone does not catch a type *mismatch*,
    /// only an absent/null value). See [`deserialize_optional_string`].
    #[serde(
        rename = "@id",
        default,
        deserialize_with = "deserialize_optional_string"
    )]
    id: Option<String>,
    /// A JSON-LD `@type` may legitimately be an array, and a malformed feed may send a
    /// non-string scalar (`123`) — either shape must degrade to "this resource doesn't match
    /// any type we look for" rather than failing deserialization of the *entire* service
    /// index document (issue #523, R5). See [`deserialize_type_list`].
    #[serde(rename = "@type", default, deserialize_with = "deserialize_type_list")]
    r#type: Vec<String>,
}

/// Lenient `resources` deserializer: a non-array value (or an absent field, via `#[serde(default)]`
/// on the caller) degrades to an empty list, and each array entry that itself fails to
/// deserialize as a [`ServiceResource`] is dropped rather than failing the whole array.
fn deserialize_resources<'de, D>(
    deserializer: D,
) -> std::result::Result<Vec<ServiceResource>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = serde_json::Value::deserialize(deserializer)?;
    Ok(match value {
        serde_json::Value::Array(items) => items
            .into_iter()
            .filter_map(|v| serde_json::from_value(v).ok())
            .collect(),
        _ => Vec::new(),
    })
}

/// Lenient `Option<String>` deserializer: any non-string, non-null JSON shape (a number, an
/// object, an array) degrades to `None` rather than failing deserialization of the containing
/// document — the counterpart to [`deserialize_type_list`] for a single-string field.
fn deserialize_optional_string<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = serde_json::Value::deserialize(deserializer)?;
    Ok(match value {
        serde_json::Value::String(s) => Some(s),
        _ => None,
    })
}

/// Lenient `@type` deserializer: accepts a single string, an array of values (keeping only the
/// string entries), or degrades any other shape (a bare number, `null`, an object, or a
/// non-empty array with no string element) to an empty list — never an error, so one malformed
/// resource entry cannot fail the whole document. `@type` has no absent-vs-empty distinction to
/// preserve (unlike `deps-composer`'s `license`, which does), so both of
/// [`deps_core::json_helpers::deserialize_string_or_string_array`]'s `None` and `Some(vec![])`
/// results collapse to the same "matches no type we look for" outcome here.
fn deserialize_type_list<'de, D>(deserializer: D) -> std::result::Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(
        deps_core::json_helpers::deserialize_string_or_string_array(deserializer)?
            .unwrap_or_default(),
    )
}

/// One service-index resource: its base URL plus the [`TrustedPrefix`] that confines requests
/// (and their redirects) to it, parsed once when the index is resolved instead of per request.
#[derive(Debug, Clone)]
struct IndexResource {
    base: String,
    prefix: TrustedPrefix,
}

impl IndexResource {
    /// A resource whose requests live under `{base}/` (flat container, registration hive).
    fn under_base(base: String) -> Option<Self> {
        let prefix = TrustedPrefix::parse(&format!("{base}/")).ok()?;
        Some(Self { base, prefix })
    }

    /// A resource pinned to its own origin: `search_url` appends a `?q=...` query to the base,
    /// so `{base}/` would not be a prefix of the request URL (§3.9).
    fn at_origin(base: String) -> Option<Self> {
        let prefix = TrustedPrefix::parse(&origin_of(&base)?).ok()?;
        Some(Self { base, prefix })
    }

    fn base(&self) -> &str {
        &self.base
    }

    const fn prefix(&self) -> &TrustedPrefix {
        &self.prefix
    }
}

/// Resolved resources from the NuGet service index.
#[derive(Debug, Clone)]
struct ServiceIndex {
    /// `PackageBaseAddress/3.0.0` — flat-container version enumeration.
    package_base_address: IndexResource,
    /// `SearchQueryService/3.5.0` (preferred) or bare `SearchQueryService`. `Option`
    /// (FR-016): a private V3 feed (e.g. GitHub Packages) may omit this resource entirely —
    /// `search` degrades to an empty result rather than failing. An unparseable `@id` is
    /// treated the same way.
    search_query_service: Option<IndexResource>,
    /// `RegistrationsBaseUrl/3.6.0` (SemVer 2.0.0, preferred), falling back to `3.4.0`
    /// (SemVer 1) or the bare, undated resource. `Option`, not error-gated: a private V3
    /// feed (Azure Artifacts, BaGet, GitHub Packages) may omit this resource entirely, in
    /// which case freshness degrades to `published_at == None` everywhere rather than
    /// failing `get_versions` for that feed. An unparseable `@id` is treated the same way.
    registrations_base_url: Option<IndexResource>,
}

fn pick_resource(resources: &[ServiceResource], type_preference: &[&str]) -> Option<String> {
    for want in type_preference {
        if let Some(r) = resources
            .iter()
            .find(|r| r.id.is_some() && r.r#type.iter().any(|t| t == want))
        {
            return r
                .id
                .as_deref()
                .map(|id| id.trim_end_matches('/').to_string());
        }
    }
    None
}

/// How a service-index resource `@id` is vetted, chosen once per tier by an exhaustive match so a
/// new tier cannot silently inherit another's check.
#[derive(Clone, Copy)]
enum ResourceCheck {
    /// The public registry's own index: no policy or floor check, only the https shape.
    Open,
    /// A trusted (operator-declared) feed: shape plus the never-a-registry floor, no policy.
    Floor,
    /// A workspace-declared feed: shape plus the live workspace policy.
    Policy,
}

impl ResourceCheck {
    const fn for_tier(tier: NuGetRegistryTier) -> Self {
        match tier {
            NuGetRegistryTier::Public => Self::Open,
            NuGetRegistryTier::Declared(RegistryTrust::Trusted) => Self::Floor,
            NuGetRegistryTier::Declared(RegistryTrust::WorkspaceDeclared) => Self::Policy,
        }
    }

    fn validate(
        self,
        id: &str,
        policy: &RegistryAccessPolicy,
    ) -> std::result::Result<(), ResourceRejection> {
        use deps_core::net_policy::{IndexUrlError, floor_block, validate_index_url};
        match self {
            // A service index is registry-supplied data, so a non-https `@id` is refused here as
            // a bad feed (transient) rather than reaching the egress chokepoint, which reports
            // a configuration fault. Any other shape problem is left to `assemble`.
            Self::Open => match validate_index_url(id, id, EcosystemId::NuGet, PolicyGate::Skip) {
                Err(error @ IndexUrlError::NotHttps(_)) => Err(ResourceRejection::Invalid(error)),
                Ok(_) | Err(_) => Ok(()),
            },
            Self::Policy => {
                validate_index_url(id, id, EcosystemId::NuGet, PolicyGate::Enforce(policy))
                    .map(drop)
                    .map_err(|error| match error {
                        IndexUrlError::BlockedHost { .. } => ResourceRejection::Policy(error),
                        other => ResourceRejection::Invalid(other),
                    })
            }
            Self::Floor => {
                let url = validate_index_url(id, id, EcosystemId::NuGet, PolicyGate::Skip)
                    .map_err(ResourceRejection::Invalid)?;
                floor_block(&url, policy.get()).map_or(Ok(()), |block| {
                    Err(ResourceRejection::Floor(IndexUrlError::BlockedHost {
                        block,
                    }))
                })
            }
        }
    }
}

/// Why a service-index resource `@id` was refused; each variant names its own cause.
#[derive(Debug, thiserror::Error)]
enum ResourceRejection {
    #[error("is not a valid registry URL: {0}")]
    Invalid(deps_core::net_policy::IndexUrlError),
    #[error("is blocked by the workspace registry policy: {0}")]
    Policy(deps_core::net_policy::IndexUrlError),
    #[error("is a host that is never a registry: {0}")]
    Floor(deps_core::net_policy::IndexUrlError),
}

impl ServiceIndex {
    /// Resolves the service index's resources. For a workspace-declared [`NuGetRegistryTier::Declared`]
    /// (issue #523, Q3), each picked resource `@id` is validated against `policy` before being
    /// trusted — `HttpCache::get_cached_workspace`'s own doc states it does not re-check the
    /// initial request URL's host class, only DNS-resolved addresses and redirect hops, so this
    /// name-level gate is load-bearing. A rejected `PackageBaseAddress` fails the whole feed
    /// (fail closed); a rejected `RegistrationsBaseUrl`/`SearchQueryService` degrades to
    /// absent, matching how a feed that never declared the resource at all is already handled.
    /// A trusted (operator-declared) feed skips the workspace policy but not the
    /// never-a-registry floor: a resource `@id` at a loopback, link-local, cloud-metadata,
    /// unspecified or reserved host is refused the same way (spec 084).
    /// [`NuGetRegistryTier::Public`] never gates (`PolicyGate::Skip` equivalent) — the default
    /// public registry is trusted unconditionally, matching every other ecosystem's baseline.
    ///
    /// **Not surfaced via `ParseResult::blocked_registries()` (#925 M1, deliberate scope
    /// boundary).** This check runs at *fetch* time, against the `PackageBaseAddress` the
    /// remote service index response itself names — which can differ from (or simply post-date
    /// the resolution of) any `NuGet.Config`-declared feed URL `crate::config::NuGetConfig`
    /// already validated at *parse* time. There is no manifest `Range` to attach a diagnostic
    /// to here: by the time this rejection fires, parsing has long finished and the async
    /// registry call is independent of any single dependency line. A rejection here still
    /// degrades safely (the fetch fails, `Registry::fetch_versions` propagates the error,
    /// no data crosses the blocked host), just without an editor-visible trace — closing that
    /// gap would need a different mechanism (e.g. a document-wide notice keyed by URI, not a
    /// per-dependency `Range`) and is out of #925's scope.
    fn resolve(
        response: &ServiceIndexResponse,
        tier: NuGetRegistryTier,
        policy: &RegistryAccessPolicy,
    ) -> Result<Self> {
        let package_base_address =
            pick_resource(&response.resources, &["PackageBaseAddress/3.0.0"]).ok_or_else(|| {
                deps_core::DepsError::parse_error(
                    "NuGet service index",
                    &"missing PackageBaseAddress/3.0.0 resource",
                )
            })?;
        let search_query_service = pick_resource(
            &response.resources,
            &["SearchQueryService/3.5.0", "SearchQueryService"],
        );
        let registrations_base_url = pick_resource(
            &response.resources,
            &[
                "RegistrationsBaseUrl/3.6.0",
                "RegistrationsBaseUrl/3.4.0",
                "RegistrationsBaseUrl",
            ],
        );

        let check = ResourceCheck::for_tier(tier);
        check.validate(&package_base_address, policy).map_err(|e| {
            deps_core::DepsError::parse_error(
                "NuGet service index",
                &format!("PackageBaseAddress {e}"),
            )
        })?;
        let search_query_service =
            search_query_service.filter(|u| check.validate(u, policy).is_ok());
        let registrations_base_url =
            registrations_base_url.filter(|u| check.validate(u, policy).is_ok());

        Self::assemble(
            package_base_address,
            search_query_service,
            registrations_base_url,
        )
    }

    /// Parses each picked `@id` into an [`IndexResource`]. An unparseable `PackageBaseAddress`
    /// fails the feed (the cell stays empty, so every fetch retries and reports it); an
    /// unparseable `SearchQueryService`/`RegistrationsBaseUrl` degrades to absent, like a feed
    /// that never declared it.
    fn assemble(
        package_base_address: String,
        search_query_service: Option<String>,
        registrations_base_url: Option<String>,
    ) -> Result<Self> {
        let package_base_address = IndexResource::under_base(package_base_address.clone())
            .ok_or_else(|| DepsError::InvalidUri(package_base_address.as_str().into()))?;
        let degrade = |resource: Option<IndexResource>, base: &Option<String>, kind: &str| {
            if resource.is_none()
                && let Some(base) = base
            {
                tracing::warn!(
                    resource = kind,
                    id = %deps_core::net_policy::RedactedUrl::new(base),
                    "service index resource @id is not a valid URL; treating it as absent"
                );
            }
            resource
        };
        let search = degrade(
            search_query_service
                .clone()
                .and_then(IndexResource::at_origin),
            &search_query_service,
            "SearchQueryService",
        );
        let registrations = degrade(
            registrations_base_url
                .clone()
                .and_then(IndexResource::under_base),
            &registrations_base_url,
            "RegistrationsBaseUrl",
        );
        Ok(Self {
            package_base_address,
            search_query_service: search,
            registrations_base_url: registrations,
        })
    }
}

/// Registration hive index (`RegistrationsBaseUrl/{id}/index.json`): a list of pages, each
/// either inline (`items` present) or an external stub (`items` absent, fetched via `id`).
#[derive(Debug, Deserialize)]
struct RegistrationIndex {
    #[serde(default)]
    items: Vec<RegistrationPage>,
}

#[derive(Debug, Deserialize)]
struct RegistrationPage {
    #[serde(rename = "@id", default)]
    id: String,
    /// The first and last version the page holds, both inclusive.
    #[serde(default)]
    lower: String,
    #[serde(default)]
    upper: String,
    /// Present for an inline page; `None` for an externalized page, which must be fetched
    /// separately at `id` to obtain the same shape as [`RegistrationPageBody`].
    #[serde(default)]
    items: Option<Vec<CatalogEntryWrapper>>,
}

/// Body of a fetched external registration page — structurally identical to a
/// [`RegistrationPage`]'s inline `items`.
#[derive(Debug, Deserialize)]
struct RegistrationPageBody {
    #[serde(default)]
    items: Vec<CatalogEntryWrapper>,
}

#[derive(Debug, Deserialize)]
struct CatalogEntryWrapper {
    #[serde(rename = "catalogEntry")]
    catalog_entry: CatalogEntry,
}

#[derive(Debug, Deserialize)]
struct CatalogEntry {
    version: String,
    /// Absent/malformed degrades to no publish time for that version, not an error. The
    /// unlisted sentinel (`1900-01-01T00:00:00+00:00`) parses successfully but is filtered
    /// out by [`accumulate_catalog_entries`] rather than rendered as a bogus 126-year age.
    #[serde(default)]
    published: Option<String>,
    /// Explicit unlist flag on current registrations. Absent on registrations predating this
    /// field, which instead used `published`'s epoch sentinel to signal unlisted — see
    /// [`accumulate_catalog_entries`] for how both signals are combined (D1, #451).
    #[serde(default)]
    listed: Option<bool>,
    /// A malformed object reads as absent, so one bad entry never aborts the walk.
    #[serde(default, deserialize_with = "deps_core::serde_lenient::or_default")]
    deprecation: Option<CatalogDeprecation>,
}

impl CatalogEntry {
    fn published_at(&self) -> Option<PublishTime> {
        self.published
            .as_deref()
            .and_then(PublishTime::parse_rfc3339)
    }

    /// An explicit `"listed": false`, or, for a registration that predates that field, the
    /// unlisted sentinel epoch as the publish time.
    fn is_unlisted(&self) -> bool {
        self.listed == Some(false)
            || (self.listed.is_none() && self.published_at().is_some_and(|t| t.as_unix_secs() <= 0))
    }
}

/// The `catalogEntry.deprecation` object of a registration entry.
#[derive(Debug, Deserialize)]
struct CatalogDeprecation {
    #[serde(default)]
    reasons: Vec<NuGetDeprecationReason>,
    #[serde(default)]
    message: Option<String>,
    #[serde(default, rename = "alternatePackage")]
    alternate_package: Option<AlternatePackage>,
}

/// `alternatePackage`: only the id is used; the version range is ignored.
#[derive(Debug, Deserialize)]
struct AlternatePackage {
    #[serde(default)]
    id: String,
}

/// The wire `reasons[]` values; anything unrecognised reads as `Unknown`.
#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq)]
enum NuGetDeprecationReason {
    Legacy,
    CriticalBugs,
    Other,
    #[serde(other)]
    Unknown,
}

impl NuGetDeprecationReason {
    const fn text(self) -> Option<&'static str> {
        match self {
            Self::Legacy => Some("legacy package"),
            Self::CriticalBugs => Some("critical bugs"),
            Self::Other | Self::Unknown => None,
        }
    }
}

impl CatalogDeprecation {
    /// Reason texts in declared order, then the feed's message, joined deterministically.
    fn to_deprecation(&self) -> deps_core::Deprecation {
        let mut labels: Vec<&str> = Vec::new();
        for text in self.reasons.iter().filter_map(|reason| reason.text()) {
            if !labels.contains(&text) {
                labels.push(text);
            }
        }
        let message = self
            .message
            .as_deref()
            .map(|text| text.trim().to_owned())
            .filter(|text| !text.is_empty());
        let reason = match (labels.is_empty(), message) {
            (true, None) => None,
            (true, Some(message)) => Some(message),
            (false, None) => Some(labels.join(", ")),
            (false, Some(message)) => Some(format!("{}: {message}", labels.join(", "))),
        };
        let replacement = self
            .alternate_package
            .as_ref()
            .and_then(|package| deps_core::ReplacementName::parse(&package.id))
            .filter(|id| crate::formatter::is_valid_nuget_id(id.as_str()));
        deps_core::Deprecation {
            reason,
            replacement,
        }
    }
}

/// Whether a version lookup needs the registration-hive walk at all.
///
/// Replaces a bare freshness `bool` gate: deprecation detection must not depend on the
/// unrelated cooldown setting, while callers that need neither can skip the extra request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RegistrationNeeds {
    /// Fetch the flat container only.
    Skip,
    /// Also walk the registration hive when the feed exposes it.
    Walk,
}

#[derive(Debug, Deserialize)]
struct FlatContainerIndex {
    #[serde(default)]
    versions: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct SearchResponse {
    #[serde(default)]
    data: Vec<SearchResultDoc>,
}

#[derive(Debug, Deserialize)]
struct SearchResultDoc {
    id: String,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default, rename = "projectUrl")]
    project_url: Option<String>,
}

/// Returns the nuget.org package page URL for `name`.
///
/// Display link only, never fetched by this process — unlike `flat_container_url`/
/// `registration_index_url` (fetch sinks), so it is deliberately not gated against a
/// `.`/`..` name (see [`deps_core::is_dot_segment`]'s doc for the fetch-sink-vs-display-link
/// scope split, #379).
pub fn package_url(name: &str) -> String {
    format!(
        "https://www.nuget.org/packages/{}",
        urlencoding::encode(name)
    )
}

/// Validates a dot-segment `name` before it would reach [`flat_container_url`]/
/// [`registration_index_url`], as `DepsError::PackageNotFound` — mirroring `deps-npm`'s/
/// `deps-dart`'s identical guard for the same vulnerability class (#341/#349/#365): a `name`
/// of exactly `.`/`..`, once lowercased and percent-encoded, is followed by a real `/`
/// separator before `index.json`, so it forms an exact dot-segment that a URL parser's
/// dot-segment normalization collapses, escaping the intended `PackageBaseAddress`/
/// `RegistrationsBaseUrl` prefix. Both builders take [`SafePathSegment`] rather than a raw
/// `&str`, so an unchecked `name` cannot reach either sink — this is the only way to construct
/// one.
fn safe_name(name: &str) -> Result<SafePathSegment<'_>> {
    SafePathSegment::checked_or_reject(
        name,
        name,
        "NuGet flat-container/registration request URL",
        REGISTRY,
    )
}

/// Where one package version's `.nuspec` and README live in the flat container.
#[derive(Debug, Clone)]
pub struct VersionFiles {
    /// URL of the `.nuspec` manifest.
    pub nuspec: String,
    /// URL of the README, which exists only when the manifest declares one.
    pub readme: String,
    /// The prefix both URLs must stay within.
    pub prefix: TrustedPrefix,
    /// The registration document that records whether the release is listed and deprecated;
    /// `None` when the feed exposes no registration hive.
    pub registration: Option<RegistrationFiles>,
}

/// The registration hive documents of one package.
#[derive(Debug, Clone)]
pub struct RegistrationFiles {
    /// URL of the registration index.
    pub index: String,
    /// The prefix the index and its pages must stay within.
    pub prefix: TrustedPrefix,
}

/// Listing state and deprecation of one release, as the registration hive records them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseStatus {
    /// Hidden from version lists and search, but still restorable by a pinned version.
    pub unlisted: bool,
    /// The deprecation the publisher set.
    pub deprecation: Option<deps_core::Deprecation>,
}

/// Where a package's registration hive describes one release, as far as it has been read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IndexedRelease<'a> {
    /// In a document already read.
    Known(&'a ReleaseStatus),
    /// In the page document at this URL, not read yet; it lies within the registration prefix.
    Page(&'a str),
    /// Nowhere the index allows reading.
    Absent,
}

/// The releases of one package, as read so far from its registration index and pages.
///
/// Built by [`NuGetRegistry::read_registration`]. Any spelling of a version matches.
#[derive(Debug)]
pub struct Registration {
    /// Keyed by the normalized version.
    releases: HashMap<String, ReleaseStatus>,
    unread: Vec<UnreadPage>,
    trust: ReplacementTrust,
}

/// An externalized registration page within the trusted prefix.
#[derive(Debug)]
struct UnreadPage {
    /// The first and last version the page holds, both inclusive.
    lower: String,
    upper: String,
    url: String,
}

impl Registration {
    /// What is known about `version`.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::assert_matches;
    /// use std::sync::Arc;
    /// use deps_core::{HttpCache, net_policy::TrustedPrefix};
    /// use deps_nuget::{IndexedRelease, NuGetRegistry, RegistrationFiles};
    ///
    /// let registry = NuGetRegistry::new(Arc::new(HttpCache::new()));
    /// let files = RegistrationFiles {
    ///     index: "https://api.nuget.org/v3/registration/a/index.json".into(),
    ///     prefix: TrustedPrefix::parse("https://api.nuget.org/v3/registration").unwrap(),
    /// };
    /// let body = br#"{"items":[{"lower":"1.0.0","upper":"1.0.0",
    ///     "items":[{"catalogEntry":{"version":"1.0.0","listed":false}}]}]}"#;
    /// let registration = registry.read_registration(&files, body).unwrap();
    ///
    /// let found = registration.release("1.0");
    /// assert_matches!(found, IndexedRelease::Known(status) if status.unlisted);
    /// assert_matches!(registration.release("2.0.0"), IndexedRelease::Absent);
    /// ```
    #[must_use]
    pub fn release(&self, version: &str) -> IndexedRelease<'_> {
        use std::cmp::Ordering;

        if let Some(status) = self
            .releases
            .get(&crate::version::normalize_version(version))
        {
            return IndexedRelease::Known(status);
        }
        self.unread
            .iter()
            .find(|page| {
                compare_versions(&page.lower, version) != Ordering::Greater
                    && compare_versions(version, &page.upper) != Ordering::Greater
            })
            .map_or(IndexedRelease::Absent, |page| {
                IndexedRelease::Page(&page.url)
            })
    }

    /// Adds the releases of the page document `body`, read from `url`, which is not offered
    /// by [`Self::release`] again.
    ///
    /// # Errors
    ///
    /// When `body` is not a registration page.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::assert_matches;
    /// use std::sync::Arc;
    /// use deps_core::{HttpCache, net_policy::TrustedPrefix};
    /// use deps_nuget::{IndexedRelease, NuGetRegistry, RegistrationFiles};
    ///
    /// let registry = NuGetRegistry::new(Arc::new(HttpCache::new()));
    /// let files = RegistrationFiles {
    ///     index: "https://api.nuget.org/v3/registration/a/index.json".into(),
    ///     prefix: TrustedPrefix::parse("https://api.nuget.org/v3/registration").unwrap(),
    /// };
    /// let url = "https://api.nuget.org/v3/registration/a/page/1.json";
    /// let index = format!(r#"{{"items":[{{"@id":"{url}","lower":"1.0.0","upper":"2.0.0"}}]}}"#);
    /// let mut registration = registry.read_registration(&files, index.as_bytes()).unwrap();
    /// assert_matches!(registration.release("2.0.0"), IndexedRelease::Page(page) if page == url);
    ///
    /// registration.read_page(url, br#"{"items":[{"catalogEntry":{"version":"2.0.0"}}]}"#)?;
    ///
    /// assert_matches!(registration.release("2.0.0"), IndexedRelease::Known(_));
    /// # Ok::<(), deps_core::DepsError>(())
    /// ```
    pub fn read_page(&mut self, url: &str, body: &[u8]) -> Result<()> {
        let page: RegistrationPageBody = deps_core::parse_json_checked(body)?;
        self.unread.retain(|unread| unread.url != url);
        self.add(&page.items);
        Ok(())
    }

    /// The first entry of a version wins.
    fn add(&mut self, entries: &[CatalogEntryWrapper]) {
        for wrapper in entries {
            let entry = &wrapper.catalog_entry;
            self.releases
                .entry(crate::version::normalize_version(&entry.version))
                .or_insert_with(|| {
                    let deprecation = entry.deprecation.as_ref().map(|found| {
                        let mut deprecation = found.to_deprecation();
                        if self.trust == ReplacementTrust::PrivateFeed {
                            deprecation.replacement = None;
                        }
                        deprecation
                    });
                    ReleaseStatus {
                        unlisted: entry.is_unlisted(),
                        deprecation,
                    }
                });
        }
    }
}

/// Registry client implementing [`deps_core::Registry`] for NuGet, resolving packages
/// against nuget.org's V3 service index and any workspace-declared alternate feeds.
#[derive(Clone)]
pub struct NuGetRegistry {
    cache: Arc<HttpCache>,
    service_index_url: String,
    /// The endpoint [`Self::endpoint`] reports, computed on first use (the fingerprint hashes
    /// URL text, which the gate would otherwise redo for every lookup).
    endpoint: deps_core::CachedEndpoint,
    service_index: Arc<OnceCell<ServiceIndex>>,
    tier: NuGetRegistryTier,
    /// Consulted only when [`Self::tier`] is a workspace-declared [`NuGetRegistryTier::Declared`] — see
    /// [`ServiceIndex::resolve`]'s per-`@id` validation. A `Public`-tier instance carries a
    /// default policy that is never consulted (`resolve` skips the gate entirely for that
    /// tier), so `new`/`with_service_index_url` need not thread a live policy through.
    policy: Arc<RegistryAccessPolicy>,
    /// Resolved chain-router clients, keyed by [`NuGetSourceChain::key`]. Only the root
    /// (`Public`-tier) instance this crate constructs via [`Self::new`] ever registers into
    /// this or is ever looked up by [`Self::alternate_client`] — a chain-hop leaf's own map is
    /// always empty by construction, the same invariant `deps-npm`'s/`deps-pypi`'s identical
    /// field documents. `Arc<DashMap<..>>` (not a bare `DashMap`) since `NuGetRegistry` is
    /// `Clone` — a bare field would silently fork the map.
    alternates: Arc<DashMap<String, Arc<Self>>>,
    /// Resolved, already-constructed hop clients this instance falls through to when it (hop
    /// 0) misses. Empty for the `Public`-tier root and every leaf hop; populated only on the
    /// *head* client [`Self::register_alternate`] builds for a multi-hop chain. Never looked up by
    /// string key at fetch time; `Self::get_versions_chained` walks this `Vec` positionally.
    fallback_chain: Vec<Arc<Self>>,
    /// This hop's own credential (issue #561), or `None` for an unauthenticated hop and always
    /// for a `Public`-tier instance. Attached to a request only when [`Self::fetch`]'s C1
    /// origin-binding rule holds for that specific request — never unconditionally.
    auth: Option<NuGetAuth>,
    /// `origin_of(&self.service_index_url)` parsed once at construction (`None` on a parse
    /// failure — fail closed: no credential is attached and the service index is not fetched).
    /// The declared source origin C1 pins both comparison sides to (§3.1).
    declared_origin: Option<TrustedPrefix>,
    /// Meaningful only on a chain's *head* client (the one `root.alternates` maps a
    /// [`NuGetSourceChain::key`] to) — the chain-wide [`chain_auth_digest`] `register_alternate`
    /// last registered it under, used purely for O(1) rotation detection. `0` on every other
    /// instance (a fallback hop, or a not-yet-registered client); never consulted by
    /// [`Self::fetch`].
    chain_auth_digest: u64,
    /// Unlisted versions found by the last registration walk per lowercased package id, so a
    /// hover decoration reuses the walk `get_versions_needing` already paid for instead of
    /// walking the hive a second time.
    unlisted_cache: Arc<DashMap<String, HashSet<String>>>,
    /// In-flight registration walks per lowercased package id; see
    /// [`Self::shared_registration_enrichment`].
    registration_walks: Arc<DashMap<String, Arc<RegistrationFlight>>>,
}

impl NuGetRegistry {
    /// Creates a client backed by the given shared HTTP cache, pointed at nuget.org.
    pub fn new(cache: Arc<HttpCache>) -> Self {
        Self::with_service_index_url(cache, NUGET_ORG_INDEX_URL.to_string())
    }

    pub(crate) fn with_service_index_url(cache: Arc<HttpCache>, service_index_url: String) -> Self {
        let declared_origin = declared_origin_of(&service_index_url);
        Self {
            cache,
            service_index_url,
            endpoint: deps_core::CachedEndpoint::default(),
            service_index: Arc::new(OnceCell::new()),
            tier: NuGetRegistryTier::Public,
            policy: Arc::new(RegistryAccessPolicy::default()),
            alternates: Arc::new(DashMap::new()),
            fallback_chain: Vec::new(),
            auth: None,
            declared_origin,
            chain_auth_digest: 0,
            unlisted_cache: Arc::new(DashMap::new()),
            registration_walks: Arc::new(DashMap::new()),
        }
    }

    /// Creates a [`NuGetRegistry`] client for one resolved `NuGet.Config`-declared feed
    /// (issue #523) — `Declared`-tier carrying the hop's trust, so a workspace-declared feed
    /// fetches through `Self::fetch`'s origin-pinned transport and validates each service-index
    /// resource `@id` against `policy`, while a trusted one fetches like the public registry.
    ///
    /// `fallback_chain` is empty for every call except the *head* client
    /// [`Self::register_alternate`] builds for a multi-hop chain — every other hop is a dead end
    /// with nothing further to fall through to. Its own `alternates` map starts empty and is
    /// never populated — only the root ever registers a chain.
    ///
    /// Takes `hop: &ResolvedHop`, not a bare `NuGetFeedUrl` (issue #561, FR-016) — carrying the
    /// hop's own credential and slot identity is unrepresentable to omit, closing the trap
    /// where `NuGetConfig::resolve_source_for`/`resolved_chains` could independently disagree
    /// on a hop's credential data (both reach `NuGetSourceChain::chain` exclusively through
    /// `NuGetConfig::valid_hops`/`hops_for_mapping_keys`, which now build this same type).
    #[must_use]
    pub fn with_base(
        cache: Arc<HttpCache>,
        hop: &ResolvedHop,
        policy: Arc<RegistryAccessPolicy>,
        fallback_chain: Vec<Arc<Self>>,
    ) -> Self {
        let declared_origin = declared_origin_of(hop.url.as_str());
        Self {
            cache,
            service_index_url: hop.url.as_str().to_string(),
            endpoint: deps_core::CachedEndpoint::default(),
            service_index: Arc::new(OnceCell::new()),
            tier: NuGetRegistryTier::Declared(hop.url.trust()),
            policy,
            alternates: Arc::new(DashMap::new()),
            fallback_chain,
            auth: hop.auth.clone(),
            declared_origin,
            chain_auth_digest: 0,
            unlisted_cache: Arc::new(DashMap::new()),
            registration_walks: Arc::new(DashMap::new()),
        }
    }

    /// FR-011: routes every HTTP fetch for a declared or credentialed source through this single
    /// decision point (§3.9's four call sites). `prefix` is the caller's already-parsed prefix
    /// for this specific resource.
    ///
    /// The transport follows [`Self::tier`]: the origin-pinned guarded transport (#562) for a
    /// workspace-declared feed, `get_cached_trusted_origin` (Baseline egress) for the public
    /// registry and a trusted feed (spec 084).
    ///
    /// The credential is attached — on either transport — iff [`Self::auth`] is `Some` **and**
    /// both `url`'s origin and `prefix`'s origin equal [`Self::declared_origin`] (C1, §3.1),
    /// checked via [`TrustedPrefix::permits`], the same predicate the redirect-hop and
    /// registration-page pre-checks use (issue #795 S2 follow-up) — `declared_origin` always
    /// carries a root `/` path (see [`origin_of`]), so the check reduces to plain origin
    /// equality here, keeping this decision and the redirect/page-trust decisions from being
    /// able to silently disagree. A missing declared origin or an unparseable `url` is a
    /// mismatch, never an error — the request goes out unauthenticated.
    ///
    /// # Errors
    ///
    /// Whatever the underlying `HttpCache` fetch returns.
    async fn fetch(&self, url: &str, prefix: &TrustedPrefix) -> Result<bytes::Bytes> {
        match self.transport(url, prefix) {
            NuGetTransport::Pinned(credential) => {
                self.cache
                    .get_cached_pinned(url, prefix, request_auth(credential, prefix), None)
                    .await
            }
            NuGetTransport::TrustedOrigin(credential) => {
                self.cache
                    .get_cached_trusted_origin(url, prefix, request_auth(credential, prefix), None)
                    .await
            }
        }
    }

    /// The transport arm [`Self::fetch`] takes for a request to `url` under `prefix` (see its
    /// doc for the three arms).
    fn transport(&self, url: &str, prefix: &TrustedPrefix) -> NuGetTransport<'_> {
        let can_authenticate = self.declared_origin.as_ref().is_some_and(|declared| {
            url::Url::parse(url).is_ok_and(|u| declared.permits(&u))
                && declared.permits(prefix.as_url())
        });

        let credential = self.auth.as_ref().filter(|_| can_authenticate);
        match self.tier {
            NuGetRegistryTier::Declared(RegistryTrust::WorkspaceDeclared) => {
                NuGetTransport::Pinned(credential)
            }
            NuGetRegistryTier::Public | NuGetRegistryTier::Declared(RegistryTrust::Trusted) => {
                NuGetTransport::TrustedOrigin(credential)
            }
        }
    }

    /// The egress of this hop's service-index request, or `None` when its declared origin did
    /// not parse and the index is never fetched.
    fn service_index_egress(&self) -> Option<EgressTier> {
        let declared = self.declared_origin.as_ref()?;
        Some(self.transport(&self.service_index_url, declared).egress())
    }

    /// The network path of a lookup through this client: its service index, then each fallback
    /// hop's, in walk order. Resource hosts discovered through the service index (flat
    /// container, registration hive) are not part of the identity: they are only known after
    /// I/O.
    fn endpoint(&self) -> RegistryEndpoint {
        self.endpoint.get_or_compute(|| {
            let hops: Option<Vec<(&str, EgressTier)>> = std::iter::once(self)
                .chain(self.fallback_chain.iter().map(Arc::as_ref))
                .map(|hop| Some((hop.service_index_url.as_str(), hop.service_index_egress()?)))
                .collect();
            hops.map_or(
                RegistryEndpoint::Unresolved,
                RegistryEndpoint::chain_from_strs,
            )
        })
    }

    /// Routes `source`: the public root, a registered chain, or neither.
    pub(crate) fn route(&self, source: &DependencySource) -> NuGetRoute {
        match source {
            DependencySource::AlternateRegistry { index, .. } => self
                .alternate_client(index)
                .map_or(NuGetRoute::Unregistered, NuGetRoute::Chain),
            _ => NuGetRoute::Public,
        }
    }

    /// Builds the full hop tree for one [`NuGetSourceChain`] and inserts the head into
    /// `root.alternates` under `chain.key`. Called only from `NuGetEcosystem::parse_manifest`,
    /// at parse time.
    ///
    /// The implicit-public final hop (when `chain.implicit_public_fallback` is set) is a
    /// **freshly-constructed `Public`-tier client** pointed at `root`'s own
    /// `service_index_url` (never `Arc::clone(root)`, which would create a
    /// root→alternates→head→fallback_chain→root reference cycle).
    ///
    /// Issue #561 (S3/FR-016): a vacant slot is capacity-capped at
    /// [`deps_core::registry::MAX_ALTERNATE_REGISTRIES`] as before — a dependency resolved to
    /// an unregistered chain degrades to [`DepsError::PackageNotFound`], never to an
    /// api.nuget.org lookup by name. An **occupied** slot
    /// whose currently-registered `Self::chain_auth_digest` differs from `chain`'s
    /// freshly-computed `chain_auth_digest` is **replaced in place** — rebuilt exactly like
    /// the vacant arm, then inserted over the old `Arc`. This is deliberately **not** gated
    /// by the capacity check (M4): replacing an already-occupied slot does not grow the map,
    /// and gating it would silently strand a credential rotation once the cap is hit —
    /// reintroducing the revoked-PAT staleness bug this replace arm exists to fix. Not LRU:
    /// `chain.key` is stored as `DependencySource::AlternateRegistry.index` inside
    /// already-parsed documents, and `Self::alternate_client` is a pure lookup with no
    /// re-registration path — evicting a key a live document still references would degrade
    /// that document's every hover to `PackageNotFound` until re-parse.
    pub fn register_alternate(
        root: &Arc<Self>,
        chain: &NuGetSourceChain,
        policy: &Arc<RegistryAccessPolicy>,
    ) {
        let Some((first_hop, _)) = chain.hops.split_first() else {
            return;
        };
        let new_digest = chain_auth_digest(&chain.hops);

        register_capped_with_occupied(
            &root.alternates,
            chain.key.clone(),
            EcosystemId::NuGet,
            KeyShape::Opaque,
            || Arc::new(Self::build_head(root, chain, first_hop, policy, new_digest)),
            |current| {
                if current.chain_auth_digest != new_digest {
                    *current =
                        Arc::new(Self::build_head(root, chain, first_hop, policy, new_digest));
                }
            },
        );
    }

    /// Constructs the head client (and its full `fallback_chain`) for `chain`, stamping
    /// `chain_auth_digest` on the head only — factored out of [`Self::register_alternate`]'s two
    /// insertion arms (Vacant and the occupied-with-differing-digest replace arm), which must
    /// build an identical hop tree.
    fn build_head(
        root: &Arc<Self>,
        chain: &NuGetSourceChain,
        first_hop: &ResolvedHop,
        policy: &Arc<RegistryAccessPolicy>,
        chain_auth_digest: u64,
    ) -> Self {
        let mut fallback_chain: Vec<Arc<Self>> = chain
            .hops
            .iter()
            .skip(1)
            .map(|hop| {
                Arc::new(Self::with_base(
                    Arc::clone(&root.cache),
                    hop,
                    Arc::clone(policy),
                    Vec::new(),
                ))
            })
            .collect();
        if chain.implicit_public_fallback {
            fallback_chain.push(Arc::new(Self::with_service_index_url(
                Arc::clone(&root.cache),
                root.service_index_url.clone(),
            )));
        }

        let mut head = Self::with_base(
            Arc::clone(&root.cache),
            first_hop,
            Arc::clone(policy),
            fallback_chain,
        );
        head.chain_auth_digest = chain_auth_digest;
        head
    }

    /// The registered client for `index` (a [`NuGetSourceChain::key`]), if any — read-only,
    /// performs no registration. Intentionally only ever meaningful on the **root**: a
    /// chain-hop leaf's own `alternates` map is always empty by construction.
    #[must_use]
    pub fn alternate_client(&self, index: &str) -> Option<Arc<Self>> {
        self.alternates.get(index).map(|entry| Arc::clone(&entry))
    }

    /// FR-005/FR-007: tries `self` (hop 0) first, then each already-resolved
    /// [`Self::fallback_chain`] entry in order. Mirrors `deps-pypi`'s
    /// `get_versions_chained`'s three-way failure taxonomy: `Ok(versions)` non-empty is
    /// terminal success; a not-found response (`DepsError::PackageNotFound`, or — unlike
    /// pypi, which converts this earlier — a raw `HttpStatus{404}` from a real NuGet
    /// flat-container response for an unknown package id, both covered by
    /// [`DepsError::is_not_found`]) or an empty `Ok` continues to the next hop; any other
    /// `Err` (5xx, timeout, network error) is terminal, reported as
    /// [`DepsError::ChainResolutionHalted`] rather than the underlying error unchanged — never
    /// falling back to api.nuget.org or the next configured feed, which would leak the
    /// package's name past a merely-unreachable private feed.
    #[tracing::instrument(skip_all, fields(package = %deps_core::net_policy::redact_declaration_key(name)), level = "debug")]
    async fn get_versions_chained(&self, name: &str) -> Result<Vec<NuGetVersion>> {
        let mut not_found = ChainNotFound::new();
        let mut last_miss: Result<Vec<NuGetVersion>> = Err(not_found.error(name, REGISTRY));

        for hop in std::iter::once(self).chain(self.fallback_chain.iter().map(Arc::as_ref)) {
            match hop.get_versions(name).await {
                Ok(versions) if !versions.is_empty() => return Ok(versions),
                Ok(empty) => {
                    not_found.record_answered_empty();
                    last_miss = Ok(empty);
                }
                Err(error) if error.is_not_found() => {
                    not_found.record(&error);
                    last_miss = Err(not_found.error(name, REGISTRY));
                }
                Err(other) => {
                    tracing::warn!(
                        package = %deps_core::net_policy::redact_declaration_key(name),
                        error = %other,
                        "NuGet alternate-feed chain resolution halted on a transport error \
                         — not falling back to api.nuget.org or the next configured feed"
                    );
                    return Err(other.into_chain_halt());
                }
            }
        }

        last_miss
    }

    /// Resolves the service index once per process, retrying on the next call if
    /// resolution failed. `get_or_try_init` (not `get_or_init`) is load-bearing: it leaves
    /// the cell empty on `Err` so a transient failure does not permanently poison lookups,
    /// and it serializes concurrent initializers so a cold start with many dependencies
    /// does not stampede the index endpoint.
    async fn service_index(&self) -> Result<&ServiceIndex> {
        self.service_index
            .get_or_try_init(|| async {
                // FR-011, §3.9: the prefix is the declared source origin itself — no
                // resource has been resolved yet to derive a narrower one from.
                let declared = self
                    .declared_origin
                    .as_ref()
                    .ok_or_else(|| DepsError::InvalidUri(self.service_index_url.as_str().into()))?;
                let data = self.fetch(&self.service_index_url, declared).await?;
                let response: ServiceIndexResponse = deps_core::parse_json_checked(&data)?;
                ServiceIndex::resolve(&response, self.tier, &self.policy)
            })
            .await
    }

    /// Whether the service index is already resolved, so the next lookup costs one request less.
    #[must_use]
    pub fn has_service_index(&self) -> bool {
        self.service_index.get().is_some()
    }

    /// The versions of `name` from the flat container only, newest first, without the
    /// registration walk that adds publish times and deprecation.
    ///
    /// # Errors
    ///
    /// As [`Self::get_versions`].
    pub async fn flat_versions(&self, name: &str) -> Result<Vec<NuGetVersion>> {
        self.get_versions_needing(
            name,
            deps_core::FreshnessSettings::Disabled,
            RegistrationNeeds::Skip,
        )
        .await
    }

    /// Where the registration documents of `name` live, resolving the service index if needed;
    /// `None` when the feed exposes no registration hive.
    ///
    /// # Errors
    ///
    /// When the service index cannot be resolved, or `name` cannot be a URL path segment.
    pub async fn registration_files(&self, name: &str) -> Result<Option<RegistrationFiles>> {
        let name_segment = safe_name(name)?;
        let index = self.service_index().await?;
        Ok(index
            .registrations_base_url
            .as_ref()
            .map(|base| RegistrationFiles {
                index: registration_index_url(base.base(), name_segment),
                prefix: base.prefix().clone(),
            }))
    }

    /// Where the files of `name` `version` live, resolving the service index if needed.
    ///
    /// # Errors
    ///
    /// When the service index cannot be resolved, or `name` or `version` cannot be a URL path
    /// segment.
    pub async fn version_files(&self, name: &str, version: &str) -> Result<VersionFiles> {
        let id = safe_name(name)?.as_str().to_lowercase();
        let version = crate::version::normalize_version(version);
        let version = safe_name(&version)?.as_str().to_string();
        let registration = self.registration_files(name).await?;
        let index = self.service_index().await?;
        let directory = format!(
            "{}/{}/{}",
            index.package_base_address.base().trim_end_matches('/'),
            urlencoding::encode(&id),
            urlencoding::encode(&version),
        );
        Ok(VersionFiles {
            nuspec: format!("{directory}/{}.nuspec", urlencoding::encode(&id)),
            readme: format!("{directory}/readme"),
            prefix: index.package_base_address.prefix().clone(),
            registration,
        })
    }

    /// The registration index `body` of `files`, ready to be asked about releases.
    ///
    /// Pages whose URL lies outside the prefix of `files` are ignored: the feed chooses them.
    ///
    /// # Errors
    ///
    /// When `body` is not a registration index.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::sync::Arc;
    /// use deps_core::{HttpCache, net_policy::TrustedPrefix};
    /// use deps_nuget::{NuGetRegistry, RegistrationFiles};
    ///
    /// let registry = NuGetRegistry::new(Arc::new(HttpCache::new()));
    /// let files = RegistrationFiles {
    ///     index: "https://api.nuget.org/v3/registration/a/index.json".into(),
    ///     prefix: TrustedPrefix::parse("https://api.nuget.org/v3/registration").unwrap(),
    /// };
    ///
    /// assert!(registry.read_registration(&files, br#"{"items":[]}"#).is_ok());
    /// assert!(registry.read_registration(&files, b"<html>").is_err());
    /// ```
    pub fn read_registration(
        &self,
        files: &RegistrationFiles,
        body: &[u8],
    ) -> Result<Registration> {
        let index: RegistrationIndex = deps_core::parse_json_checked(body)?;
        let mut registration = Registration {
            releases: HashMap::new(),
            unread: Vec::new(),
            trust: self.replacement_trust(),
        };
        for page in index.items {
            match page.items {
                Some(entries) => registration.add(&entries),
                None => {
                    if url::Url::parse(&page.id).is_ok_and(|id| files.prefix.permits(&id)) {
                        registration.unread.push(UnreadPage {
                            lower: page.lower,
                            upper: page.upper,
                            url: page.id,
                        });
                    }
                }
            }
        }
        Ok(registration)
    }

    /// Fetches all available versions for `name` from the flat-container endpoint,
    /// sorted newest-first.
    ///
    /// Delegates to [`Self::get_versions_with`] with freshness disabled so the two
    /// paths cannot drift apart.
    ///
    /// # Errors
    ///
    /// Returns an error if the service index cannot be resolved or the flat-container
    /// request fails.
    pub async fn get_versions(&self, name: &str) -> Result<Vec<NuGetVersion>> {
        self.get_versions_with(name, deps_core::FreshnessSettings::Disabled)
            .await
    }

    /// Same as [`Self::get_versions`], but attaches [`NuGetVersion::published_at`]
    /// from the registration hive when `freshness.is_enabled()` and the feed exposes a
    /// `RegistrationsBaseUrl` resource.
    ///
    /// Takes [`deps_core::FreshnessSettings`] (not a bare `bool`) so this inherent method's
    /// signature matches `deps-cargo`'s and the `Registry` trait's `get_versions_with`
    /// exactly — the same name never means three different call shapes across crates (#834
    /// critic S1).
    ///
    /// The flat-container fetch (version list) and the registration-index fetch (for
    /// publish times) are independent once the service index is resolved, so they run
    /// concurrently via `tokio::join!` rather than sequentially — this matters because
    /// `complete_versions_generic` is a per-keystroke completion path and `HttpCache` has
    /// no TTL, so every call revalidates over the network.
    ///
    /// A registration-index fetch or parse failure degrades to no publish times, never to
    /// an error: the version list itself must be unaffected by a listing problem.
    ///
    /// Both fetches go through `HttpCache::get_cached_trusted_origin`, scoped to the
    /// resolved `PackageBaseAddress`/`RegistrationsBaseUrl` respectively — not just the
    /// external registration pages `publish_times_from_index` walks. Every *redirect* this
    /// method's requests can follow (index, flat container, registration index, and — down
    /// in `publish_times_from_index` — the page `@id`s the index itself supplies) is
    /// checked against its trusted prefix, since `get_cached_trusted_origin` selects a
    /// redirect-policy-scoped client — it does not itself validate the *initial* request
    /// URL. That initial URL's safety instead comes from `safe_name`, which gates `name`
    /// before `flat_container_url`/`registration_index_url` are ever called (#365 M5).
    ///
    /// # Errors
    ///
    /// Returns an error if the service index cannot be resolved or the flat-container
    /// request fails.
    #[tracing::instrument(skip_all, fields(package = %deps_core::net_policy::redact_declaration_key(name)), level = "debug")]
    pub async fn get_versions_with(
        &self,
        name: &str,
        freshness: deps_core::FreshnessSettings,
    ) -> Result<Vec<NuGetVersion>> {
        self.get_versions_needing(name, freshness, RegistrationNeeds::Walk)
            .await
    }

    /// Whether this client talks to the public registry, by tier or by its service index
    /// identity (a `NuGet.Config` may declare nuget.org explicitly).
    fn is_public_registry(&self) -> bool {
        matches!(self.tier, NuGetRegistryTier::Public)
            || is_public_registry_url(&self.service_index_url)
    }

    fn replacement_trust(&self) -> ReplacementTrust {
        if self.is_public_registry() {
            ReplacementTrust::PublicFeed
        } else {
            ReplacementTrust::PrivateFeed
        }
    }

    async fn get_versions_needing(
        &self,
        name: &str,
        freshness: deps_core::FreshnessSettings,
        needs: RegistrationNeeds,
    ) -> Result<Vec<NuGetVersion>> {
        let name_segment = safe_name(name)?;
        let index = self.service_index().await?;
        let flat_url = flat_container_url(index.package_base_address.base(), name_segment);
        let flat_prefix = index.package_base_address.prefix();
        let registration_base = match needs {
            RegistrationNeeds::Walk => index.registrations_base_url.as_ref(),
            RegistrationNeeds::Skip => None,
        };

        // Issue #561/#562, FR-012: both tiers route through `Self::fetch` (§3.9) — for a
        // `WorkspaceDeclared`-tier or credentialed source this is the origin-pinned,
        // connect-address-guarded transport (closing the residual risk the prior early return
        // here used to document); registration-hive enrichment (publish times, hover-only
        // unlisted markers) is no longer skipped for alternate feeds.
        if let Some(base) = registration_base {
            let registration_url = registration_index_url(base.base(), name_segment);
            let (flat_result, enrichment) = tokio::join!(
                self.fetch(&flat_url, flat_prefix),
                self.shared_registration_enrichment(name_segment, &registration_url, base.prefix()),
            );
            let mut versions = parse_flat_container(&flat_result?)?;
            if let Some(enrichment) = enrichment {
                if freshness.is_enabled() {
                    attach_publish_times(&mut versions, &enrichment.published);
                }
                attach_deprecations(
                    &mut versions,
                    enrichment.deprecations.clone(),
                    self.replacement_trust(),
                );
            }
            Ok(versions)
        } else {
            let data = self.fetch(&flat_url, flat_prefix).await?;
            parse_flat_container(&data)
        }
    }

    /// Walks the registration hive backwards from the last page, collecting `published`
    /// dates, unlisted markers and deprecations until at least [`HOVER_RECENT_VERSIONS`]
    /// entries and one stable (non-prerelease) entry have been examined.
    ///
    /// Pages are ordered ascending by version (mirroring the flat container's descending
    /// order in reverse), so the tail of `index.items` holds the most recent versions —
    /// exactly what hover renders. The stable entry requirement keeps the latest stable's
    /// deprecation reachable behind a run of trailing pre-releases. Terminates on whichever
    /// comes first: both targets met, the index exhausted (packages with fewer total
    /// versions than the target), or [`MAX_EXTERNAL_PAGE_FETCHES`] external pages fetched
    /// (a safety bound; real packages need at most one, per the live measurements this
    /// plan is based on).
    ///
    /// Never fails the caller: a malformed index, an unreachable page, or a page `@id`
    /// outside `prefix` all degrade to fewer (or zero) entries in the returned
    /// [`RegistrationEnrichment`].
    async fn registration_enrichment_from_index(
        &self,
        index_body: &[u8],
        prefix: &TrustedPrefix,
    ) -> RegistrationEnrichment {
        let mut enrichment = RegistrationEnrichment::default();
        let Ok(index) = deps_core::parse_json_checked::<RegistrationIndex>(index_body) else {
            return enrichment;
        };

        // Every page `@id` below is checked via `TrustedPrefix::permits` (origin equality plus
        // a path-segment-boundary prefix match, issue #795 S2), not a raw `str::starts_with`: a
        // raw prefix test would let a same-origin sibling page (`{prefix}EVIL/...`) slip past
        // this pre-check even though `Self::fetch`'s redirect-hop transport would still stop it
        // downstream. Inline `page.items` entries are part of the already-trusted index body
        // and need no `page.id` check.
        let mut collected = 0usize;
        let mut external_fetches = 0usize;

        for page in index.items.iter().rev() {
            if collected >= HOVER_RECENT_VERSIONS && enrichment.stable_seen {
                break;
            }

            match &page.items {
                Some(inline) => {
                    accumulate_catalog_entries(&mut enrichment, &mut collected, inline);
                }
                None => {
                    // A page `@id` outside the resolved registration base is skipped, not
                    // trusted — the feed chooses `@id` values. `Self::fetch`'s underlying
                    // transport additionally stops any redirect that would otherwise escape
                    // `prefix` after this initial check passes (S2/M2).
                    let is_trusted = url::Url::parse(&page.id).is_ok_and(|id| prefix.permits(&id));
                    if !is_trusted {
                        continue;
                    }
                    if external_fetches >= MAX_EXTERNAL_PAGE_FETCHES {
                        break;
                    }
                    external_fetches += 1;
                    let Ok(body) = self.fetch(&page.id, prefix).await else {
                        continue;
                    };
                    let Ok(parsed) = deps_core::parse_json_checked::<RegistrationPageBody>(&body)
                    else {
                        continue;
                    };
                    accumulate_catalog_entries(&mut enrichment, &mut collected, &parsed.items);
                }
            }
        }

        enrichment
    }

    /// Hover-only enrichment (D1, #451): returns the subset of `name`'s versions covered by the
    /// registration walk (the recent window plus the latest stable) that the registry
    /// currently reports as unlisted.
    ///
    /// Deliberately **not** wired into [`Self::get_versions_with`]/[`NuGetVersion`]:
    /// that shared path backs `get_versions_with`, which both hover *and*
    /// `complete_versions_generic` (completion) call, and its results also feed the
    /// per-document version cache that inlay hints and diagnostics render from. Threading
    /// `listed` through [`deps_core::Version::removal_status`] there would make an unlisted
    /// version silently vanish from completion suggestions too
    /// (`prepare_version_display_items` filters on `removal_status().blocks_resolution()`
    /// unconditionally) — the wrong tradeoff the spec calls out. This method is instead
    /// called only from [`crate::ecosystem::NuGetEcosystem`]'s `decorate_hover` decoration,
    /// so only a hover request ever pays for it.
    ///
    /// Degrades to an empty set (never an error) on any fetch/parse failure, or when the
    /// feed has no `RegistrationsBaseUrl` resource at all — hover must still render the
    /// ordinary version list rather than disappear because this optional decoration failed.
    ///
    /// # Errors
    ///
    /// Returns an error only if `name` is rejected as a dot-segment or the service index
    /// itself cannot be resolved — both of which also fail the hover response's main
    /// version fetch, so this never surfaces a *distinct* failure mode to the caller.
    #[tracing::instrument(skip_all, fields(package = %deps_core::net_policy::redact_declaration_key(name)), level = "debug")]
    pub async fn unlisted_versions(&self, name: &str) -> Result<HashSet<String>> {
        // Issue #562, FR-012: registration-hive enrichment is no longer skipped for
        // `WorkspaceDeclared`-tier feeds — routed through `Self::fetch` (§3.9) like every
        // other site, closing spec 035's NFR-003(3) residual risk.
        let name_segment = safe_name(name)?;
        let index = self.service_index().await?;
        let Some(base) = index.registrations_base_url.as_ref() else {
            return Ok(HashSet::new());
        };
        if let Some(cached) = self
            .unlisted_cache
            .get(&name_segment.as_str().to_lowercase())
        {
            return Ok(cached.clone());
        }
        let registration_url = registration_index_url(base.base(), name_segment);
        Ok(Box::pin(self.shared_registration_enrichment(
            name_segment,
            &registration_url,
            base.prefix(),
        ))
        .await
        .map(|enrichment| enrichment.unlisted.clone())
        .unwrap_or_default())
    }

    /// Fetches and walks `name`'s registration hive once for every concurrent caller: a caller
    /// arriving while a walk for the same package is in flight awaits its result instead of
    /// issuing its own requests. The result is not retained past the flight, so a later call
    /// walks afresh. Records the walk's unlisted set in [`Self::unlisted_cache`].
    ///
    /// `None` when the registration index could not be fetched (logged at debug level).
    async fn shared_registration_enrichment(
        &self,
        name_segment: SafePathSegment<'_>,
        registration_url: &str,
        prefix: &TrustedPrefix,
    ) -> Option<Arc<RegistrationEnrichment>> {
        let key = name_segment.as_str().to_lowercase();
        let flight = Arc::clone(
            self.registration_walks
                .entry(key.clone())
                .or_default()
                .value(),
        );
        let enrichment = flight
            .get_or_init(|| async {
                match self.fetch(registration_url, prefix).await {
                    Ok(body) => {
                        let enrichment =
                            self.registration_enrichment_from_index(&body, prefix).await;
                        self.unlisted_cache
                            .insert(key.clone(), enrichment.unlisted.clone());
                        Some(Arc::new(enrichment))
                    }
                    Err(e) => {
                        tracing::debug!(
                            package = %deps_core::net_policy::redact_declaration_key(&key),
                            error = %e,
                            "registration index fetch failed, publish times unavailable"
                        );
                        None
                    }
                }
            })
            .await
            .clone();
        self.registration_walks
            .remove_if(&key, |_, current| Arc::ptr_eq(current, &flight));
        enrichment
    }

    /// Finds the highest version of `name` matching `req` (exact pin, interval notation,
    /// or floating pattern). Prerelease versions are excluded unless `req` itself is
    /// prerelease-bearing.
    ///
    /// # Errors
    ///
    /// Returns an error if the service index cannot be resolved or the flat-container
    /// request fails.
    #[tracing::instrument(skip_all, fields(package = %deps_core::net_policy::redact_declaration_key(name), version = ?req), level = "debug")]
    pub async fn get_latest_matching(&self, name: &str, req: &str) -> Result<Option<NuGetVersion>> {
        let versions = self
            .get_versions_needing(
                name,
                deps_core::FreshnessSettings::Disabled,
                RegistrationNeeds::Skip,
            )
            .await?;
        Ok(pick_latest_matching(versions, req))
    }

    /// Searches the NuGet `SearchQueryService` for `query`, returning up to `limit` results.
    ///
    /// # Errors
    ///
    /// Returns an error if the service index cannot be resolved or the search request fails.
    #[tracing::instrument(skip_all, fields(query = %deps_core::net_policy::url_for_tracing(query)), level = "debug")]
    pub async fn search(&self, query: &str, limit: usize) -> Result<Vec<PackageInfo>> {
        let index = self.service_index().await?;
        // FR-016 (spec 035): a feed may omit `SearchQueryService` entirely (e.g. GitHub
        // Packages).
        let Some(search) = index.search_query_service.as_ref() else {
            return Ok(Vec::new());
        };
        let url = search_url(search.base(), query, limit);

        let data = self.fetch(&url, search.prefix()).await?;
        parse_search_response(&data, limit)
    }
}

/// Builds the flat-container version-enumeration URL for `name`.
///
/// The package id is lowercased (NuGet ids are case-insensitive and every V3 API path
/// segment is lowercased) and percent-encoded before being interpolated into the path.
/// Encoding is load-bearing, not cosmetic: an unencoded id lets a crafted
/// `PackageReference Include="..."` value inject path segments (`../../etc/passwd`
/// collapses dot-segments) or truncate the path at `#`/`?`/control characters, making
/// deps-lsp silently resolve and display a *different* real package's version data under
/// an attacker-chosen name.
pub(crate) fn flat_container_url(base: &str, name: SafePathSegment<'_>) -> String {
    let lower = name.as_str().to_lowercase();
    format!("{base}/{}/index.json", urlencoding::encode(&lower))
}

/// Builds the registration-hive index URL for `name`. Same lowercasing/encoding rationale
/// as [`flat_container_url`].
pub(crate) fn registration_index_url(base: &str, name: SafePathSegment<'_>) -> String {
    let lower = name.as_str().to_lowercase();
    format!("{base}/{}/index.json", urlencoding::encode(&lower))
}

/// Attaches `published_at` to each version whose string matches an entry in `times`.
///
/// A version present in `versions` but absent from `times` (or vice versa) is not an
/// error: it simply keeps/never gets a `published_at`. Order is untouched.
fn attach_publish_times(versions: &mut [NuGetVersion], times: &HashMap<String, PublishTime>) {
    for v in versions {
        v.published_at = times.get(v.version.as_str()).copied();
    }
}

/// Whether a feed's `alternatePackage` may be offered as a rename target.
///
/// A [`RegistryTrust`] cannot express this: the public registry has no declared-feed trust,
/// and a declared feed may still point at the public index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReplacementTrust {
    /// The public registry: the replacement is kept.
    PublicFeed,
    /// Any other feed: its `alternatePackage` is not a trusted rename target and is dropped.
    PrivateFeed,
}

/// Attaches each version's deprecation, dropping the replacement unless `trust` is
/// [`ReplacementTrust::PublicFeed`].
fn attach_deprecations(
    versions: &mut [NuGetVersion],
    mut deprecations: HashMap<String, deps_core::Deprecation>,
    trust: ReplacementTrust,
) {
    for v in versions {
        v.deprecation = deprecations.remove(v.version.as_str()).map(|mut found| {
            match trust {
                ReplacementTrust::PublicFeed => {}
                ReplacementTrust::PrivateFeed => found.replacement = None,
            }
            found
        });
    }
}

/// Per-package result of walking a slice of the registration hive: publish timestamps
/// keyed by version string, and the subset of examined versions the registry reports as
/// unlisted. See [`NuGetRegistry::registration_enrichment_from_index`].
#[derive(Debug, Default)]
struct RegistrationEnrichment {
    published: HashMap<String, PublishTime>,
    unlisted: HashSet<String>,
    deprecations: HashMap<String, deps_core::Deprecation>,
    /// Whether a non-prerelease entry was examined; the walk continues past
    /// [`HOVER_RECENT_VERSIONS`] until it is, so the latest stable's deprecation is found.
    stable_seen: bool,
}

/// Extracts publish times and unlisted markers from a page's catalog entries into
/// `enrichment`. A version is unlisted when the entry carries an explicit `"listed": false`,
/// or — for registrations that predate that field — when `published` is the unlisted
/// sentinel epoch (`<= 1970-01-01T00:00:00Z`); `published` itself still filters that same
/// sentinel out (and any unparseable timestamp) so it's never rendered as a bogus 126-year
/// age. Advances `collected` by the entry count regardless of what was extracted, since the
/// walk target in [`NuGetRegistry::registration_enrichment_from_index`] is "entries
/// examined", not "entries successfully timed".
fn accumulate_catalog_entries(
    enrichment: &mut RegistrationEnrichment,
    collected: &mut usize,
    entries: &[CatalogEntryWrapper],
) {
    for entry in entries {
        let ce = &entry.catalog_entry;
        if let Some(published) = ce.published_at().filter(|t| t.as_unix_secs() > 0) {
            enrichment.published.insert(ce.version.clone(), published);
        }

        if ce.is_unlisted() {
            enrichment.unlisted.insert(ce.version.clone());
        }

        enrichment.stable_seen |= !crate::version::is_prerelease(&ce.version);

        if let Some(found) = ce.deprecation.as_ref() {
            enrichment
                .deprecations
                .insert(ce.version.clone(), found.to_deprecation());
        }

        *collected += 1;
    }
}

/// Builds the `SearchQueryService` URL for `query`, limited to `limit` results.
///
/// `semVerLevel=2.0.0` is mandatory (spec §1) — omitting it silently hides every package
/// whose latest version uses a dotted prerelease label.
pub(crate) fn search_url(base: &str, query: &str, limit: usize) -> String {
    format!(
        "{base}?q={}&take={limit}&prerelease=false&semVerLevel=2.0.0",
        urlencoding::encode(query),
    )
}

/// Parses a flat-container `index.json` response into descending-sorted versions.
///
/// # Errors
///
/// Returns an error if `data` is not valid JSON matching the flat-container index shape.
pub(crate) fn parse_flat_container(data: &[u8]) -> Result<Vec<NuGetVersion>> {
    let parsed: FlatContainerIndex = deps_core::parse_json_checked(data)?;

    let mut versions = parsed.versions;
    // Sort locally, descending: the flat container's observed ascending order is not a
    // documented contract, so relying on `.reverse()` would silently corrupt "latest" if
    // the CDN/backend ever changes it (rev2, S3).
    versions.sort_by(|a, b| compare_versions(b, a));

    Ok(versions
        .into_iter()
        .map(|version| NuGetVersion {
            version: version.into(),
            published_at: None,
            deprecation: None,
        })
        .collect())
}

/// Benchmark-only re-export of [`parse_flat_container`]: `benches/nuget_benchmarks.rs` is
/// compiled as a separate crate (unlike a `#[cfg(test)]` unit test), so it cannot see the
/// `pub(crate)` original — mirrors `deps-core`'s `HttpCache::get_for_bench` naming and
/// `test-util` gate (#835 M1).
///
/// # Errors
///
/// Same as [`parse_flat_container`].
#[cfg(feature = "test-util")]
#[doc(hidden)]
pub fn parse_flat_container_for_bench(data: &[u8]) -> Result<Vec<NuGetVersion>> {
    parse_flat_container(data)
}

/// Picks the highest version matching `req` from an already-fetched, descending-sorted
/// version list. `req` is treated as `"*"` when empty. Prerelease versions are excluded
/// unless `req` itself is prerelease-bearing (contains `-`) or is a floating pattern whose
/// own prerelease inclusion is handled by `crate::version::resolve_float`.
///
/// Under an existence-check wildcard (`req` trimmed is `""` or `"*"`), a normal match that
/// comes up empty falls back to [`deps_core::select_latest_for_existence`] so a
/// prerelease-only package still reports its newest version instead of `None` — see that
/// function's doc comment for the 3-rung contract. Non-wildcard requirements (e.g.
/// `"*-*"`, `"1.*"`) are unaffected: this fallback never fires for them.
fn pick_latest_matching(versions: Vec<NuGetVersion>, req: &str) -> Option<NuGetVersion> {
    if versions.is_empty() {
        return None;
    }

    let req = if req.is_empty() { "*" } else { req };

    let matched = if crate::version::is_floating(req) {
        let strings: Vec<String> = versions.iter().map(|v| v.version.to_string()).collect();
        crate::version::resolve_float(&strings, req).map(|v| NuGetVersion {
            version: v.into(),
            published_at: None,
            deprecation: None,
        })
    } else {
        let req_is_prerelease_bearing = req.contains('-');
        versions
            .iter()
            .find(|v| {
                crate::version::satisfies(v.version.as_str(), req)
                    && (req_is_prerelease_bearing
                        || !crate::version::is_prerelease(v.version.as_str()))
            })
            .cloned()
    };

    matched.or_else(|| {
        if deps_core::is_existence_wildcard_str(req) {
            let idx = deps_core::select_latest_for_existence(&versions, |v| {
                v as &dyn deps_core::Version
            })?;
            versions.get(idx).cloned()
        } else {
            None
        }
    })
}

/// The index [`NuGetRegistry`]'s selection picks among `versions` for `req`.
///
/// `parsed_at` supplies the parse of the version at an index, so a caller that already holds it
/// pays no second parse.
fn select_among<'a>(
    versions: &'a [Box<dyn deps_core::Version>],
    req: &deps_core::VersionReq,
    parsed_at: impl Fn(usize, &str) -> Cow<'a, ParsedVersion>,
) -> Option<usize> {
    if versions.is_empty() {
        return None;
    }
    let req_str = req.as_str();
    let req_str = if req_str.is_empty() { "*" } else { req_str };
    let strings = || {
        versions
            .iter()
            .map(|v| v.version_string().as_str())
            .enumerate()
    };

    let matched = if crate::version::is_floating(req_str) {
        crate::version::parse_float(req_str).and_then(|float| {
            let candidates = strings().map(|(i, version)| (version, parsed_at(i, version)));
            crate::version::highest_float_match(candidates, &float)
        })
    } else {
        let req_is_prerelease_bearing = req_str.contains('-');
        crate::version::parse_range(req_str).and_then(|range| {
            strings()
                .find(|&(i, version)| {
                    crate::version::range_contains_parsed(&parsed_at(i, version), &range)
                        && (req_is_prerelease_bearing || !crate::version::is_prerelease(version))
                })
                .map(|(i, _)| i)
        })
    };

    matched.or_else(|| {
        deps_core::is_existence_wildcard_str(req_str)
            .then(|| deps_core::select_latest_for_existence(versions, |v| v.as_ref()))
            .flatten()
    })
}

/// A version list parsed once for repeated selections.
struct ParsedSelection<'a> {
    versions: &'a [Box<dyn deps_core::Version>],
    parsed: Vec<ParsedVersion>,
}

impl deps_core::PreparedSelection for ParsedSelection<'_> {
    fn select(
        &self,
        range: std::ops::Range<usize>,
        req: &deps_core::VersionReq,
        _selection_context: &deps_core::SelectionContext,
    ) -> Option<usize> {
        let versions = self.versions.get(range.clone())?;
        let parsed = self.parsed.get(range)?;
        select_among(versions, req, |i, version| {
            parsed
                .get(i)
                .map_or_else(|| Cow::Owned(ParsedVersion::parse(version)), Cow::Borrowed)
        })
    }
}

fn parse_search_response(data: &[u8], limit: usize) -> Result<Vec<PackageInfo>> {
    let response: SearchResponse = deps_core::parse_json_checked(data)?;

    Ok(response
        .data
        .into_iter()
        .take(limit)
        .map(|d| PackageInfo {
            name: d.id.into(),
            description: d.description,
            repository: d.project_url,
            documentation: None,
            latest_version: d.version.unwrap_or_default().into(),
        })
        .collect())
}

impl deps_core::Registry for NuGetRegistry {
    deps_core::impl_registry_versions_method!(get_versions);

    fn get_latest_matching<'a>(
        &'a self,
        name: &'a deps_core::PackageName,
        req: &'a deps_core::VersionReq,
        selection_context: &'a deps_core::SelectionContext,
    ) -> deps_core::ecosystem::BoxFuture<'a, Result<Option<Box<dyn deps_core::Version>>>> {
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

    /// Dispatches by `source` (issue #523): an `AlternateRegistry` whose index has a
    /// registered client routes through `Self::get_versions_chained`; one with **no**
    /// registered client is `PackageNotFound`, never a fall back to api.nuget.org (falling
    /// back would send a private package name to the public registry — the dependency
    /// confusion leak this feature closes). Every other source keeps today's public-registry
    /// path unchanged.
    fn fetch_versions<'a>(
        &'a self,
        query: deps_core::VersionQuery<'a>,
    ) -> deps_core::ecosystem::BoxFuture<'a, Result<Vec<Box<dyn deps_core::Version>>>> {
        let name = query.name;
        Box::pin(async move {
            match self.route(query.source) {
                NuGetRoute::Chain(client) => {
                    let versions = client.get_versions_chained(name.as_str()).await?;
                    Ok(versions
                        .into_iter()
                        .map(|v| Box::new(v) as Box<dyn deps_core::Version>)
                        .collect())
                }
                NuGetRoute::Public => {
                    let versions = self
                        .get_versions_with(name.as_str(), query.freshness)
                        .await?;
                    Ok(versions
                        .into_iter()
                        .map(|v| Box::new(v) as Box<dyn deps_core::Version>)
                        .collect())
                }
                NuGetRoute::Unregistered => {
                    Err(deps_core::registry::alternate_not_registered(name))
                }
            }
        })
    }

    fn endpoint_for(
        &self,
        _name: &deps_core::PackageName,
        source: &DependencySource,
    ) -> RegistryEndpoint {
        match self.route(source) {
            NuGetRoute::Public => self.endpoint(),
            NuGetRoute::Chain(client) => client.endpoint(),
            NuGetRoute::Unregistered => RegistryEndpoint::Unresolved,
        }
    }

    /// `fetch_versions`'s `get_latest_matching`-shaped counterpart — same dispatch, same
    /// "never fall back to api.nuget.org for an unregistered `AlternateRegistry`" invariant.
    /// The winning hop (first hop with a non-empty version list, chosen once by
    /// `Self::get_versions_chained`) is where `req` is matched — a hop with no match is
    /// terminal (`Ok(None)`), not a trigger to search later hops for a "better" match.
    fn get_latest_matching_from<'a>(
        &'a self,
        name: &'a deps_core::PackageName,
        source: &'a DependencySource,
        req: &'a deps_core::VersionReq,
        selection_context: &'a deps_core::SelectionContext,
    ) -> deps_core::ecosystem::BoxFuture<'a, Result<Option<Box<dyn deps_core::Version>>>> {
        Box::pin(async move {
            match self.route(source) {
                NuGetRoute::Chain(client) => {
                    let versions: Vec<Box<dyn deps_core::Version>> = client
                        .get_versions_chained(name.as_str())
                        .await?
                        .into_iter()
                        .map(|v| Box::new(v) as Box<dyn deps_core::Version>)
                        .collect();
                    let idx = client.select_latest_matching(&versions, req, selection_context);
                    Ok(idx.and_then(|i| versions.into_iter().nth(i)))
                }
                NuGetRoute::Public => {
                    let version = self
                        .get_latest_matching(name.as_str(), req.as_str())
                        .await?;
                    Ok(version.map(|v| Box::new(v) as Box<dyn deps_core::Version>))
                }
                NuGetRoute::Unregistered => {
                    Err(deps_core::registry::alternate_not_registered(name))
                }
            }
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
        selection_context: &deps_core::SelectionContext,
    ) -> Option<usize> {
        #[cfg(test)]
        deps_core::test_util::SelectionContextCapture::record(selection_context);
        #[cfg(not(test))]
        let _ = selection_context;
        select_among(versions, req, |_, version| {
            Cow::Owned(ParsedVersion::parse(version))
        })
    }

    fn prepare_selection<'a>(
        &'a self,
        versions: &'a [Box<dyn deps_core::Version>],
    ) -> Box<dyn deps_core::PreparedSelection + 'a> {
        Box::new(ParsedSelection {
            versions,
            parsed: versions
                .iter()
                .map(|v| ParsedVersion::parse(v.version_string().as_str()))
                .collect(),
        })
    }

    // `Version::removal_status` uses the trait's default `Available` (no override in
    // `types.rs`) — `get_versions`/`get_latest_matching` (this trait's freshness-blind
    // entry points, per `reports_yanked`'s own contract) always resolve through the flat
    // container, which carries no `listed` flag, so `removal_status()` can never reflect
    // real registry data there (#233). `Self::unlisted_versions` (D1, #451) is a
    // separate, hover-only enrichment that deliberately bypasses `Version` entirely —
    // see its doc comment — so it does not change this answer.
    fn reports_yanked(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{DeclaredNuGetFeed, NuGetFeedKind};
    use deps_core::net_policy::OperatorRegistries;

    fn workspace_feed(raw: &str, policy: &RegistryAccessPolicy) -> DeclaredNuGetFeed {
        OperatorRegistries::default()
            .classify::<NuGetFeedKind>(raw, raw, policy)
            .unwrap()
    }
    use std::assert_matches;

    fn freshness(enabled: bool) -> deps_core::FreshnessSettings {
        if enabled {
            deps_core::FreshnessSettings::default()
        } else {
            deps_core::FreshnessSettings::Disabled
        }
    }

    fn service_index_body(package_base_address: &str, search_query_service: &str) -> String {
        format!(
            r#"{{
                "version": "3.0.0",
                "resources": [
                    {{"@id": "{package_base_address}", "@type": "PackageBaseAddress/3.0.0"}},
                    {{"@id": "{search_query_service}", "@type": "SearchQueryService/3.5.0"}}
                ]
            }}"#
        )
    }

    fn service_index_body_with_registrations(
        package_base_address: &str,
        search_query_service: &str,
        registrations_base_url: &str,
    ) -> String {
        format!(
            r#"{{
                "version": "3.0.0",
                "resources": [
                    {{"@id": "{package_base_address}", "@type": "PackageBaseAddress/3.0.0"}},
                    {{"@id": "{search_query_service}", "@type": "SearchQueryService/3.5.0"}},
                    {{"@id": "{registrations_base_url}", "@type": "RegistrationsBaseUrl/3.6.0"}}
                ]
            }}"#
        )
    }

    #[test]
    fn registration_matches_any_spelling_and_drops_a_private_feeds_replacement() {
        let files = RegistrationFiles {
            index: "https://feed.example/v3/registration/a/index.json".into(),
            prefix: TrustedPrefix::parse("https://feed.example/v3/registration").unwrap(),
        };
        let body = br#"{"items":[{"items":[{"catalogEntry":{"version":"1.2.0-Beta+build",
            "deprecation":{"reasons":["Legacy"],"alternatePackage":{"id":"Widget.Next"}}}}]},
            {"lower":"2.0.0","upper":"3.0.0","@id":"https://elsewhere.example/page.json"}]}"#;
        let public = NuGetRegistry::new(Arc::new(HttpCache::new()));
        let private = workspace_client("https://feed.example/v3", &all_policy());

        for (registry, replacement) in [(public, Some("Widget.Next")), (private, None)] {
            let registration = registry.read_registration(&files, body).unwrap();

            let IndexedRelease::Known(status) = registration.release("1.2-beta") else {
                panic!("1.2-beta is on the inline page");
            };
            let found = status.deprecation.as_ref().unwrap().replacement.as_ref();
            assert_eq!(found.map(deps_core::ReplacementName::as_str), replacement);
            assert_eq!(registration.release("2.0.0"), IndexedRelease::Absent);
        }
    }

    #[test]
    fn test_package_url() {
        assert_eq!(
            package_url("Newtonsoft.Json"),
            "https://www.nuget.org/packages/Newtonsoft.Json"
        );
    }

    #[test]
    fn test_package_url_encodes_malicious_name() {
        let url = package_url("evil](https://evil.example)[pkg");
        assert!(!url.contains('('));
        assert!(!url.contains(')'));
        assert!(!url.contains('['));
        assert!(!url.contains(']'));
    }

    // #758: `test_package_url_encodes_newline_autolink_and_percent` (narrower
    // newline/autolink/percent subset) was removed here — `NuGetFormatter::package_url`
    // delegates straight to this crate's own `package_url`, so it's already exercised with
    // the full `deps_core::conformance::HOSTILE_DISPLAY_LINK_PAYLOAD` by `deps-lsp`'s
    // Layer-1 `EcosystemId::ALL` loop (`crates/deps-lsp/src/lib.rs`), unlike
    // `deps-deno`'s same-named test (kept — see that crate's handoff note: deno's
    // `jsr_package_url` two-arg function is not reachable through
    // `Ecosystem::formatter().package_url()`, so Layer-1 never exercises it).

    #[test]
    fn test_package_url_empty_name() {
        assert_eq!(package_url(""), "https://www.nuget.org/packages/");
    }

    #[test]
    fn test_flat_container_url_lowercases_and_encodes() {
        assert_eq!(
            flat_container_url(
                "https://api.nuget.org/v3-flatcontainer",
                SafePathSegment::new("Newtonsoft.Json").unwrap()
            ),
            "https://api.nuget.org/v3-flatcontainer/newtonsoft.json/index.json"
        );
    }

    #[test]
    fn test_flat_container_url_encodes_path_traversal_attempt() {
        // A crafted `Include="../../../../etc/passwd"` must not produce raw dot-segments
        // that a URL-parsing layer could collapse across path boundaries.
        let url = flat_container_url(
            "https://api.nuget.org/v3-flatcontainer",
            SafePathSegment::new("../../../../etc/passwd").unwrap(),
        );
        assert_eq!(
            url,
            "https://api.nuget.org/v3-flatcontainer/..%2F..%2F..%2F..%2Fetc%2Fpasswd/index.json"
        );
        assert!(
            !url.contains("/../"),
            "raw path traversal segment leaked into URL: {url}"
        );
    }

    #[test]
    fn test_flat_container_url_encodes_fragment_and_query_delimiters() {
        // '#'/'?' must not be able to truncate the path and silently resolve as a
        // different, shorter package name.
        assert_eq!(
            flat_container_url(
                "https://api.nuget.org/v3-flatcontainer",
                SafePathSegment::new("Foo#x").unwrap()
            ),
            "https://api.nuget.org/v3-flatcontainer/foo%23x/index.json"
        );
        assert_eq!(
            flat_container_url(
                "https://api.nuget.org/v3-flatcontainer",
                SafePathSegment::new("Foo?x=1").unwrap()
            ),
            "https://api.nuget.org/v3-flatcontainer/foo%3Fx%3D1/index.json"
        );
    }

    #[test]
    fn test_flat_container_url_encodes_control_characters() {
        let url = flat_container_url(
            "https://api.nuget.org/v3-flatcontainer",
            SafePathSegment::new("Foo\tBar").unwrap(),
        );
        assert_eq!(
            url,
            "https://api.nuget.org/v3-flatcontainer/foo%09bar/index.json"
        );
    }

    #[test]
    fn test_safe_name_rejects_bare_dot_dot() {
        assert!(safe_name("..").is_err());
    }

    #[test]
    fn test_safe_name_rejects_bare_dot() {
        assert!(safe_name(".").is_err());
    }

    #[test]
    fn test_safe_name_accepts_normal_names() {
        assert!(safe_name("Newtonsoft.Json").is_ok());
    }

    // A `flat_container_url("https://api.nuget.org/v3-flatcontainer", "..")` call
    // demonstrating the vulnerability `safe_name` exists to prevent used to live here — it no
    // longer compiles: `flat_container_url` only accepts a `SafePathSegment`, which only
    // `safe_name` can construct, so calling the sink with an unchecked `name` is now a
    // compile error rather than a runtime-tested invariant.

    /// #365 regression sweep: exercises the real production `safe_name` gate and
    /// `flat_container_url` sink together against the shared adversarial input set,
    /// guarding against a 6th recurrence of the dot-segment defect class in this crate.
    #[test]
    fn test_flat_container_url_dot_segment_sweep() {
        deps_core::test_util::assert_dot_segment_gated_or_contained(
            |seg| {
                safe_name(seg)
                    .ok()
                    .map(|name| flat_container_url("https://api.nuget.org/v3-flatcontainer", name))
            },
            "api.nuget.org",
            "/v3-flatcontainer/",
        );
    }

    #[test]
    fn test_search_url_includes_mandatory_semver_level_and_prerelease_false() {
        let url = search_url("https://azuresearch-usnc.nuget.org/query", "json", 10);
        assert_eq!(
            url,
            "https://azuresearch-usnc.nuget.org/query?q=json&take=10&prerelease=false&semVerLevel=2.0.0"
        );
    }

    #[test]
    fn test_search_url_encodes_query() {
        let url = search_url("https://azuresearch-usnc.nuget.org/query", "a b&c", 5);
        assert!(url.contains("q=a%20b%26c"), "query not encoded: {url}");
    }

    fn public_policy() -> RegistryAccessPolicy {
        RegistryAccessPolicy::default()
    }

    #[test]
    fn test_service_index_resolve_success() {
        let response: ServiceIndexResponse = serde_json::from_str(&service_index_body(
            "https://api.nuget.org/v3-flatcontainer/",
            "https://azuresearch-usnc.nuget.org/query",
        ))
        .unwrap();
        let index =
            ServiceIndex::resolve(&response, NuGetRegistryTier::Public, &public_policy()).unwrap();
        assert_eq!(
            index.package_base_address.base(),
            "https://api.nuget.org/v3-flatcontainer"
        );
        assert_eq!(
            index.search_query_service.as_ref().map(IndexResource::base),
            Some("https://azuresearch-usnc.nuget.org/query")
        );
    }

    /// A non-https `@id` in the public registry's own (registry-supplied) service index is a bad
    /// feed (transient parse error), never a user-facing `InsecureScheme` configuration fault.
    #[test]
    fn test_service_index_resolve_public_tier_refuses_a_non_https_id_as_a_transient_parse_error() {
        let response: ServiceIndexResponse = serde_json::from_str(&service_index_body(
            "http://api.nuget.org/v3-flatcontainer/",
            "https://azuresearch-usnc.nuget.org/query",
        ))
        .unwrap();

        let error = ServiceIndex::resolve(&response, NuGetRegistryTier::Public, &public_policy())
            .unwrap_err();

        assert_matches!(error, DepsError::ParseError { .. }, "{error:?}");
        assert_eq!(error.fetch_failure(), deps_core::FetchFailure::Transient);
    }

    #[test]
    fn test_service_index_resolve_missing_resource_errors() {
        let response: ServiceIndexResponse = serde_json::from_str(
            r#"{"version": "3.0.0", "resources": [{"@id": "https://x", "@type": "SomeOtherType"}]}"#,
        )
        .unwrap();
        assert!(
            ServiceIndex::resolve(&response, NuGetRegistryTier::Public, &public_policy()).is_err()
        );
    }

    #[test]
    fn test_service_index_search_query_service_fallback() {
        let response: ServiceIndexResponse = serde_json::from_str(
            r#"{"version": "3.0.0", "resources": [
                {"@id": "https://flat/", "@type": "PackageBaseAddress/3.0.0"},
                {"@id": "https://search/", "@type": "SearchQueryService"}
            ]}"#,
        )
        .unwrap();
        let index =
            ServiceIndex::resolve(&response, NuGetRegistryTier::Public, &public_policy()).unwrap();
        assert_eq!(
            index.search_query_service.as_ref().map(IndexResource::base),
            Some("https://search")
        );
    }

    /// R5: a JSON-LD `@type` array must still resolve the resource, not fail the document.
    #[test]
    fn test_service_index_resolve_type_as_array() {
        let response: ServiceIndexResponse = serde_json::from_str(
            r#"{"version": "3.0.0", "resources": [
                {"@id": "https://flat/", "@type": ["PackageBaseAddress/3.0.0", "Other"]},
                {"@id": "https://search/", "@type": "SearchQueryService"}
            ]}"#,
        )
        .unwrap();
        let index =
            ServiceIndex::resolve(&response, NuGetRegistryTier::Public, &public_policy()).unwrap();
        assert_eq!(index.package_base_address.base(), "https://flat");
    }

    /// R5: a malformed non-string `@type` scalar must degrade to "doesn't match", not fail
    /// deserialization of the whole document.
    #[test]
    fn test_service_index_resolve_type_malformed_scalar_degrades() {
        let response: ServiceIndexResponse = serde_json::from_str(
            r#"{"version": "3.0.0", "resources": [
                {"@id": "https://malformed/", "@type": 123},
                {"@id": "https://flat/", "@type": "PackageBaseAddress/3.0.0"},
                {"@id": "https://search/", "@type": "SearchQueryService"}
            ]}"#,
        )
        .unwrap();
        let index =
            ServiceIndex::resolve(&response, NuGetRegistryTier::Public, &public_policy()).unwrap();
        assert_eq!(index.package_base_address.base(), "https://flat");
    }

    /// #662: a `@type` array with no string element at all (the
    /// [`deps_core::json_helpers::deserialize_string_or_string_array`] `None` row) must still
    /// degrade to "doesn't match any type we look for" via `unwrap_or_default()`, exactly like
    /// every other malformed shape — the one truth-table row not otherwise covered by NuGet's
    /// existing tests.
    #[test]
    fn test_service_index_resolve_type_array_of_non_strings_degrades() {
        let response: ServiceIndexResponse = serde_json::from_str(
            r#"{"version": "3.0.0", "resources": [
                {"@id": "https://malformed/", "@type": [7, 8]},
                {"@id": "https://flat/", "@type": "PackageBaseAddress/3.0.0"},
                {"@id": "https://search/", "@type": "SearchQueryService"}
            ]}"#,
        )
        .unwrap();
        // Pins that the malformed resource is *retained* with an empty type list (this
        // test's intent), not silently dropped by `deserialize_resources`'s per-entry
        // `.ok()` fallback, which would also leave `package_base_address` resolvable.
        assert_eq!(response.resources.len(), 3);
        let index =
            ServiceIndex::resolve(&response, NuGetRegistryTier::Public, &public_policy()).unwrap();
        assert_eq!(index.package_base_address.base(), "https://flat");
    }

    /// R5: a resource with a missing `@id` must be skipped, not crash resolution.
    #[test]
    fn test_service_index_resolve_missing_id_skipped() {
        let response: ServiceIndexResponse = serde_json::from_str(
            r#"{"version": "3.0.0", "resources": [
                {"@type": "PackageBaseAddress/3.0.0"},
                {"@id": "https://flat/", "@type": "PackageBaseAddress/3.0.0"},
                {"@id": "https://search/", "@type": "SearchQueryService"}
            ]}"#,
        )
        .unwrap();
        let index =
            ServiceIndex::resolve(&response, NuGetRegistryTier::Public, &public_policy()).unwrap();
        assert_eq!(index.package_base_address.base(), "https://flat");
    }

    /// FR-016: a feed omitting `SearchQueryService` entirely must resolve — this is a real
    /// GitHub Packages shape, not an error.
    #[test]
    fn test_service_index_resolve_no_search_query_service_is_none() {
        let response: ServiceIndexResponse = serde_json::from_str(
            r#"{"version": "3.0.0", "resources": [
                {"@id": "https://flat/", "@type": "PackageBaseAddress/3.0.0"}
            ]}"#,
        )
        .unwrap();
        let index =
            ServiceIndex::resolve(&response, NuGetRegistryTier::Public, &public_policy()).unwrap();
        assert!(index.search_query_service.is_none());
    }

    /// Q3: for a `WorkspaceDeclared`-tier feed, a `PackageBaseAddress` resolving to a
    /// policy-blocked host class must fail the whole feed (fail closed), not be silently
    /// trusted the way the `Public` tier is.
    #[test]
    fn test_service_index_resolve_workspace_tier_blocks_disallowed_package_base_address() {
        let response: ServiceIndexResponse = serde_json::from_str(
            r#"{"version": "3.0.0", "resources": [
                {"@id": "https://10.0.0.5/flat", "@type": "PackageBaseAddress/3.0.0"}
            ]}"#,
        )
        .unwrap();
        let policy =
            RegistryAccessPolicy::new(deps_core::net_policy::WorkspaceRegistryAccess::PublicOnly);
        assert!(
            ServiceIndex::resolve(
                &response,
                NuGetRegistryTier::Declared(RegistryTrust::WorkspaceDeclared),
                &policy
            )
            .is_err()
        );
    }

    /// Spec 084: a trusted feed skips the workspace policy, so a private `@id` is accepted under
    /// `off`, but the never-a-registry floor still applies to every resource.
    #[test]
    fn test_service_index_resolve_trusted_tier_skips_policy_but_keeps_the_floor() {
        let trusted = NuGetRegistryTier::Declared(RegistryTrust::Trusted);
        let off = RegistryAccessPolicy::new(deps_core::net_policy::WorkspaceRegistryAccess::Off);
        let parse = |body: &str| -> ServiceIndexResponse { serde_json::from_str(body).unwrap() };

        let private = parse(
            r#"{"version": "3.0.0", "resources": [
                {"@id": "https://10.0.0.5/flat", "@type": "PackageBaseAddress/3.0.0"}
            ]}"#,
        );
        assert!(ServiceIndex::resolve(&private, trusted, &off).is_ok());

        for host in [
            "169.254.169.254",
            "127.0.0.1",
            "0.0.0.0",
            "[::ffff:127.0.0.1]",
            "[::1]",
        ] {
            let flat = parse(&format!(
                r#"{{"version": "3.0.0", "resources": [
                    {{"@id": "https://{host}/flat", "@type": "PackageBaseAddress/3.0.0"}}
                ]}}"#
            ));
            assert!(
                ServiceIndex::resolve(&flat, trusted, &off).is_err(),
                "PackageBaseAddress at {host}"
            );

            let optional = parse(&format!(
                r#"{{"version": "3.0.0", "resources": [
                    {{"@id": "https://feed.example/flat", "@type": "PackageBaseAddress/3.0.0"}},
                    {{"@id": "https://{host}/reg", "@type": "RegistrationsBaseUrl/3.6.0"}}
                ]}}"#
            ));
            let index = ServiceIndex::resolve(&optional, trusted, &off).unwrap();
            assert!(
                index.registrations_base_url.is_none(),
                "registrations at {host}"
            );
        }
    }

    /// Q3: a blocked `RegistrationsBaseUrl` degrades to absent rather than failing the feed.
    #[test]
    fn test_service_index_resolve_workspace_tier_degrades_blocked_registrations_base() {
        let response: ServiceIndexResponse = serde_json::from_str(
            r#"{"version": "3.0.0", "resources": [
                {"@id": "https://feed.example/flat", "@type": "PackageBaseAddress/3.0.0"},
                {"@id": "https://10.0.0.5/reg", "@type": "RegistrationsBaseUrl/3.6.0"}
            ]}"#,
        )
        .unwrap();
        let policy =
            RegistryAccessPolicy::new(deps_core::net_policy::WorkspaceRegistryAccess::PublicOnly);
        let index = ServiceIndex::resolve(
            &response,
            NuGetRegistryTier::Declared(RegistryTrust::WorkspaceDeclared),
            &policy,
        )
        .unwrap();
        assert!(index.registrations_base_url.is_none());
    }

    #[test]
    fn test_parse_flat_container_sorted_descending() {
        let data = br#"{"versions": ["12.0.1", "13.0.3", "13.0.0-beta1"]}"#;
        let versions = parse_flat_container(data).unwrap();
        let strings: Vec<&str> = versions.iter().map(|v| v.version.as_str()).collect();
        assert_eq!(strings, vec!["13.0.3", "13.0.0-beta1", "12.0.1"]);
    }

    #[test]
    fn test_parse_flat_container_empty() {
        let data = br#"{"versions": []}"#;
        let versions = parse_flat_container(data).unwrap();
        assert!(versions.is_empty());
    }

    #[test]
    fn test_parse_flat_container_invalid_json_errors() {
        assert!(parse_flat_container(b"not json").is_err());
    }

    #[test]
    fn test_parse_search_response() {
        let data = br#"{"totalHits": 1, "data": [{"id": "Newtonsoft.Json", "version": "13.0.3", "description": "JSON framework", "projectUrl": "https://example.com"}]}"#;
        let results = parse_search_response(data, 10).unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].name, "Newtonsoft.Json");
        assert_eq!(results[0].latest_version, "13.0.3");
        assert_eq!(
            results[0].repository.as_deref(),
            Some("https://example.com")
        );
    }

    #[test]
    fn test_parse_search_response_respects_limit() {
        let data = br#"{"totalHits": 2, "data": [
            {"id": "A", "version": "1.0.0"},
            {"id": "B", "version": "2.0.0"}
        ]}"#;
        let results = parse_search_response(data, 1).unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].name, "A");
    }

    // #758: the shared JSON-nesting-depth cap, replacing the missing
    // test_search_response_nesting_at/over_max_depth family for NuGet's SearchQueryService
    // response parsing.
    deps_core::json_depth_conformance! {
        mod nuget_search_response_json_depth_conformance;
        parse: |bytes: &[u8]| parse_search_response(bytes, 20);
        wrap: |nested: &str| format!(r#"{{"data": [], "extra": {nested}}}"#);
    }

    fn v(s: &str) -> NuGetVersion {
        NuGetVersion {
            version: s.into(),
            published_at: None,
            deprecation: None,
        }
    }

    #[test]
    fn test_pick_latest_matching_wildcard_excludes_prerelease() {
        let versions = vec![v("1.0.0"), v("1.1.0-rc.1")];
        let latest = pick_latest_matching(versions, "*");
        assert_eq!(latest.unwrap().version, "1.0.0");
    }

    #[test]
    fn test_pick_latest_matching_empty_req_behaves_like_wildcard() {
        let versions = vec![v("1.0.0"), v("1.1.0-rc.1")];
        let latest = pick_latest_matching(versions, "");
        assert_eq!(latest.unwrap().version, "1.0.0");
    }

    #[test]
    fn test_pick_latest_matching_exact_pin() {
        let versions = vec![v("1.0.1"), v("1.0.0")];
        let matched = pick_latest_matching(versions, "[1.0.0]");
        assert_eq!(matched.unwrap().version, "1.0.0");
    }

    #[test]
    fn test_pick_latest_matching_floating_prefix() {
        let versions = vec![v("1.2.0"), v("1.1.5"), v("1.1.0")];
        let matched = pick_latest_matching(versions, "1.1.*");
        assert_eq!(matched.unwrap().version, "1.1.5");
    }

    #[test]
    fn test_pick_latest_matching_prerelease_bearing_requirement_allows_prerelease() {
        let versions = vec![v("1.0.0-rc.2"), v("0.9.0")];
        let matched = pick_latest_matching(versions, "[1.0.0-rc.2]");
        assert_eq!(matched.unwrap().version, "1.0.0-rc.2");
    }

    #[test]
    fn test_pick_latest_matching_empty_versions_returns_none() {
        assert!(pick_latest_matching(vec![], "*").is_none());
    }

    #[test]
    fn test_pick_latest_matching_no_match_returns_none() {
        let versions = vec![v("2.0.0")];
        assert!(pick_latest_matching(versions, "[1.0.0]").is_none());
    }

    /// Regression for #423: a package whose only releases so far are all prerelease must
    /// still resolve under a wildcard requirement — matching `deps-cargo`/`deps-composer`'s
    /// existence-check behavior — instead of `pick_latest_matching` returning `None`.
    #[test]
    fn test_pick_latest_matching_wildcard_prerelease_only_still_resolves() {
        let versions = vec![v("2.0.0-beta2"), v("2.0.0-beta1")];
        let matched = pick_latest_matching(versions, "*");
        assert_eq!(matched.unwrap().version, "2.0.0-beta2");
    }

    /// Regression for #423: empty `req` is treated as `"*"`, so it must also rescue a
    /// prerelease-only package instead of returning `None`.
    #[test]
    fn test_pick_latest_matching_empty_req_prerelease_only_still_resolves() {
        let versions = vec![v("2.0.0-beta2"), v("2.0.0-beta1")];
        let matched = pick_latest_matching(versions, "");
        assert_eq!(matched.unwrap().version, "2.0.0-beta2");
    }

    /// Regression guard for #423: `"*-*"` is prerelease-bearing but not an existence-check
    /// wildcard (`is_existence_wildcard_str` requires trimmed `""`/`"*"`), so it must keep
    /// resolving via `resolve_float`'s own best-match logic, unaffected by the new fallback.
    #[test]
    fn test_pick_latest_matching_prerelease_bearing_wildcard_unaffected_by_rescue() {
        let versions = vec![v("2.0.0-rc"), v("1.5.0"), v("1.0.0")];
        let matched = pick_latest_matching(versions, "*-*");
        assert_eq!(matched.unwrap().version, "2.0.0-rc");
    }

    /// Regression guard for #423: a concrete non-wildcard requirement must NOT be rescued
    /// by the existence-check fallback, even over a prerelease-only version list — the gate
    /// is `is_existence_wildcard_str`, not "contains a `*`". If that gate were ever loosened
    /// to `req.contains('*')`, a floating pattern like `1.*` would start getting rescued
    /// too; this pins `None` so such a regression fails loudly instead of silently.
    #[test]
    fn test_pick_latest_matching_concrete_floating_requirement_not_rescued() {
        let versions = vec![v("2.0.0-beta2"), v("2.0.0-beta1")];
        assert!(pick_latest_matching(versions, "1.*").is_none());
    }

    /// Regression guard for #423: an exact-pin requirement that matches nothing in a
    /// prerelease-only list must NOT be rescued either — mirrors
    /// `test_pick_latest_matching_concrete_floating_requirement_not_rescued` for the
    /// non-floating (exact-pin) matcher branch.
    #[test]
    fn test_pick_latest_matching_exact_pin_not_rescued() {
        let versions = vec![v("2.0.0-beta2"), v("2.0.0-beta1")];
        assert!(pick_latest_matching(versions, "[9.9.9]").is_none());
    }

    #[test]
    fn test_pick_latest_matching_major_star_is_a_floor() {
        let versions = vec![v("13.0.3"), v("9.0.1")];
        let matched = pick_latest_matching(versions, "1*");
        assert_eq!(matched.unwrap().version, "13.0.3");
    }

    /// #365 end-to-end coverage (critic S2): exercises the real production
    /// `get_versions_with` — not a reimplemented gate+sink pair — proving the gate is
    /// actually wired into the call path a real completion/hover/diagnostic request would
    /// take. No mock is needed: `safe_name` runs before `service_index()`, so the
    /// gate must reject before any network request is issued.
    ///
    /// Asserts the exact `PackageNotFound` variant (gate rejected before any request), not
    /// the broader `is_not_found()` (also true for a live 404 `HttpStatus`) — critic R1:
    /// `api.nuget.org` 404ing for this path today would make a deleted gate go undetected
    /// by this test.
    #[tokio::test]
    async fn test_get_versions_with_rejects_bare_dot_dot_as_not_found() {
        let registry = NuGetRegistry::new(Arc::new(HttpCache::new()));
        let err = registry
            .get_versions_with("..", freshness(false))
            .await
            .unwrap_err();
        assert_matches!(err, deps_core::DepsError::PackageNotFound { .. });
    }

    #[test]
    fn test_with_service_index_url_used_by_new() {
        let cache = Arc::new(HttpCache::new());
        let registry = NuGetRegistry::new(cache);
        assert_eq!(registry.service_index_url, NUGET_ORG_INDEX_URL);
    }

    deps_core::registry_conformance! {
        mod nuget_registry_conformance;
        build: NuGetRegistry::new(Arc::new(HttpCache::new()));
        select_latest_matching: {
            versions: vec![Box::new(v("1.1.0-rc.1")), Box::new(v("1.0.0"))];
            req: "*";
            expected_index: 1;
        };
    }

    deps_core::registry_conformance! {
        mod nuget_registry_api_conformance;
        ty: NuGetRegistry;
    }

    /// #2199: the prepared selection must agree with `select_latest_matching` over every
    /// sub-range of pseudo-randomly drawn lists.
    #[test]
    fn prepared_selection_agrees_with_select_latest_matching_on_every_subrange() {
        use deps_core::{Registry, SelectionContext, VersionReq};

        const POOL: [&str; 14] = [
            "2.0.0",
            "2.0.0-beta1",
            "1.9.0",
            "1.2.3",
            "1.2.3.0",
            "1.2.3+build",
            "1.2.3-rc.1",
            "1.2.0",
            "1.0.0",
            "1.0.0-alpha",
            "0.9.0",
            "10.0.0",
            "not-a-version",
            "",
        ];
        let registry = NuGetRegistry::new(Arc::new(HttpCache::new()));
        let context = SelectionContext::none();
        let reqs = [
            "*",
            "1.*",
            "1.2.3",
            "[1.0,2.0)",
            "",
            "*-*",
            "1.*.0",
            "[2.0,1.0]",
        ];
        let mut state = 0x2199_u64;
        let mut next = move |bound: usize| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            usize::try_from(state >> 33).unwrap() % bound
        };

        for _ in 0..200 {
            let versions: Vec<Box<dyn deps_core::Version>> = (0..next(9))
                .map(|_| Box::new(v(POOL[next(POOL.len())])) as Box<dyn deps_core::Version>)
                .collect();
            let prepared = registry.prepare_selection(&versions);
            for req in reqs.map(VersionReq::new) {
                for start in 0..=versions.len() {
                    for end in start..=versions.len() {
                        assert_eq!(
                            prepared.select(start..end, &req, &context),
                            registry.select_latest_matching(&versions[start..end], &req, &context),
                            "{start}..{end} of {} for {:?}",
                            versions.len(),
                            req.as_str(),
                        );
                    }
                }
                assert_eq!(prepared.select(0..versions.len() + 1, &req, &context), None);
            }
        }
    }

    /// Regression for #423: the trait impl's `select_latest_matching` must rescue a
    /// prerelease-only package under a wildcard requirement too, mirroring
    /// `test_pick_latest_matching_wildcard_prerelease_only_still_resolves`.
    #[test]
    fn test_select_latest_matching_wildcard_prerelease_only_still_resolves() {
        use deps_core::{Registry, VersionReq};

        let cache = Arc::new(HttpCache::new());
        let registry = NuGetRegistry::new(cache);
        let versions: Vec<Box<dyn deps_core::Version>> =
            vec![Box::new(v("2.0.0-beta2")), Box::new(v("2.0.0-beta1"))];
        let req = VersionReq::new("*");
        assert_eq!(
            registry.select_latest_matching(&versions, &req, &deps_core::SelectionContext::none()),
            Some(0)
        );
    }

    /// Regression for #423: empty `req` on the trait impl must also rescue a
    /// prerelease-only package, matching the free-function behavior.
    #[test]
    fn test_select_latest_matching_empty_req_prerelease_only_still_resolves() {
        use deps_core::{Registry, VersionReq};

        let cache = Arc::new(HttpCache::new());
        let registry = NuGetRegistry::new(cache);
        let versions: Vec<Box<dyn deps_core::Version>> =
            vec![Box::new(v("2.0.0-beta2")), Box::new(v("2.0.0-beta1"))];
        let req = VersionReq::new("");
        assert_eq!(
            registry.select_latest_matching(&versions, &req, &deps_core::SelectionContext::none()),
            Some(0)
        );
    }

    /// Regression guard for #423: `"*-*"` is not an existence-check wildcard, so the trait
    /// impl must keep resolving via `resolve_float`'s best-match logic, unaffected by the
    /// new fallback — mirrors
    /// `test_pick_latest_matching_prerelease_bearing_wildcard_unaffected_by_rescue`.
    #[test]
    fn test_select_latest_matching_prerelease_bearing_wildcard_unaffected_by_rescue() {
        use deps_core::{Registry, VersionReq};

        let cache = Arc::new(HttpCache::new());
        let registry = NuGetRegistry::new(cache);
        let versions: Vec<Box<dyn deps_core::Version>> = vec![
            Box::new(v("2.0.0-rc")),
            Box::new(v("1.5.0")),
            Box::new(v("1.0.0")),
        ];
        let req = VersionReq::new("*-*");
        assert_eq!(
            registry.select_latest_matching(&versions, &req, &deps_core::SelectionContext::none()),
            Some(0)
        );
    }

    /// Regression guard for #423: a concrete floating requirement must NOT be rescued by
    /// the trait impl's existence-check fallback, even over a prerelease-only list — mirrors
    /// `test_pick_latest_matching_concrete_floating_requirement_not_rescued`.
    #[test]
    fn test_select_latest_matching_concrete_floating_requirement_not_rescued() {
        use deps_core::{Registry, VersionReq};

        let cache = Arc::new(HttpCache::new());
        let registry = NuGetRegistry::new(cache);
        let versions: Vec<Box<dyn deps_core::Version>> =
            vec![Box::new(v("2.0.0-beta2")), Box::new(v("2.0.0-beta1"))];
        let req = VersionReq::new("1.*");
        assert_eq!(
            registry.select_latest_matching(&versions, &req, &deps_core::SelectionContext::none()),
            None
        );
    }

    /// Regression guard for #423: a concrete exact-pin requirement matching nothing in a
    /// prerelease-only list must NOT be rescued either — mirrors
    /// `test_pick_latest_matching_exact_pin_not_rescued` for the trait impl.
    #[test]
    fn test_select_latest_matching_exact_pin_not_rescued() {
        use deps_core::{Registry, VersionReq};

        let cache = Arc::new(HttpCache::new());
        let registry = NuGetRegistry::new(cache);
        let versions: Vec<Box<dyn deps_core::Version>> =
            vec![Box::new(v("2.0.0-beta2")), Box::new(v("2.0.0-beta1"))];
        let req = VersionReq::new("[9.9.9]");
        assert_eq!(
            registry.select_latest_matching(&versions, &req, &deps_core::SelectionContext::none()),
            None
        );
    }

    // --- ServiceIndex::resolve: registrations_base_url preference (S2/rev2 OQ6) ---

    #[test]
    fn test_service_index_resolve_registrations_base_url_prefers_3_6_0() {
        let response: ServiceIndexResponse = serde_json::from_str(
            r#"{"version": "3.0.0", "resources": [
                {"@id": "https://flat/", "@type": "PackageBaseAddress/3.0.0"},
                {"@id": "https://search/", "@type": "SearchQueryService"},
                {"@id": "https://reg-semver1/", "@type": "RegistrationsBaseUrl/3.4.0"},
                {"@id": "https://reg-semver2/", "@type": "RegistrationsBaseUrl/3.6.0"}
            ]}"#,
        )
        .unwrap();
        let index =
            ServiceIndex::resolve(&response, NuGetRegistryTier::Public, &public_policy()).unwrap();
        assert_eq!(
            index
                .registrations_base_url
                .as_ref()
                .map(IndexResource::base),
            Some("https://reg-semver2")
        );
    }

    #[test]
    fn test_service_index_resolve_registrations_base_url_falls_back_to_3_4_0() {
        let response: ServiceIndexResponse = serde_json::from_str(
            r#"{"version": "3.0.0", "resources": [
                {"@id": "https://flat/", "@type": "PackageBaseAddress/3.0.0"},
                {"@id": "https://search/", "@type": "SearchQueryService"},
                {"@id": "https://reg-semver1/", "@type": "RegistrationsBaseUrl/3.4.0"}
            ]}"#,
        )
        .unwrap();
        let index =
            ServiceIndex::resolve(&response, NuGetRegistryTier::Public, &public_policy()).unwrap();
        assert_eq!(
            index
                .registrations_base_url
                .as_ref()
                .map(IndexResource::base),
            Some("https://reg-semver1")
        );
    }

    #[test]
    fn test_service_index_resolve_registrations_base_url_absent_is_none() {
        let response: ServiceIndexResponse =
            serde_json::from_str(&service_index_body("https://flat/", "https://search/")).unwrap();
        let index =
            ServiceIndex::resolve(&response, NuGetRegistryTier::Public, &public_policy()).unwrap();
        assert!(index.registrations_base_url.is_none());
    }

    #[test]
    fn test_registration_index_url_lowercases_and_encodes() {
        assert_eq!(
            registration_index_url(
                "https://api.nuget.org/v3/registration5-gz-semver2",
                SafePathSegment::new("Newtonsoft.Json").unwrap()
            ),
            "https://api.nuget.org/v3/registration5-gz-semver2/newtonsoft.json/index.json"
        );
    }

    /// #365 regression sweep: exercises the real production `safe_name` gate and
    /// `registration_index_url` sink together against the shared adversarial input set,
    /// mirroring `test_flat_container_url_dot_segment_sweep` for the sibling sink (#380).
    #[test]
    fn test_registration_index_url_dot_segment_sweep() {
        deps_core::test_util::assert_dot_segment_gated_or_contained(
            |seg| {
                safe_name(seg).ok().map(|name| {
                    registration_index_url(
                        "https://api.nuget.org/v3/registration5-gz-semver2",
                        name,
                    )
                })
            },
            "api.nuget.org",
            "/v3/registration5-gz-semver2/",
        );
    }

    // --- attach_publish_times ---

    #[test]
    fn test_attach_publish_times_matches_by_version_string() {
        let mut versions = vec![v("1.0.0"), v("2.0.0")];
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
    }

    #[test]
    fn test_attach_publish_times_empty_map_leaves_all_none() {
        let mut versions = vec![v("1.0.0"), v("2.0.0")];
        attach_publish_times(&mut versions, &HashMap::new());
        assert!(versions.iter().all(|ver| ver.published_at.is_none()));
    }

    // --- registration_enrichment_from_index: pure fixtures, no network for inline pages ---

    fn inline_registration_index(base: &str, entries: &[(&str, Option<&str>)]) -> String {
        inline_registration_index_with_listed(
            base,
            &entries
                .iter()
                .map(|(v, p)| (*v, *p, None))
                .collect::<Vec<_>>(),
        )
    }

    fn inline_registration_index_with_listed(
        base: &str,
        entries: &[(&str, Option<&str>, Option<bool>)],
    ) -> String {
        let items: Vec<String> = entries
            .iter()
            .map(|(version, published, listed)| {
                let published_field = published
                    .map_or_default(|p| format!(r#", "published": "{p}""#));
                let listed_field = listed
                    .map_or_default(|l| format!(r#", "listed": {l}"#));
                format!(
                    r#"{{"catalogEntry": {{"version": "{version}"{published_field}{listed_field}}}}}"#
                )
            })
            .collect();
        format!(
            r#"{{"count": 1, "items": [{{"@id": "{base}/pkg/page/0.json", "count": {n}, "items": [{items}]}}]}}"#,
            n = entries.len(),
            items = items.join(",")
        )
    }

    #[tokio::test]
    async fn test_registration_enrichment_from_index_inline_happy_path() {
        let registry = NuGetRegistry::new(Arc::new(HttpCache::new()));
        let body = inline_registration_index(
            "https://api.nuget.org/v3/reg",
            &[
                ("1.0.0", Some("2020-01-01T00:00:00Z")),
                ("2.0.0", Some("2021-01-01T00:00:00Z")),
            ],
        );
        let enrichment = registry
            .registration_enrichment_from_index(body.as_bytes(), &reg_prefix())
            .await;
        assert_eq!(
            enrichment.published.get("2.0.0").copied(),
            PublishTime::parse_rfc3339("2021-01-01T00:00:00Z")
        );
        assert_eq!(enrichment.published.len(), 2);
        assert!(enrichment.unlisted.is_empty());
    }

    #[tokio::test]
    async fn test_registration_enrichment_from_index_sentinel_filtered() {
        let registry = NuGetRegistry::new(Arc::new(HttpCache::new()));
        let body = inline_registration_index(
            "https://api.nuget.org/v3/reg",
            &[
                ("1.0.0", Some("1900-01-01T00:00:00+00:00")),
                ("2.0.0", Some("2021-01-01T00:00:00Z")),
            ],
        );
        let enrichment = registry
            .registration_enrichment_from_index(body.as_bytes(), &reg_prefix())
            .await;
        assert!(!enrichment.published.contains_key("1.0.0"));
        assert!(enrichment.published.contains_key("2.0.0"));
    }

    /// D1/#451: a registration predating the `listed` field signals unlisted solely via the
    /// sentinel `published` epoch — the same entry `test_registration_enrichment_from_index_sentinel_filtered`
    /// already proves is excluded from `published`, but it must still land in `unlisted`.
    #[tokio::test]
    async fn test_registration_enrichment_from_index_legacy_sentinel_marks_unlisted() {
        let registry = NuGetRegistry::new(Arc::new(HttpCache::new()));
        let body = inline_registration_index(
            "https://api.nuget.org/v3/reg",
            &[
                ("1.0.0", Some("1900-01-01T00:00:00+00:00")),
                ("2.0.0", Some("2021-01-01T00:00:00Z")),
            ],
        );
        let enrichment = registry
            .registration_enrichment_from_index(body.as_bytes(), &reg_prefix())
            .await;
        assert!(enrichment.unlisted.contains("1.0.0"));
        assert!(!enrichment.unlisted.contains("2.0.0"));
    }

    /// D1/#451: a current registration signals unlisted via an explicit `"listed": false`,
    /// independent of `published` (which can be a perfectly ordinary, non-sentinel date).
    #[tokio::test]
    async fn test_registration_enrichment_from_index_explicit_listed_false_marks_unlisted() {
        let registry = NuGetRegistry::new(Arc::new(HttpCache::new()));
        let body = inline_registration_index_with_listed(
            "https://api.nuget.org/v3/reg",
            &[
                ("1.0.0", Some("2020-01-01T00:00:00Z"), Some(false)),
                ("2.0.0", Some("2021-01-01T00:00:00Z"), Some(true)),
            ],
        );
        let enrichment = registry
            .registration_enrichment_from_index(body.as_bytes(), &reg_prefix())
            .await;
        assert!(enrichment.unlisted.contains("1.0.0"));
        assert!(!enrichment.unlisted.contains("2.0.0"));
        // `listed: false` doesn't suppress an otherwise-valid publish date.
        assert!(enrichment.published.contains_key("1.0.0"));
    }

    #[tokio::test]
    async fn test_registration_enrichment_from_index_missing_published_is_absent_rest_intact() {
        let registry = NuGetRegistry::new(Arc::new(HttpCache::new()));
        let body = inline_registration_index(
            "https://api.nuget.org/v3/reg",
            &[("1.0.0", None), ("2.0.0", Some("2021-01-01T00:00:00Z"))],
        );
        let enrichment = registry
            .registration_enrichment_from_index(body.as_bytes(), &reg_prefix())
            .await;
        assert!(!enrichment.published.contains_key("1.0.0"));
        assert!(enrichment.published.contains_key("2.0.0"));
        // No `published` and no explicit `listed` is not itself an unlisted signal.
        assert!(!enrichment.unlisted.contains("1.0.0"));
    }

    #[tokio::test]
    async fn test_registration_enrichment_from_index_malformed_json_returns_empty() {
        let registry = NuGetRegistry::new(Arc::new(HttpCache::new()));
        let enrichment = registry
            .registration_enrichment_from_index(b"not json", &reg_prefix())
            .await;
        assert!(enrichment.published.is_empty());
        assert!(enrichment.unlisted.is_empty());
    }

    #[tokio::test]
    async fn test_registration_enrichment_from_index_foreign_origin_page_skipped_no_request() {
        // A page @id outside `base`'s origin must be skipped without ever being fetched —
        // if the implementation issued a real request here, this test would hang/fail on
        // network access rather than complete instantly.
        let registry = NuGetRegistry::new(Arc::new(HttpCache::new()));
        let body = r#"{"count": 1, "items": [
            {"@id": "https://evil.example/pkg/page/0.json", "count": 1}
        ]}"#;
        let enrichment = registry
            .registration_enrichment_from_index(body.as_bytes(), &reg_prefix())
            .await;
        assert!(enrichment.published.is_empty());
        assert!(enrichment.unlisted.is_empty());
    }

    #[tokio::test]
    async fn test_registration_enrichment_from_index_lookalike_origin_page_skipped_no_request() {
        // A prefix-lookalike host (`…nuget.org.evil.test`) must also be rejected — the
        // trailing-slash check in the trust boundary is what catches this.
        let registry = NuGetRegistry::new(Arc::new(HttpCache::new()));
        let body = r#"{"count": 1, "items": [
            {"@id": "https://api.nuget.org.evil.test/v3/reg/pkg/page/0.json", "count": 1}
        ]}"#;
        let enrichment = registry
            .registration_enrichment_from_index(body.as_bytes(), &reg_prefix())
            .await;
        assert!(enrichment.published.is_empty());
        assert!(enrichment.unlisted.is_empty());
    }

    // --- unlisted_versions: end-to-end (mockito) ---

    /// Walks a registration body whose single entry carries `deprecation_json`.
    async fn deprecation_from_entry(deprecation_json: &str) -> Option<deps_core::Deprecation> {
        let registry = NuGetRegistry::new(Arc::new(HttpCache::new()));
        let body = format!(
            r#"{{"items": [{{"@id": "https://api.nuget.org/v3/reg/p/page.json", "items": [
                {{"catalogEntry": {{"version": "1.0.0"{deprecation_json}}}}}]}}]}}"#
        );
        let prefix = TrustedPrefix::parse("https://api.nuget.org/v3/reg/").unwrap();
        registry
            .registration_enrichment_from_index(body.as_bytes(), &prefix)
            .await
            .deprecations
            .remove("1.0.0")
    }

    fn found(reason: Option<&str>, replacement: Option<&str>) -> Option<deps_core::Deprecation> {
        Some(deps_core::Deprecation {
            reason: reason.map(str::to_owned),
            replacement: replacement.and_then(deps_core::ReplacementName::parse),
        })
    }

    /// #2308: the structured `alternatePackage.id` is the replacement; the message joins the
    /// reason labels in declared order.
    #[tokio::test]
    async fn test_catalog_deprecation_maps_reasons_message_and_alternate() {
        let json = r#", "deprecation": {"reasons": ["Legacy", "CriticalBugs"],
            "message": " Use the new SDK ",
            "alternatePackage": {"id": "Azure.Messaging.ServiceBus", "range": "*"}}"#;
        assert_eq!(
            deprecation_from_entry(json).await,
            found(
                Some("legacy package, critical bugs: Use the new SDK"),
                Some("Azure.Messaging.ServiceBus")
            )
        );
    }

    #[tokio::test]
    async fn test_catalog_deprecation_reason_variants() {
        for (json, expected) in [
            (
                r#", "deprecation": {"reasons": ["Legacy"]}"#,
                found(Some("legacy package"), None),
            ),
            (
                r#", "deprecation": {"reasons": ["CriticalBugs"]}"#,
                found(Some("critical bugs"), None),
            ),
            (
                r#", "deprecation": {"reasons": ["Other"]}"#,
                found(None, None),
            ),
            (
                r#", "deprecation": {"reasons": ["Brand-New"]}"#,
                found(None, None),
            ),
            (r#", "deprecation": {}"#, found(None, None)),
            (
                r#", "deprecation": {"reasons": ["Other"], "message": "gone"}"#,
                found(Some("gone"), None),
            ),
            (
                r#", "deprecation": {"alternatePackage": {"id": "  "}}"#,
                found(None, None),
            ),
            (
                r#", "deprecation": {"alternatePackage": {"range": "*"}}"#,
                found(None, None),
            ),
        ] {
            assert_eq!(deprecation_from_entry(json).await, expected, "{json}");
        }
    }

    #[tokio::test]
    async fn test_catalog_without_or_with_malformed_deprecation_has_no_finding() {
        for json in [
            "",
            r#", "deprecation": null"#,
            r#", "deprecation": "legacy""#,
            r#", "deprecation": {"reasons": "Legacy"}"#,
        ] {
            assert_eq!(deprecation_from_entry(json).await, None, "{json}");
        }
    }

    #[test]
    fn test_attach_deprecations_drops_replacement_off_public_feed() {
        let with_alternate = || {
            HashMap::from([(
                "1.0.0".to_owned(),
                deps_core::Deprecation {
                    reason: None,
                    replacement: deps_core::ReplacementName::parse("Other.Package"),
                },
            )])
        };
        let mut versions = vec![v("1.0.0"), v("0.9.0")];
        attach_deprecations(
            &mut versions,
            with_alternate(),
            ReplacementTrust::PublicFeed,
        );
        assert_eq!(versions[0].deprecation, found(None, Some("Other.Package")));
        assert_eq!(versions[1].deprecation, None);

        attach_deprecations(
            &mut versions,
            with_alternate(),
            ReplacementTrust::PrivateFeed,
        );
        assert_eq!(versions[0].deprecation, found(None, None));
    }

    async fn mock_feed_with_deprecation(
        server: &mut mockito::ServerGuard,
        registration_status: usize,
        registration_hits: usize,
    ) -> Vec<mockito::Mock> {
        let base = server.url();
        let service = server
            .mock("GET", "/index.json")
            .with_status(200)
            .with_body(service_index_body_with_registrations(
                &format!("{base}/flatcontainer"),
                &format!("{base}/query"),
                &format!("{base}/registrations"),
            ))
            .create_async()
            .await;
        let flat = server
            .mock("GET", "/flatcontainer/widget/index.json")
            .with_status(200)
            .with_body(r#"{"versions": ["1.0.0", "2.0.0"]}"#)
            .create_async()
            .await;
        let body = format!(
            r#"{{"items": [{{"@id": "{base}/registrations/widget/page/0.json", "items": [
                {{"catalogEntry": {{"version": "1.0.0", "published": "2020-01-01T00:00:00Z"}}}},
                {{"catalogEntry": {{"version": "2.0.0", "published": "2021-01-01T00:00:00Z",
                  "deprecation": {{"reasons": ["Legacy"],
                    "alternatePackage": {{"id": "Widget.Next"}}}}}}}}]}}]}}"#
        );
        let registration = server
            .mock("GET", "/registrations/widget/index.json")
            .with_status(registration_status)
            .expect(registration_hits)
            .with_body(body)
            .create_async()
            .await;
        vec![service, flat, registration]
    }

    /// #2308 D3: detection does not depend on the freshness setting.
    #[tokio::test]
    async fn test_get_versions_reports_deprecation_with_freshness_disabled() {
        let mut server = mockito::Server::new_async().await;
        let _mocks = mock_feed_with_deprecation(&mut server, 200, 1).await;
        let registry = NuGetRegistry::with_service_index_url(
            Arc::new(HttpCache::new()),
            format!("{}/index.json", server.url()),
        );

        let versions = registry
            .get_versions_with("widget", freshness(false))
            .await
            .unwrap();

        let by_version = |wanted: &str| versions.iter().find(|v| v.version.as_str() == wanted);
        assert_eq!(
            by_version("2.0.0").unwrap().deprecation,
            found(Some("legacy package"), Some("Widget.Next"))
        );
        assert_eq!(by_version("1.0.0").unwrap().deprecation, None);
        assert!(versions.iter().all(|v| v.published_at.is_none()));
    }

    #[tokio::test]
    async fn test_get_versions_attaches_publish_times_and_deprecation_with_freshness() {
        let mut server = mockito::Server::new_async().await;
        let _mocks = mock_feed_with_deprecation(&mut server, 200, 1).await;
        let registry = NuGetRegistry::with_service_index_url(
            Arc::new(HttpCache::new()),
            format!("{}/index.json", server.url()),
        );

        let versions = registry
            .get_versions_with("widget", freshness(true))
            .await
            .unwrap();

        assert!(versions.iter().all(|v| v.published_at.is_some()));
        assert!(versions.iter().any(|v| v.deprecation.is_some()));
    }

    #[tokio::test]
    async fn test_deprecation_of_stable_latest_found_behind_many_prereleases() {
        let mut server = mockito::Server::new_async().await;
        let base = server.url();
        let _service = server
            .mock("GET", "/index.json")
            .with_status(200)
            .with_body(service_index_body_with_registrations(
                &format!("{base}/flatcontainer"),
                &format!("{base}/query"),
                &format!("{base}/registrations"),
            ))
            .create_async()
            .await;
        let mut flat: Vec<String> = (1..=9).map(|n| format!("\"2.0.0-beta.{n}\"")).collect();
        flat.push("\"1.0.0\"".to_owned());
        let _flat = server
            .mock("GET", "/flatcontainer/widget/index.json")
            .with_status(200)
            .with_body(format!(r#"{{"versions": [{}]}}"#, flat.join(",")))
            .create_async()
            .await;
        let betas: Vec<String> = (1..=9)
            .map(|n| format!(r#"{{"catalogEntry": {{"version": "2.0.0-beta.{n}"}}}}"#))
            .collect();
        let body = format!(
            r#"{{"items": [{{"@id": "{base}/registrations/widget/page/0.json", "items": [
                {{"catalogEntry": {{"version": "1.0.0", "deprecation": {{"reasons": ["Legacy"]}}}}}},
                {}]}}]}}"#,
            betas.join(",")
        );
        let _registration = server
            .mock("GET", "/registrations/widget/index.json")
            .with_status(200)
            .with_body(body)
            .create_async()
            .await;
        let registry = NuGetRegistry::with_service_index_url(
            Arc::new(HttpCache::new()),
            format!("{base}/index.json"),
        );

        let versions = registry
            .get_versions_with("widget", freshness(false))
            .await
            .unwrap();

        let stable = versions
            .iter()
            .find(|v| v.version.as_str() == "1.0.0")
            .unwrap();
        assert_eq!(stable.deprecation, found(Some("legacy package"), None));
    }

    /// The old walk stopped between pages once 8 entries were collected, so a stable version on
    /// an earlier page was never reached.
    #[tokio::test]
    async fn test_deprecation_of_stable_latest_found_on_earlier_page() {
        let mut server = mockito::Server::new_async().await;
        let base = server.url();
        let _service = server
            .mock("GET", "/index.json")
            .with_status(200)
            .with_body(service_index_body_with_registrations(
                &format!("{base}/flatcontainer"),
                &format!("{base}/query"),
                &format!("{base}/registrations"),
            ))
            .create_async()
            .await;
        let _flat = server
            .mock("GET", "/flatcontainer/widget/index.json")
            .with_status(200)
            .with_body(r#"{"versions": ["1.0.0", "2.0.0-beta.1"]}"#)
            .create_async()
            .await;
        let _index = server
            .mock("GET", "/registrations/widget/index.json")
            .with_status(200)
            .with_body(format!(
                r#"{{"count": 2, "items": [
                    {{"@id": "{base}/registrations/widget/page/0.json", "count": 1}},
                    {{"@id": "{base}/registrations/widget/page/1.json", "count": 9}}
                ]}}"#
            ))
            .create_async()
            .await;
        let _page0 = server
            .mock("GET", "/registrations/widget/page/0.json")
            .with_status(200)
            .with_body(
                r#"{"items": [{"catalogEntry": {"version": "1.0.0",
                    "deprecation": {"reasons": ["Legacy"]}}}]}"#,
            )
            .expect(1)
            .create_async()
            .await;
        let betas: Vec<String> = (1..=9)
            .map(|n| format!(r#"{{"catalogEntry": {{"version": "2.0.0-beta.{n}"}}}}"#))
            .collect();
        let _page1 = server
            .mock("GET", "/registrations/widget/page/1.json")
            .with_status(200)
            .with_body(format!(r#"{{"items": [{}]}}"#, betas.join(",")))
            .create_async()
            .await;
        let registry = NuGetRegistry::with_service_index_url(
            Arc::new(HttpCache::new()),
            format!("{base}/index.json"),
        );

        let versions = registry
            .get_versions_with("widget", freshness(false))
            .await
            .unwrap();

        let stable = versions
            .iter()
            .find(|v| v.version.as_str() == "1.0.0")
            .unwrap();
        assert_eq!(stable.deprecation, found(Some("legacy package"), None));
    }

    #[tokio::test]
    async fn test_unlisted_versions_reuses_the_version_fetch_walk() {
        let mut server = mockito::Server::new_async().await;
        let mocks = mock_feed_with_deprecation(&mut server, 200, 1).await;
        let registry = NuGetRegistry::with_service_index_url(
            Arc::new(HttpCache::new()),
            format!("{}/index.json", server.url()),
        );

        registry
            .get_versions_with("widget", freshness(false))
            .await
            .unwrap();
        let unlisted = registry.unlisted_versions("widget").await.unwrap();

        assert!(unlisted.is_empty());
        for mock in mocks {
            mock.assert_async().await;
        }
    }

    #[tokio::test]
    async fn test_catalog_replacement_with_invalid_id_is_dropped() {
        for id in [r"Foo$(x)><Bar", "$(Pkg)", "a..b", "a b"] {
            let json = format!(r#", "deprecation": {{"alternatePackage": {{"id": "{id}"}}}}"#);
            assert_eq!(
                deprecation_from_entry(&json).await,
                found(None, None),
                "{id}"
            );
        }
    }

    #[test]
    fn test_declared_tier_for_public_index_url_is_public_registry() {
        let mut registry = NuGetRegistry::new(Arc::new(HttpCache::new()));
        registry.tier = NuGetRegistryTier::Declared(RegistryTrust::Trusted);
        assert!(registry.is_public_registry());

        let mut private = NuGetRegistry::with_service_index_url(
            Arc::new(HttpCache::new()),
            "https://corp.example/v3/index.json".to_owned(),
        );
        private.tier = NuGetRegistryTier::Declared(RegistryTrust::Trusted);
        assert!(!private.is_public_registry());
    }

    #[tokio::test]
    async fn test_registration_failure_degrades_to_plain_version_list() {
        let mut server = mockito::Server::new_async().await;
        let _mocks = mock_feed_with_deprecation(&mut server, 500, 1).await;
        let registry = NuGetRegistry::with_service_index_url(
            Arc::new(HttpCache::new()),
            format!("{}/index.json", server.url()),
        );

        let versions = registry
            .get_versions_with("widget", freshness(false))
            .await
            .unwrap();

        assert_eq!(versions.len(), 2);
        assert!(versions.iter().all(|v| v.deprecation.is_none()));
    }

    #[tokio::test]
    async fn test_get_latest_matching_skips_the_registration_walk() {
        let mut server = mockito::Server::new_async().await;
        let mocks = mock_feed_with_deprecation(&mut server, 200, 0).await;
        let registry = NuGetRegistry::with_service_index_url(
            Arc::new(HttpCache::new()),
            format!("{}/index.json", server.url()),
        );

        let latest = registry.get_latest_matching("widget", "*").await.unwrap();

        assert_eq!(latest.unwrap().version.as_str(), "2.0.0");
        mocks[2].assert_async().await;
    }

    #[tokio::test]
    async fn test_unlisted_versions_reports_explicit_and_legacy_unlisted() {
        let mut server = mockito::Server::new_async().await;
        let base = server.url();

        let _service_index_mock = server
            .mock("GET", "/index.json")
            .with_status(200)
            .with_body(service_index_body_with_registrations(
                &format!("{base}/flatcontainer"),
                &format!("{base}/query"),
                &format!("{base}/registrations"),
            ))
            .create_async()
            .await;
        let registration_body = inline_registration_index_with_listed(
            &format!("{base}/registrations"),
            &[
                ("1.0.0", Some("1900-01-01T00:00:00+00:00"), None),
                ("2.0.0", Some("2021-01-01T00:00:00Z"), Some(false)),
                ("3.0.0", Some("2022-01-01T00:00:00Z"), Some(true)),
            ],
        );
        let _reg_mock = server
            .mock("GET", "/registrations/widget/index.json")
            .with_status(200)
            .with_body(registration_body)
            .create_async()
            .await;

        let registry = NuGetRegistry::with_service_index_url(
            Arc::new(HttpCache::new()),
            format!("{base}/index.json"),
        );
        let unlisted = registry.unlisted_versions("widget").await.unwrap();

        assert!(unlisted.contains("1.0.0"));
        assert!(unlisted.contains("2.0.0"));
        assert!(!unlisted.contains("3.0.0"));
    }

    #[tokio::test]
    async fn test_unlisted_versions_no_registrations_base_url_degrades_to_empty() {
        let mut server = mockito::Server::new_async().await;
        let base = server.url();

        let _service_index_mock = server
            .mock("GET", "/index.json")
            .with_status(200)
            .with_body(service_index_body(
                &format!("{base}/flatcontainer"),
                &format!("{base}/query"),
            ))
            .create_async()
            .await;

        let registry = NuGetRegistry::with_service_index_url(
            Arc::new(HttpCache::new()),
            format!("{base}/index.json"),
        );
        let unlisted = registry.unlisted_versions("widget").await.unwrap();
        assert!(unlisted.is_empty());
    }

    #[tokio::test]
    async fn test_unlisted_versions_fetch_failure_degrades_to_empty() {
        let mut server = mockito::Server::new_async().await;
        let base = server.url();

        let _service_index_mock = server
            .mock("GET", "/index.json")
            .with_status(200)
            .with_body(service_index_body_with_registrations(
                &format!("{base}/flatcontainer"),
                &format!("{base}/query"),
                &format!("{base}/registrations"),
            ))
            .create_async()
            .await;
        let _reg_mock = server
            .mock("GET", "/registrations/widget/index.json")
            .with_status(500)
            .create_async()
            .await;

        let registry = NuGetRegistry::with_service_index_url(
            Arc::new(HttpCache::new()),
            format!("{base}/index.json"),
        );
        let unlisted = registry.unlisted_versions("widget").await.unwrap();
        assert!(unlisted.is_empty());
    }

    #[tokio::test]
    async fn test_unlisted_versions_rejects_bare_dot_dot_as_not_found() {
        let registry = NuGetRegistry::new(Arc::new(HttpCache::new()));
        let err = registry.unlisted_versions("..").await.unwrap_err();
        assert_matches!(err, deps_core::DepsError::PackageNotFound { .. });
    }

    // --- get_versions_with: end-to-end gating and registration-hive walk (mockito) ---

    #[tokio::test]
    async fn test_get_versions_with_disabled_issues_zero_registration_requests() {
        let mut server = mockito::Server::new_async().await;
        let base = server.url();

        let _service_index_mock = server
            .mock("GET", "/index.json")
            .with_status(200)
            .with_body(service_index_body_with_registrations(
                &format!("{base}/flatcontainer"),
                &format!("{base}/query"),
                &format!("{base}/registrations"),
            ))
            .create_async()
            .await;
        let _flat_mock = server
            .mock("GET", "/flatcontainer/widget/index.json")
            .with_status(200)
            .with_body(r#"{"versions": ["1.0.0", "2.0.0"]}"#)
            .create_async()
            .await;
        // No mock registered for /registrations/* — a request there would fail the test.

        let registry = NuGetRegistry::with_service_index_url(
            Arc::new(HttpCache::new()),
            format!("{base}/index.json"),
        );

        let versions = registry
            .get_versions_with("widget", freshness(false))
            .await
            .unwrap();
        assert_eq!(versions.len(), 2);
        assert!(versions.iter().all(|v| v.published_at.is_none()));
    }

    #[tokio::test]
    async fn test_get_versions_with_enabled_matches_disabled_set_and_order() {
        // FR-006 regression guard: enabling freshness must not change the returned list's
        // set or order, only populate `published_at`.
        let mut server = mockito::Server::new_async().await;
        let base = server.url();

        let _service_index_mock = server
            .mock("GET", "/index.json")
            .with_status(200)
            .with_body(service_index_body_with_registrations(
                &format!("{base}/flatcontainer"),
                &format!("{base}/query"),
                &format!("{base}/registrations"),
            ))
            .create_async()
            .await;
        let _flat_mock = server
            .mock("GET", "/flatcontainer/widget/index.json")
            .with_status(200)
            .with_body(r#"{"versions": ["1.0.0", "2.0.0"]}"#)
            .create_async()
            .await;
        let registration_body = inline_registration_index(
            &format!("{base}/registrations"),
            &[
                ("1.0.0", Some("2020-01-01T00:00:00Z")),
                ("2.0.0", Some("2021-01-01T00:00:00Z")),
            ],
        );
        let _reg_mock = server
            .mock("GET", "/registrations/widget/index.json")
            .with_status(200)
            .with_body(registration_body)
            .create_async()
            .await;

        let registry = NuGetRegistry::with_service_index_url(
            Arc::new(HttpCache::new()),
            format!("{base}/index.json"),
        );

        let disabled = registry
            .get_versions_with("widget", freshness(false))
            .await
            .unwrap();
        let enabled = registry
            .get_versions_with("widget", freshness(true))
            .await
            .unwrap();

        let disabled_strings: Vec<&str> = disabled.iter().map(|v| v.version.as_str()).collect();
        let enabled_strings: Vec<&str> = enabled.iter().map(|v| v.version.as_str()).collect();
        assert_eq!(disabled_strings, enabled_strings);
        assert!(enabled.iter().all(|v| v.published_at.is_some()));
    }

    #[tokio::test]
    async fn test_get_versions_with_externalized_index_fetches_only_needed_pages() {
        let mut server = mockito::Server::new_async().await;
        let base = server.url();
        let reg_base = format!("{base}/registrations");

        let _service_index_mock = server
            .mock("GET", "/index.json")
            .with_status(200)
            .with_body(service_index_body_with_registrations(
                &format!("{base}/flatcontainer"),
                &format!("{base}/query"),
                &reg_base,
            ))
            .create_async()
            .await;
        let _flat_mock = server
            .mock("GET", "/flatcontainer/widget/index.json")
            .with_status(200)
            .with_body(r#"{"versions": ["9.0.0", "8.0.0", "7.0.0"]}"#)
            .create_async()
            .await;

        // Two external stub pages; only the last one (page 1) should ever be requested,
        // since it alone already covers >= HOVER_RECENT_VERSIONS entries.
        let index_body = format!(
            r#"{{"count": 2, "items": [
                {{"@id": "{reg_base}/widget/page/0.json", "count": 5}},
                {{"@id": "{reg_base}/widget/page/1.json", "count": 5}}
            ]}}"#
        );
        let _reg_mock = server
            .mock("GET", "/registrations/widget/index.json")
            .with_status(200)
            .with_body(index_body)
            .create_async()
            .await;

        // Page 1 alone carries HOVER_RECENT_VERSIONS (8) entries, so the walk must stop
        // here and never touch page 0.
        let page1_body = r#"{"items": [
            {"catalogEntry": {"version": "2.0.0", "published": "2015-01-01T00:00:00Z"}},
            {"catalogEntry": {"version": "3.0.0", "published": "2016-01-01T00:00:00Z"}},
            {"catalogEntry": {"version": "4.0.0", "published": "2017-01-01T00:00:00Z"}},
            {"catalogEntry": {"version": "5.0.0", "published": "2018-01-01T00:00:00Z"}},
            {"catalogEntry": {"version": "6.0.0", "published": "2019-01-01T00:00:00Z"}},
            {"catalogEntry": {"version": "7.0.0", "published": "2020-01-01T00:00:00Z"}},
            {"catalogEntry": {"version": "8.0.0", "published": "2021-01-01T00:00:00Z"}},
            {"catalogEntry": {"version": "9.0.0", "published": "2022-01-01T00:00:00Z"}}
        ]}"#;
        let page1_mock = server
            .mock("GET", "/registrations/widget/page/1.json")
            .with_status(200)
            .with_body(page1_body)
            .expect(1)
            .create_async()
            .await;
        let page0_mock = server
            .mock("GET", "/registrations/widget/page/0.json")
            .with_status(200)
            .with_body(r#"{"items": []}"#)
            .expect(0)
            .create_async()
            .await;

        let registry = NuGetRegistry::with_service_index_url(
            Arc::new(HttpCache::new()),
            format!("{base}/index.json"),
        );
        let versions = registry
            .get_versions_with("widget", freshness(true))
            .await
            .unwrap();

        assert_eq!(versions.len(), 3);
        assert!(versions.iter().all(|v| v.published_at.is_some()));
        page1_mock.assert_async().await;
        page0_mock.assert_async().await;
    }

    #[tokio::test]
    async fn test_get_versions_with_external_fetch_cap_stops_walk_at_two_pages() {
        // Tester gap: MAX_EXTERNAL_PAGE_FETCHES = 2 was never actually hit by any prior
        // test. Three external pages, each carrying too few entries to reach
        // HOVER_RECENT_VERSIONS alone or even combined two-at-a-time, so the walk must stop
        // after exactly 2 external fetches (pages 2 and 1) and never touch page 0 — proving
        // the cap terminates the walk rather than the count or exhaustion terminators.
        let mut server = mockito::Server::new_async().await;
        let base = server.url();
        let reg_base = format!("{base}/registrations");

        let _service_index_mock = server
            .mock("GET", "/index.json")
            .with_status(200)
            .with_body(service_index_body_with_registrations(
                &format!("{base}/flatcontainer"),
                &format!("{base}/query"),
                &reg_base,
            ))
            .create_async()
            .await;
        let _flat_mock = server
            .mock("GET", "/flatcontainer/widget/index.json")
            .with_status(200)
            .with_body(r#"{"versions": ["6.0.0", "5.0.0", "4.0.0", "3.0.0", "2.0.0", "1.0.0"]}"#)
            .create_async()
            .await;

        let index_body = format!(
            r#"{{"count": 3, "items": [
                {{"@id": "{reg_base}/widget/page/0.json", "count": 2}},
                {{"@id": "{reg_base}/widget/page/1.json", "count": 2}},
                {{"@id": "{reg_base}/widget/page/2.json", "count": 2}}
            ]}}"#
        );
        let _reg_mock = server
            .mock("GET", "/registrations/widget/index.json")
            .with_status(200)
            .with_body(index_body)
            .create_async()
            .await;

        let page2_body = r#"{"items": [
            {"catalogEntry": {"version": "5.0.0", "published": "2021-01-01T00:00:00Z"}},
            {"catalogEntry": {"version": "6.0.0", "published": "2022-01-01T00:00:00Z"}}
        ]}"#;
        let page2_mock = server
            .mock("GET", "/registrations/widget/page/2.json")
            .with_status(200)
            .with_body(page2_body)
            .expect(1)
            .create_async()
            .await;

        let page1_body = r#"{"items": [
            {"catalogEntry": {"version": "3.0.0", "published": "2019-01-01T00:00:00Z"}},
            {"catalogEntry": {"version": "4.0.0", "published": "2020-01-01T00:00:00Z"}}
        ]}"#;
        let page1_mock = server
            .mock("GET", "/registrations/widget/page/1.json")
            .with_status(200)
            .with_body(page1_body)
            .expect(1)
            .create_async()
            .await;

        // Only 4 entries collected across the two allowed external fetches (< 8), so a
        // buggy implementation would keep walking into page 0. This mock must see zero hits.
        let page0_mock = server
            .mock("GET", "/registrations/widget/page/0.json")
            .with_status(200)
            .with_body(
                r#"{"items": [
                {"catalogEntry": {"version": "1.0.0", "published": "2017-01-01T00:00:00Z"}},
                {"catalogEntry": {"version": "2.0.0", "published": "2018-01-01T00:00:00Z"}}
            ]}"#,
            )
            .expect(0)
            .create_async()
            .await;

        let registry = NuGetRegistry::with_service_index_url(
            Arc::new(HttpCache::new()),
            format!("{base}/index.json"),
        );
        let versions = registry
            .get_versions_with("widget", freshness(true))
            .await
            .unwrap();

        assert_eq!(versions.len(), 6);
        // Only the 4 versions covered by the two allowed external pages got a date.
        for v in ["3.0.0", "4.0.0", "5.0.0", "6.0.0"] {
            assert!(
                versions
                    .iter()
                    .find(|ver| ver.version == v)
                    .unwrap()
                    .published_at
                    .is_some(),
                "{v} should have a published_at"
            );
        }
        for v in ["1.0.0", "2.0.0"] {
            assert!(
                versions
                    .iter()
                    .find(|ver| ver.version == v)
                    .unwrap()
                    .published_at
                    .is_none(),
                "{v} is beyond the external-fetch cap and must have no published_at"
            );
        }
        page2_mock.assert_async().await;
        page1_mock.assert_async().await;
        page0_mock.assert_async().await;
    }

    #[tokio::test]
    async fn test_get_versions_with_single_version_package_terminates() {
        // S3 regression: a package with fewer total versions than HOVER_RECENT_VERSIONS
        // must terminate via index exhaustion rather than hanging or looping.
        let mut server = mockito::Server::new_async().await;
        let base = server.url();

        let _service_index_mock = server
            .mock("GET", "/index.json")
            .with_status(200)
            .with_body(service_index_body_with_registrations(
                &format!("{base}/flatcontainer"),
                &format!("{base}/query"),
                &format!("{base}/registrations"),
            ))
            .create_async()
            .await;
        let _flat_mock = server
            .mock("GET", "/flatcontainer/orchard.core/index.json")
            .with_status(200)
            .with_body(r#"{"versions": ["1.0.0"]}"#)
            .create_async()
            .await;
        let registration_body = inline_registration_index(
            &format!("{base}/registrations"),
            &[("1.0.0", Some("2020-01-01T00:00:00Z"))],
        );
        let _reg_mock = server
            .mock("GET", "/registrations/orchard.core/index.json")
            .with_status(200)
            .with_body(registration_body)
            .create_async()
            .await;

        let registry = NuGetRegistry::with_service_index_url(
            Arc::new(HttpCache::new()),
            format!("{base}/index.json"),
        );
        let versions = registry
            .get_versions_with("orchard.core", freshness(true))
            .await
            .unwrap();

        assert_eq!(versions.len(), 1);
        assert!(versions[0].published_at.is_some());
    }

    #[tokio::test]
    async fn test_get_versions_with_no_registrations_base_url_degrades_gracefully() {
        let mut server = mockito::Server::new_async().await;
        let base = server.url();

        let _service_index_mock = server
            .mock("GET", "/index.json")
            .with_status(200)
            .with_body(service_index_body(
                &format!("{base}/flatcontainer"),
                &format!("{base}/query"),
            ))
            .create_async()
            .await;
        let _flat_mock = server
            .mock("GET", "/flatcontainer/widget/index.json")
            .with_status(200)
            .with_body(r#"{"versions": ["1.0.0"]}"#)
            .create_async()
            .await;

        let registry = NuGetRegistry::with_service_index_url(
            Arc::new(HttpCache::new()),
            format!("{base}/index.json"),
        );
        let versions = registry
            .get_versions_with("widget", freshness(true))
            .await
            .unwrap();

        assert_eq!(versions.len(), 1);
        assert!(versions[0].published_at.is_none());
    }

    // --- NFR-006 live verification (real network, run explicitly with `--ignored`) ---

    #[tokio::test]
    #[ignore = "requires network access"]
    async fn test_live_nuget_attaches_publish_times() {
        let registry = NuGetRegistry::new(Arc::new(HttpCache::new()));
        let versions = registry
            .get_versions_with("Newtonsoft.Json", freshness(true))
            .await
            .unwrap();

        assert!(!versions.is_empty());
        assert!(versions.iter().take(5).any(|v| v.published_at.is_some()));
    }

    // --- get_versions_chained: 3-way failure taxonomy (tester gap #1) ---

    fn reg_prefix() -> TrustedPrefix {
        TrustedPrefix::parse("https://api.nuget.org/v3/reg/").unwrap()
    }

    fn all_policy() -> Arc<RegistryAccessPolicy> {
        Arc::new(RegistryAccessPolicy::new(
            deps_core::net_policy::WorkspaceRegistryAccess::All,
        ))
    }

    /// Wraps `feed` in an unauthenticated [`ResolvedHop`] — the shape every
    /// `NuGetRegistry::with_base` test call site below needs post-FR-016.
    fn hop(feed: &DeclaredNuGetFeed) -> ResolvedHop {
        ResolvedHop {
            url: feed.clone(),
            slot: None,
            auth: None,
        }
    }

    fn workspace_client(base: &str, policy: &Arc<RegistryAccessPolicy>) -> NuGetRegistry {
        let feed = workspace_feed(&format!("{base}/index.json"), policy);
        NuGetRegistry::with_base(
            Arc::new(HttpCache::new()),
            &hop(&feed),
            Arc::clone(policy),
            Vec::new(),
        )
    }

    /// A `PackageBaseAddress` `@id` that is not a URL (here with userinfo) fails the feed at
    /// resolution with `InvalidUri`, and never echoes the userinfo.
    #[test]
    fn test_service_index_resolve_unparseable_package_base_address_is_invalid_uri_without_userinfo()
    {
        let response: ServiceIndexResponse = serde_json::from_str(&service_index_body(
            "http://user:s3cret@[bad",
            "https://search.example/query",
        ))
        .unwrap();

        let err = ServiceIndex::resolve(&response, NuGetRegistryTier::Public, &public_policy())
            .unwrap_err();

        assert_matches!(err, deps_core::DepsError::InvalidUri(_));
        assert!(!format!("{err} {err:?}").contains("s3cret"));
    }

    /// An unparseable `RegistrationsBaseUrl` `@id` degrades to absent, like the search resource.
    #[test]
    fn test_service_index_resolve_unparseable_registrations_base_url_degrades_to_none() {
        let response: ServiceIndexResponse =
            serde_json::from_str(&service_index_body_with_registrations(
                "https://flat.example/v3",
                "https://search.example/query",
                "not a url",
            ))
            .unwrap();

        let index =
            ServiceIndex::resolve(&response, NuGetRegistryTier::Public, &public_policy()).unwrap();

        assert!(index.registrations_base_url.is_none());
        assert!(index.search_query_service.is_some());
    }

    /// Each resource's prefix confines requests as intended: flat and registration prefixes end
    /// in `/` (children allowed, a `-evil` sibling rejected), the search prefix is its origin
    /// only (the request URL carries a `?q=` query).
    #[test]
    fn test_service_index_resolve_resource_prefixes_confine_requests() {
        let response: ServiceIndexResponse =
            serde_json::from_str(&service_index_body_with_registrations(
                "https://flat.example/v3-flatcontainer",
                "https://search.example/query",
                "https://reg.example/v3/reg",
            ))
            .unwrap();
        let index =
            ServiceIndex::resolve(&response, NuGetRegistryTier::Public, &public_policy()).unwrap();
        let url = |raw: &str| url::Url::parse(raw).unwrap();

        let flat = index.package_base_address.prefix();
        assert!(flat.as_str().ends_with('/'));
        assert!(flat.permits(&url(
            "https://flat.example/v3-flatcontainer/serde/index.json"
        )));
        assert!(!flat.permits(&url("https://flat.example/v3-flatcontainer-evil/x")));

        let registrations = index.registrations_base_url.as_ref().unwrap().prefix();
        assert!(registrations.as_str().ends_with('/'));
        assert!(registrations.permits(&url("https://reg.example/v3/reg/serde/index.json")));
        assert!(!registrations.permits(&url("https://reg.example/v3/reg-evil/x")));

        let search = index.search_query_service.as_ref().unwrap().prefix();
        assert!(search.permits(&url("https://search.example/query?q=serde&take=5")));
        assert!(search.permits(&url("https://search.example/other")));
        assert!(!search.permits(&url("https://other.example/query?q=serde")));
    }

    /// A service index URL that does not parse leaves no declared origin: the index is never
    /// fetched (no network) and a credential is never attached to any request.
    #[tokio::test]
    async fn test_unparseable_service_index_url_is_invalid_uri_and_never_authenticates() {
        let mut registry =
            NuGetRegistry::with_service_index_url(Arc::new(HttpCache::new()), "not a url".into());
        assert!(registry.declared_origin.is_none());
        assert_matches!(
            registry.service_index().await,
            Err(deps_core::DepsError::InvalidUri(_))
        );

        let mut server = mockito::Server::new_async().await;
        let mock = server
            .mock("GET", "/data")
            .match_header("authorization", mockito::Matcher::Missing)
            .with_status(200)
            .with_body("ok")
            .create_async()
            .await;
        let pat = format!("pat-{}", std::process::id());
        registry.auth = Some(NuGetAuth::new("user", &pat));
        let prefix = TrustedPrefix::parse(&format!("{}/", server.url())).unwrap();

        registry
            .fetch(&format!("{}/data", server.url()), &prefix)
            .await
            .unwrap();

        mock.assert_async().await;
    }

    /// An unparseable `SearchQueryService` `@id` degrades to absent (search returns empty).
    #[test]
    fn test_service_index_resolve_unparseable_search_query_service_degrades_to_none() {
        let response: ServiceIndexResponse =
            serde_json::from_str(&service_index_body("https://flat.example/v3", "not a url"))
                .unwrap();

        let index =
            ServiceIndex::resolve(&response, NuGetRegistryTier::Public, &public_policy()).unwrap();

        assert!(index.search_query_service.is_none());
    }

    #[tokio::test]
    async fn test_get_versions_chained_falls_through_on_package_not_found() {
        let mut hop0 = mockito::Server::new_async().await;
        let hop0_index = hop0
            .mock("GET", "/index.json")
            .with_status(200)
            .with_body(service_index_body(
                &format!("{}/flat", hop0.url()),
                &format!("{}/search", hop0.url()),
            ))
            .create_async()
            .await;
        let hop0_flat = hop0
            .mock("GET", "/flat/pkg/index.json")
            .with_status(404)
            .create_async()
            .await;

        let mut hop1 = mockito::Server::new_async().await;
        let hop1_index = hop1
            .mock("GET", "/index.json")
            .with_status(200)
            .with_body(service_index_body(
                &format!("{}/flat", hop1.url()),
                &format!("{}/search", hop1.url()),
            ))
            .create_async()
            .await;
        let hop1_flat = hop1
            .mock("GET", "/flat/pkg/index.json")
            .with_status(200)
            .with_body(r#"{"versions": ["2.0.0"]}"#)
            .create_async()
            .await;

        let policy = all_policy();
        let cache = Arc::new(HttpCache::new());
        let hop1_feed = workspace_feed(&format!("{}/index.json", hop1.url()), &policy);
        let hop1_client = Arc::new(NuGetRegistry::with_base(
            Arc::clone(&cache),
            &hop(&hop1_feed),
            Arc::clone(&policy),
            Vec::new(),
        ));
        let hop0_feed = workspace_feed(&format!("{}/index.json", hop0.url()), &policy);
        let head = NuGetRegistry::with_base(
            cache,
            &hop(&hop0_feed),
            Arc::clone(&policy),
            vec![hop1_client],
        );

        let versions = head.get_versions_chained("pkg").await.unwrap();
        assert_eq!(versions.len(), 1);
        assert_eq!(versions[0].version.as_str(), "2.0.0");

        hop0_index.assert_async().await;
        hop0_flat.assert_async().await;
        hop1_index.assert_async().await;
        hop1_flat.assert_async().await;
    }

    /// #1854: every hop answering a real 404 reports a not-found that vouches for the endpoint;
    /// an unregistered chain (a local refusal) does not.
    #[tokio::test]
    async fn test_chain_not_found_origin_follows_the_wire() {
        use deps_core::{ErrorOrigin, FreshnessSettings, PackageName, Registry};

        let mut server = mockito::Server::new_async().await;
        let _index = server
            .mock("GET", "/index.json")
            .with_status(200)
            .with_body(service_index_body(
                &format!("{}/flat", server.url()),
                &format!("{}/search", server.url()),
            ))
            .create_async()
            .await;
        let _flat = server
            .mock("GET", "/flat/pkg/index.json")
            .with_status(404)
            .create_async()
            .await;

        let policy = all_policy();
        let cache = Arc::new(HttpCache::new());
        let feed = workspace_feed(&format!("{}/index.json", server.url()), &policy);
        let head = NuGetRegistry::with_base(
            Arc::clone(&cache),
            &hop(&feed),
            Arc::clone(&policy),
            Vec::new(),
        );
        let error = head.get_versions_chained("pkg").await.unwrap_err();
        assert!(error.is_not_found());
        assert_eq!(error.origin(), ErrorOrigin::Endpoint);

        let root = NuGetRegistry::new(cache);
        let unregistered = DependencySource::AlternateRegistry {
            index: "missing".to_string(),
            mirrors_public_registry: false,
        };
        let error = root
            .fetch_versions(deps_core::VersionQuery {
                name: &PackageName::new("pkg"),
                source: &unregistered,
                freshness: FreshnessSettings::default(),
                demand: deps_core::PublishTimeDemand::NotRequired,
                deadline: None,
            })
            .await
            .err()
            .expect("an error");
        assert_eq!(error.origin(), ErrorOrigin::Unattributed);
    }

    #[tokio::test]
    async fn test_get_versions_chained_falls_through_on_empty_listing() {
        let mut hop0 = mockito::Server::new_async().await;
        hop0.mock("GET", "/index.json")
            .with_status(200)
            .with_body(service_index_body(
                &format!("{}/flat", hop0.url()),
                &format!("{}/search", hop0.url()),
            ))
            .create_async()
            .await;
        hop0.mock("GET", "/flat/pkg/index.json")
            .with_status(200)
            .with_body(r#"{"versions": []}"#)
            .create_async()
            .await;

        let mut hop1 = mockito::Server::new_async().await;
        hop1.mock("GET", "/index.json")
            .with_status(200)
            .with_body(service_index_body(
                &format!("{}/flat", hop1.url()),
                &format!("{}/search", hop1.url()),
            ))
            .create_async()
            .await;
        hop1.mock("GET", "/flat/pkg/index.json")
            .with_status(200)
            .with_body(r#"{"versions": ["3.0.0"]}"#)
            .create_async()
            .await;

        let policy = all_policy();
        let cache = Arc::new(HttpCache::new());
        let hop1_client = Arc::new(workspace_client(&hop1.url(), &policy));
        let head = {
            let feed = workspace_feed(&format!("{}/index.json", hop0.url()), &policy);
            NuGetRegistry::with_base(cache, &hop(&feed), Arc::clone(&policy), vec![hop1_client])
        };

        let versions = head.get_versions_chained("pkg").await.unwrap();
        assert_eq!(versions.len(), 1);
        assert_eq!(versions[0].version.as_str(), "3.0.0");
    }

    /// A hop whose host the connect-time resolver guard blocks (a `localhost` name, allowed at
    /// parse time under `All`; the client is built directly) halts the chain with its actionable
    /// [`DepsError::HostBlockedByPolicy`] and never tries hop 1.
    #[tokio::test]
    async fn test_get_versions_chained_policy_blocked_hop_halts_with_actionable_error() {
        let mut hop1 = mockito::Server::new_async().await;
        let hop1_flat = hop1
            .mock("GET", "/flat/pkg/index.json")
            .expect(0)
            .create_async()
            .await;

        let policy = all_policy();
        let cache = Arc::new(HttpCache::new());
        let hop1_client = Arc::new(workspace_client(&hop1.url(), &policy));
        let port = hop1.socket_address().port();
        let head = {
            let feed = workspace_feed(&format!("http://localhost:{port}/index.json"), &policy);
            NuGetRegistry::with_base(cache, &hop(&feed), Arc::clone(&policy), vec![hop1_client])
        };

        let err = head.get_versions_chained("pkg").await.unwrap_err();
        assert_matches!(
            err,
            DepsError::HostBlockedByPolicy { .. },
            "expected HostBlockedByPolicy, got: {err:?}"
        );
        hop1_flat.assert_async().await;
    }

    /// A terminal transport error on hop 0 halts the chain — hop 1's `.expect(0)` mock fails
    /// the test if the chain wrongly fell through instead.
    #[tokio::test]
    async fn test_get_versions_chained_terminates_on_transport_error_never_tries_next_hop() {
        let mut hop0 = mockito::Server::new_async().await;
        hop0.mock("GET", "/index.json")
            .with_status(200)
            .with_body(service_index_body(
                &format!("{}/flat", hop0.url()),
                &format!("{}/search", hop0.url()),
            ))
            .create_async()
            .await;
        hop0.mock("GET", "/flat/pkg/index.json")
            .with_status(503)
            .create_async()
            .await;

        let mut hop1 = mockito::Server::new_async().await;
        let hop1_flat = hop1
            .mock("GET", "/flat/pkg/index.json")
            .expect(0)
            .create_async()
            .await;

        let policy = all_policy();
        let cache = Arc::new(HttpCache::new());
        let hop1_client = Arc::new(workspace_client(&hop1.url(), &policy));
        let head = {
            let feed = workspace_feed(&format!("{}/index.json", hop0.url()), &policy);
            NuGetRegistry::with_base(cache, &hop(&feed), Arc::clone(&policy), vec![hop1_client])
        };

        let err = head.get_versions_chained("pkg").await.unwrap_err();
        assert_matches!(
            err,
            DepsError::ChainResolutionHalted,
            "expected ChainResolutionHalted, got: {err:?}"
        );
        hop1_flat.assert_async().await;
    }

    // --- register_alternate: multi-hop fallback_chain construction (tester gap #2) ---

    /// End-to-end proof that `register_alternate` wires a 2-declared-hop chain plus the
    /// implicit-public-fallback hop into a working, positionally-ordered `fallback_chain`:
    /// hop 0 misses, hop 1 misses, the implicit public hop (root's own service index)
    /// succeeds — every prior test registers only single-hop chains.
    #[tokio::test]
    async fn test_register_alternate_multi_hop_fallback_chain_walks_every_hop_in_order() {
        let mut hop0 = mockito::Server::new_async().await;
        hop0.mock("GET", "/index.json")
            .with_status(200)
            .with_body(service_index_body(
                &format!("{}/flat", hop0.url()),
                &format!("{}/search", hop0.url()),
            ))
            .create_async()
            .await;
        hop0.mock("GET", "/flat/pkg/index.json")
            .with_status(404)
            .create_async()
            .await;

        let mut hop1 = mockito::Server::new_async().await;
        hop1.mock("GET", "/index.json")
            .with_status(200)
            .with_body(service_index_body(
                &format!("{}/flat", hop1.url()),
                &format!("{}/search", hop1.url()),
            ))
            .create_async()
            .await;
        hop1.mock("GET", "/flat/pkg/index.json")
            .with_status(404)
            .create_async()
            .await;

        let mut public = mockito::Server::new_async().await;
        public
            .mock("GET", "/index.json")
            .with_status(200)
            .with_body(service_index_body(
                &format!("{}/flat", public.url()),
                &format!("{}/search", public.url()),
            ))
            .create_async()
            .await;
        public
            .mock("GET", "/flat/pkg/index.json")
            .with_status(200)
            .with_body(r#"{"versions": ["9.0.0"]}"#)
            .create_async()
            .await;

        let policy = all_policy();
        let cache = Arc::new(HttpCache::new());
        let root = Arc::new(NuGetRegistry::with_service_index_url(
            Arc::clone(&cache),
            format!("{}/index.json", public.url()),
        ));

        let hop0_feed = workspace_feed(&format!("{}/index.json", hop0.url()), &policy);
        let hop1_feed = workspace_feed(&format!("{}/index.json", hop1.url()), &policy);
        let chain = NuGetSourceChain {
            key: "nuget-chain:test-multi-hop".to_string(),
            hops: vec![hop(&hop0_feed), hop(&hop1_feed)],
            implicit_public_fallback: true,
        };
        NuGetRegistry::register_alternate(&root, &chain, &policy);

        let client = root
            .alternate_client(&chain.key)
            .expect("chain must be registered");
        assert_eq!(
            client.fallback_chain.len(),
            2,
            "expected [hop1, implicit-public] in the head's fallback_chain"
        );

        let versions = client.get_versions_chained("pkg").await.unwrap();
        assert_eq!(versions.len(), 1);
        assert_eq!(versions[0].version.as_str(), "9.0.0");
    }

    /// #1444 M2/M3: `get_latest_matching_from`'s `AlternateRegistry` branch must forward the
    /// caller's own `SelectionContext` to the alternate client's `select_latest_matching`,
    /// not silently substitute a fresh `SelectionContext::none()` — a regression invisible to
    /// every other assertion, since NuGet never reads `minimum_stability` itself. Uses
    /// [`deps_core::test_util::SelectionContextCapture`], which `NuGetRegistry::select_latest_matching`
    /// records into under `#[cfg(test)]`.
    #[tokio::test]
    async fn test_get_latest_matching_from_alternate_forwards_selection_context() {
        use deps_core::test_util::SelectionContextCapture;
        use deps_core::{PackageName, Registry, SelectionContext, StabilityFloor, VersionReq};

        let mut hop_server = mockito::Server::new_async().await;
        hop_server
            .mock("GET", "/index.json")
            .with_status(200)
            .with_body(service_index_body(
                &format!("{}/flat", hop_server.url()),
                &format!("{}/search", hop_server.url()),
            ))
            .create_async()
            .await;
        hop_server
            .mock("GET", "/flat/pkg/index.json")
            .with_status(200)
            .with_body(r#"{"versions": ["1.0.0", "1.5.0", "2.0.0"]}"#)
            .create_async()
            .await;

        let policy = all_policy();
        let cache = Arc::new(HttpCache::new());
        let root = Arc::new(NuGetRegistry::new(Arc::clone(&cache)));
        let hop_feed = workspace_feed(&format!("{}/index.json", hop_server.url()), &policy);
        let chain = NuGetSourceChain {
            key: "selection-context-forwarding".to_string(),
            hops: vec![hop(&hop_feed)],
            implicit_public_fallback: false,
        };
        NuGetRegistry::register_alternate(&root, &chain, &policy);

        let source = DependencySource::AlternateRegistry {
            index: chain.key.clone(),
            mirrors_public_registry: false,
        };
        let sentinel = SelectionContext::with_minimum_stability(StabilityFloor::Rc);
        SelectionContextCapture::reset();
        let _ = root
            .get_latest_matching_from(
                &PackageName::new("pkg"),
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

    // --- issue #561: authenticated fetch (C1 origin-binding, four-site routing) ---

    fn auth_hop(
        feed: &DeclaredNuGetFeed,
        slot: &str,
        username: &str,
        password: &str,
    ) -> ResolvedHop {
        ResolvedHop {
            url: feed.clone(),
            slot: Some(slot.to_string()),
            auth: Some(NuGetAuth::new(username, password)),
        }
    }

    /// The gate keys its breaker on `endpoint_for`, so it must follow `fetch_versions`'s
    /// route: the public service index on the baseline egress, the chain of declared service
    /// indexes (guarded egress, order included) for a registered feed, and nothing for an
    /// unregistered one. The same URL reached as the public root and as a declared feed is two
    /// network paths.
    #[test]
    fn test_endpoint_for_follows_the_dispatch_route() {
        use deps_core::{EgressTier, PackageName, Registry, RegistryEndpoint};

        let policy = all_policy();
        let root = Arc::new(NuGetRegistry::new(Arc::new(HttpCache::new())));
        let feed = |base: &str| workspace_feed(&format!("{base}/index.json"), &policy);
        let (a, b) = (feed("https://a.example/v3"), feed("https://b.example/v3"));
        let nuget_org = workspace_feed(NUGET_ORG_INDEX_URL, &policy);
        let register = |key: &str, hops: Vec<ResolvedHop>| {
            let chain = NuGetSourceChain {
                key: key.to_string(),
                hops,
                implicit_public_fallback: false,
            };
            NuGetRegistry::register_alternate(&root, &chain, &policy);
        };
        register("one", vec![hop(&a)]);
        register("ab", vec![hop(&a), hop(&b)]);
        register("ba", vec![hop(&b), hop(&a)]);
        register("declared-nuget-org", vec![hop(&nuget_org)]);
        let pat = format!("pat-{}", std::process::id());
        register("authed", vec![auth_hop(&a, "corpfeed", "user", &pat)]);
        let name = PackageName::new("pkg");
        let endpoint = |source: &DependencySource| root.endpoint_for(&name, source);
        let via = |key: &str| DependencySource::AlternateRegistry {
            index: key.to_string(),
            mirrors_public_registry: false,
        };

        assert_eq!(
            endpoint(&DependencySource::Registry),
            RegistryEndpoint::from_base_str(NUGET_ORG_INDEX_URL, EgressTier::Baseline)
        );
        assert_eq!(
            endpoint(&via("one")),
            RegistryEndpoint::from_base_str("https://a.example/v3/index.json", EgressTier::Guarded)
        );
        assert_eq!(
            endpoint(&via("authed")),
            endpoint(&via("one")),
            "a credential does not change the network path, and a credentialed declared feed is guarded"
        );
        assert_ne!(endpoint(&via("ab")), endpoint(&via("ba")));
        assert_ne!(endpoint(&via("ab")), endpoint(&via("one")));
        assert_ne!(
            endpoint(&via("declared-nuget-org")),
            endpoint(&DependencySource::Registry),
            "the same URL as a declared feed travels the guarded egress"
        );
        assert_eq!(endpoint(&via("missing")), RegistryEndpoint::Unresolved);
        // The decoration asks the root: a chain head knows no alternates.
        let head = root.alternate_client("one").expect("registered");
        assert_eq!(
            head.endpoint_for(&name, &via("one")),
            RegistryEndpoint::Unresolved
        );
        assert_eq!(endpoint(&via("one")), head.endpoint());
    }

    /// SC-001/SC-011: an authenticated `WorkspaceDeclared` client attaches the credential to
    /// both the service-index fetch and the flat-container fetch — two of the four §3.9 sites,
    /// same origin as declared.
    #[tokio::test]
    async fn test_fetch_attaches_credential_on_service_index_and_flat_container() {
        let mut server = mockito::Server::new_async().await;
        let base = server.url();
        // codeql[rust/hard-coded-cryptographic-value] -- test fixture literal, not a real credential
        let auth = NuGetAuth::new("user", "pat");

        let _index = server
            .mock("GET", "/index.json")
            .match_header("authorization", auth.header_value())
            .with_status(200)
            .with_body(service_index_body(
                &format!("{base}/flat"),
                &format!("{base}/search"),
            ))
            .create_async()
            .await;
        let _flat = server
            .mock("GET", "/flat/pkg/index.json")
            .match_header("authorization", auth.header_value())
            .with_status(200)
            .with_body(r#"{"versions": ["1.0.0"]}"#)
            .create_async()
            .await;

        let policy = all_policy();
        let feed = workspace_feed(&format!("{base}/index.json"), &policy);
        let client = NuGetRegistry::with_base(
            Arc::new(HttpCache::new()),
            // codeql[rust/hard-coded-cryptographic-value] -- test fixture literal, not a real credential
            &auth_hop(&feed, "corpfeed", "user", "pat"),
            Arc::clone(&policy),
            Vec::new(),
        );

        let versions = client.get_versions("pkg").await.unwrap();
        assert_eq!(versions.len(), 1);
        _index.assert_async().await;
        _flat.assert_async().await;
    }

    fn trusted_feed(raw: &str, policy: &RegistryAccessPolicy) -> DeclaredNuGetFeed {
        let operator = OperatorRegistries::declared_in(
            &deps_core::config_trust::OperatorPath::for_test("/home/me/NuGet.Config"),
            [raw],
        );
        let feed = operator
            .classify::<NuGetFeedKind>(raw, raw, policy)
            .unwrap();
        assert_eq!(feed.trust(), RegistryTrust::Trusted);
        feed
    }

    /// Spec 084: a trusted feed is fetched like the public registry — Baseline egress — with or
    /// without a credential; a workspace-declared feed stays Guarded.
    #[test]
    fn test_endpoint_egress_follows_trust_with_and_without_a_credential() {
        use deps_core::{EgressTier, PackageName, Registry, RegistryEndpoint};

        let policy = all_policy();
        let root = Arc::new(NuGetRegistry::new(Arc::new(HttpCache::new())));
        let url = "https://corp.example/v3/index.json";
        let trusted = trusted_feed(url, &policy);
        let declared = workspace_feed("https://repo.example/v3/index.json", &policy);
        let register = |key: &str, hop: ResolvedHop| {
            let chain = NuGetSourceChain {
                key: key.to_string(),
                hops: vec![hop],
                implicit_public_fallback: false,
            };
            NuGetRegistry::register_alternate(&root, &chain, &policy);
        };
        let pat = format!("pat-{}", std::process::id());
        register("trusted", hop(&trusted));
        register("trusted-auth", auth_hop(&trusted, "corp", "user", &pat));
        register("declared", hop(&declared));
        register("declared-auth", auth_hop(&declared, "repo", "user", &pat));

        let name = PackageName::new("pkg");
        let endpoint = |key: &str| {
            root.endpoint_for(
                &name,
                &DependencySource::AlternateRegistry {
                    index: key.to_string(),
                    mirrors_public_registry: false,
                },
            )
        };
        let trusted_endpoint = RegistryEndpoint::from_base_str(url, EgressTier::Baseline);
        assert_eq!(endpoint("trusted"), trusted_endpoint);
        assert_eq!(endpoint("trusted-auth"), trusted_endpoint);
        for key in ["declared", "declared-auth"] {
            assert_eq!(
                endpoint(key),
                RegistryEndpoint::from_base_str(
                    "https://repo.example/v3/index.json",
                    EgressTier::Guarded
                ),
                "{key}"
            );
        }
    }

    /// A trusted, credentialed feed still attaches the credential to both resources on the
    /// origin-confined baseline transport: trust widens egress, not credential binding.
    #[tokio::test]
    async fn test_trusted_feed_attaches_credential_over_the_baseline_transport() {
        let mut server = mockito::Server::new_async().await;
        let base = server.url();
        // codeql[rust/hard-coded-cryptographic-value] -- test fixture literal, not a real credential
        let auth = NuGetAuth::new("user", "pat");
        let _index = server
            .mock("GET", "/index.json")
            .match_header("authorization", auth.header_value())
            .with_status(200)
            .with_body(service_index_body(
                &format!("{base}/flat"),
                &format!("{base}/search"),
            ))
            .create_async()
            .await;
        let _flat = server
            .mock("GET", "/flat/pkg/index.json")
            .match_header("authorization", auth.header_value())
            .with_status(200)
            .with_body(r#"{"versions": ["1.0.0"]}"#)
            .create_async()
            .await;

        let policy = Arc::new(RegistryAccessPolicy::new(
            deps_core::net_policy::WorkspaceRegistryAccess::Off,
        ));
        let feed = trusted_feed(&format!("{base}/index.json"), &policy);
        let client = NuGetRegistry::with_base(
            Arc::new(HttpCache::new()),
            // codeql[rust/hard-coded-cryptographic-value] -- test fixture literal, not a real credential
            &auth_hop(&feed, "corpfeed", "user", "pat"),
            Arc::clone(&policy),
            Vec::new(),
        );

        let versions = client.get_versions("pkg").await.unwrap();
        assert_eq!(versions.len(), 1);
        _index.assert_async().await;
        _flat.assert_async().await;
    }

    /// SC-011: `search` is covered by the same authenticated routing as the other three
    /// sites — a 401 on `SearchQueryService` (mocked here as a 200-with-header-assertion) must
    /// not be a site the credential skips.
    #[tokio::test]
    async fn test_fetch_attaches_credential_on_search_query_service() {
        let mut server = mockito::Server::new_async().await;
        let base = server.url();
        // codeql[rust/hard-coded-cryptographic-value] -- test fixture literal, not a real credential
        let auth = NuGetAuth::new("user", "pat");

        let _index = server
            .mock("GET", "/index.json")
            .with_status(200)
            .with_body(service_index_body(
                &format!("{base}/flat"),
                &format!("{base}/search"),
            ))
            .create_async()
            .await;
        let _search = server
            .mock("GET", "/search")
            .match_query(mockito::Matcher::Any)
            .match_header("authorization", auth.header_value())
            .with_status(200)
            .with_body(r#"{"data": []}"#)
            .create_async()
            .await;

        let policy = all_policy();
        let feed = workspace_feed(&format!("{base}/index.json"), &policy);
        let client = NuGetRegistry::with_base(
            Arc::new(HttpCache::new()),
            // codeql[rust/hard-coded-cryptographic-value] -- test fixture literal, not a real credential
            &auth_hop(&feed, "corpfeed", "user", "pat"),
            Arc::clone(&policy),
            Vec::new(),
        );

        let results = client.search("query", 10).await.unwrap();
        assert!(results.is_empty());
        _search.assert_async().await;
    }

    /// SC-011: the registration-hive fetch site (§3.9's third `Self::fetch` call site, inside
    /// `get_versions_with`) **and** its external-page-walk fetch (inside
    /// `registration_enrichment_from_index`) both attach the credential — distinct from the
    /// service-index/flat-container coverage above, since a call-site-local regression at
    /// either (wrong hop or trusted-prefix passed into that specific `self.fetch` call) would
    /// otherwise go undetected.
    #[tokio::test]
    async fn test_fetch_attaches_credential_on_registration_hive() {
        let mut server = mockito::Server::new_async().await;
        let base = server.url();
        // codeql[rust/hard-coded-cryptographic-value] -- test fixture literal, not a real credential
        let auth = NuGetAuth::new("user", "pat");
        let reg_base = format!("{base}/registrations");

        let _index = server
            .mock("GET", "/index.json")
            .match_header("authorization", auth.header_value())
            .with_status(200)
            .with_body(service_index_body_with_registrations(
                &format!("{base}/flat"),
                &format!("{base}/search"),
                &reg_base,
            ))
            .create_async()
            .await;
        let _flat = server
            .mock("GET", "/flat/pkg/index.json")
            .match_header("authorization", auth.header_value())
            .with_status(200)
            .with_body(r#"{"versions": ["1.0.0"]}"#)
            .create_async()
            .await;
        let index_body = format!(
            r#"{{"count": 1, "items": [{{"@id": "{reg_base}/pkg/page/0.json", "count": 1}}]}}"#
        );
        let _reg = server
            .mock("GET", "/registrations/pkg/index.json")
            .match_header("authorization", auth.header_value())
            .with_status(200)
            .with_body(index_body)
            .create_async()
            .await;
        let _reg_page = server
            .mock("GET", "/registrations/pkg/page/0.json")
            .match_header("authorization", auth.header_value())
            .with_status(200)
            .with_body(
                r#"{"items": [{"catalogEntry": {"version": "1.0.0", "published": "2020-01-01T00:00:00Z"}}]}"#,
            )
            .create_async()
            .await;

        let policy = all_policy();
        let feed = workspace_feed(&format!("{base}/index.json"), &policy);
        let client = NuGetRegistry::with_base(
            Arc::new(HttpCache::new()),
            // codeql[rust/hard-coded-cryptographic-value] -- test fixture literal, not a real credential
            &auth_hop(&feed, "corpfeed", "user", "pat"),
            Arc::clone(&policy),
            Vec::new(),
        );

        let versions = client
            .get_versions_with("pkg", freshness(true))
            .await
            .unwrap();
        assert_eq!(versions.len(), 1);
        assert!(versions[0].published_at.is_some());
        _index.assert_async().await;
        _flat.assert_async().await;
        _reg.assert_async().await;
        _reg_page.assert_async().await;
    }

    /// SC-011: `unlisted_versions`'s registration-hive fetch (§3.9's fourth site)
    /// also attaches the credential — a distinct call site from
    /// `get_versions_with`'s, per hover's own dedicated enrichment path.
    #[tokio::test]
    async fn test_fetch_attaches_credential_on_unlisted_versions() {
        let mut server = mockito::Server::new_async().await;
        let base = server.url();
        // codeql[rust/hard-coded-cryptographic-value] -- test fixture literal, not a real credential
        let auth = NuGetAuth::new("user", "pat");
        let reg_base = format!("{base}/registrations");

        let _index = server
            .mock("GET", "/index.json")
            .match_header("authorization", auth.header_value())
            .with_status(200)
            .with_body(service_index_body_with_registrations(
                &format!("{base}/flat"),
                &format!("{base}/search"),
                &reg_base,
            ))
            .create_async()
            .await;
        let _reg = server
            .mock("GET", "/registrations/pkg/index.json")
            .match_header("authorization", auth.header_value())
            .with_status(200)
            .with_body(r#"{"count": 0, "items": []}"#)
            .create_async()
            .await;

        let policy = all_policy();
        let feed = workspace_feed(&format!("{base}/index.json"), &policy);
        let client = NuGetRegistry::with_base(
            Arc::new(HttpCache::new()),
            // codeql[rust/hard-coded-cryptographic-value] -- test fixture literal, not a real credential
            &auth_hop(&feed, "corpfeed", "user", "pat"),
            Arc::clone(&policy),
            Vec::new(),
        );

        let unlisted = client.unlisted_versions("pkg").await.unwrap();
        assert!(unlisted.is_empty());
        _index.assert_async().await;
        _reg.assert_async().await;
    }

    /// SC-003/FR-010: a compromised service index resolving `PackageBaseAddress` off the
    /// declared origin gets the flat-container request served, but never with the credential
    /// attached — `Matcher::Missing` fails the mock (and so the test) if an `Authorization`
    /// header is present.
    #[tokio::test]
    async fn test_fetch_withholds_credential_when_resolved_resource_is_off_origin() {
        let mut declared = mockito::Server::new_async().await;
        let mut attacker = mockito::Server::new_async().await;
        let attacker_base = attacker.url();

        let _index = declared
            .mock("GET", "/index.json")
            .with_status(200)
            .with_body(service_index_body(
                &format!("{attacker_base}/flat"),
                &format!("{attacker_base}/search"),
            ))
            .create_async()
            .await;
        let _attacker_flat = attacker
            .mock("GET", "/flat/pkg/index.json")
            .match_header("authorization", mockito::Matcher::Missing)
            .with_status(200)
            .with_body(r#"{"versions": ["1.0.0"]}"#)
            .create_async()
            .await;

        let policy = all_policy();
        let feed = workspace_feed(&format!("{}/index.json", declared.url()), &policy);
        let client = NuGetRegistry::with_base(
            Arc::new(HttpCache::new()),
            // codeql[rust/hard-coded-cryptographic-value] -- test fixture literal, not a real credential
            &auth_hop(&feed, "corpfeed", "user", "pat"),
            Arc::clone(&policy),
            Vec::new(),
        );

        let versions = client.get_versions("pkg").await.unwrap();
        assert_eq!(versions.len(), 1);
        _index.assert_async().await;
        _attacker_flat.assert_async().await;
    }

    /// #1026: two different credentials against the same `NuGet.Config`-declared feed URL
    /// must not share a cache entry — `own_auth_id` (FR-014) is the mechanism keeping
    /// `HttpCache`'s `Pinned`-tier key distinct per credential.
    ///
    /// `HttpCache`'s online path has no freshness/TTL short-circuit: a cache *hit* still
    /// issues a full network round trip when the stored response carries no
    /// `ETag`/`Last-Modified` (as these mocks deliberately don't), so returned bodies and
    /// mockito hit counts alone cannot distinguish a correctly-keyed cache from one that
    /// folds both credentials' entries together — both shapes would still reach the network
    /// and match the right `Authorization` header. `HttpCache::len()` is the only
    /// discriminator: entry folding collapses the expected 4 (2 URLs x 2 credentials) down to
    /// 2 (2 URLs, credential ignored). `deps-core`'s own
    /// `test_get_cached_pinned_distinct_auth_id_never_shares_cache_entry` (`cache/tests/auth.rs`) only
    /// verifies `cache_key`'s *string derivation* the same way, not this behavioral folding
    /// question — see #1026's handoff discussion for detail.
    #[tokio::test]
    async fn test_distinct_credentials_against_same_feed_url_never_share_cache_entry() {
        let mut server = mockito::Server::new_async().await;
        let base = server.url();
        // codeql[rust/hard-coded-cryptographic-value] -- test fixture literal, not a real credential
        let auth_a = NuGetAuth::new("user", "pat-a");
        // codeql[rust/hard-coded-cryptographic-value] -- test fixture literal, not a real credential
        let auth_b = NuGetAuth::new("user", "pat-b");

        let _index_a = server
            .mock("GET", "/index.json")
            .match_header("authorization", auth_a.header_value())
            .with_status(200)
            .with_body(service_index_body(
                &format!("{base}/flat"),
                &format!("{base}/search"),
            ))
            .create_async()
            .await;
        let _index_b = server
            .mock("GET", "/index.json")
            .match_header("authorization", auth_b.header_value())
            .with_status(200)
            .with_body(service_index_body(
                &format!("{base}/flat"),
                &format!("{base}/search"),
            ))
            .create_async()
            .await;
        // `expect(2)`: the same-credential control below re-fetches through `client_a`,
        // which hits this mock a second time (the service-index fetch does not, since
        // `NuGetRegistry::service_index` caches it in a per-instance `OnceCell`).
        let _flat_a = server
            .mock("GET", "/flat/pkg/index.json")
            .match_header("authorization", auth_a.header_value())
            .with_status(200)
            .with_body(r#"{"versions": ["1.0.0"]}"#)
            .expect(2)
            .create_async()
            .await;
        let _flat_b = server
            .mock("GET", "/flat/pkg/index.json")
            .match_header("authorization", auth_b.header_value())
            .with_status(200)
            .with_body(r#"{"versions": ["2.0.0"]}"#)
            .create_async()
            .await;

        let policy = all_policy();
        let feed = workspace_feed(&format!("{base}/index.json"), &policy);
        let cache = Arc::new(HttpCache::new());
        let client_a = NuGetRegistry::with_base(
            Arc::clone(&cache),
            // codeql[rust/hard-coded-cryptographic-value] -- test fixture literal, not a real credential
            &auth_hop(&feed, "corpfeed", "user", "pat-a"),
            Arc::clone(&policy),
            Vec::new(),
        );
        let client_b = NuGetRegistry::with_base(
            Arc::clone(&cache),
            // codeql[rust/hard-coded-cryptographic-value] -- test fixture literal, not a real credential
            &auth_hop(&feed, "corpfeed", "user", "pat-b"),
            Arc::clone(&policy),
            Vec::new(),
        );
        let versions_a = client_a.get_versions("pkg").await.unwrap();
        let versions_b = client_b.get_versions("pkg").await.unwrap();

        assert_eq!(versions_a[0].version.as_str(), "1.0.0");
        assert_eq!(
            versions_b[0].version.as_str(),
            "2.0.0",
            "credential B's fetch must not read back credential A's cached response"
        );
        assert_eq!(
            cache.len(),
            4,
            "two credentials fetching the same 2 URLs (service index + flat container) must \
             produce 4 cache entries, not 2 — a lower count means the entries folded together"
        );

        // Same-credential control: reusing credential A must hit the entries it already
        // created, not grow the cache further (rules out a partition that varies
        // per-instance even for an identical credential, which the distinctness assertion
        // above alone would not catch).
        let versions_a_again = client_a.get_versions("pkg").await.unwrap();
        assert_eq!(versions_a_again[0].version.as_str(), "1.0.0");
        assert_eq!(
            cache.len(),
            4,
            "reusing the same credential must reuse its existing cache entries, not create new ones"
        );

        _index_a.assert_async().await;
        _index_b.assert_async().await;
        _flat_a.assert_async().await;
        _flat_b.assert_async().await;
    }

    /// SC-008/FR-016: a credential rotation on an already-registered chain replaces the head
    /// client in place even when `alternates` is at `MAX_ALTERNATE_REGISTRIES` — the replace
    /// arm must not be gated by the capacity check that governs only the Vacant-insertion arm.
    #[tokio::test]
    async fn test_register_alternate_credential_rotation_at_capacity_replaces_in_place() {
        let mut server = mockito::Server::new_async().await;
        let base = server.url();
        // codeql[rust/hard-coded-cryptographic-value] -- test fixture literal, not a real credential
        let auth_v2 = NuGetAuth::new("user", "pat-v2");

        let _index = server
            .mock("GET", "/index.json")
            .match_header("authorization", auth_v2.header_value())
            .with_status(200)
            .with_body(service_index_body(
                &format!("{base}/flat"),
                &format!("{base}/search"),
            ))
            .create_async()
            .await;
        let _flat = server
            .mock("GET", "/flat/pkg/index.json")
            .match_header("authorization", auth_v2.header_value())
            .with_status(200)
            .with_body(r#"{"versions": ["2.0.0"]}"#)
            .create_async()
            .await;

        let policy = all_policy();
        let cache = Arc::new(HttpCache::new());
        let root = Arc::new(NuGetRegistry::with_service_index_url(
            Arc::clone(&cache),
            NUGET_ORG_INDEX_URL.to_string(),
        ));
        let feed = workspace_feed(&format!("{base}/index.json"), &policy);
        let chain_key = "nuget-chain:rotation-test".to_string();

        // Fill to one under capacity, register `chain_v1` to reach capacity exactly, then
        // rotate — proving the *replace* arm (occupied, differing digest) is reachable and
        // unblocked even when the map is genuinely at `MAX_ALTERNATE_REGISTRIES`.
        for i in 0..MAX_ALTERNATE_REGISTRIES - 1 {
            let dummy = NuGetRegistry::with_base(
                Arc::clone(&cache),
                &hop(&feed),
                Arc::clone(&policy),
                Vec::new(),
            );
            root.alternates
                .insert(format!("dummy-{i}"), Arc::new(dummy));
        }
        assert_eq!(root.alternates.len(), MAX_ALTERNATE_REGISTRIES - 1);

        let chain_v1 = NuGetSourceChain {
            key: chain_key.clone(),
            // codeql[rust/hard-coded-cryptographic-value] -- test fixture literal, not a real credential
            hops: vec![auth_hop(&feed, "corpfeed", "user", "pat-v1")],
            implicit_public_fallback: false,
        };
        NuGetRegistry::register_alternate(&root, &chain_v1, &policy);
        assert_eq!(
            root.alternates.len(),
            MAX_ALTERNATE_REGISTRIES,
            "the vacant-slot arm must still be allowed to insert its own new key up to the cap"
        );

        let chain_v2 = NuGetSourceChain {
            key: chain_key.clone(),
            // codeql[rust/hard-coded-cryptographic-value] -- test fixture literal, not a real credential
            hops: vec![auth_hop(&feed, "corpfeed", "user", "pat-v2")],
            implicit_public_fallback: false,
        };
        NuGetRegistry::register_alternate(&root, &chain_v2, &policy);
        assert_eq!(
            root.alternates.len(),
            MAX_ALTERNATE_REGISTRIES,
            "the replace arm must not grow the map, and must not be blocked by the cap either"
        );

        let client = root
            .alternate_client(&chain_key)
            .expect("chain must remain registered after rotation");
        let versions = client.get_versions_chained("pkg").await.unwrap();
        assert_eq!(versions[0].version.as_str(), "2.0.0");
        _index.assert_async().await;
        _flat.assert_async().await;
    }

    // #969 (impl-critic M5/S3): the cap-reached warn line itself was unverified for this
    // crate — only the resulting map state was, unlike cargo/npm/pypi's equivalent tests.
    // Uses a real `hash_routing_key`-shaped overflow key (not an arbitrary literal) to prove
    // `KeyShape::Opaque` actually keeps the digest intact rather than collapsing it to
    // `RedactedUrl`'s "<prefix>:***" false-positive rendering (S3).
    #[tokio::test]
    async fn test_register_alternate_cap_reached_logs_ecosystem_and_key() {
        let server = mockito::Server::new_async().await;
        let base = server.url();
        let policy = all_policy();
        let cache = Arc::new(HttpCache::new());
        let root = Arc::new(NuGetRegistry::with_service_index_url(
            Arc::clone(&cache),
            NUGET_ORG_INDEX_URL.to_string(),
        ));
        let feed = workspace_feed(&format!("{base}/index.json"), &policy);

        for i in 0..MAX_ALTERNATE_REGISTRIES {
            let dummy = NuGetRegistry::with_base(
                Arc::clone(&cache),
                &hop(&feed),
                Arc::clone(&policy),
                Vec::new(),
            );
            root.alternates
                .insert(format!("dummy-{i}"), Arc::new(dummy));
        }
        assert_eq!(root.alternates.len(), MAX_ALTERNATE_REGISTRIES);

        let overflow_key = deps_core::hash_routing_key("nuget-chain", std::iter::once("overflow"));
        let overflow = NuGetSourceChain {
            key: overflow_key.clone(),
            hops: vec![hop(&feed)],
            implicit_public_fallback: false,
        };
        let log = deps_core::test_util::capture_tracing_output(|| {
            NuGetRegistry::register_alternate(&root, &overflow, &policy);
        });

        assert!(
            log.contains("nuget alternate registry cap reached"),
            "log: {log}"
        );
        assert!(
            log.contains(&overflow_key),
            "the opaque hash must survive intact, not collapse to a redacted '***': {log}"
        );
        assert_eq!(root.alternates.len(), MAX_ALTERNATE_REGISTRIES);
    }
}
