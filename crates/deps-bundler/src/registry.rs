//! rubygems.org registry client.
//!
//! Provides access to rubygems.org API for version lookups and search.

use crate::types::{BundlerVersion, GemInfo};
use crate::version::{compare_versions, version_matches_requirement};
use deps_core::operator_routing::endpoint::{CONFIGURED_INDEX, OperatorClients, OperatorEndpoint};
use deps_core::operator_routing::{IndexReporter, OperatorIndex};
use deps_core::{DepsError, EcosystemId, FetchDeadline, HttpCache, Result, SafePathSegment};
use serde::Deserialize;
use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::Arc;

const RUBYGEMS_API_BASE: &str = "https://rubygems.org/api/v1";

/// Default registry base URLs this crate fetches from.
///
/// Pinned by the `deps-engine` `persist_hosts` test against the disk-cache host allow-list, so a
/// new default host cannot silently miss (or wrongly gain) persistence (#2140).
#[doc(hidden)]
pub const DEFAULT_REGISTRY_BASES: &[&str] = &[RUBYGEMS_API_BASE];

/// Display name for RubyGems used in not-found and API-response error messages.
pub const REGISTRY: &str = "RubyGems";

/// Base URL for gem pages on rubygems.org.
pub const RUBYGEMS_URL: &str = "https://rubygems.org/gems";

/// Returns the URL for a gem's page on rubygems.org.
///
/// Display link only, never fetched by this process — unlike `versions_url`/`gem_info_url`
/// (fetch sinks), so it is deliberately not gated against a `.`/`..` name (see
/// [`deps_core::is_dot_segment`]'s doc for the fetch-sink-vs-display-link scope split, #379).
pub fn gem_url(name: &str) -> String {
    format!("{RUBYGEMS_URL}/{}", urlencoding::encode(name))
}

/// Builds the rubygems.org API request URL for a gem's version list.
fn versions_url(base: &str, name: &str) -> String {
    format!("{base}/versions/{}.json", urlencoding::encode(name))
}

/// Builds the rubygems.org API request URL for a gem's detailed info.
///
/// No production caller since `get_gem_info` (dead code, no callers of its own) was removed
/// (#834/#835) — kept `#[cfg(test)]`-only so the `#758` JSON-nesting-depth conformance
/// coverage and the `#349` query-injection guard for this URL shape are not lost along with
/// the dead production wrapper.
#[cfg(test)]
fn gem_info_url(base: &str, name: &str) -> String {
    format!("{base}/gems/{}.json", urlencoding::encode(name))
}

/// A mirror without the compact index answers 404 for gems it serves, so that does not say the
/// gem does not exist.
fn mirror_miss(error: DepsError, name: &str) -> DepsError {
    match error.http_status() {
        Some(404) => DepsError::IndexEntryMissing {
            package: name.into(),
            registry: CONFIGURED_INDEX,
        },
        _ => error,
    }
}

/// Client for interacting with rubygems.org registry.
#[derive(Clone)]
pub struct RubyGemsRegistry {
    cache: Arc<HttpCache>,
    /// API base URL — `RUBYGEMS_API_BASE` (borrowed, keeping [`Self::new`] a `const fn`) in
    /// production, overridden to an owned mockito server URL in tests via
    /// `Self::with_base_for_test` (mirrors `deps-npm`'s
    /// `NpmRegistry::with_public_base_for_test`, #1038).
    api_base: Cow<'static, str>,
    endpoint: deps_core::CachedEndpoint,
    /// The clients of the mirrors the operator's settings name.
    indexes: OperatorClients<Self>,
    /// How this client's mirror is asked, `None` for rubygems.org.
    operator: Option<OperatorEndpoint>,
}

impl RubyGemsRegistry {
    /// Creates a new registry client with the given HTTP cache.
    #[must_use]
    pub const fn new(cache: Arc<HttpCache>) -> Self {
        Self {
            cache,
            api_base: Cow::Borrowed(RUBYGEMS_API_BASE),
            endpoint: deps_core::CachedEndpoint::new(),
            indexes: OperatorClients::new(),
            operator: None,
        }
    }

    /// Registers the operator's `index`, a mirror of rubygems.org, and returns the key a source
    /// names it by. A mirror is asked through its compact index, `/info/<gem>`. `reporter`
    /// hears of every lookup that gives no data.
    ///
    /// `None` when the table of clients is full.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::sync::Arc;
    /// use deps_bundler::RubyGemsRegistry;
    /// use deps_core::config_trust::OperatorEnvName;
    /// use deps_core::net_policy::MapEnv;
    /// use deps_core::operator_routing::{OperatorIndex, OperatorRoutes};
    /// use deps_core::{EcosystemId, HttpCache};
    ///
    /// let env = MapEnv::new().with_var("BUNDLE_MIRROR__ALL", "https://gems.corp.example");
    /// let name = &OperatorEnvName::discovered(&env, "BUNDLE_MIRROR__", "ALL")[0];
    /// let index = OperatorIndex::from_bundle_mirror(&env, name).unwrap();
    /// let reporter = OperatorRoutes::default().index_reporter(EcosystemId::Bundler, &index);
    /// let registry = RubyGemsRegistry::new(Arc::new(HttpCache::new()));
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
            .register(EcosystemId::Bundler, index, reporter, |url, access| Self {
                cache: Arc::clone(&self.cache),
                api_base: Cow::Owned(url.to_string()),
                endpoint: deps_core::CachedEndpoint::new(),
                indexes: OperatorClients::new(),
                operator: Some(access),
            })
    }

    /// Test-only: constructs a registry client with `api_base` pointed at a mock server
    /// (#1038), so unknown-package/error-path tests can assert a request was actually made
    /// instead of hitting the live `rubygems.org`.
    #[cfg(test)]
    #[cfg(feature = "lsp-responses")]
    #[must_use]
    pub(crate) fn with_base_for_test(cache: Arc<HttpCache>, api_base: String) -> Self {
        Self {
            cache,
            api_base: Cow::Owned(api_base),
            endpoint: deps_core::CachedEndpoint::new(),
            indexes: OperatorClients::new(),
            operator: None,
        }
    }

    /// Fetches all versions for a gem.
    ///
    /// # Errors
    ///
    /// Returns an error if the HTTP request fails or the response body is not valid JSON
    /// matching rubygems.org's `versions.json` shape.
    #[tracing::instrument(skip_all, fields(package = %deps_core::net_policy::redact_declaration_key(name)), level = "debug")]
    pub async fn get_versions(&self, name: &str) -> Result<Vec<BundlerVersion>> {
        self.versions_before(name, None).await
    }

    /// [`Self::get_versions`] for a caller that gives up at `deadline`.
    async fn versions_before(
        &self,
        name: &str,
        deadline: Option<FetchDeadline>,
    ) -> Result<Vec<BundlerVersion>> {
        let Some(operator) = &self.operator else {
            let url = versions_url(&self.api_base, name);
            let data = self.cache.get_cached(&url).await?;
            return parse_versions_response(&data, name);
        };
        let segment = SafePathSegment::checked_or_reject(
            name,
            name,
            "compact index request URL",
            CONFIGURED_INDEX,
        )?;
        let url = format!(
            "{}/info/{}",
            self.api_base,
            urlencoding::encode(segment.as_str())
        );
        operator
            .observe(
                deadline,
                |versions: &Vec<BundlerVersion>| !versions.is_empty(),
                async {
                    let data = operator
                        .get(&self.cache, &url, None)
                        .await
                        .map_err(|e| mirror_miss(e, name))?;
                    Ok(parse_compact_index(&data))
                },
            )
            .await
    }

    fn own_endpoint(&self, _name: &deps_core::PackageName) -> deps_core::RegistryEndpoint {
        self.endpoint.get_or_compute(|| {
            deps_core::RegistryEndpoint::from_base_str(
                &self.api_base,
                deps_core::EgressTier::Baseline,
            )
        })
    }

    /// Finds the latest version matching the given requirement.
    ///
    /// # Errors
    ///
    /// Same as [`Self::get_versions`].
    #[tracing::instrument(skip_all, fields(package = %deps_core::net_policy::redact_declaration_key(name), version = ?req_str), level = "debug")]
    pub async fn get_latest_matching(
        &self,
        name: &str,
        req_str: &str,
    ) -> Result<Option<BundlerVersion>> {
        let mut versions = self.get_versions(name).await?;
        let index = latest_matching_index(&versions, req_str, |v| v);
        Ok(index.map(|index| versions.swap_remove(index)))
    }

    /// Searches for gems by name/keywords.
    ///
    /// # Errors
    ///
    /// Returns an error if the HTTP request fails or the response body is not valid JSON
    /// matching rubygems.org's `search.json` shape.
    #[tracing::instrument(skip_all, fields(query = %deps_core::net_policy::url_for_tracing(query)), level = "debug")]
    pub async fn search(&self, query: &str, limit: usize) -> Result<Vec<GemInfo>> {
        let url = format!(
            "{}/search.json?query={}",
            self.api_base,
            urlencoding::encode(query)
        );
        let data = self.cache.get_cached(&url).await?;
        let gems = parse_search_response(&data)?;
        Ok(gems.into_iter().take(limit).collect())
    }
}

deps_core::impl_get_versions_with_passthrough!(RubyGemsRegistry, BundlerVersion);

#[derive(Deserialize)]
struct VersionEntry {
    number: String,
    #[serde(default)]
    prerelease: bool,
    created_at: Option<String>,
    #[serde(default = "default_platform")]
    platform: String,
}

/// Index of the newest of `versions` (sorted newest first) that `req` selects.
///
/// A pre-release is selected only when `req` names one (an operand with a letter) or the gem has
/// no stable release at all (#2456).
fn latest_matching_index<T>(
    versions: &[T],
    req: &str,
    as_version: impl Fn(&T) -> &dyn deps_core::Version,
) -> Option<usize> {
    if deps_core::registry::is_existence_wildcard_str(req) {
        return deps_core::select_latest_for_existence(versions, as_version);
    }
    let names_prerelease = req.chars().any(|c| c.is_ascii_alphabetic());
    let has_stable = versions.iter().any(|v| !as_version(v).is_prerelease());
    versions.iter().position(|v| {
        let v = as_version(v);
        (names_prerelease || !has_stable || !v.is_prerelease())
            && version_matches_requirement(v.version_string().as_str(), req)
            && !v.removal_status().blocks_resolution()
    })
}

fn default_platform() -> String {
    "ruby".to_string()
}

fn parse_versions_response(data: &[u8], _gem_name: &str) -> Result<Vec<BundlerVersion>> {
    let entries: Vec<VersionEntry> = deps_core::parse_json_checked(data)?;

    // RubyGems' `versions.json` returns one entry per (version, platform) pair, so a gem
    // shipping platform-specific prebuilt gems (nokogiri, ffi, sassc, ...) has multiple
    // entries sharing the same `number` across platforms. Dedup by version number, keeping
    // the `ruby` platform entry when a duplicate exists since it's the generic variant.
    //
    // First-seen (JSON) order is preserved rather than collected via `HashMap::into_values`
    // (whose iteration order is randomized per-process): `compare_versions` can still tie two
    // entries (e.g. `"1.0"` and `"1.0.0"`, zero-padded to equal), so the later stable sort's
    // tie-break depends on this order staying deterministic across hovers.
    let mut versions: Vec<BundlerVersion> = Vec::with_capacity(entries.len());
    let mut index_by_number: HashMap<String, usize> = HashMap::with_capacity(entries.len());
    for e in entries {
        let is_ruby = e.platform == "ruby";
        let version = BundlerVersion {
            number: e.number.into(),
            prerelease: e.prerelease,
            published_at: e
                .created_at
                .as_deref()
                .and_then(deps_core::PublishTime::parse_rfc3339),
        };
        if let Some(&idx) = index_by_number.get(version.number.as_str()) {
            if is_ruby && let Some(slot) = versions.get_mut(idx) {
                *slot = version;
            }
        } else {
            index_by_number.insert(version.number.to_string(), versions.len());
            versions.push(version);
        }
    }

    versions.sort_by(|a, b| compare_versions(b.number.as_str(), a.number.as_str()));

    Ok(versions)
}

/// The versions of a compact index `/info/<gem>` file, newest first: it holds no yanked one
/// and no publish date. Anything else answers none.
fn parse_compact_index(data: &[u8]) -> Vec<BundlerVersion> {
    let Some(lines) = std::str::from_utf8(data)
        .ok()
        .and_then(|text| text.strip_prefix("---"))
    else {
        return Vec::new();
    };
    // A line per version and platform: `1.0.0-java dependencies|requirements`.
    let numbers: std::collections::BTreeSet<&str> = lines
        .lines()
        .filter_map(|line| line.split([' ', '-']).next())
        .filter(|number| number.starts_with(|c: char| c.is_ascii_digit()))
        .collect();
    let mut versions: Vec<BundlerVersion> = numbers
        .into_iter()
        .map(|number| BundlerVersion {
            number: number.into(),
            prerelease: number.contains(|c: char| c.is_ascii_alphabetic()),
            published_at: None,
        })
        .collect();
    versions.sort_by(|a, b| compare_versions(b.number.as_str(), a.number.as_str()));
    versions
}

#[derive(Deserialize)]
struct SearchEntry {
    name: String,
    info: Option<String>,
    version: String,
}

fn parse_search_response(data: &[u8]) -> Result<Vec<GemInfo>> {
    let entries: Vec<SearchEntry> = deps_core::parse_json_checked(data)?;

    Ok(entries
        .into_iter()
        .map(|e| GemInfo {
            name: e.name.into(),
            info: e.info,
            source_code_uri: None,
            documentation_uri: None,
            version: e.version.into(),
        })
        .collect())
}

/// No production caller (see [`gem_info_url`]'s doc) — `#[cfg(test)]`-only, kept for the
/// `#758` JSON-nesting-depth conformance test and its own direct parse coverage.
#[cfg(test)]
#[derive(Deserialize)]
struct GemInfoResponse {
    name: String,
    info: Option<String>,
    version: String,
    source_code_uri: Option<String>,
    documentation_uri: Option<String>,
}

#[cfg(test)]
fn parse_gem_info(data: &[u8]) -> Result<GemInfo> {
    let response: GemInfoResponse = deps_core::parse_json_checked(data)?;

    Ok(GemInfo {
        name: response.name.into(),
        info: response.info,
        source_code_uri: response.source_code_uri,
        documentation_uri: response.documentation_uri,
        version: response.version.into(),
    })
}

impl deps_core::Version for BundlerVersion {
    fn version_string(&self) -> &deps_core::ConcreteVersion {
        &self.number
    }

    fn removal_status(&self) -> deps_core::RemovalStatus {
        deps_core::RemovalStatus::from_yanked(false)
    }

    // RubyGems flags prereleases with dot notation (`7.1.0.beta1`, `7.1.0.rc1`), not the
    // hyphenated style (`-beta`, `-rc`) `Version::is_prerelease`'s default heuristic checks
    // for, so the default would misclassify a real Bundler prerelease as stable. `prerelease`
    // is the registry's own flag for this version — trust it instead (#313).
    fn is_prerelease(&self) -> bool {
        self.prerelease
    }

    fn published_at(&self) -> Option<deps_core::PublishTime> {
        self.published_at
    }
}

impl deps_core::Metadata for GemInfo {
    fn name(&self) -> &deps_core::PackageName {
        &self.name
    }

    fn description(&self) -> Option<&str> {
        self.info.as_deref()
    }

    fn repository(&self) -> Option<&str> {
        self.source_code_uri.as_deref()
    }

    fn documentation(&self) -> Option<&str> {
        self.documentation_uri.as_deref()
    }

    fn latest_version(&self) -> &deps_core::ConcreteVersion {
        &self.version
    }
}

impl deps_core::Registry for RubyGemsRegistry {
    deps_core::impl_registry_versions_method!(get_versions);

    deps_core::impl_operator_index_methods!();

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
        latest_matching_index(versions, req.as_str(), |v| v.as_ref())
    }

    // RubyGems' `versions.json` (the sole data source here) omits yanked
    // versions from the response entirely instead of flagging them with a
    // `yanked` key — confirmed live against rest-client's known-yanked
    // versions, which are absent from the JSON array but shown yanked on the
    // HTML versions page, so the yanked-diagnostic path must be told this
    // registry cannot answer rather than silently reporting "not yanked"
    // (#298).
    fn reports_yanked(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use deps_core::error::FetchFailure;
    use std::assert_matches;

    #[test]
    fn a_mirror_miss_is_not_an_unknown_gem() {
        let status = |status| DepsError::HttpStatus {
            url: "https://gems.corp.invalid/info/rake".into(),
            status,
        };

        let missed = mirror_miss(status(404), "rake");
        assert!(!missed.is_not_found());
        assert_matches!(missed.fetch_failure(), FetchFailure::Actionable(_));
        assert_matches!(
            mirror_miss(status(500), "rake"),
            DepsError::HttpStatus { status: 500, .. }
        );
    }

    #[test]
    fn test_gem_url() {
        assert_eq!(gem_url("rails"), "https://rubygems.org/gems/rails");
        assert_eq!(gem_url("nokogiri"), "https://rubygems.org/gems/nokogiri");
    }

    #[test]
    fn test_gem_url_special_chars() {
        assert_eq!(
            gem_url("rspec-rails"),
            "https://rubygems.org/gems/rspec-rails"
        );
        assert_eq!(
            gem_url("activerecord-import"),
            "https://rubygems.org/gems/activerecord-import"
        );
    }

    #[test]
    fn test_gem_url_encodes_malicious_name() {
        let url = gem_url("evil](https://evil.example)[pkg");
        assert!(!url.contains('('));
        assert!(!url.contains(')'));
        assert!(!url.contains('['));
        assert!(!url.contains(']'));
    }

    // #758: this hostile newline/autolink/percent payload case is now covered universally by
    // deps-lsp's `test_registered_ecosystems_universal_invariants` (Layer 1), via
    // `deps_core::conformance::HOSTILE_DISPLAY_LINK_PAYLOAD` — this crate's own copy is
    // redundant and has been removed.

    #[test]
    fn test_gem_url_empty_name() {
        assert_eq!(gem_url(""), "https://rubygems.org/gems/");
    }

    #[test]
    fn test_parse_versions_response() {
        let json = r#"[
            {"number": "7.0.8", "prerelease": false, "yanked": false, "platform": "ruby"},
            {"number": "7.0.7", "prerelease": false, "yanked": false, "platform": "ruby"},
            {"number": "7.1.0.beta1", "prerelease": true, "yanked": false, "platform": "ruby"}
        ]"#;

        let versions = parse_versions_response(json.as_bytes(), "rails").unwrap();
        assert_eq!(versions.len(), 3);
        assert!(versions[0].prerelease); // 7.1.0.beta1 should be sorted first due to higher major
    }

    #[test]
    fn test_parse_versions_response_with_created_at() {
        let json = r#"[
            {"number": "1.0.0", "prerelease": false, "yanked": false, "created_at": "2024-01-15T10:30:00Z", "platform": "ruby"}
        ]"#;

        let versions = parse_versions_response(json.as_bytes(), "test").unwrap();
        assert_eq!(versions.len(), 1);
        assert_eq!(
            versions[0].published_at,
            deps_core::PublishTime::parse_rfc3339("2024-01-15T10:30:00Z")
        );
    }

    #[test]
    fn test_parse_versions_response_without_created_at() {
        let json = r#"[
            {"number": "1.0.0", "prerelease": false, "yanked": false, "platform": "ruby"}
        ]"#;

        let versions = parse_versions_response(json.as_bytes(), "test").unwrap();
        assert_eq!(versions.len(), 1);
        assert!(versions[0].published_at.is_none());
    }

    #[test]
    fn test_parse_versions_response_with_malformed_created_at() {
        let json = r#"[
            {"number": "1.0.0", "prerelease": false, "yanked": false, "created_at": "not-a-timestamp", "platform": "ruby"}
        ]"#;

        let versions = parse_versions_response(json.as_bytes(), "test").unwrap();
        assert_eq!(versions.len(), 1);
        assert!(
            versions[0].published_at.is_none(),
            "malformed created_at degrades to None, not an error"
        );
    }

    #[test]
    fn test_parse_versions_response_default_platform() {
        let json = r#"[
            {"number": "1.0.0", "platform": "java"},
            {"number": "1.0.0", "created_at": "2024-01-15T10:30:00Z"}
        ]"#;

        let versions = parse_versions_response(json.as_bytes(), "test").unwrap();
        assert_eq!(versions.len(), 1);
        assert!(
            versions[0].published_at.is_some(),
            "an entry without a platform is the ruby one and wins the dedup"
        );
    }

    #[test]
    fn test_parse_versions_response_sorting() {
        let json = r#"[
            {"number": "1.0.0", "prerelease": false, "yanked": false},
            {"number": "2.0.0", "prerelease": false, "yanked": false},
            {"number": "1.5.0", "prerelease": false, "yanked": false}
        ]"#;

        let versions = parse_versions_response(json.as_bytes(), "test").unwrap();
        assert_eq!(versions[0].number, "2.0.0");
        assert_eq!(versions[1].number, "1.5.0");
        assert_eq!(versions[2].number, "1.0.0");
    }

    #[test]
    fn test_parse_versions_response_dedups_platform_duplicates() {
        let json = r#"[
            {"number": "1.19.4", "prerelease": false, "yanked": false, "platform": "x86_64-linux"},
            {"number": "1.19.4", "platform": "ruby", "created_at": "2024-01-15T10:30:00Z"},
            {"number": "1.19.4", "prerelease": false, "yanked": false, "platform": "x64-mingw32"},
            {"number": "1.19.3", "prerelease": false, "yanked": false, "platform": "java"}
        ]"#;

        let versions = parse_versions_response(json.as_bytes(), "nokogiri").unwrap();
        assert_eq!(versions.len(), 2);
        assert_eq!(versions[0].number, "1.19.4");
        assert!(
            versions[0].published_at.is_some(),
            "dedup should prefer the ruby platform entry"
        );
        assert_eq!(versions[1].number, "1.19.3");
    }

    #[test]
    fn test_parse_versions_response_dedup_without_ruby_platform() {
        let json = r#"[
            {"number": "2.0.0", "prerelease": false, "yanked": false, "platform": "x86-mswin32"},
            {"number": "2.0.0", "prerelease": false, "yanked": false, "platform": "java"}
        ]"#;

        let versions = parse_versions_response(json.as_bytes(), "grpc").unwrap();
        assert_eq!(versions.len(), 1);
        assert_eq!(versions[0].number, "2.0.0");
    }

    #[test]
    fn test_parse_versions_response_single_version_across_all_platforms() {
        // A gem with exactly one released version, shipped as prebuilt gems for every
        // supported platform plus the generic `ruby` variant: dedup must collapse all
        // of these down to the single distinct version, not zero or several.
        let json = r#"[
            {"number": "1.0.0", "prerelease": false, "yanked": false, "platform": "x86_64-linux"},
            {"number": "1.0.0", "prerelease": false, "yanked": false, "platform": "x86_64-darwin"},
            {"number": "1.0.0", "prerelease": false, "yanked": false, "platform": "x64-mingw32"},
            {"number": "1.0.0", "prerelease": false, "yanked": false, "platform": "java"},
            {"number": "1.0.0", "platform": "ruby", "created_at": "2024-01-15T10:30:00Z"}
        ]"#;

        let versions = parse_versions_response(json.as_bytes(), "grpc").unwrap();
        assert_eq!(
            versions.len(),
            1,
            "five platform entries for one version number must dedup to one distinct version"
        );
        assert!(versions[0].published_at.is_some());
    }

    #[test]
    fn test_parse_versions_response_dedup_is_order_deterministic_across_runs() {
        // Post-#323, "3.7.0"/"pre1"/"pre2" no longer tie, so use "1.0"/"1.0.0" (zero-pad
        // equal) to keep exercising dedup's first-seen-order preservation; `HashMap::into_values`
        // would randomize it per-process, so loop to catch that regression reliably.
        let json = r#"[
            {"number": "1.0", "prerelease": false, "yanked": false, "platform": "ruby"},
            {"number": "2.0.0", "prerelease": false, "yanked": false, "platform": "ruby"},
            {"number": "1.0.0", "prerelease": false, "yanked": false, "platform": "ruby"}
        ]"#;

        for _ in 0..20 {
            let versions = parse_versions_response(json.as_bytes(), "mime-types").unwrap();
            assert_eq!(versions.len(), 3);
            assert_eq!(versions[0].number, "2.0.0");
            assert_eq!(versions[1].number, "1.0");
            assert_eq!(versions[2].number, "1.0.0");
        }
    }

    #[test]
    fn test_parse_versions_response_orders_dot_notation_prerelease_below_stable() {
        // #323: mime-types' real "3.7.0"/"3.7.0.pre1"/"3.7.0.pre2" used to tie under
        // `compare_versions` and only preserved JSON order by accident; must now sort by
        // actual version precedence.
        let json = r#"[
            {"number": "3.7.0.pre2", "prerelease": true, "yanked": false, "platform": "ruby"},
            {"number": "3.7.0.pre1", "prerelease": true, "yanked": false, "platform": "ruby"},
            {"number": "3.7.0", "prerelease": false, "yanked": false, "platform": "ruby"}
        ]"#;

        let versions = parse_versions_response(json.as_bytes(), "mime-types").unwrap();
        assert_eq!(versions.len(), 3);
        assert_eq!(versions[0].number, "3.7.0");
        assert_eq!(versions[1].number, "3.7.0.pre2");
        assert_eq!(versions[2].number, "3.7.0.pre1");
    }

    #[test]
    fn test_parse_versions_response_empty() {
        let json = r"[]";
        let versions = parse_versions_response(json.as_bytes(), "test").unwrap();
        assert!(versions.is_empty());
    }

    #[test]
    fn test_parse_search_response() {
        let json = r#"[
            {"name": "rails", "info": "Ruby on Rails", "version": "7.0.8", "downloads": 500000000},
            {"name": "railties", "info": "Core", "version": "7.0.8", "downloads": 100000000}
        ]"#;

        let results = parse_search_response(json.as_bytes()).unwrap();
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].name, "rails");
        assert_eq!(results[0].info, Some("Ruby on Rails".to_string()));
        assert_eq!(results[0].version, "7.0.8");
    }

    #[test]
    fn test_parse_search_response_minimal() {
        let json = r#"[
            {"name": "test", "version": "1.0.0"}
        ]"#;

        let results = parse_search_response(json.as_bytes()).unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].name, "test");
        assert!(results[0].info.is_none());
    }

    #[test]
    fn test_parse_search_response_empty() {
        let json = r"[]";
        let results = parse_search_response(json.as_bytes()).unwrap();
        assert!(results.is_empty());
    }

    // #758: the shared JSON-nesting-depth cap — deps-bundler had no prior nesting-depth test.
    // Targets `parse_gem_info` (a single JSON object response) rather than
    // `parse_search_response` (a top-level array): wrapping a nested fragment inside an array
    // element would add an extra array-nesting level ahead of the fragment itself, shifting
    // the accept/reject boundary by one relative to every other crate's identical macro call.
    deps_core::json_depth_conformance! {
        mod bundler_json_depth_conformance;
        parse: |bytes: &[u8]| parse_gem_info(bytes);
        wrap: |nested: &str| format!(r#"{{"name": "test", "version": "1.0.0", "extra": {nested}}}"#);
    }

    #[test]
    fn test_parse_gem_info_full() {
        let json = r#"{
            "name": "rails",
            "info": "Full-stack web application framework",
            "version": "7.0.8",
            "homepage_uri": "https://rubyonrails.org",
            "source_code_uri": "https://github.com/rails/rails",
            "documentation_uri": "https://api.rubyonrails.org",
            "licenses": ["MIT"],
            "authors": "David Heinemeier Hansson",
            "downloads": 500000000
        }"#;

        let info = parse_gem_info(json.as_bytes()).unwrap();
        assert_eq!(info.name, "rails");
        assert_eq!(
            info.info,
            Some("Full-stack web application framework".to_string())
        );
        assert_eq!(info.version, "7.0.8");
        assert_eq!(
            info.source_code_uri,
            Some("https://github.com/rails/rails".to_string())
        );
        assert_eq!(
            info.documentation_uri,
            Some("https://api.rubyonrails.org".to_string())
        );
    }

    #[test]
    fn test_parse_gem_info_minimal() {
        let json = r#"{
            "name": "minimal",
            "version": "0.1.0"
        }"#;

        let info = parse_gem_info(json.as_bytes()).unwrap();
        assert_eq!(info.name, "minimal");
        assert_eq!(info.version, "0.1.0");
        assert!(info.info.is_none());
        assert!(info.source_code_uri.is_none());
        assert!(info.documentation_uri.is_none());
    }

    /// #349: `foo?callback=evil` must not inject a query string into the
    /// `versions.json` request URL — the raw `?` has to be percent-encoded, not left to
    /// reach the request as a literal query separator. Asserted on the *parsed* URL
    /// (`url::Url::parse`), not the raw format-string output: a `!url.contains('?')`
    /// check alone would pass even while a decoded round trip still produced a real
    /// query component at the transport layer.
    #[test]
    fn test_get_versions_url_encodes_query_injection() {
        let name = "foo?callback=evil";
        let url = versions_url(RUBYGEMS_API_BASE, name);
        let parsed = url::Url::parse(&url).unwrap();
        assert!(parsed.query().is_none());
        assert_eq!(parsed.path_segments().unwrap().count(), 4);
        let last = parsed.path_segments().unwrap().next_back().unwrap();
        assert_eq!(
            urlencoding::decode(last.strip_suffix(".json").unwrap()).unwrap(),
            name
        );
    }

    /// #349: same query-injection guard for `gem_info_url`'s `gems/{name}.json` URL.
    #[test]
    fn test_gem_info_url_encodes_query_injection() {
        let name = "foo?callback=evil";
        let url = gem_info_url(RUBYGEMS_API_BASE, name);
        let parsed = url::Url::parse(&url).unwrap();
        assert!(parsed.query().is_none());
        assert_eq!(parsed.path_segments().unwrap().count(), 4);
        let last = parsed.path_segments().unwrap().next_back().unwrap();
        assert_eq!(
            urlencoding::decode(last.strip_suffix(".json").unwrap()).unwrap(),
            name
        );
    }

    /// #365 regression sweep: exercises the real production `versions_url`/`gem_info_url`
    /// sinks against the shared adversarial input set. Both are safe by construction — the
    /// literal `.json` suffix is glued directly onto the encoded name with no `/`
    /// separator, so a bare `.`/`..` can never become an exact dot-segment — but this
    /// guards that property against a future regression (e.g. a format string change that
    /// inserts a separator before `.json`).
    #[test]
    fn test_versions_and_gem_info_url_dot_segment_sweep() {
        deps_core::test_util::assert_dot_segment_gated_or_contained(
            |seg| Some(versions_url(RUBYGEMS_API_BASE, seg)),
            "rubygems.org",
            "/api/v1/versions/",
        );
        deps_core::test_util::assert_dot_segment_gated_or_contained(
            |seg| Some(gem_info_url(RUBYGEMS_API_BASE, seg)),
            "rubygems.org",
            "/api/v1/gems/",
        );
    }

    #[test]
    fn test_version_trait() {
        use deps_core::Version;

        let version = BundlerVersion {
            number: "1.0.0".into(),
            prerelease: false,
            published_at: None,
        };

        assert_eq!(version.version_string(), "1.0.0");
        assert!(!version.removal_status().blocks_resolution());
        assert!(version.features().is_empty());
    }

    #[test]
    fn test_version_trait_is_prerelease_uses_registry_flag_not_hyphen_heuristic() {
        use deps_core::Version;

        // RubyGems flags prereleases with dot notation, not deps-core's default
        // hyphen-based heuristic (`-beta`, `-rc`, ...).
        let prerelease = BundlerVersion {
            number: "7.1.0.beta1".into(),
            prerelease: true,
            published_at: None,
        };
        assert!(
            prerelease.is_prerelease(),
            "the registry's own prerelease flag must be trusted, not the hyphen heuristic"
        );

        let stable = BundlerVersion {
            number: "7.1.0".into(),
            prerelease: false,
            published_at: None,
        };
        assert!(!stable.is_prerelease());
    }

    #[test]
    fn test_find_latest_stable_skips_dot_notation_bundler_prerelease() {
        use deps_core::{Version, find_latest_stable};

        let versions: Vec<Box<dyn Version>> = vec![
            Box::new(BundlerVersion {
                number: "7.1.0.beta1".into(),
                prerelease: true,
                published_at: None,
            }),
            Box::new(BundlerVersion {
                number: "7.0.8".into(),
                prerelease: false,
                published_at: None,
            }),
        ];

        let latest = find_latest_stable(&versions);
        assert_eq!(
            latest.map(|v| v.version_string().as_str()),
            Some("7.0.8"),
            "find_latest_stable (which #313's hover fix depends on) must skip the dot-notation prerelease"
        );
    }

    #[test]
    fn test_metadata_trait() {
        use deps_core::Metadata;

        let gem = GemInfo {
            name: "test".into(),
            info: Some("A test gem".into()),
            source_code_uri: Some("https://github.com/test/test".into()),
            documentation_uri: Some("https://docs.test.com".into()),
            version: "1.0.0".into(),
        };

        assert_eq!(gem.name(), "test");
        assert_eq!(gem.description(), Some("A test gem"));
        assert_eq!(gem.repository(), Some("https://github.com/test/test"));
        assert_eq!(gem.documentation(), Some("https://docs.test.com"));
        assert_eq!(gem.latest_version(), "1.0.0");
    }

    #[test]
    fn test_metadata_trait_empty_optionals() {
        use deps_core::Metadata;

        let gem = GemInfo {
            name: "empty".into(),
            info: None,
            source_code_uri: None,
            documentation_uri: None,
            version: "0.1.0".into(),
        };

        assert!(gem.description().is_none());
        assert!(gem.repository().is_none());
        assert!(gem.documentation().is_none());
    }

    #[test]
    fn test_registry_reports_yanked_false() {
        use deps_core::Registry;

        let cache = Arc::new(HttpCache::new());
        let registry = RubyGemsRegistry::new(cache);

        assert!(!registry.reports_yanked());
    }

    #[test]
    fn test_default_platform_function() {
        assert_eq!(default_platform(), "ruby");
    }

    fn selected(numbers: &[&str], req: &str) -> Option<String> {
        let versions: Vec<Box<dyn deps_core::Version>> = numbers
            .iter()
            .map(|&number| {
                Box::new(BundlerVersion {
                    number: number.into(),
                    prerelease: number.contains(char::is_alphabetic),
                    published_at: None,
                }) as Box<dyn deps_core::Version>
            })
            .collect();
        latest_matching_index(&versions, req, |v| v.as_ref()).map(|i| numbers[i].to_owned())
    }

    #[test]
    fn a_newer_prerelease_is_not_latest() {
        let versions = ["8.2.0.pre1", "8.1.4", "3.0.0"];
        for req in ["*", "", ">= 3.0"] {
            assert_eq!(selected(&versions, req).as_deref(), Some("8.1.4"), "{req}");
        }
        assert_eq!(
            selected(&versions, ">= 8.2.0.pre1").as_deref(),
            Some("8.2.0.pre1")
        );
    }

    #[test]
    fn a_gem_with_only_prereleases_still_has_a_latest() {
        for req in ["*", ">= 0"] {
            assert_eq!(
                selected(&["1.0.0.rc1", "1.0.0.beta1"], req).as_deref(),
                Some("1.0.0.rc1")
            );
        }
    }

    deps_core::registry_conformance! {
        mod bundler_registry_conformance;
        build: RubyGemsRegistry::new(Arc::new(HttpCache::new()));
        select_latest_matching: {
            versions: vec![
                Box::new(BundlerVersion {
                    number: "2.0.0".into(),
                    prerelease: false,
                    published_at: None,
                }),
                Box::new(BundlerVersion {
                    number: "1.0.0".into(),
                    prerelease: false,
                    published_at: None,
                }),
            ];
            req: "~> 1.0";
            expected_index: 1;
        };
    }

    deps_core::registry_conformance! {
        mod bundler_registry_api_conformance;
        ty: RubyGemsRegistry;
    }

    #[tokio::test]
    #[ignore = "requires network access"]
    async fn test_fetch_real_rails_versions() {
        let cache = Arc::new(HttpCache::new());
        let registry = RubyGemsRegistry::new(cache);
        let versions = registry.get_versions("rails").await.unwrap();

        assert!(!versions.is_empty());
        assert!(versions.iter().any(|v| v.number.as_str().starts_with("7.")));
    }
}

#[cfg(test)]
mod endpoint_tests {
    use std::sync::Arc;

    use deps_core::{
        DependencySource, EgressTier, HttpCache, PackageName, Registry, RegistryEndpoint,
    };

    use super::{RUBYGEMS_API_BASE, RubyGemsRegistry};

    #[test]
    fn endpoint_for_is_the_api_base_on_baseline_egress() {
        let registry = RubyGemsRegistry::new(Arc::new(HttpCache::new()));
        let expected = RegistryEndpoint::from_base_str(RUBYGEMS_API_BASE, EgressTier::Baseline);

        let endpoint = registry.endpoint_for(&PackageName::new("pkg"), &DependencySource::Registry);

        assert_ne!(expected, RegistryEndpoint::Unresolved);
        assert_eq!(endpoint, expected);
    }
}
