//! Fetches what one release publishes about itself, per ecosystem (spec 110).
//!
//! Every request is anonymous, pinned to the source's own origin and bounded. The caller
//! decides whether a package may be named to a public host before calling in: nothing here
//! looks at routing.

mod routing;

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::SystemTime;

use deps_core::cache::{
    BodyLimit, Bytes, Dated, MAX_CACHEABLE_ENTRY_BYTES, Revalidation, Validators,
};
use deps_core::library_docs::sources::{self, SourceError};
use deps_core::library_docs::{DocFormat, MAX_DOCUMENT_BYTES, Readme, ReadmeScope, ReleaseDocs};
use deps_core::net_policy::TrustedPrefix;
use deps_core::{DepsError, EcosystemId, HttpCache, PackageName, Version, is_dot_segment};
use url::Url;

/// npm packuments carry every version, so they are far larger than the README inside.
const MAX_PACKUMENT_BYTES: usize = 96 * 1024 * 1024;
const MAX_VERSION_BYTES: usize = 128;
/// The limit Composer's registry client reads the same document with.
const MAX_COMPOSER_BYTES: usize = 32 * 1024 * 1024;
pub use routing::reroutes_default_registry;

const JSON: Option<&str> = Some("application/json");
/// How many such extracts are kept; each holds at most one README.
const MAX_EXTRACTS: usize = 8;

/// One release read from a packument too large for the HTTP cache.
struct Extract {
    name: String,
    version: String,
    docs: ReleaseDocs,
    validators: Validators,
}

/// The extracts of recent oversized packuments, so paging through a README downloads it once.
/// Each is confirmed with its origin before it is used.
#[derive(Default)]
struct Extracts(Mutex<VecDeque<Extract>>);

impl Extracts {
    fn entries(&self) -> MutexGuard<'_, VecDeque<Extract>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn get(&self, name: &str, version: &str) -> Option<(ReleaseDocs, Validators)> {
        self.entries()
            .iter()
            .find(|e| e.name == name && e.version == version)
            .map(|e| (e.docs.clone(), e.validators.clone()))
    }

    /// Keeps `docs` as the most recently used extract, or forgets the release with `None`.
    fn put(&self, name: &str, version: &str, extract: Option<(ReleaseDocs, Validators)>) {
        let mut entries = self.entries();
        entries.retain(|e| e.name != name || e.version != version);
        let Some((docs, validators)) = extract else {
            return;
        };
        if entries.len() >= MAX_EXTRACTS {
            entries.pop_front();
        }
        entries.push_back(Extract {
            name: name.to_string(),
            version: version.to_string(),
            docs,
            validators,
        });
    }
}

/// How the version being documented is known to exist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Confirmation {
    /// Named by the caller or a lock file; the registry has not been asked yet.
    Unconfirmed,
    /// Picked from the registry's own version list.
    Listed,
    /// Listed by a call that also had to resolve the registry's service index, which leaves
    /// one request fewer for the release itself.
    ListedOnColdStart,
}

/// Why a release's documentation could not be read.
///
/// Messages carry no publisher content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DocsError {
    /// The registry has no such release.
    VersionNotFound,
    /// A document exceeds the accepted size.
    TooLarge,
    /// The server is offline and the document is not cached.
    Offline,
    /// The source failed, rate limited, redirected away or answered with something unreadable.
    Unavailable,
}

impl std::fmt::Display for DocsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::VersionNotFound => "the registry has no such package version",
            Self::TooLarge => "the published document is larger than this server reads",
            Self::Offline => "unavailable offline",
            Self::Unavailable => "the documentation source is unavailable",
        })
    }
}

impl std::error::Error for DocsError {}

impl From<DepsError> for DocsError {
    fn from(error: DepsError) -> Self {
        match error {
            DepsError::ResponseTooLarge { .. } => Self::TooLarge,
            error if error.is_offline() => Self::Offline,
            error if matches!(error.http_status(), Some(404 | 410)) => Self::VersionNotFound,
            error => {
                tracing::debug!(%error, "documentation request failed");
                Self::Unavailable
            }
        }
    }
}

impl From<SourceError> for DocsError {
    fn from(error: SourceError) -> Self {
        match error {
            SourceError::VersionNotListed => Self::VersionNotFound,
            SourceError::Malformed(_) => Self::Unavailable,
        }
    }
}

/// A document and where it was read from.
struct Fetched {
    url: String,
    body: Dated<Bytes>,
}

impl Fetched {
    fn docs(&self, mut docs: ReleaseDocs) -> ReleaseDocs {
        docs.source_url = Some(self.url.clone());
        docs.retrieved_at = Some(self.body.retrieved_at);
        docs
    }
}

/// Whether a missing or forbidden file means "nothing published" rather than a failure.
fn absent(error: &DepsError) -> bool {
    matches!(error.http_status(), Some(403 | 404 | 410))
}

/// `base` followed by `segments`, each percent-encoded as one path segment.
fn join(base: &str, segments: &[&str]) -> Result<String, DocsError> {
    let mut url = Url::parse(base).map_err(|_| DocsError::Unavailable)?;
    if segments
        .iter()
        .any(|segment| segment.is_empty() || is_dot_segment(segment))
    {
        return Err(DocsError::VersionNotFound);
    }
    url.path_segments_mut()
        .map_err(|()| DocsError::Unavailable)?
        .pop_if_empty()
        .extend(segments);
    // An object store reads a literal `+` as a space.
    Ok(url.as_str().replace('+', "%2B"))
}

fn prefix(base: &str) -> Result<TrustedPrefix, DocsError> {
    TrustedPrefix::parse(base).map_err(|_| DocsError::Unavailable)
}

/// The older of two retrieval times.
fn oldest(first: Option<SystemTime>, second: SystemTime) -> Option<SystemTime> {
    Some(first.map_or(second, |first| first.min(second)))
}

/// Adds a README fetched from `url` to `docs`.
fn with_readme(
    mut docs: ReleaseDocs,
    url: String,
    body: &Dated<Bytes>,
    format: DocFormat,
) -> ReleaseDocs {
    let raw = String::from_utf8_lossy(&body.body).into_owned();
    if !raw.trim().is_empty() {
        docs.readme = Readme::Text {
            raw,
            format,
            scope: ReadmeScope::Release,
        };
        docs.source_url = Some(url);
    }
    docs.retrieved_at = oldest(docs.retrieved_at, body.retrieved_at);
    docs
}

/// The documentation sources, sharing one HTTP cache.
#[derive(Clone)]
pub struct DocsSources {
    cache: Arc<HttpCache>,
    extracts: Arc<Extracts>,
    #[cfg(feature = "nuget")]
    nuget: Arc<deps_nuget::NuGetRegistry>,
}

impl std::fmt::Debug for DocsSources {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DocsSources").finish_non_exhaustive()
    }
}

impl DocsSources {
    /// Sources reading through `cache`.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::sync::Arc;
    /// use deps_engine::library_docs::DocsSources;
    ///
    /// let sources = DocsSources::new(Arc::new(deps_core::HttpCache::new()));
    /// ```
    #[must_use]
    pub fn new(cache: Arc<HttpCache>) -> Self {
        Self {
            #[cfg(feature = "nuget")]
            nuget: Arc::new(deps_nuget::NuGetRegistry::new(Arc::clone(&cache))),
            extracts: Arc::default(),
            cache,
        }
    }

    /// The version list of an ecosystem whose registry listing would not fit the request
    /// budget of a documentation call, and how a release fetched after it is confirmed.
    ///
    /// `None` means the ecosystem's own registry listing is the one to use. NuGet's also walks
    /// registration, so its list comes from the flat container here.
    ///
    /// # Errors
    ///
    /// The inner result fails as [`Self::release`] does.
    #[cfg_attr(
        not(feature = "nuget"),
        expect(
            clippy::unused_async_trait_impl,
            reason = "only the NuGet listing awaits"
        )
    )]
    pub async fn listing(
        &self,
        ecosystem: EcosystemId,
        name: &PackageName,
    ) -> Option<Result<(Vec<Box<dyn Version>>, Confirmation), DocsError>> {
        match ecosystem {
            #[cfg(feature = "nuget")]
            EcosystemId::NuGet => Some(self.nuget_listing(name).await),
            #[cfg(not(feature = "nuget"))]
            EcosystemId::NuGet => {
                let _ = name;
                None
            }
            EcosystemId::Cargo
            | EcosystemId::Npm
            | EcosystemId::Deno
            | EcosystemId::Pypi
            | EcosystemId::Go
            | EcosystemId::Bundler
            | EcosystemId::Dart
            | EcosystemId::Maven
            | EcosystemId::Gradle
            | EcosystemId::Composer
            | EcosystemId::Swift
            | EcosystemId::GithubActions
            | EcosystemId::GitlabCi
            | EcosystemId::PreCommit => None,
        }
    }

    #[cfg(feature = "nuget")]
    async fn nuget_listing(
        &self,
        name: &PackageName,
    ) -> Result<(Vec<Box<dyn Version>>, Confirmation), DocsError> {
        let confirmation = if self.nuget.has_service_index() {
            Confirmation::Listed
        } else {
            Confirmation::ListedOnColdStart
        };
        let versions = self.nuget.flat_versions(name.as_str()).await?;
        let versions = versions
            .into_iter()
            .map(|version| Box::new(version) as Box<dyn Version>)
            .collect();
        Ok((versions, confirmation))
    }

    /// What `version` of the publicly registered package `name` publishes.
    ///
    /// # Errors
    ///
    /// [`DocsError`] when the release does not exist or its source cannot be read. A release
    /// without a README is not an error.
    pub async fn release(
        &self,
        ecosystem: EcosystemId,
        name: &PackageName,
        version: &str,
        confirmation: Confirmation,
    ) -> Result<ReleaseDocs, DocsError> {
        #[cfg(not(any(feature = "go", feature = "nuget")))]
        let _ = confirmation;
        if version.is_empty()
            || version.len() > MAX_VERSION_BYTES
            || version.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(DocsError::VersionNotFound);
        }
        let name = name.as_str();
        match ecosystem {
            EcosystemId::Cargo => self.cargo(name, version).await,
            EcosystemId::Pypi => self.pypi(name, version).await,
            EcosystemId::Npm => self.npm(name, version).await,
            EcosystemId::Deno => match name.strip_prefix("jsr:") {
                Some(name) => self.jsr(name, version).await,
                None => {
                    self.npm(name.strip_prefix("npm:").unwrap_or(name), version)
                        .await
                }
            },
            EcosystemId::Dart => self.dart(name, version).await,
            EcosystemId::Bundler => self.rubygems(name, version).await,
            EcosystemId::Composer => self.composer(name, version).await,
            #[cfg(feature = "go")]
            EcosystemId::Go => self.go(name, version, confirmation).await,
            #[cfg(feature = "maven")]
            EcosystemId::Maven => self.pom(name, version).await,
            #[cfg(feature = "gradle")]
            EcosystemId::Gradle => self.pom(name, version).await,
            #[cfg(feature = "nuget")]
            EcosystemId::NuGet => self.nuget_release(name, version, confirmation).await,
            #[cfg(not(feature = "go"))]
            EcosystemId::Go => Ok(ReleaseDocs::new(Readme::Unsupported)),
            #[cfg(not(feature = "maven"))]
            EcosystemId::Maven => Ok(ReleaseDocs::new(Readme::Unsupported)),
            #[cfg(not(feature = "gradle"))]
            EcosystemId::Gradle => Ok(ReleaseDocs::new(Readme::Unsupported)),
            #[cfg(not(feature = "nuget"))]
            EcosystemId::NuGet => Ok(ReleaseDocs::new(Readme::Unsupported)),
            EcosystemId::Swift
            | EcosystemId::GithubActions
            | EcosystemId::GitlabCi
            | EcosystemId::PreCommit => Ok(ReleaseDocs::new(Readme::Unsupported)),
        }
    }

    /// A document that may change upstream: revalidated on every call.
    async fn mutable(&self, url: String, base: &str, limit: usize) -> Result<Fetched, DocsError> {
        let body = self
            .cache
            .get_cached_trusted_origin_dated(&url, &prefix(base)?, JSON, BodyLimit::new(limit))
            .await?;
        within(url, body, limit)
    }

    /// A document that never changes once published: a cached copy is used without asking.
    /// `Ok(None)` is a file the source does not hold.
    async fn immutable(
        &self,
        url: String,
        trusted: &TrustedPrefix,
    ) -> Result<Option<Fetched>, DocsError> {
        let body = match self.cache.peek_trusted_origin_dated(&url, trusted).await {
            Some(body) => body,
            None => {
                let limit = BodyLimit::new(MAX_DOCUMENT_BYTES);
                let fetched = self
                    .cache
                    .get_cached_trusted_origin_dated(&url, trusted, None, limit)
                    .await;
                match fetched {
                    Ok(body) => body,
                    Err(error) if absent(&error) => return Ok(None),
                    Err(error) => return Err(error.into()),
                }
            }
        };
        within(url, body, MAX_DOCUMENT_BYTES).map(Some)
    }

    async fn cargo(&self, name: &str, version: &str) -> Result<ReleaseDocs, DocsError> {
        const API: &str = "https://crates.io/api/v1/crates/";
        const STATIC: &str = "https://static.crates.io/readmes/";
        let url = join(API, &[name, version])?;
        let fetched = self.mutable(url, API, MAX_DOCUMENT_BYTES).await?;
        let record = sources::CrateRecord::parse(&fetched.body.body)?;
        let name = record.name().to_string();
        let docs = fetched.docs(record.into_docs());

        let url = join(STATIC, &[&name, &format!("{name}-{version}.html")])?;
        Ok(match self.immutable(url, &prefix(STATIC)?).await? {
            Some(readme) => with_readme(docs, readme.url, &readme.body, DocFormat::Html),
            None => docs,
        })
    }

    async fn pypi(&self, name: &str, version: &str) -> Result<ReleaseDocs, DocsError> {
        const BASE: &str = "https://pypi.org/pypi/";
        let url = join(BASE, &[name, version, "json"])?;
        let fetched = self.mutable(url, BASE, MAX_DOCUMENT_BYTES).await?;
        Ok(fetched.docs(sources::pypi(&fetched.body.body)?))
    }

    async fn npm(&self, name: &str, version: &str) -> Result<ReleaseDocs, DocsError> {
        const BASE: &str = "https://registry.npmjs.org/";
        // Packuments are large: they share deps-npm's bound on how many are held at once.
        #[cfg(any(feature = "npm", feature = "deno"))]
        let _slot = deps_npm::full_packument_slot().await;
        // A scoped name is one path segment with an encoded slash.
        let url = join(BASE, &[name])?;
        let trusted = prefix(BASE)?;
        let limit = BodyLimit::new(MAX_PACKUMENT_BYTES);
        let (body, validators) = match self.extracts.get(name, version) {
            None => {
                self.cache
                    .get_cached_trusted_origin_validated(&url, &trusted, JSON, limit)
                    .await?
            }
            Some((mut docs, validators)) => {
                let revalidated = self
                    .cache
                    .revalidate_trusted_origin(&url, &trusted, JSON, limit, &validators)
                    .await;
                match revalidated {
                    Ok(Revalidation::Modified(body, validators)) => (body, validators),
                    Ok(Revalidation::NotModified { retrieved_at }) => {
                        docs.retrieved_at = Some(retrieved_at);
                        self.extracts
                            .put(name, version, Some((docs.clone(), validators)));
                        return Ok(docs);
                    }
                    // Unreachable is not an answer: the old text stands, with its old time.
                    Err(error)
                        if error.is_offline()
                            || matches!(error, DepsError::RegistryError { .. }) =>
                    {
                        return Ok(docs);
                    }
                    Err(error) => return Err(error.into()),
                }
            }
        };
        let fetched = Fetched { url, body };
        let cached = fetched.body.body.len() <= MAX_CACHEABLE_ENTRY_BYTES;
        let wanted = version.to_string();
        let (fetched, docs) = tokio::task::spawn_blocking(move || {
            let docs = sources::npm(&fetched.body.body, &wanted);
            (fetched, docs)
        })
        .await
        .map_err(|_| DocsError::Unavailable)?;
        let docs = docs?;
        if let Readme::Text { raw, .. } = &docs.readme
            && raw.len() > MAX_DOCUMENT_BYTES
        {
            return Err(DocsError::TooLarge);
        }
        let docs = fetched.docs(docs);
        let extract = (!cached).then(|| (docs.clone(), validators));
        self.extracts.put(name, version, extract);
        Ok(docs)
    }

    async fn jsr(&self, name: &str, version: &str) -> Result<ReleaseDocs, DocsError> {
        const BASE: &str = "https://jsr.io/";
        let (scope, package) = name.split_once('/').ok_or(DocsError::VersionNotFound)?;
        let trusted = prefix(BASE)?;
        let url = join(BASE, &[scope, package, &format!("{version}_meta.json")])?;
        let meta = self
            .immutable(url, &trusted)
            .await?
            .ok_or(DocsError::VersionNotFound)?;
        let path = sources::jsr_readme_path(&meta.body.body)?;
        let docs = meta.docs(ReleaseDocs::new(Readme::NotPublished));
        let Some(path) = path else {
            return Ok(docs);
        };
        let url = join(BASE, &[scope, package, version, &path])?;
        let format = DocFormat::from_file_name(&path);
        Ok(match self.immutable(url, &trusted).await? {
            Some(readme) => with_readme(docs, readme.url, &readme.body, format),
            None => docs,
        })
    }

    async fn dart(&self, name: &str, version: &str) -> Result<ReleaseDocs, DocsError> {
        const BASE: &str = "https://pub.dev/api/packages/";
        let url = join(BASE, &[name])?;
        let fetched = self.mutable(url, BASE, MAX_DOCUMENT_BYTES).await?;
        Ok(fetched.docs(sources::dart(&fetched.body.body, version)?))
    }

    async fn rubygems(&self, name: &str, version: &str) -> Result<ReleaseDocs, DocsError> {
        const BASE: &str = "https://rubygems.org/api/v2/rubygems/";
        let url = join(BASE, &[name, "versions", &format!("{version}.json")])?;
        let fetched = self.mutable(url, BASE, MAX_DOCUMENT_BYTES).await?;
        Ok(fetched.docs(sources::rubygems(&fetched.body.body)?))
    }

    async fn composer(&self, name: &str, version: &str) -> Result<ReleaseDocs, DocsError> {
        const BASE: &str = "https://repo.packagist.org/p2/";
        let lower = name.to_ascii_lowercase();
        let (vendor, package) = lower.split_once('/').ok_or(DocsError::VersionNotFound)?;
        // Packagist lists branches apart from tagged releases.
        let branch = version.starts_with("dev-") || version.ends_with("-dev");
        let suffix = if branch { "~dev" } else { "" };
        let url = join(BASE, &[vendor, &format!("{package}{suffix}.json")])?;
        let fetched = self.mutable(url, BASE, MAX_COMPOSER_BYTES).await?;
        let wanted = version.to_string();
        let (fetched, docs) = tokio::task::spawn_blocking(move || {
            let docs = sources::composer(&fetched.body.body, &lower, &wanted);
            (fetched, docs)
        })
        .await
        .map_err(|_| DocsError::Unavailable)?;
        Ok(fetched.docs(docs?))
    }

    #[cfg(feature = "go")]
    async fn go(
        &self,
        module: &str,
        version: &str,
        confirmation: Confirmation,
    ) -> Result<ReleaseDocs, DocsError> {
        const PROXY: &str = "https://proxy.golang.org/";
        const SITE: &str = "https://pkg.go.dev/v1/module/";
        if module
            .split('/')
            .any(|part| part.is_empty() || is_dot_segment(part))
        {
            return Err(DocsError::VersionNotFound);
        }
        if confirmation == Confirmation::Unconfirmed {
            let url = format!(
                "{PROXY}{}/@v/{}.info",
                deps_go::escape_module_path(module),
                deps_go::escape_version(version)
            );
            self.mutable(url, PROXY, MAX_DOCUMENT_BYTES).await?;
        }
        let segments: Vec<&str> = module.split('/').collect();
        let mut url = Url::parse(&join(SITE, &segments)?).map_err(|_| DocsError::Unavailable)?;
        url.query_pairs_mut()
            .append_pair("version", version)
            .append_pair("readme", "true");
        let fetched = self
            .mutable(url.into(), SITE, MAX_DOCUMENT_BYTES)
            .await
            .map_err(|error| match error {
                // The proxy has the version, so a missing record says nothing about it.
                DocsError::VersionNotFound => DocsError::Unavailable,
                error => error,
            })?;
        Ok(fetched.docs(sources::go_module(&fetched.body.body)?))
    }

    #[cfg(any(feature = "maven", feature = "gradle"))]
    async fn pom(&self, coordinate: &str, version: &str) -> Result<ReleaseDocs, DocsError> {
        let Some((group, artifact)) = coordinate.split_once(':') else {
            return Ok(ReleaseDocs::new(Readme::Unsupported));
        };
        let path = deps_core::lsp_helpers::maven_coordinate_path(group, artifact)
            .ok_or(DocsError::VersionNotFound)?;
        if !deps_core::is_safe_maven_coordinate_segment(version) {
            return Err(DocsError::VersionNotFound);
        }
        let base = format!("{}/", deps_maven::registry::repo_base_for_group(group));
        let url = format!("{base}{path}/{version}/{artifact}-{version}.pom");
        // A plugin may be published on the Gradle Plugin Portal only, which is not asked
        // (#2447), so its absence here does not say the version does not exist.
        let absent = if deps_maven::registry::is_plugin_marker(group, artifact) {
            DocsError::Unavailable
        } else {
            DocsError::VersionNotFound
        };
        let fetched = self.immutable(url, &prefix(&base)?).await?.ok_or(absent)?;
        let pom = deps_maven::pom::parse_pom(&fetched.body.body);
        let mut docs = ReleaseDocs::new(Readme::LinksOnly);
        docs.description = pom.description;
        docs.links.homepage = pom.url;
        docs.links.repository = pom.scm_url;
        if pom.parent.is_some() {
            // Only this POM is read: what it leaves to its parent is reported as left out.
            docs.inherited = [
                (
                    deps_core::library_docs::MetadataField::Description,
                    docs.description.is_none(),
                ),
                (
                    deps_core::library_docs::MetadataField::Homepage,
                    docs.links.homepage.is_none(),
                ),
                (
                    deps_core::library_docs::MetadataField::Repository,
                    docs.links.repository.is_none(),
                ),
            ]
            .into_iter()
            .filter_map(|(field, missing)| missing.then_some(field))
            .collect();
        }
        Ok(fetched.docs(docs))
    }

    #[cfg(feature = "nuget")]
    async fn nuget_release(
        &self,
        name: &str,
        version: &str,
        confirmation: Confirmation,
    ) -> Result<ReleaseDocs, DocsError> {
        let files = self.nuget.version_files(name, version).await?;
        let fetched = self
            .immutable(files.nuspec, &files.prefix)
            .await?
            .ok_or(DocsError::VersionNotFound)?;
        let nuspec = deps_nuget::nuspec::parse_nuspec(&fetched.body.body);
        let mut docs = ReleaseDocs::new(Readme::NotPublished);
        docs.description = nuspec.description;
        docs.links.homepage = nuspec.project_url;
        docs.links.repository = nuspec.repository_url;
        let mut docs = fetched.docs(docs);
        if !nuspec.has_readme {
            return Ok(docs);
        }
        if confirmation == Confirmation::ListedOnColdStart {
            docs.readme = Readme::OmittedForBudget;
            return Ok(docs);
        }
        Ok(match self.immutable(files.readme, &files.prefix).await? {
            Some(readme) => with_readme(docs, readme.url, &readme.body, DocFormat::Markdown),
            None => docs,
        })
    }
}

/// A cached copy may predate the limit it is now read under.
fn within(url: String, body: Dated<Bytes>, limit: usize) -> Result<Fetched, DocsError> {
    if body.body.len() > limit {
        return Err(DocsError::TooLarge);
    }
    Ok(Fetched { url, body })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_are_kept_per_release_and_bounded() {
        let extracts = Extracts::default();
        let extract = || {
            (
                ReleaseDocs::new(Readme::NotPublished),
                Validators::default(),
            )
        };
        for n in 0..=MAX_EXTRACTS {
            extracts.put("pkg", &n.to_string(), Some(extract()));
        }

        assert!(extracts.get("pkg", "0").is_none());
        assert!(extracts.get("pkg", &MAX_EXTRACTS.to_string()).is_some());
        assert!(extracts.get("other", "1").is_none());
        extracts.put("pkg", "1", None);
        assert!(extracts.get("pkg", "1").is_none());
    }

    #[test]
    fn join_encodes_separators_and_refuses_dot_segments() {
        assert_eq!(
            join("https://registry.npmjs.org/", &["@a/b"]).unwrap(),
            "https://registry.npmjs.org/@a%2Fb"
        );
        assert_eq!(
            join("https://static.crates.io/readmes/", &["a", "a-1+b.html"]).unwrap(),
            "https://static.crates.io/readmes/a/a-1%2Bb.html"
        );
        assert_eq!(
            join("https://pypi.org/pypi/", &["..", "json"]),
            Err(DocsError::VersionNotFound)
        );
    }
}
