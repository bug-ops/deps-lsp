//! Fetches what one release publishes about itself, per ecosystem (spec 110).
//!
//! Every request is anonymous, pinned to the source's own origin and bounded. Which package
//! may be named to a public host is decided by [`crate::routing`]: both entry points take the
//! [`PublicName`] only it creates.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::SystemTime;

#[cfg(feature = "nuget")]
use deps_core::PackageName;
use deps_core::cache::{
    BodyLimit, Bytes, Dated, MAX_CACHEABLE_ENTRY_BYTES, Revalidation, Validators,
};
use deps_core::library_docs::sources::{self, SourceError};
use deps_core::library_docs::{DocFormat, MAX_DOCUMENT_BYTES, Readme, ReadmeScope, ReleaseDocs};
use deps_core::net_policy::TrustedPrefix;
use deps_core::{ConcreteVersion, DepsError, EcosystemId, HttpCache, Version, is_dot_segment};
use url::Url;

use crate::routing::PublicName;

/// npm packuments carry every version, so they are far larger than the README inside.
const MAX_PACKUMENT_BYTES: usize = 96 * 1024 * 1024;
const MAX_VERSION_BYTES: usize = 128;
/// The limit Composer's registry client reads the same document with.
const MAX_COMPOSER_BYTES: usize = 32 * 1024 * 1024;

const JSON: Option<&str> = Some("application/json");
/// How many such extracts are kept; each holds at most one README.
const MAX_EXTRACTS: usize = 8;

/// What is left of the request limit of one documentation call (spec 110, NFR-PERF-001), for
/// the registration pages read while looking for the newest listed release.
///
/// Counts the documents a call reads, cached or not. What is left depends on whether the service
/// index is already resolved, so a cold and a warm call can differ.
#[cfg(feature = "nuget")]
struct RequestBudget(u8);

#[cfg(feature = "nuget")]
impl RequestBudget {
    const PER_CALL: u8 = 6;
    /// The manifest and the README of the picked release.
    const RELEASE: u8 = 2;

    const fn after(spent: u8) -> Self {
        Self(Self::PER_CALL.saturating_sub(spent))
    }

    /// Claims one request; `false` when none is left.
    const fn take(&mut self) -> bool {
        let Some(left) = self.0.checked_sub(1) else {
            return false;
        };
        self.0 = left;
        true
    }
}

/// The text of the `deprecation` field.
#[cfg(feature = "nuget")]
fn deprecation_text(deprecation: deps_core::Deprecation) -> String {
    let reason = deprecation.reason.unwrap_or_else(|| "deprecated".into());
    match deprecation.replacement {
        Some(replacement) => format!("{reason}; use {}", replacement.as_str()),
        None => reason,
    }
}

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
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Confirmation {
    /// Named by the caller or a lock file; the registry has not been asked yet.
    Unconfirmed,
    /// Picked from the registry's own version list.
    Listed,
    /// Picked as the newest release the registry shows in its lists, which also read its status.
    Picked(ListingStatus),
}

/// The listing state and deprecation of one release, as the registry recorded them.
///
/// Only [`DocsSources::latest_listed`] creates one outside this crate, so a
/// [`Confirmation::Picked`] cannot claim a pick that was not made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListingStatus {
    unlisted: bool,
    deprecation: Option<String>,
    retrieved_at: SystemTime,
}

/// What the search for the newest listed release found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LatestListed {
    /// The newest stable release the registry lists, else the newest listed prerelease.
    Picked {
        /// The release.
        version: ConcreteVersion,
        /// Pass to [`DocsSources::release`], which then does not read the status again.
        confirmation: Confirmation,
    },
    /// The registry's version list is empty.
    NoVersions,
    /// Every release is unlisted.
    AllUnlisted,
    /// Releases remain that could not be shown to be listed within the request limit.
    NotFoundWithinLimit,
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

/// How a host answers for a file it does not hold.
#[derive(Clone, Copy)]
enum Missing {
    /// 404 or 410. A 403 is a refusal and says nothing about the file (spec 110, FR-010).
    NotFound,
    /// Also 403: `static.crates.io` is an object store, which answers it for a missing object.
    NotFoundOrForbidden,
}

impl Missing {
    fn covers(self, error: &DepsError) -> bool {
        match error.http_status() {
            Some(404 | 410) => true,
            Some(403) => matches!(self, Self::NotFoundOrForbidden),
            _ => false,
        }
    }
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
        name: &PublicName,
    ) -> Option<Result<(Vec<Box<dyn Version>>, Confirmation), DocsError>> {
        match name.ecosystem() {
            #[cfg(feature = "nuget")]
            EcosystemId::NuGet => Some(self.nuget_listing(name.name()).await),
            #[cfg(not(feature = "nuget"))]
            EcosystemId::NuGet => None,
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
        let versions = self.nuget.flat_versions(name.as_str()).await?;
        let versions = versions
            .into_iter()
            .map(|version| Box::new(version) as Box<dyn Version>)
            .collect();
        Ok((versions, Confirmation::Listed))
    }

    /// The newest release of `name` that the registry shows in its lists, for a caller who
    /// named no version.
    ///
    /// `None` means the ecosystem's own version list already leaves hidden releases out, so
    /// its latest is the one to use.
    ///
    /// # Errors
    ///
    /// The inner result fails as [`Self::release`] does, also when the listing state of a
    /// candidate cannot be read: a pick is never made on unread data.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use std::sync::Arc;
    /// use deps_engine::library_docs::{DocsSources, LatestListed};
    /// # async fn documented(
    /// #     name: &deps_engine::routing::PublicName,
    /// # ) -> Result<(), deps_engine::library_docs::DocsError> {
    /// let sources = DocsSources::new(Arc::new(deps_core::HttpCache::new()));
    ///
    /// if let Some(found) = sources.latest_listed(name).await
    ///     && let LatestListed::Picked { version, confirmation } = found?
    /// {
    ///     let _ = sources.release(name, version.as_str(), confirmation).await?;
    /// }
    /// # Ok(())
    /// # }
    /// ```
    #[cfg_attr(
        not(feature = "nuget"),
        expect(
            clippy::unused_async_trait_impl,
            reason = "only the NuGet search awaits"
        )
    )]
    pub async fn latest_listed(
        &self,
        name: &PublicName,
    ) -> Option<Result<LatestListed, DocsError>> {
        match name.ecosystem() {
            #[cfg(feature = "nuget")]
            EcosystemId::NuGet => Some(self.nuget_latest_listed(name.name().as_str()).await),
            #[cfg(not(feature = "nuget"))]
            EcosystemId::NuGet => None,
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

    /// Takes stable releases newest first, then prereleases, until the registration hive shows
    /// one of them as listed.
    #[cfg(feature = "nuget")]
    async fn nuget_latest_listed(&self, name: &str) -> Result<LatestListed, DocsError> {
        let service_index = u8::from(!self.nuget.has_service_index());
        let versions = self.nuget.flat_versions(name).await?;
        if versions.is_empty() {
            return Ok(LatestListed::NoVersions);
        }
        let files = self
            .nuget
            .registration_files(name)
            .await?
            .ok_or(DocsError::Unavailable)?;
        let (mut registration, mut retrieved_at) = self.registration_index(&files).await?;
        // The version list and the registration index are the two other requests spent.
        let mut pages = RequestBudget::after(service_index + 2 + RequestBudget::RELEASE);

        let (stable, prereleases): (Vec<_>, Vec<_>) =
            versions.iter().partition(|version| version.is_stable());
        let mut unproven = false;
        for candidate in stable.into_iter().chain(prereleases) {
            let version = candidate.version_string();
            let status = loop {
                match registration.release(version.as_str()) {
                    deps_nuget::IndexedRelease::Known(status) => break Some(status.clone()),
                    deps_nuget::IndexedRelease::Absent => break None,
                    deps_nuget::IndexedRelease::Page(url) => {
                        if !pages.take() {
                            return Ok(LatestListed::NotFoundWithinLimit);
                        }
                        let url = url.to_string();
                        let read_at = self
                            .registration_page(&mut registration, &files, url)
                            .await?;
                        retrieved_at = retrieved_at.min(read_at);
                    }
                }
            };
            match status {
                Some(status) if !status.unlisted => {
                    return Ok(LatestListed::Picked {
                        version: version.clone(),
                        confirmation: Confirmation::Picked(ListingStatus {
                            unlisted: false,
                            deprecation: status.deprecation.map(deprecation_text),
                            retrieved_at,
                        }),
                    });
                }
                Some(_) => {}
                None => unproven = true,
            }
        }
        Ok(if unproven {
            LatestListed::NotFoundWithinLimit
        } else {
            LatestListed::AllUnlisted
        })
    }

    /// What `version` of the publicly registered package `name` publishes.
    ///
    /// A plain name does not compile here, so a routing check cannot be skipped:
    ///
    /// ```compile_fail
    /// use deps_core::PackageName;
    /// use deps_engine::library_docs::{Confirmation, DocsSources};
    ///
    /// async fn skipped(sources: &DocsSources) {
    ///     let name = PackageName::new("serde");
    ///     let _ = sources.release(&name, "1.0.0", Confirmation::Listed).await;
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// [`DocsError`] when the release does not exist or its source cannot be read. A release
    /// without a README is not an error.
    pub async fn release(
        &self,
        name: &PublicName,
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
        let ecosystem = name.ecosystem();
        let name = name.name().as_str();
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
        self.mutable_within(url, &prefix(base)?, limit).await
    }

    /// [`Self::mutable`] under an already parsed prefix.
    async fn mutable_within(
        &self,
        url: String,
        trusted: &TrustedPrefix,
        limit: usize,
    ) -> Result<Fetched, DocsError> {
        let body = self
            .cache
            .get_cached_trusted_origin_dated(&url, trusted, JSON, BodyLimit::new(limit))
            .await?;
        within(url, body, limit)
    }

    /// A document that never changes once published: a cached copy is used without asking.
    /// `Ok(None)` is a file the source does not hold, as `missing` recognises it.
    async fn immutable(
        &self,
        url: String,
        trusted: &TrustedPrefix,
        missing: Missing,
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
                    Err(error) if missing.covers(&error) => return Ok(None),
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
        let trusted = prefix(STATIC)?;
        let readme = self
            .immutable(url, &trusted, Missing::NotFoundOrForbidden)
            .await?;
        Ok(match readme {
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
            .immutable(url, &trusted, Missing::NotFound)
            .await?
            .ok_or(DocsError::VersionNotFound)?;
        let path = sources::jsr_readme_path(&meta.body.body)?;
        let docs = meta.docs(ReleaseDocs::new(Readme::NotPublished));
        let Some(path) = path else {
            return Ok(docs);
        };
        let url = join(BASE, &[scope, package, version, &path])?;
        let format = DocFormat::from_file_name(&path);
        Ok(
            match self.immutable(url, &trusted, Missing::NotFound).await? {
                Some(readme) => with_readme(docs, readme.url, &readme.body, format),
                None => docs,
            },
        )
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
        let fetched = self
            .immutable(url, &prefix(&base)?, Missing::NotFound)
            .await?
            .ok_or(absent)?;
        let pom = deps_maven::pom::parse_pom(&fetched.body.body);
        let mut docs = ReleaseDocs::new(Readme::LinksOnly);
        docs.description = pom.description;
        docs.links.homepage = pom.url;
        docs.links.repository = pom.scm_url;
        if pom.parent.is_some() {
            // Only this POM is read: what it leaves to its parent is reported as left out.
            docs.not_read = [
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
            .immutable(files.nuspec, &files.prefix, Missing::NotFound)
            .await?
            .ok_or(DocsError::VersionNotFound)?;
        let nuspec = deps_nuget::nuspec::parse_nuspec(&fetched.body.body);
        let mut docs = ReleaseDocs::new(Readme::NotPublished);
        docs.description = nuspec.description;
        docs.links.homepage = nuspec.project_url;
        docs.links.repository = nuspec.repository_url;
        let mut docs = fetched.docs(docs);
        if nuspec.has_readme {
            let readme = self
                .immutable(files.readme, &files.prefix, Missing::NotFound)
                .await?;
            if let Some(readme) = readme {
                docs = with_readme(docs, readme.url, &readme.body, DocFormat::Markdown);
            }
        }

        let status = match (confirmation, &files.registration) {
            (Confirmation::Picked(status), _) => Some(status),
            (Confirmation::Unconfirmed | Confirmation::Listed, Some(registration)) => {
                self.nuget_status(registration, version).await
            }
            (Confirmation::Unconfirmed | Confirmation::Listed, None) => None,
        };
        match status {
            Some(status) => {
                docs.unlisted = Some(status.unlisted);
                docs.deprecation = status.deprecation;
                docs.retrieved_at = oldest(docs.retrieved_at, status.retrieved_at);
            }
            None => docs.not_read.extend([
                deps_core::library_docs::MetadataField::Deprecation,
                deps_core::library_docs::MetadataField::Unlisted,
            ]),
        }
        Ok(docs)
    }

    /// The listing state and deprecation of `version`.
    ///
    /// `None` when a failure leaves them unread: they accompany the release and never fail it.
    #[cfg(feature = "nuget")]
    async fn nuget_status(
        &self,
        files: &deps_nuget::RegistrationFiles,
        version: &str,
    ) -> Option<ListingStatus> {
        let (mut registration, mut retrieved_at) = self.registration_index(files).await.ok()?;
        if let deps_nuget::IndexedRelease::Page(url) = registration.release(version) {
            let url = url.to_string();
            let read_at = self.registration_page(&mut registration, files, url);
            retrieved_at = retrieved_at.min(read_at.await.ok()?);
        }
        let deps_nuget::IndexedRelease::Known(status) = registration.release(version) else {
            return None;
        };
        Some(ListingStatus {
            unlisted: status.unlisted,
            deprecation: status.deprecation.clone().map(deprecation_text),
            retrieved_at,
        })
    }

    /// The registration index of `files`, with the time it was read.
    #[cfg(feature = "nuget")]
    async fn registration_index(
        &self,
        files: &deps_nuget::RegistrationFiles,
    ) -> Result<(deps_nuget::Registration, SystemTime), DocsError> {
        let index = self
            .registration_document(files.index.clone(), files)
            .await?;
        let registration = self.nuget.read_registration(files, &index.body.body)?;
        Ok((registration, index.body.retrieved_at))
    }

    /// Adds the page at `url` to `registration`, returning when it was read.
    #[cfg(feature = "nuget")]
    async fn registration_page(
        &self,
        registration: &mut deps_nuget::Registration,
        files: &deps_nuget::RegistrationFiles,
        url: String,
    ) -> Result<SystemTime, DocsError> {
        let page = self.registration_document(url.clone(), files).await?;
        registration.read_page(&url, &page.body.body)?;
        Ok(page.body.retrieved_at)
    }

    /// A registration document of a package known to exist, so a missing one says nothing
    /// about its releases.
    #[cfg(feature = "nuget")]
    async fn registration_document(
        &self,
        url: String,
        files: &deps_nuget::RegistrationFiles,
    ) -> Result<Fetched, DocsError> {
        self.mutable_within(url, &files.prefix, MAX_DOCUMENT_BYTES)
            .await
            .map_err(|error| match error {
                DocsError::VersionNotFound => DocsError::Unavailable,
                error => error,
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
    use std::assert_matches;

    use deps_core::cache::LoopbackMirror;

    use super::*;

    /// Sources whose every request goes to `server`, as `/<real host>/<real path>`.
    fn mirrored(server: &mockito::ServerGuard) -> DocsSources {
        let cache = Arc::new(HttpCache::new());
        let base = server.url().parse().unwrap();
        cache.mirror_requests_for_test(LoopbackMirror::new(base).unwrap());
        DocsSources::new(cache)
    }

    async fn answering(server: &mut mockito::ServerGuard, path: &str, status: usize) {
        server
            .mock("GET", path)
            .with_status(status)
            .create_async()
            .await;
    }

    /// #2604: a refused request says nothing about whether the release exists.
    #[cfg(feature = "maven")]
    #[tokio::test]
    async fn a_forbidden_pom_is_unavailable_and_a_missing_one_is_not_found() {
        let mut server = mockito::Server::new_async().await;
        let path = "/repo1.maven.org/maven2/com/example/lib";
        answering(&mut server, &format!("{path}/1.0/lib-1.0.pom"), 403).await;
        answering(&mut server, &format!("{path}/2.0/lib-2.0.pom"), 404).await;
        let sources = mirrored(&server);

        let forbidden = sources.pom("com.example:lib", "1.0").await;
        let missing = sources.pom("com.example:lib", "2.0").await;

        assert_matches!(forbidden, Err(DocsError::Unavailable));
        assert_matches!(missing, Err(DocsError::VersionNotFound));
    }

    #[tokio::test]
    async fn a_forbidden_jsr_metadata_file_is_unavailable() {
        let mut server = mockito::Server::new_async().await;
        answering(&mut server, "/jsr.io/@std/fs/1.0.0_meta.json", 403).await;
        answering(&mut server, "/jsr.io/@std/fs/2.0.0_meta.json", 404).await;
        let sources = mirrored(&server);

        let forbidden = sources.jsr("@std/fs", "1.0.0").await;
        let missing = sources.jsr("@std/fs", "2.0.0").await;

        assert_matches!(forbidden, Err(DocsError::Unavailable));
        assert_matches!(missing, Err(DocsError::VersionNotFound));
    }

    /// `static.crates.io` is an object store, which answers 403 for a README it does not hold.
    #[tokio::test]
    async fn a_forbidden_crates_readme_is_a_release_without_one() {
        let mut server = mockito::Server::new_async().await;
        server
            .mock("GET", "/crates.io/api/v1/crates/widget/1.0.0")
            .with_body(r#"{"version":{"crate":"widget"}}"#)
            .create_async()
            .await;
        answering(
            &mut server,
            "/static.crates.io/readmes/widget/widget-1.0.0.html",
            403,
        )
        .await;

        let docs = mirrored(&server).cargo("widget", "1.0.0").await.unwrap();

        assert_eq!(docs.readme, Readme::NotPublished);
    }

    /// A nuget.org mirror with one release, `widget` 13.0.3, without a README.
    #[cfg(feature = "nuget")]
    async fn nuget_mirror(registration: &str) -> mockito::ServerGuard {
        let mut server = mockito::Server::new_async().await;
        let index = r#"{"version":"3.0.0","resources":[
            {"@id":"https://api.nuget.org/v3-flatcontainer/","@type":"PackageBaseAddress/3.0.0"},
            {"@id":"https://api.nuget.org/v3/registration/","@type":"RegistrationsBaseUrl/3.6.0"}]}"#;
        for (path, body) in [
            ("/api.nuget.org/v3/index.json", index),
            (
                "/api.nuget.org/v3-flatcontainer/widget/13.0.3/widget.nuspec",
                "<package><metadata><id>Widget</id></metadata></package>",
            ),
            (
                "/api.nuget.org/v3/registration/widget/index.json",
                registration,
            ),
        ] {
            server
                .mock("GET", path)
                .with_body(body)
                .create_async()
                .await;
        }
        server
    }

    /// #2603: an equivalent spelling names the same release, and its status is reported.
    #[cfg(feature = "nuget")]
    #[tokio::test]
    async fn a_nuget_release_is_found_by_any_spelling_and_reports_its_status() {
        let server = nuget_mirror(
            r#"{"items":[{"lower":"13.0.3","upper":"13.0.3","items":[{"catalogEntry":{
                "version":"13.0.3","listed":false,"deprecation":{"reasons":["Legacy"],
                "alternatePackage":{"id":"Widget.Next"}}}}]}]}"#,
        )
        .await;
        let sources = mirrored(&server);

        let docs = sources
            .nuget_release("Widget", "13.0.3.0", Confirmation::Unconfirmed)
            .await
            .unwrap();

        assert_eq!(
            docs.deprecation.as_deref(),
            Some("legacy package; use Widget.Next")
        );
        assert_eq!(docs.unlisted, Some(true));
        assert_eq!(docs.not_read, []);
    }

    #[cfg(feature = "nuget")]
    #[tokio::test]
    async fn a_nuget_status_on_an_external_page_is_read_on_a_cold_call() {
        let mut server = nuget_mirror(
            r#"{"items":[{"lower":"1.0.0","upper":"20.0.0",
                "@id":"https://api.nuget.org/v3/registration/widget/page/1.json"}]}"#,
        )
        .await;
        server
            .mock("GET", "/api.nuget.org/v3/registration/widget/page/1.json")
            .with_body(r#"{"items":[{"catalogEntry":{"version":"13.0.3","listed":true}}]}"#)
            .create_async()
            .await;
        let sources = mirrored(&server);

        let docs = sources
            .nuget_release("Widget", "13.0.3", Confirmation::Unconfirmed)
            .await
            .unwrap();

        assert_eq!(docs.not_read, []);
        assert_eq!(docs.unlisted, Some(false));
        assert_eq!(docs.deprecation, None);
    }

    /// A nuget.org mirror of `widget` with these versions and this registration index.
    #[cfg(feature = "nuget")]
    async fn nuget_versions(versions: &str, registration: &str) -> mockito::ServerGuard {
        let mut server = nuget_mirror(registration).await;
        server
            .mock("GET", "/api.nuget.org/v3-flatcontainer/widget/index.json")
            .with_body(format!(r#"{{"versions":[{versions}]}}"#))
            .create_async()
            .await;
        server
    }

    #[cfg(feature = "nuget")]
    fn picked(found: &LatestListed) -> Option<&str> {
        match found {
            LatestListed::Picked { version, .. } => Some(version.as_str()),
            LatestListed::NoVersions
            | LatestListed::AllUnlisted
            | LatestListed::NotFoundWithinLimit => None,
        }
    }

    #[cfg(feature = "nuget")]
    #[tokio::test]
    async fn the_latest_listed_release_is_a_prerelease_when_every_stable_one_is_unlisted() {
        let server = nuget_versions(
            r#""1.0.0","2.0.0-rc.1","2.0.0""#,
            r#"{"items":[{"items":[
                {"catalogEntry":{"version":"1.0.0","listed":false}},
                {"catalogEntry":{"version":"2.0.0-rc.1","listed":true,
                    "deprecation":{"reasons":["Legacy"]}}},
                {"catalogEntry":{"version":"2.0.0","listed":false}}]}]}"#,
        )
        .await;

        let found = mirrored(&server)
            .nuget_latest_listed("Widget")
            .await
            .unwrap();

        assert_eq!(picked(&found), Some("2.0.0-rc.1"));
        assert_matches!(
            found,
            LatestListed::Picked { confirmation: Confirmation::Picked(status), .. }
                if !status.unlisted && status.deprecation.as_deref() == Some("legacy package")
        );
    }

    /// A release the index does not describe, or describes only on a foreign page, is not
    /// proven listed.
    #[cfg(feature = "nuget")]
    #[tokio::test]
    async fn a_release_not_proven_listed_is_stepped_over() {
        let server = nuget_versions(
            r#""1.0.0","2.0.0""#,
            r#"{"items":[
                {"items":[{"catalogEntry":{"version":"1.0.0","listed":true}}]},
                {"lower":"2.0.0","upper":"2.0.0","@id":"https://evil.invalid/page/1.json"}]}"#,
        )
        .await;

        let found = mirrored(&server)
            .nuget_latest_listed("Widget")
            .await
            .unwrap();

        assert_eq!(picked(&found), Some("1.0.0"));
    }

    #[cfg(feature = "nuget")]
    #[tokio::test]
    async fn unlisted_and_undescribed_releases_are_reported_apart() {
        for (index, expected) in [
            (
                r#"{"items":[{"items":[{"catalogEntry":{"version":"1.0.0","listed":false}},
                    {"catalogEntry":{"version":"2.0.0","listed":false}}]}]}"#,
                LatestListed::AllUnlisted,
            ),
            (
                r#"{"items":[{"items":[{"catalogEntry":{"version":"1.0.0","listed":false}}]}]}"#,
                LatestListed::NotFoundWithinLimit,
            ),
        ] {
            let server = nuget_versions(r#""1.0.0","2.0.0""#, index).await;

            let found = mirrored(&server).nuget_latest_listed("Widget").await;

            assert_eq!(found, Ok(expected), "{index}");
        }
    }

    /// An older release must not be picked because a newer one's status could not be read.
    #[cfg(feature = "nuget")]
    #[tokio::test]
    async fn an_unreadable_candidate_page_fails_the_search() {
        let server = nuget_versions(
            r#""1.0.0","2.0.0""#,
            r#"{"items":[
                {"items":[{"catalogEntry":{"version":"1.0.0","listed":true}}]},
                {"lower":"2.0.0","upper":"2.0.0",
                 "@id":"https://api.nuget.org/v3/registration/widget/page/1.json"}]}"#,
        )
        .await;

        let found = mirrored(&server).nuget_latest_listed("Widget").await;

        assert_eq!(found, Err(DocsError::Unavailable));
    }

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
