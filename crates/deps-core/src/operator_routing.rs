//! Operator settings that send a default-registry name elsewhere (#2614).
//!
//! An environment variable or a user- or machine-level configuration file can reroute every
//! package of an ecosystem without the manifest saying so. A name routed that way is private
//! and must not reach a public registry, so the ecosystem parsers ask an [`OperatorRouting`]
//! (implemented by the composition root, which knows each package manager's configuration)
//! and demote the affected dependencies to [`DependencySource::UnresolvedRepository`].
//!
//! The one exception is a setting that only swaps the default index for another one: an
//! ecosystem may then look its packages up there (#2631), and the verdict carries an
//! [`OperatorIndex`]. A handle gets that verdict only after
//! [`OperatorRoutes::with_index_queries`].
//!
//! A notice names only which setting is responsible. The only value kept is the URL inside an
//! [`OperatorIndex`], which no `Debug` or `Display` output shows.

pub mod pip_files;

use std::collections::HashSet;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

use url::Url;

use crate::config_trust::{OperatorEnvName, OperatorEnvValue, OperatorPath};
use crate::net_policy::{EnvSource, OperatorRegistries, WorkspaceRegistryAccess, floor_block};
use crate::{DependencySource, DepsError, EcosystemId, FetchDeadline};

/// Requirements-file options that do not say where packages come from, `-r` and `-c` aside.
///
/// pip also takes aliases and abbreviations (`--pypi-url`, `--index`), so a reader treats every
/// option outside this list as one that may name an index.
pub const PIP_OPTIONS_NAMING_NO_SOURCE: [&str; 14] = [
    "-C",
    "-e",
    "--config-settings",
    "--editable",
    "--global-option",
    "--hash",
    "--install-option",
    "--no-binary",
    "--only-binary",
    "--pre",
    "--prefer-binary",
    "--require-hashes",
    "--trusted-host",
    "--use-feature",
];

/// Environment variables holding one or more `PyPI` index URLs, space separated: each makes pip,
/// uv, Pipenv or PDM take packages from another place.
pub const INDEX_VARS: [&str; 9] = [
    "PIP_INDEX_URL",
    "PIP_PYPI_URL",
    "PIP_EXTRA_INDEX_URL",
    "UV_INDEX_URL",
    "UV_DEFAULT_INDEX",
    "UV_INDEX",
    "UV_EXTRA_INDEX_URL",
    "PIPENV_PYPI_MIRROR",
    "PDM_PYPI_URL",
];

/// What an operator's settings say about the packages of one ecosystem in one project.
///
/// # Examples
///
/// ```
/// use deps_core::operator_routing::{OperatorRoute, OperatorSetting};
///
/// let route = OperatorRoute::NotPublic(OperatorSetting::PipConfig);
/// assert_ne!(route, OperatorRoute::Default);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OperatorRoute {
    /// Nothing sends the packages elsewhere.
    Default,
    /// The packages are sent elsewhere by the setting, or where they go cannot be determined.
    NotPublic(OperatorSetting),
    /// The settings replace the default index with this one and do nothing else.
    Index(OperatorIndex),
}

impl OperatorRoute {
    /// The setting that keeps the packages off the public registry, `None` when none does.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::operator_routing::{OperatorRoute, OperatorSetting};
    ///
    /// assert_eq!(OperatorRoute::Default.setting(), None);
    /// let route = OperatorRoute::NotPublic(OperatorSetting::PipConfig);
    /// assert_eq!(route.setting(), Some(&OperatorSetting::PipConfig));
    /// ```
    #[must_use]
    pub const fn setting(&self) -> Option<&OperatorSetting> {
        match self {
            Self::Default => None,
            Self::NotPublic(setting) => Some(setting),
            Self::Index(index) => Some(index.setting()),
        }
    }
}

/// An environment variable that can replace the default `PyPI` index with one URL.
///
/// # Examples
///
/// ```
/// use deps_core::operator_routing::IndexVariable;
///
/// assert_eq!(IndexVariable::PipIndexUrl.name(), "PIP_INDEX_URL");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IndexVariable {
    /// `PIP_INDEX_URL`.
    PipIndexUrl,
    /// `UV_INDEX_URL`.
    UvIndexUrl,
    /// `UV_DEFAULT_INDEX`, which uv also accepts as `name=url`.
    UvDefaultIndex,
}

impl IndexVariable {
    /// Every such variable.
    pub const ALL: [Self; 3] = [Self::PipIndexUrl, Self::UvIndexUrl, Self::UvDefaultIndex];

    /// The variable's name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PipIndexUrl => "PIP_INDEX_URL",
            Self::UvIndexUrl => "UV_INDEX_URL",
            Self::UvDefaultIndex => "UV_DEFAULT_INDEX",
        }
    }

    /// The URL texts in a value of this variable.
    fn extractor(self) -> for<'a> fn(&'a str) -> Vec<&'a str> {
        match self {
            Self::PipIndexUrl | Self::UvIndexUrl => |value| vec![value.trim()],
            Self::UvDefaultIndex => |value| vec![without_index_name(value.trim())],
        }
    }
}

/// `url` of a value written `name=url`, else the value itself.
fn without_index_name(value: &str) -> &str {
    match value.split_once('=') {
        Some((name, url)) if !name.contains(':') => url,
        _ => value,
    }
}

/// The normalized form of `raw` when it can be an operator's index: https without userinfo,
/// query, fragment, `$` or whitespace, on a host that may be a registry.
fn accepted_index_url(raw: &str) -> Option<String> {
    if raw.contains('$') || raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    let url = Url::parse(raw).ok()?;
    let acceptable = url.scheme() == "https"
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
        && floor_block(&url, WorkspaceRegistryAccess::All).is_none();
    acceptable.then(|| url.as_str().trim_end_matches('/').to_owned())
}

/// The index an operator's setting puts in the place of the public one.
///
/// Built only from an environment variable or an operator-owned file, so a repository cannot
/// name one. Its URL may hold a secret in the path: `Debug` leaves it out, and
/// [`Self::expose_url`] is the only reading.
///
/// # Examples
///
/// ```
/// use deps_core::net_policy::MapEnv;
/// use deps_core::operator_routing::{IndexVariable, OperatorIndex};
///
/// let env = MapEnv::new().with_var("PIP_INDEX_URL", "https://pypi.corp.example/t0ken/simple/");
/// let index = OperatorIndex::from_env(&env, IndexVariable::PipIndexUrl).unwrap();
/// assert_eq!(index.expose_url(), "https://pypi.corp.example/t0ken/simple");
/// assert!(!format!("{index:?}").contains("t0ken"));
///
/// let env = MapEnv::new().with_var("PIP_INDEX_URL", "http://pypi.corp.example/simple");
/// assert_eq!(OperatorIndex::from_env(&env, IndexVariable::PipIndexUrl), None);
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct OperatorIndex {
    setting: OperatorSetting,
    registries: OperatorRegistries,
    url: String,
}

impl std::fmt::Debug for OperatorIndex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OperatorIndex")
            .field("setting", &self.setting)
            .finish_non_exhaustive()
    }
}

impl OperatorIndex {
    /// The index `variable` of `env` names, `None` when it is unset or its value is not an
    /// https URL without userinfo, query, fragment or `$`, on a host that can be a registry.
    #[must_use]
    pub fn from_env(env: &(impl EnvSource + ?Sized), variable: IndexVariable) -> Option<Self> {
        let name = OperatorEnvName::fixed(variable.name());
        let value = OperatorEnvValue::read(env, &name)?;
        let url = accepted_index_url(variable.extractor()(value.as_str()).first()?)?;
        Some(Self {
            registries: OperatorRegistries::declared_by_env(&value, variable.extractor()),
            setting: OperatorSetting::Variable(name),
            url,
        })
    }

    /// The index the user's own pip configuration `file` names as `value`, under the rules of
    /// [`Self::from_env`].
    #[must_use]
    pub fn from_pip_config(file: &OperatorPath, value: &str) -> Option<Self> {
        let url = accepted_index_url(value.trim())?;
        Some(Self {
            registries: OperatorRegistries::declared_in(file, [value.trim()]),
            setting: OperatorSetting::PipConfig,
            url,
        })
    }

    /// The setting that names the index.
    #[must_use]
    pub const fn setting(&self) -> &OperatorSetting {
        &self.setting
    }

    /// The set holding only this URL, for [`OperatorRegistries::classify`].
    #[must_use]
    pub const fn registries(&self) -> &OperatorRegistries {
        &self.registries
    }

    /// The URL, without a trailing `/`. It may carry a secret: never log or show it.
    #[must_use]
    pub fn expose_url(&self) -> &str {
        &self.url
    }

    /// Whether `other` names the same index.
    #[must_use]
    pub fn same_url(&self, other: &Self) -> bool {
        self.url == other.url
    }
}

/// Why an [`OperatorNotice`] was raised.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OperatorNoticeCause {
    /// The packages were not looked up anywhere.
    Rerouted,
    /// The operator's index gave no data for a package.
    IndexReturnedNoData,
    /// The operator's index refused an anonymous request.
    IndexRefusedAccess,
}

/// The setting that keeps packages off the public registry.
///
/// A file variant names a kind of file, never its path, and no variant carries a value.
///
/// # Examples
///
/// ```
/// use deps_core::config_trust::OperatorEnvName;
/// use deps_core::operator_routing::OperatorSetting;
///
/// let setting = OperatorSetting::Variable(OperatorEnvName::fixed("PIP_INDEX_URL"));
/// assert_eq!(setting.to_string(), "PIP_INDEX_URL");
/// assert_eq!(OperatorSetting::BundleMirrorVariable.to_string(), "BUNDLE_MIRROR__*");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum OperatorSetting {
    /// An environment variable, by name.
    Variable(OperatorEnvName),
    /// A `BUNDLE_MIRROR__*` variable; its full name contains the mirrored host.
    BundleMirrorVariable,
    /// A pip configuration file.
    PipConfig,
    /// A uv configuration file.
    UvConfig,
    /// A PDM configuration file.
    PdmConfig,
    /// A Bundler configuration file.
    BundleConfig,
    /// A Composer configuration file.
    ComposerConfig,
    /// A Maven `settings.xml`.
    MavenSettings,
    /// A Maven command line or JVM options file.
    MavenConfig,
    /// A Maven properties file.
    MavenProperties,
    /// A Gradle init script.
    GradleInitScript,
}

impl std::fmt::Display for OperatorSetting {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Variable(name) => name.fmt(f),
            Self::BundleMirrorVariable => f.write_str("BUNDLE_MIRROR__*"),
            Self::PipConfig => f.write_str("a pip configuration file"),
            Self::UvConfig => f.write_str("a uv configuration file"),
            Self::PdmConfig => f.write_str("a PDM configuration file"),
            Self::BundleConfig => f.write_str("a Bundler configuration file"),
            Self::ComposerConfig => f.write_str("a Composer configuration file"),
            Self::MavenSettings => f.write_str("a Maven settings file"),
            Self::MavenConfig => f.write_str("a Maven configuration file"),
            Self::MavenProperties => f.write_str("a Maven properties file"),
            Self::GradleInitScript => f.write_str("a Gradle init script"),
        }
    }
}

/// One notice to show the operator: a setting kept packages of an ecosystem unchecked.
///
/// # Examples
///
/// ```
/// use std::path::Path;
/// use std::sync::Arc;
/// use deps_core::{DependencySource, EcosystemId};
/// use deps_core::config_trust::OperatorEnvName;
/// use deps_core::operator_routing::{OperatorRoute, OperatorRoutes, OperatorRouting, OperatorSetting};
///
/// #[derive(Debug)]
/// struct PipIndex;
///
/// impl OperatorRouting for PipIndex {
///     fn judge(&self, _: EcosystemId, _: Option<&Path>) -> OperatorRoute {
///         OperatorRoute::NotPublic(OperatorSetting::Variable(OperatorEnvName::fixed("PIP_INDEX_URL")))
///     }
/// }
///
/// let routes = OperatorRoutes::new(Arc::new(PipIndex));
/// let mut source = DependencySource::Registry;
/// let manifest = url::Url::parse("untitled:requirements.txt").unwrap();
/// routes.apply(EcosystemId::Pypi, &manifest, [&mut source]);
/// let notice = routes.take_notices().remove(0);
/// assert_eq!(
///     notice.to_string(),
///     "PIP_INDEX_URL may send PyPI packages to another source, so they were not checked \
///      against public registries"
/// );
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperatorNotice {
    ecosystem: EcosystemId,
    setting: OperatorSetting,
    cause: OperatorNoticeCause,
}

impl OperatorNotice {
    /// The ecosystem whose packages were not checked.
    #[must_use]
    pub const fn ecosystem(&self) -> EcosystemId {
        self.ecosystem
    }

    /// The setting responsible.
    #[must_use]
    pub const fn setting(&self) -> &OperatorSetting {
        &self.setting
    }

    /// Why the packages were not checked.
    #[must_use]
    pub const fn cause(&self) -> OperatorNoticeCause {
        self.cause
    }
}

impl std::fmt::Display for OperatorNotice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let packages = match self.ecosystem {
            EcosystemId::Cargo => "Cargo",
            EcosystemId::Npm => "npm",
            EcosystemId::Pypi => "PyPI",
            EcosystemId::Go => "Go",
            EcosystemId::Bundler => "RubyGems",
            EcosystemId::Dart => "pub",
            EcosystemId::Maven => "Maven",
            EcosystemId::Composer => "Composer",
            EcosystemId::Gradle => "Gradle",
            EcosystemId::Swift => "Swift",
            EcosystemId::NuGet => "NuGet",
            EcosystemId::Deno => "Deno",
            EcosystemId::GithubActions => "GitHub Actions",
            EcosystemId::GitlabCi => "GitLab CI",
            EcosystemId::PreCommit => "pre-commit",
        };
        let setting = &self.setting;
        match self.cause {
            OperatorNoticeCause::Rerouted => write!(
                f,
                "{setting} may send {packages} packages to another source, so they were not \
                 checked against public registries"
            ),
            OperatorNoticeCause::IndexReturnedNoData => write!(
                f,
                "the {packages} index set by {setting} returned no data for at least one \
                 package, which was not checked"
            ),
            OperatorNoticeCause::IndexRefusedAccess => write!(
                f,
                "the {packages} index set by {setting} refused anonymous access (credentials \
                 are not used), so packages were not checked"
            ),
        }
    }
}

/// Reads an operator's settings and says whether they reroute an ecosystem's packages.
///
/// # Contract
///
/// - `judge` never fails: whatever cannot be read or understood is [`OperatorRoute::NotPublic`].
/// - It reads files, so it blocks; do not call it from an async worker thread that must stay
///   responsive.
/// - It reads environment variables and user- and machine-level files always, and the files of
///   `project` only when one is given.
pub trait OperatorRouting: Send + Sync + std::fmt::Debug {
    /// Where the settings send the packages of `ecosystem` for the manifest in the directory
    /// `project`, or for unsaved text when `project` is `None`.
    fn judge(&self, ecosystem: EcosystemId, project: Option<&Path>) -> OperatorRoute;
}

#[derive(Debug, Default)]
struct Notices {
    pending: Vec<OperatorNotice>,
    noted: HashSet<(OperatorSetting, OperatorNoticeCause)>,
}

fn record(
    notices: &Mutex<Notices>,
    ecosystem: EcosystemId,
    setting: &OperatorSetting,
    cause: OperatorNoticeCause,
) {
    let mut notices = notices.lock().unwrap_or_else(PoisonError::into_inner);
    if notices.noted.insert((setting.clone(), cause)) {
        notices.pending.push(OperatorNotice {
            ecosystem,
            setting: setting.clone(),
            cause,
        });
    }
}

/// Records why lookups at one operator index gave no data.
///
/// Made by [`OperatorRoutes::index_reporter`]; its notices are handed out by that handle.
///
/// # Examples
///
/// ```
/// use deps_core::EcosystemId;
/// use deps_core::net_policy::MapEnv;
/// use deps_core::operator_routing::{IndexVariable, OperatorIndex, OperatorRoutes};
///
/// let env = MapEnv::new().with_var("PIP_INDEX_URL", "https://pypi.corp.example/simple");
/// let index = OperatorIndex::from_env(&env, IndexVariable::PipIndexUrl).unwrap();
/// let routes = OperatorRoutes::default();
///
/// let reporter = routes.index_reporter(EcosystemId::Pypi, &index);
///
/// reporter.lookup(None).answered();
/// // A lookup dropped before its deadline was cancelled, which says nothing about the index.
/// drop(reporter.lookup(None));
/// assert!(routes.take_notices().is_empty());
///
/// reporter.lookup(None).empty();
/// assert_eq!(routes.take_notices().len(), 1);
/// ```
#[derive(Debug, Clone)]
pub struct IndexReporter {
    ecosystem: EcosystemId,
    setting: OperatorSetting,
    notices: Arc<Mutex<Notices>>,
}

impl IndexReporter {
    /// Starts watching one lookup that its caller cuts off at `deadline`. The lookup records
    /// what it reports; dropped unreported, it records that the index gave no data only once
    /// `deadline` has passed, since an earlier drop is a cancellation.
    #[must_use]
    pub const fn lookup(&self, deadline: Option<FetchDeadline>) -> IndexLookup<'_> {
        IndexLookup {
            reporter: self,
            state: LookupState::Pending(deadline),
        }
    }
}

/// One lookup at an operator's index, made by [`IndexReporter::lookup`].
#[derive(Debug)]
pub struct IndexLookup<'a> {
    reporter: &'a IndexReporter,
    state: LookupState,
}

#[derive(Debug, Clone, Copy)]
enum LookupState {
    /// Not reported yet, cut off at the deadline when there is one.
    Pending(Option<FetchDeadline>),
    /// Reported, with what is left to record.
    Finished(Option<OperatorNoticeCause>),
}

impl IndexLookup<'_> {
    /// The index listed versions: nothing to report.
    pub fn answered(mut self) {
        self.state = LookupState::Finished(None);
    }

    /// The index answered without any version.
    pub fn empty(mut self) {
        self.state = LookupState::Finished(Some(OperatorNoticeCause::IndexReturnedNoData));
    }

    /// The lookup failed with `error`. An offline session asks nothing, so it records nothing.
    pub fn failed(mut self, error: &DepsError) {
        self.state = LookupState::Finished(match (error, error.http_status()) {
            (DepsError::Offline { .. }, _) => None,
            (_, Some(401 | 403)) => Some(OperatorNoticeCause::IndexRefusedAccess),
            _ => Some(OperatorNoticeCause::IndexReturnedNoData),
        });
    }
}

impl Drop for IndexLookup<'_> {
    fn drop(&mut self) {
        let cause = match self.state {
            LookupState::Pending(deadline) => deadline
                .filter(|deadline| deadline.has_passed())
                .map(|_| OperatorNoticeCause::IndexReturnedNoData),
            LookupState::Finished(cause) => cause,
        };
        if let Some(cause) = cause {
            let reporter = self.reporter;
            record(
                &reporter.notices,
                reporter.ecosystem,
                &reporter.setting,
                cause,
            );
        }
    }
}

/// Whether a handle may answer [`OperatorRoute::Index`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum IndexQueries {
    #[default]
    Withheld,
    Allowed,
}

/// The handle the ecosystems hold on an [`OperatorRouting`].
///
/// Clones share their pending notices. The default judges nothing, so every dependency keeps
/// the source its parser gave it.
///
/// [`OperatorRoute::Index`] is answered only after [`Self::with_index_queries`], so an adapter
/// that does not opt in sends no request to an operator's index.
///
/// # Examples
///
/// ```
/// use deps_core::{DependencySource, EcosystemId};
/// use deps_core::operator_routing::OperatorRoutes;
///
/// let routes = OperatorRoutes::default();
/// let mut source = DependencySource::Registry;
/// let manifest = url::Url::parse("untitled:requirements.txt").unwrap();
/// routes.apply(EcosystemId::Pypi, &manifest, [&mut source]);
/// assert_eq!(source, DependencySource::Registry);
/// assert!(routes.take_notices().is_empty());
/// ```
#[derive(Debug, Clone, Default)]
pub struct OperatorRoutes {
    routing: Option<Arc<dyn OperatorRouting>>,
    notices: Arc<Mutex<Notices>>,
    index_queries: IndexQueries,
}

impl OperatorRoutes {
    /// A handle that judges by `routing`.
    #[must_use]
    pub fn new(routing: Arc<dyn OperatorRouting>) -> Self {
        Self {
            routing: Some(routing),
            notices: Arc::default(),
            index_queries: IndexQueries::Withheld,
        }
    }

    /// Lets [`Self::judge`] answer [`OperatorRoute::Index`], so that packages are looked up at
    /// the operator's own index.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::operator_routing::OperatorRoutes;
    ///
    /// let routes = OperatorRoutes::default().with_index_queries();
    /// ```
    #[must_use]
    pub fn with_index_queries(mut self) -> Self {
        self.index_queries = IndexQueries::Allowed;
        self
    }

    /// Where `ecosystem`'s packages go, as [`OperatorRouting::judge`] says it. Without
    /// [`Self::with_index_queries`], an [`OperatorRoute::Index`] is answered as
    /// [`OperatorRoute::NotPublic`] with its setting.
    ///
    /// Blocking: it reads files.
    #[must_use]
    pub fn judge(&self, ecosystem: EcosystemId, project: Option<&Path>) -> OperatorRoute {
        let route = self
            .routing
            .as_ref()
            .map_or(OperatorRoute::Default, |routing| {
                routing.judge(ecosystem, project)
            });
        match (route, self.index_queries) {
            (OperatorRoute::Index(index), IndexQueries::Withheld) => {
                OperatorRoute::NotPublic(index.setting)
            }
            (route, _) => route,
        }
    }

    /// [`Self::judge`] for the manifest at `manifest`. One that is not a file is unsaved text,
    /// judged without project files.
    ///
    /// Blocking: it reads files.
    #[must_use]
    pub fn judge_manifest(&self, ecosystem: EcosystemId, manifest: &Url) -> OperatorRoute {
        let file = manifest.to_file_path().ok();
        self.judge(ecosystem, file.as_deref().and_then(Path::parent))
    }

    /// Records that `setting` kept packages of `ecosystem` from being looked up.
    pub fn note_rerouted(&self, ecosystem: EcosystemId, setting: &OperatorSetting) {
        record(
            &self.notices,
            ecosystem,
            setting,
            OperatorNoticeCause::Rerouted,
        );
    }

    /// Where lookups at `index` report that they gave no data.
    #[must_use]
    pub fn index_reporter(&self, ecosystem: EcosystemId, index: &OperatorIndex) -> IndexReporter {
        IndexReporter {
            ecosystem,
            setting: index.setting.clone(),
            notices: Arc::clone(&self.notices),
        }
    }

    /// Turns every [`DependencySource::Registry`] among `sources` into
    /// [`DependencySource::UnresolvedRepository`] when the operator's settings reroute
    /// `ecosystem`, and records a notice when at least one changed. An [`OperatorRoute::Index`]
    /// does the same: an ecosystem that looks packages up there judges by
    /// [`Self::judge_manifest`] instead.
    ///
    /// `sources` are the source fields of the manifest parsed from `manifest`, in whatever type
    /// the ecosystem uses for them. The settings are only read when one of them is a registry
    /// source. A `manifest` that is not a file is unsaved text, judged without project files.
    ///
    /// Blocking: it reads files.
    pub fn apply<'a, S>(
        &self,
        ecosystem: EcosystemId,
        manifest: &Url,
        sources: impl IntoIterator<Item = &'a mut S>,
    ) where
        S: From<DependencySource> + PartialEq + 'a,
    {
        if self.routing.is_none() {
            return;
        }
        let public = S::from(DependencySource::Registry);
        let mut registry = sources
            .into_iter()
            .filter(|source| **source == public)
            .peekable();
        if registry.peek().is_none() {
            return;
        }
        let route = self.judge_manifest(ecosystem, manifest);
        let Some(setting) = route.setting() else {
            return;
        };
        for source in registry {
            *source = S::from(DependencySource::UnresolvedRepository);
        }
        self.note_rerouted(ecosystem, setting);
    }

    /// The notices not yet handed out; each setting is noticed once per cause for this handle
    /// and its clones.
    #[must_use]
    pub fn take_notices(&self) -> Vec<OperatorNotice> {
        std::mem::take(
            &mut self
                .notices
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .pending,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy_config::FetchTimeout;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Debug, Default)]
    struct Mirror {
        calls: AtomicUsize,
    }

    impl OperatorRouting for Mirror {
        fn judge(&self, _: EcosystemId, project: Option<&Path>) -> OperatorRoute {
            self.calls.fetch_add(1, Ordering::Relaxed);
            if project.is_some() {
                OperatorRoute::Default
            } else {
                OperatorRoute::NotPublic(OperatorSetting::PipConfig)
            }
        }
    }

    fn path() -> DependencySource {
        DependencySource::Path { path: "x".into() }
    }

    fn unsaved() -> Url {
        Url::parse("untitled:Gemfile").unwrap()
    }

    #[test]
    fn only_registry_sources_change_and_each_setting_is_noticed_once() {
        let routes = OperatorRoutes::new(Arc::new(Mirror::default()));
        let clone = routes.clone();
        for handle in [&routes, &clone] {
            let mut sources = [DependencySource::Registry, path()];
            handle.apply(EcosystemId::Pypi, &unsaved(), &mut sources);
            assert_eq!(sources, [DependencySource::UnresolvedRepository, path()]);
        }

        let notices = routes.take_notices();
        assert_eq!(notices.len(), 1);
        assert_eq!(notices[0].setting(), &OperatorSetting::PipConfig);
        assert_eq!(notices[0].ecosystem(), EcosystemId::Pypi);
        assert!(clone.take_notices().is_empty());
    }

    #[test]
    fn nothing_is_read_or_noticed_without_a_registry_dependency() {
        let routing = Arc::new(Mirror::default());
        let routes = OperatorRoutes::new(Arc::<Mirror>::clone(&routing));
        let mut sources = [path()];

        routes.apply(EcosystemId::Pypi, &unsaved(), &mut sources);

        assert_eq!(routing.calls.load(Ordering::Relaxed), 0);
        assert!(routes.take_notices().is_empty());
    }

    #[test]
    fn a_saved_manifest_is_judged_with_its_directory() {
        let routes = OperatorRoutes::new(Arc::new(Mirror::default()));
        let manifest = Url::from_file_path(std::env::temp_dir().join("Gemfile")).unwrap();
        let mut source = DependencySource::Registry;

        routes.apply(EcosystemId::Pypi, &manifest, [&mut source]);

        assert_eq!(source, DependencySource::Registry);
        assert!(routes.take_notices().is_empty());
    }

    const URL: &str = "https://mirror.corp.invalid/s3cr3t/simple";

    fn index() -> OperatorIndex {
        let env = crate::net_policy::MapEnv::new().with_var("PIP_INDEX_URL", URL);
        OperatorIndex::from_env(&env, IndexVariable::PipIndexUrl).unwrap()
    }

    #[derive(Debug)]
    struct Replaced;

    impl OperatorRouting for Replaced {
        fn judge(&self, _: EcosystemId, _: Option<&Path>) -> OperatorRoute {
            OperatorRoute::Index(index())
        }
    }

    #[test]
    fn only_an_opted_in_handle_answers_the_index() {
        let routes = OperatorRoutes::new(Arc::new(Replaced));
        assert_eq!(
            routes.judge(EcosystemId::Pypi, None),
            OperatorRoute::NotPublic(index().setting().clone())
        );
        let opted = routes.with_index_queries();
        assert_eq!(
            opted.judge(EcosystemId::Pypi, None),
            OperatorRoute::Index(index())
        );
    }

    #[test]
    fn an_index_never_shows_its_url() {
        let index = index();
        let shown = format!("{index:?} {:?}", OperatorRoute::Index(index.clone()));
        assert!(!shown.contains("s3cr3t"), "{shown}");
        let routes = OperatorRoutes::default();
        routes
            .index_reporter(EcosystemId::Pypi, &index)
            .lookup(None)
            .empty();
        let shown = format!("{:?}", routes.take_notices());
        assert!(!shown.contains("s3cr3t"), "{shown}");
    }

    #[tokio::test]
    async fn a_cancelled_lookup_is_not_noticed() {
        let routes = OperatorRoutes::default();
        let reporter = routes.index_reporter(EcosystemId::Pypi, &index());
        let deadline = FetchDeadline::starting_now(FetchTimeout::try_from_secs(5).unwrap());
        for held_to in [None, Some(deadline)] {
            let lookup = async {
                let watched = reporter.lookup(held_to);
                std::future::pending::<()>().await;
                watched.answered();
            };
            tokio::select! {
                biased;
                () = lookup => {}
                () = std::future::ready(()) => {}
            }
            assert!(routes.take_notices().is_empty(), "{held_to:?}");
        }
        // The cancelled lookups used up nothing: a later failure is still reported.
        reporter.lookup(None).empty();
        assert_eq!(routes.take_notices().len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_lookup_abandoned_by_a_timeout_is_noticed() {
        let routes = OperatorRoutes::default();
        let reporter = routes.index_reporter(EcosystemId::Pypi, &index());
        let timeout = FetchTimeout::try_from_secs(1).unwrap();
        let deadline = FetchDeadline::starting_now(timeout);
        let lookup = async {
            let watched = reporter.lookup(Some(deadline));
            std::future::pending::<()>().await;
            watched.answered();
        };
        assert!(
            tokio::time::timeout(timeout.as_duration(), lookup)
                .await
                .is_err()
        );
        let notices = routes.take_notices();
        assert_eq!(notices[0].cause(), OperatorNoticeCause::IndexReturnedNoData);
    }

    fn status(status: u16) -> DepsError {
        DepsError::HttpStatus {
            url: "https://mirror.corp.invalid/simple/x/".into(),
            status,
        }
    }

    #[tokio::test]
    async fn notices_are_keyed_by_setting_and_cause() {
        let routes = OperatorRoutes::default();
        let index = index();
        let reporter = routes.index_reporter(EcosystemId::Pypi, &index);
        let transport = DepsError::RegistryError {
            package: "https://mirror.corp.invalid/simple/x/".into(),
            source: crate::error::SanitizedRegistryError::endpoint_failure_for_test().await,
        };

        for error in [
            status(404),
            status(500),
            transport,
            status(401),
            status(403),
        ] {
            reporter.lookup(None).failed(&error);
        }
        reporter.lookup(None).empty();
        reporter.lookup(None).answered();
        routes.note_rerouted(EcosystemId::Pypi, index.setting());

        let causes: Vec<_> = routes
            .take_notices()
            .iter()
            .map(OperatorNotice::cause)
            .collect();
        assert_eq!(
            causes,
            [
                OperatorNoticeCause::IndexReturnedNoData,
                OperatorNoticeCause::IndexRefusedAccess,
                OperatorNoticeCause::Rerouted,
            ]
        );
    }

    #[test]
    fn an_offline_session_records_nothing() {
        let routes = OperatorRoutes::default();
        let reporter = routes.index_reporter(EcosystemId::Pypi, &index());
        reporter.lookup(None).failed(&DepsError::Offline {
            url: "https://mirror.corp.invalid/simple/x/".into(),
        });
        assert!(routes.take_notices().is_empty());
    }

    #[test]
    fn a_failure_notice_says_what_was_asked() {
        let routes = OperatorRoutes::default();
        let reporter = routes.index_reporter(EcosystemId::Pypi, &index());
        reporter.lookup(None).failed(&status(404));
        reporter.lookup(None).failed(&status(401));
        let texts: Vec<_> = routes
            .take_notices()
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            texts,
            [
                "the PyPI index set by PIP_INDEX_URL returned no data for at least one package, \
                 which was not checked",
                "the PyPI index set by PIP_INDEX_URL refused anonymous access (credentials are \
                 not used), so packages were not checked",
            ]
        );
    }
}
