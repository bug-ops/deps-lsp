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

mod access;
mod credentials;
pub mod endpoint;
mod keyring;
mod login;
pub mod pip_files;
mod search;
mod verdicts;

pub use access::{LoginPrompts, WorkspaceFolders};
pub use login::{AuthenticatePolicy, CredentialSources, KeyringUse, LoginScope, ToolLogin};
pub use search::{ExtraEntry, ExtraIndexVariable, IndexSearch, PublicIndex, SearchOrder};

use std::borrow::Cow;
use std::collections::{BTreeSet, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use url::Url;

use crate::config_trust::{OperatorEnvName, OperatorEnvValue, OperatorPath};
use crate::lsp_helpers::truncate_for_diagnostic;
use crate::net_policy::{EnvSource, OperatorRegistries, WorkspaceRegistryAccess, floor_block};
use crate::redact::RedactedUrl;
use crate::secret::auth_digest;
use crate::{DependencySource, DepsError, EcosystemId, FetchDeadline};
use access::LoginAccess;
use credentials::Refusal;
use login::{IndexLogin, UrlUserRule};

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

/// The variables of [`INDEX_VARS`] that add an index beside the default one; the others put
/// theirs in its place.
pub const ADDING_INDEX_VARS: [&str; 3] = ["PIP_EXTRA_INDEX_URL", "UV_INDEX", "UV_EXTRA_INDEX_URL"];

/// The addresses of the public `PyPI` simple index.
const PUBLIC_PYPI_INDEXES: [&str; 2] =
    ["https://pypi.org/simple", "https://pypi.python.org/simple"];

/// Whether `value`, as a file or variable writes an index, is the public `PyPI` one. uv also
/// writes an index as `name=url`.
///
/// # Examples
///
/// ```
/// use deps_core::operator_routing::is_public_pypi_index;
///
/// assert!(is_public_pypi_index("pypi=https://pypi.org/simple/"));
/// assert!(!is_public_pypi_index("https://pypi.corp.example/simple"));
/// ```
#[must_use]
pub fn is_public_pypi_index(value: &str) -> bool {
    let url = without_index_name(value.trim()).trim_end_matches('/');
    PUBLIC_PYPI_INDEXES
        .iter()
        .any(|public| url.eq_ignore_ascii_case(public))
}

/// [`is_public_pypi_index`] with a login written in the URL dropped.
///
/// For entries of a list of extra indexes, and for an adapter that never sends a login to the
/// public index, such a login does not make the URL another index.
///
/// # Examples
///
/// ```
/// use deps_core::operator_routing::{is_public_pypi_index, is_public_pypi_index_ignoring_login};
///
/// let value = "https://user:token@pypi.org/simple";
/// assert!(is_public_pypi_index_ignoring_login(value));
/// assert!(!is_public_pypi_index(value));
/// ```
#[must_use]
pub fn is_public_pypi_index_ignoring_login(value: &str) -> bool {
    is_public_pypi_index(&without_userinfo(without_index_name(value.trim())))
}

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
    /// The settings have several indexes searched for each package, and do nothing else.
    Search(IndexSearch),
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
            Self::Search(search) => Some(search.setting()),
        }
    }
}

/// An environment variable that can replace an ecosystem's default registry with one URL.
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
    /// `PDM_PYPI_URL`.
    PdmPypiUrl,
    /// `PIPENV_PYPI_MIRROR`.
    PipenvPypiMirror,
    /// `PUB_HOSTED_URL`.
    PubHostedUrl,
    /// `MAVEN_REPO_CENTRAL`.
    MavenRepoCentral,
    /// `DEPS_LSP_GRADLE_MIRROR`, which only this tool reads: Gradle itself has no variable for a
    /// mirror (#2669).
    GradleMirror,
}

impl IndexVariable {
    /// The variables of the `PyPI` tools.
    pub const PYPI: [Self; 5] = [
        Self::PipIndexUrl,
        Self::UvIndexUrl,
        Self::UvDefaultIndex,
        Self::PdmPypiUrl,
        Self::PipenvPypiMirror,
    ];

    /// The variable's name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PipIndexUrl => "PIP_INDEX_URL",
            Self::UvIndexUrl => "UV_INDEX_URL",
            Self::UvDefaultIndex => "UV_DEFAULT_INDEX",
            Self::PdmPypiUrl => "PDM_PYPI_URL",
            Self::PipenvPypiMirror => "PIPENV_PYPI_MIRROR",
            Self::PubHostedUrl => "PUB_HOSTED_URL",
            Self::MavenRepoCentral => "MAVEN_REPO_CENTRAL",
            Self::GradleMirror => "DEPS_LSP_GRADLE_MIRROR",
        }
    }

    /// Whether the tool reading the variable takes a login from the URL's userinfo.
    const fn takes_url_login(self) -> bool {
        match self {
            Self::PipIndexUrl
            | Self::UvIndexUrl
            | Self::UvDefaultIndex
            | Self::PdmPypiUrl
            | Self::PipenvPypiMirror
            | Self::MavenRepoCentral
            | Self::GradleMirror => true,
            Self::PubHostedUrl => false,
        }
    }

    const fn reach(self) -> IndexReach {
        match self {
            Self::PipIndexUrl
            | Self::UvIndexUrl
            | Self::UvDefaultIndex
            | Self::PubHostedUrl
            | Self::GradleMirror => IndexReach::Every,
            Self::MavenRepoCentral => IndexReach::CentralRepository,
            Self::PdmPypiUrl => IndexReach::Pdm,
            Self::PipenvPypiMirror => IndexReach::Pipenv,
        }
    }

    /// The URL texts in a value of this variable.
    fn extractor(self) -> for<'a> fn(&'a str) -> Vec<&'a str> {
        match self {
            Self::PipIndexUrl
            | Self::UvIndexUrl
            | Self::PdmPypiUrl
            | Self::PipenvPypiMirror
            | Self::PubHostedUrl
            | Self::MavenRepoCentral
            | Self::GradleMirror => |value| vec![value.trim()],
            Self::UvDefaultIndex => |value| vec![without_index_name(value.trim())],
        }
    }
}

/// Which manifests of its ecosystem a setting moves to the index it names: what the tool
/// reading the setting reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum IndexReach {
    /// Every manifest.
    Every,
    /// What uv's configuration files cover: `pyproject.toml` and requirements files.
    UvConfig,
    /// What PDM reads: `pyproject.toml`.
    Pdm,
    /// What Pipenv reads: a `Pipfile`, the public sources it names included.
    Pipenv,
    /// Only what Maven Central serves: the other repositories of a manifest are not moved.
    CentralRepository,
}

/// The kinds of operator-owned configuration file that can name an index.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IndexFile {
    /// A pip configuration file.
    PipConfig,
    /// A `uv.toml`.
    UvConfig,
    /// A PDM `config.toml`.
    PdmConfig,
    /// A Bundler configuration file.
    BundleConfig,
    /// A Composer `config.json`.
    ComposerConfig,
    /// A Maven `settings.xml`.
    MavenSettings,
}

impl IndexFile {
    const fn setting(self) -> OperatorSetting {
        match self {
            Self::PipConfig => OperatorSetting::PipConfig,
            Self::UvConfig => OperatorSetting::UvConfig,
            Self::PdmConfig => OperatorSetting::PdmConfig,
            Self::BundleConfig => OperatorSetting::BundleConfig,
            Self::ComposerConfig => OperatorSetting::ComposerConfig,
            Self::MavenSettings => OperatorSetting::MavenSettings,
        }
    }

    const fn reach(self) -> IndexReach {
        match self {
            Self::UvConfig => IndexReach::UvConfig,
            Self::PdmConfig => IndexReach::Pdm,
            Self::PipConfig | Self::BundleConfig | Self::ComposerConfig | Self::MavenSettings => {
                IndexReach::Every
            }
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

/// `value` without the userinfo of the URL it holds.
fn without_userinfo(value: &str) -> Cow<'_, str> {
    if !value.contains('@') {
        return Cow::Borrowed(value);
    }
    let stripped = Url::parse(value).ok().and_then(|mut url| {
        url.set_password(None).ok()?;
        url.set_username("").ok()?;
        Some(url)
    });
    stripped.map_or(Cow::Borrowed(value), |url| Cow::Owned(url.into()))
}

/// The normalized form of `raw` when it can be an operator's index, and the login of its
/// userinfo split off it: https without query, fragment, `$` or whitespace, on a host that may
/// be a registry.
fn accepted_index_url(raw: &str) -> Option<(String, Option<IndexLogin>)> {
    if raw.contains('$') || raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    let mut url = Url::parse(raw).ok()?;
    let login = IndexLogin::of_url(&url).ok()?;
    if login.is_some() {
        url.set_password(None).ok()?;
        url.set_username("").ok()?;
    }
    let acceptable = url.scheme() == "https"
        && url.query().is_none()
        && url.fragment().is_none()
        && floor_block(&url, WorkspaceRegistryAccess::All).is_none();
    acceptable.then(|| (url.into(), login))
}

/// Whether the setting that names an index ends its URL with `/`, which is how a `keyring`
/// entry for it may be stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UrlSpelling {
    Bare,
    Slashed,
}

/// The index an operator's setting puts in the place of the public one.
///
/// Built only from an environment variable or an operator-owned file, so a repository cannot
/// name one. Its URL may hold a secret in the path: `Debug` leaves it out, and
/// [`Self::expose_url`] is the only reading. The userinfo of the URL is split off it and kept
/// as the login.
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
/// let env = MapEnv::new().with_var("PIP_INDEX_URL", "https://ci:s3cret@pypi.corp.example/");
/// let index = OperatorIndex::from_env(&env, IndexVariable::PipIndexUrl).unwrap();
/// assert_eq!(index.expose_url(), "https://pypi.corp.example");
///
/// let env = MapEnv::new().with_var("PIP_INDEX_URL", "http://pypi.corp.example/simple");
/// assert_eq!(OperatorIndex::from_env(&env, IndexVariable::PipIndexUrl), None);
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct OperatorIndex {
    setting: OperatorSetting,
    registries: OperatorRegistries,
    url: String,
    spelling: UrlSpelling,
    reaches: BTreeSet<IndexReach>,
    /// Boxed to keep [`OperatorRoute`] small.
    logins: Box<Logins>,
}

/// What is known about the login of an index.
#[derive(Clone, Default, PartialEq, Eq)]
struct Logins {
    /// The login of the URL's userinfo.
    url: Option<IndexLogin>,
    /// The login the tool's own settings give, which completes or replaces that of the URL
    /// as `url_user` says.
    tool: Option<ToolLogin>,
    url_user: UrlUserRule,
    sources: CredentialSources,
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
    /// https URL without query, fragment or `$`, on a host that can be a registry. A
    /// `PUB_HOSTED_URL` with userinfo is refused, as `pub` refuses it.
    #[must_use]
    pub fn from_env(env: &(impl EnvSource + ?Sized), variable: IndexVariable) -> Option<Self> {
        let name = OperatorEnvName::fixed(variable.name());
        let value = OperatorEnvValue::read(env, &name)?;
        let (url, login) = accepted_index_url(variable.extractor()(value.as_str()).first()?)?;
        if login.is_some() && !variable.takes_url_login() {
            return None;
        }
        Some(Self::declared(
            OperatorSetting::Variable(name),
            url,
            variable.reach(),
            login,
        ))
    }

    fn declared(
        setting: OperatorSetting,
        url: String,
        reach: IndexReach,
        url_login: Option<IndexLogin>,
    ) -> Self {
        let trimmed = url.trim_end_matches('/');
        let spelling = if trimmed.len() == url.len() {
            UrlSpelling::Bare
        } else {
            UrlSpelling::Slashed
        };
        let url = trimmed.to_owned();
        let url_user = match reach {
            IndexReach::Pdm => UrlUserRule::PdmSettings,
            IndexReach::Every
            | IndexReach::UvConfig
            | IndexReach::Pipenv
            | IndexReach::CentralRepository => UrlUserRule::SameUser,
        };
        Self {
            registries: OperatorRegistries::declared_without_login(&url),
            setting,
            url,
            spelling,
            reaches: BTreeSet::from([reach]),
            logins: Box::new(Logins {
                url: url_login,
                url_user,
                ..Logins::default()
            }),
        }
    }

    /// The mirror the `BUNDLE_MIRROR__*` variable `name` of `env` names, under the rules of
    /// [`Self::from_env`].
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::config_trust::OperatorEnvName;
    /// use deps_core::net_policy::MapEnv;
    /// use deps_core::operator_routing::OperatorIndex;
    ///
    /// let env = MapEnv::new().with_var("BUNDLE_MIRROR__ALL", "https://gems.corp.example/");
    /// let names = OperatorEnvName::discovered(&env, "BUNDLE_MIRROR__", "ALL");
    /// let index = OperatorIndex::from_bundle_mirror(&env, &names[0]).unwrap();
    /// assert_eq!(index.expose_url(), "https://gems.corp.example");
    /// ```
    #[must_use]
    pub fn from_bundle_mirror(
        env: &(impl EnvSource + ?Sized),
        name: &OperatorEnvName,
    ) -> Option<Self> {
        let value = OperatorEnvValue::read(env, name)?;
        let (url, login) = accepted_index_url(value.as_str().trim())?;
        Some(Self::declared(
            OperatorSetting::BundleMirrorVariable,
            url,
            IndexReach::Every,
            login,
        ))
    }

    /// The index the operator-owned configuration `file` of kind `kind` names as `value`,
    /// under the rules of [`Self::from_env`].
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::config_trust::{MachineFile, OperatorPath, SystemRoot};
    /// use deps_core::operator_routing::{IndexFile, OperatorIndex, OperatorSetting};
    ///
    /// let file = OperatorPath::machine(&SystemRoot::host(), MachineFile::UvToml);
    /// let index =
    ///     OperatorIndex::from_file(&file, IndexFile::UvConfig, "https://pypi.corp.example/simple")
    ///         .unwrap();
    /// assert_eq!(index.setting(), &OperatorSetting::UvConfig);
    /// ```
    #[must_use]
    pub fn from_file(_file: &OperatorPath, kind: IndexFile, value: &str) -> Option<Self> {
        let (url, login) = accepted_index_url(value.trim())?;
        Some(Self::declared(kind.setting(), url, kind.reach(), login))
    }

    /// This index with the login its tool's own settings give. A password in the URL
    /// overrides it, and a URL user without one is completed or replaced as the tool reading
    /// that setting would. A later call fills only what earlier ones left unset.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::config_trust::OperatorEnvName;
    /// use deps_core::net_policy::MapEnv;
    /// use deps_core::operator_routing::{IndexVariable, OperatorIndex, ToolLogin};
    ///
    /// let env = MapEnv::new()
    ///     .with_var("PDM_PYPI_URL", "https://pypi.corp.example/simple")
    ///     .with_var("PDM_PYPI_PASSWORD", "s3cret");
    /// let index = OperatorIndex::from_env(&env, IndexVariable::PdmPypiUrl).unwrap();
    /// let login = ToolLogin::from_env(
    ///     &env,
    ///     &OperatorEnvName::fixed("PDM_PYPI_USERNAME"),
    ///     &OperatorEnvName::fixed("PDM_PYPI_PASSWORD"),
    /// );
    /// assert_ne!(index.clone().with_tool_login(login), index);
    /// ```
    #[must_use]
    pub fn with_tool_login(mut self, login: Option<ToolLogin>) -> Self {
        self.logins.tool = match (self.logins.tool.take(), login) {
            (Some(held), Some(later)) => Some(held.or(later)),
            (held, later) => held.or(later),
        };
        self
    }

    /// This index, looking for a login in `sources` too when its URL and its tool's settings
    /// give none that will do. Reads nothing.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::net_policy::MapEnv;
    /// use deps_core::operator_routing::{
    ///     CredentialSources, IndexVariable, LoginScope, OperatorIndex,
    /// };
    ///
    /// let env = MapEnv::new().with_var("PIP_INDEX_URL", "https://pypi.corp.example/simple");
    /// let index = OperatorIndex::from_env(&env, IndexVariable::PipIndexUrl).unwrap();
    /// let sources = CredentialSources::in_home(None, LoginScope::Any).with_netrc(&env);
    /// let _ = index.with_credentials(sources);
    /// ```
    #[must_use]
    pub fn with_credentials(mut self, sources: CredentialSources) -> Self {
        self.logins.sources.combine(&sources);
        self
    }

    /// The key a client for this index is registered under: it tells apart the logins and their
    /// sources, and shows neither them nor the URL.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::net_policy::MapEnv;
    /// use deps_core::operator_routing::{IndexVariable, OperatorIndex};
    ///
    /// let index = |url: &str| {
    ///     let env = MapEnv::new().with_var("PIP_INDEX_URL", url);
    ///     OperatorIndex::from_env(&env, IndexVariable::PipIndexUrl).unwrap()
    /// };
    /// let anonymous = index("https://pypi.corp.example").routing_key("pypi-operator");
    /// let logged_in = index("https://ci:s3cret@pypi.corp.example").routing_key("pypi-operator");
    /// assert_ne!(anonymous, logged_in);
    /// assert!(!logged_in.contains("s3cret"));
    /// ```
    #[must_use]
    pub fn routing_key(&self, namespace: &str) -> String {
        let setting = self.setting.to_string();
        let login: String = [self.own_login(), self.last_login()]
            .into_iter()
            .flatten()
            .filter_map(|login| auth_digest(&self.url, Some(login.digest_input().expose_secret())))
            .map(|digest| digest.to_string())
            .collect();
        let sources = self.logins.sources.fingerprint();
        crate::hash_routing_key(
            namespace,
            [setting.as_str(), self.url.as_str(), &login, &sources].into_iter(),
        )
    }

    /// The login its URL and its tool's settings give.
    fn own_login(&self) -> Option<IndexLogin> {
        let logins = &self.logins;
        match (&logins.url, &logins.tool) {
            (Some(url), Some(tool)) if !url.has_password() => Some(
                tool.replacing(url, logins.url_user)
                    .unwrap_or_else(|| url.clone()),
            ),
            (Some(url), _) => Some(url.clone()),
            (None, tool) => tool.as_ref().map(ToolLogin::login),
        }
    }

    /// The written login tried when neither [`Self::own_login`] nor any other source will do.
    fn last_login(&self) -> Option<IndexLogin> {
        let url = self.logins.url.as_ref().filter(|url| !url.has_password())?;
        let tool = self.logins.tool.as_ref()?;
        tool.completing_last(url, self.logins.url_user)
    }

    /// The URL as `keyring` may hold it: as the setting spells it, then the other way.
    fn url_spellings(&self) -> [String; 2] {
        let slashed = format!("{}/", self.url);
        match self.spelling {
            UrlSpelling::Bare => [self.url.clone(), slashed],
            UrlSpelling::Slashed => [slashed, self.url.clone()],
        }
    }

    const fn sources(&self) -> &CredentialSources {
        &self.logins.sources
    }

    /// This index without any login or place to find one.
    fn anonymous(mut self) -> Self {
        *self.logins = Logins::default();
        self
    }

    /// This index, moving `reach` only.
    #[must_use]
    pub fn with_reach(mut self, reach: IndexReach) -> Self {
        self.reaches = BTreeSet::from([reach]);
        self
    }

    /// Which manifests the settings naming this index move to it.
    pub fn reaches(&self) -> impl Iterator<Item = IndexReach> {
        self.reaches.iter().copied()
    }

    /// Adds the reach of `other` when it names the same index, and says whether it does. Two
    /// different logins do not name the same one; of the places to look for a login, the
    /// stricter setting wins.
    #[must_use]
    pub fn merge(&mut self, other: &Self) -> bool {
        let logins_agree = match (self.own_login(), other.own_login()) {
            (Some(own), Some(login)) => own == login,
            (None, _) | (_, None) => true,
        };
        let same = self.url == other.url && logins_agree;
        if same {
            self.reaches.extend(&other.reaches);
            let (logins, others) = (&mut self.logins, &other.logins);
            logins.url = logins.url.take().or_else(|| others.url.clone());
            if logins.tool.is_none() && others.tool.is_some() {
                logins.tool.clone_from(&others.tool);
                logins.url_user = others.url_user;
            }
            logins.sources.combine(&others.sources);
        }
        same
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
}

/// Why an [`OperatorNotice`] was raised.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OperatorNoticeCause {
    /// The packages were not looked up anywhere.
    Rerouted,
    /// The operator's index gave no data for a package.
    IndexReturnedNoData,
    /// The operator's index refused access and no login for it was found.
    IndexRefusedAccess,
    /// A place that may name an index was not read, or holds an option that is not
    /// recognised; the packages were looked up without it.
    SourceUnread,
    /// The operator's index refused the login found for it.
    IndexLoginRejected,
    /// The login for the operator's index could not be read from netrc or the keyring.
    IndexLoginUnavailable,
}

/// A file, or a requirements include, that may name a package index and was not read, or was
/// read and holds an option that is not recognised.
///
/// `Display` and `Debug` show the name with any credentials redacted, shortened when very long,
/// and without a Windows `\\?\` prefix. [`Self::place`] says where it comes from.
///
/// # Examples
///
/// ```
/// use deps_core::operator_routing::UnreadSource;
///
/// let source = UnreadSource::new("https://user:hunter2@r.example/constraints.txt");
/// assert_eq!(source.to_string(), "https://***@r.example/constraints.txt");
/// assert!(!format!("{source:?}").contains("hunter2"));
/// ```
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct UnreadSource {
    shown: String,
    origin: UnreadOrigin,
    cause: UnreadCause,
    target: Target,
}

/// The owned form of a [`NamedPlace`].
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Target {
    Remote,
    Path(PathBuf),
    UnknownFile,
}

impl Target {
    /// What `name`, an include as written, names.
    fn of(name: &str) -> Self {
        if !pip_files::is_url(name) {
            return Self::Path(PathBuf::from(name));
        }
        let is_file = name
            .split_once(':')
            .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("file"));
        if !is_file {
            return Self::Remote;
        }
        url::Url::parse(name)
            .ok()
            .and_then(|url| url.to_file_path().ok())
            .map_or(Self::UnknownFile, Self::Path)
    }
}

/// What the name of an [`UnreadSource`] points at.
///
/// Taken from the name as written, before it is redacted and shortened for display, so that an
/// adapter can tell where it leads. A path here is never to be shown as it is.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum NamedPlace<'a> {
    /// A remote URL, which is no place on disk.
    Remote,
    /// A path, absolute or relative to the directory of the file that writes it. A `file:` URL
    /// gives the path it names.
    Path(&'a Path),
    /// A `file:` URL that names no path of this machine.
    UnknownFile,
}

impl std::fmt::Debug for NamedPlace<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Remote => "Remote",
            Self::Path(_) => "Path(..)",
            Self::UnknownFile => "UnknownFile",
        })
    }
}

/// Why an [`UnreadSource`] says nothing about indexes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum UnreadCause {
    NotRead,
    UnrecognisedOption,
}

/// The owned form of an [`UnreadPlace`].
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum UnreadOrigin {
    Manifest,
    File(PathBuf),
    IncludedBy(PathBuf),
}

/// Where an [`UnreadSource`] comes from.
///
/// A path is kept as it is: whoever shows it must first contain it, for instance to the
/// workspace. `Debug` names the variant only.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum UnreadPlace<'a> {
    /// The text of the parsed manifest itself.
    Manifest,
    /// A file that was not read.
    File(&'a Path),
    /// A name an include wrote. The file decides whether it may be shown: the one the include
    /// is written in, or the included file itself.
    IncludedBy(&'a Path),
}

impl std::fmt::Debug for UnreadPlace<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Manifest => "Manifest",
            Self::File(_) => "File(..)",
            Self::IncludedBy(_) => "IncludedBy(..)",
        })
    }
}

impl UnreadSource {
    /// Longest name kept.
    const MAX_CHARS: usize = 200;

    fn from_origin(name: &str, origin: UnreadOrigin) -> Self {
        // Redaction would take the `?` of a Windows verbatim prefix for the start of a query.
        let written = name.strip_prefix(r"\\?\").unwrap_or(name);
        let redacted = RedactedUrl::new(written).into_inner();
        Self {
            shown: truncate_for_diagnostic(&redacted, Self::MAX_CHARS).into_owned(),
            origin,
            cause: UnreadCause::NotRead,
            target: Target::of(name),
        }
    }

    /// The source named `name`, text of the parsed manifest itself.
    #[must_use]
    pub fn new(name: &str) -> Self {
        Self::from_origin(name, UnreadOrigin::Manifest)
    }

    /// The file at `path`, which was not read.
    #[must_use]
    pub fn file(path: &Path) -> Self {
        Self {
            target: Target::Path(path.to_path_buf()),
            ..Self::from_origin(
                &path.to_string_lossy(),
                UnreadOrigin::File(path.to_path_buf()),
            )
        }
    }

    /// The include `target`, as the file `file` writes it.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::path::Path;
    /// use deps_core::operator_routing::{UnreadPlace, UnreadSource};
    ///
    /// let file = Path::new("/srv/pins/base.txt");
    /// let source = UnreadSource::included_by("${BASE}/x.txt", file);
    /// assert_eq!(source.to_string(), "${BASE}/x.txt");
    /// assert_eq!(source.place(), UnreadPlace::IncludedBy(file));
    /// ```
    #[must_use]
    pub fn included_by(target: &str, file: &Path) -> Self {
        Self::from_origin(target, UnreadOrigin::IncludedBy(file.to_path_buf()))
    }

    /// The included file at `path`, which was read and holds an option that is not recognised
    /// and may name an index. A notice says so instead of saying the file was not read.
    ///
    /// Its place is [`UnreadPlace::IncludedBy`] the file itself: an include wrote its name,
    /// possibly in a file whose contents must not be shown.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::path::Path;
    /// use deps_core::EcosystemId;
    /// use deps_core::operator_routing::{OperatorRoutes, UnreadPlace, UnreadSource};
    ///
    /// let file = Path::new("/srv/pins.txt");
    /// let source = UnreadSource::unrecognised_option(file);
    /// assert_eq!(source.place(), UnreadPlace::IncludedBy(file));
    ///
    /// let routes = OperatorRoutes::default();
    /// routes.note_unread(EcosystemId::Pypi, source);
    /// let notice = routes.take_notices()[0].to_string();
    /// assert!(notice.contains("pins.txt has an unrecognised option"));
    /// ```
    #[must_use]
    pub fn unrecognised_option(path: &Path) -> Self {
        Self {
            cause: UnreadCause::UnrecognisedOption,
            target: Target::Path(path.to_path_buf()),
            ..Self::included_by(&path.to_string_lossy(), path)
        }
    }

    /// What the name points at, for deciding whether it may be shown.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::path::Path;
    /// use deps_core::operator_routing::{NamedPlace, UnreadSource};
    ///
    /// // Shown as `pins`, but it leads elsewhere.
    /// let source = UnreadSource::new("pins?/../../x.txt");
    /// assert_eq!(source.to_string(), "pins");
    /// assert_eq!(source.named(), NamedPlace::Path(Path::new("pins?/../../x.txt")));
    /// assert_eq!(UnreadSource::new("https://r.example/x.txt").named(), NamedPlace::Remote);
    /// ```
    #[must_use]
    pub fn named(&self) -> NamedPlace<'_> {
        match &self.target {
            Target::Remote => NamedPlace::Remote,
            Target::Path(path) => NamedPlace::Path(path),
            Target::UnknownFile => NamedPlace::UnknownFile,
        }
    }

    /// Where the text or file comes from.
    #[must_use]
    pub fn place(&self) -> UnreadPlace<'_> {
        match &self.origin {
            UnreadOrigin::Manifest => UnreadPlace::Manifest,
            UnreadOrigin::File(path) => UnreadPlace::File(path),
            UnreadOrigin::IncludedBy(path) => UnreadPlace::IncludedBy(path),
        }
    }
}

impl std::fmt::Display for UnreadSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.shown)
    }
}

/// Shows what `Display` shows.
impl std::fmt::Debug for UnreadSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("UnreadSource").field(&self.shown).finish()
    }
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

/// One notice to show the operator: a setting kept packages of an ecosystem unchecked, or a
/// place that may name an index was not read.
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
    subject: NoticeSubject,
}

/// What a notice is about.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum NoticeSubject {
    Setting {
        setting: OperatorSetting,
        cause: SettingCause,
    },
    Unread(UnreadReport),
    /// The index `setting` names is not queried because of `source`.
    IndexUnread {
        setting: OperatorSetting,
        source: UnreadReport,
    },
}

/// What a notice says about an [`UnreadSource`]: sources reported alike are noticed once.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct UnreadReport {
    shown: String,
    cause: UnreadCause,
}

impl From<UnreadSource> for UnreadReport {
    fn from(source: UnreadSource) -> Self {
        Self {
            shown: source.shown,
            cause: source.cause,
        }
    }
}

impl std::fmt::Display for UnreadReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let shown = &self.shown;
        match self.cause {
            UnreadCause::NotRead => write!(f, "{shown} was not read"),
            UnreadCause::UnrecognisedOption => write!(f, "{shown} has an unrecognised option"),
        }
    }
}

/// The causes a setting can raise.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum SettingCause {
    Rerouted,
    IndexReturnedNoData,
    IndexRefusedAccess,
    /// Refused without a login, the keyring pip and PDM use by default left unasked.
    IndexRefusedKeyringSkipped,
    /// The user name or token of the URL was refused.
    IndexRefusedName,
    /// Like [`Self::IndexRefusedName`], with that keyring left unasked.
    IndexRefusedNameKeyringSkipped,
    IndexLoginRejected,
    IndexLoginUnavailable,
}

impl From<Refusal> for SettingCause {
    fn from(refusal: Refusal) -> Self {
        match refusal {
            Refusal::NoLogin => Self::IndexRefusedAccess,
            Refusal::KeyringSkipped => Self::IndexRefusedKeyringSkipped,
            Refusal::NameRefused => Self::IndexRefusedName,
            Refusal::NameRefusedKeyringSkipped => Self::IndexRefusedNameKeyringSkipped,
            Refusal::LoginUnavailable => Self::IndexLoginUnavailable,
            Refusal::LoginRejected => Self::IndexLoginRejected,
        }
    }
}

impl OperatorNotice {
    /// The ecosystem whose packages the notice is about.
    #[must_use]
    pub const fn ecosystem(&self) -> EcosystemId {
        self.ecosystem
    }

    /// The setting responsible; `None` for [`OperatorNoticeCause::SourceUnread`].
    #[must_use]
    pub const fn setting(&self) -> Option<&OperatorSetting> {
        match &self.subject {
            NoticeSubject::Setting { setting, .. } | NoticeSubject::IndexUnread { setting, .. } => {
                Some(setting)
            }
            NoticeSubject::Unread(_) => None,
        }
    }

    /// Why the notice was raised.
    #[must_use]
    pub const fn cause(&self) -> OperatorNoticeCause {
        match &self.subject {
            NoticeSubject::Setting { cause, .. } => match cause {
                SettingCause::Rerouted => OperatorNoticeCause::Rerouted,
                SettingCause::IndexReturnedNoData => OperatorNoticeCause::IndexReturnedNoData,
                SettingCause::IndexRefusedAccess | SettingCause::IndexRefusedKeyringSkipped => {
                    OperatorNoticeCause::IndexRefusedAccess
                }
                SettingCause::IndexRefusedName
                | SettingCause::IndexRefusedNameKeyringSkipped
                | SettingCause::IndexLoginRejected => OperatorNoticeCause::IndexLoginRejected,
                SettingCause::IndexLoginUnavailable => OperatorNoticeCause::IndexLoginUnavailable,
            },
            NoticeSubject::Unread(_) => OperatorNoticeCause::SourceUnread,
            NoticeSubject::IndexUnread { .. } => OperatorNoticeCause::Rerouted,
        }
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
        let (setting, cause) = match &self.subject {
            NoticeSubject::Setting { setting, cause } => (setting, cause),
            NoticeSubject::Unread(source) => {
                return write!(
                    f,
                    "{source}, so an index it may name is ignored and {packages} packages were \
                     checked as without it"
                );
            }
            NoticeSubject::IndexUnread { setting, source } => {
                return write!(
                    f,
                    "{source}, so the {packages} index set by {setting} is not queried and \
                     packages were not checked"
                );
            }
        };
        match cause {
            SettingCause::Rerouted => write!(
                f,
                "{setting} may send {packages} packages to another source, so they were not \
                 checked against public registries"
            ),
            SettingCause::IndexReturnedNoData => write!(
                f,
                "the {packages} index set by {setting} returned no data for at least one \
                 package, which was not checked"
            ),
            SettingCause::IndexRefusedAccess => write!(
                f,
                "the {packages} index set by {setting} refused access and no credentials for it were \
                 found, so packages were not checked"
            ),
            SettingCause::IndexRefusedKeyringSkipped => write!(
                f,
                "the {packages} index set by {setting} refused access and no credentials for it were \
                 found, so packages were not checked; this tool does not use the keyring pip and \
                 PDM use by default, set PIP_KEYRING_PROVIDER=subprocess to use it"
            ),
            SettingCause::IndexRefusedName => write!(
                f,
                "the {packages} index set by {setting} rejected the user name or token in its \
                 URL, sent without a password because none was found, so packages were not checked"
            ),
            SettingCause::IndexRefusedNameKeyringSkipped => write!(
                f,
                "the {packages} index set by {setting} rejected the user name or token in its \
                 URL, sent without a password because none was found, so packages were not \
                 checked; this tool does not use the keyring pip and PDM use by default, set \
                 PIP_KEYRING_PROVIDER=subprocess to use it"
            ),
            SettingCause::IndexLoginRejected => write!(
                f,
                "the {packages} index set by {setting} rejected the credentials found for it, so \
                 packages were not checked"
            ),
            SettingCause::IndexLoginUnavailable => write!(
                f,
                "the login for the {packages} index set by {setting} could not be read (netrc or \
                 keyring), so packages were not checked"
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
    noted: HashSet<NoticeSubject>,
}

fn record(notices: &Mutex<Notices>, ecosystem: EcosystemId, subject: NoticeSubject) {
    let mut notices = notices.lock().unwrap_or_else(PoisonError::into_inner);
    if notices.noted.insert(subject.clone()) {
        notices.pending.push(OperatorNotice { ecosystem, subject });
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
    /// What lets the endpoint look for logins.
    access: Option<LoginAccess>,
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
    Finished(Option<SettingCause>),
}

impl IndexLookup<'_> {
    /// The index listed versions: nothing to report.
    pub fn answered(mut self) {
        self.state = LookupState::Finished(None);
    }

    /// The index answered without any version.
    pub fn empty(mut self) {
        self.state = LookupState::Finished(Some(SettingCause::IndexReturnedNoData));
    }

    /// The lookup failed with `error`. An offline session asks nothing, so it records nothing.
    pub fn failed(self, error: &DepsError) {
        self.failed_with(error, None);
    }

    /// [`Self::failed`] for a lookup that knows what became of its login.
    fn failed_with(mut self, error: &DepsError, refusal: Option<Refusal>) {
        self.state = LookupState::Finished(match (error, error.http_status(), refusal) {
            (DepsError::Offline { .. }, _, _) => None,
            (_, Some(401 | 403), Some(refusal)) => Some(refusal.into()),
            (_, Some(401 | 403), None) => Some(SettingCause::IndexRefusedAccess),
            _ => Some(SettingCause::IndexReturnedNoData),
        });
    }
}

impl Drop for IndexLookup<'_> {
    fn drop(&mut self) {
        let cause = match self.state {
            LookupState::Pending(deadline) => deadline
                .filter(|deadline| deadline.has_passed())
                .map(|_| SettingCause::IndexReturnedNoData),
            LookupState::Finished(cause) => cause,
        };
        if let Some(cause) = cause {
            let reporter = self.reporter;
            record(
                &reporter.notices,
                reporter.ecosystem,
                NoticeSubject::Setting {
                    setting: reporter.setting.clone(),
                    cause,
                },
            );
        }
    }
}

/// Whether a handle may answer [`OperatorRoute::Index`], and with which logins.
#[derive(Debug, Clone, Default)]
enum IndexQueries {
    #[default]
    Withheld,
    Anonymous,
    WithLogins(LoginAccess),
}

/// The handle the ecosystems hold on an [`OperatorRouting`].
///
/// Clones share their pending notices. The default judges nothing, so every dependency keeps
/// the source its parser gave it.
///
/// [`OperatorRoute::Index`] is answered only after [`Self::with_index_queries`] or
/// [`Self::with_full_index_access`], so an adapter that opts into neither sends no request to an
/// operator's index. Only the second reads or sends a login.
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

    /// Lets [`Self::judge`] answer [`OperatorRoute::Index`], so that packages are looked up
    /// anonymously at the operator's own index. An index whose URL holds a login is not
    /// queried.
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
        if matches!(self.index_queries, IndexQueries::Withheld) {
            self.index_queries = IndexQueries::Anonymous;
        }
        self
    }

    /// Like [`Self::with_index_queries`], and reads the login of an index from where the
    /// operator keeps it and sends it to that index. `folders` are the checked projects, out of
    /// which nothing is read or run; `prompts` says whether the `keyring` program can ask for a
    /// password.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::operator_routing::{LoginPrompts, OperatorRoutes, WorkspaceFolders};
    ///
    /// let folders = WorkspaceFolders::default();
    /// let routes = OperatorRoutes::default()
    ///     .with_full_index_access(LoginPrompts::Unanswerable, folders.clone());
    /// folders.set(Vec::new());
    /// ```
    #[must_use]
    pub fn with_full_index_access(
        mut self,
        prompts: LoginPrompts,
        folders: WorkspaceFolders,
    ) -> Self {
        self.index_queries = IndexQueries::WithLogins(LoginAccess::new(prompts, folders));
        self
    }

    /// Where `ecosystem`'s packages go, as [`OperatorRouting::judge`] says it. Without
    /// [`Self::with_index_queries`], an [`OperatorRoute::Index`] is answered as
    /// [`OperatorRoute::NotPublic`] with its setting. Without [`Self::with_full_index_access`],
    /// so are one with a login in its URL and every [`OperatorRoute::Search`].
    ///
    /// Blocking: it reads files.
    #[must_use]
    pub fn judge(&self, ecosystem: EcosystemId, project: Option<&Path>) -> OperatorRoute {
        if let (IndexQueries::WithLogins(access), Some(dir)) = (&self.index_queries, project) {
            access.folders.note_project(dir);
        }
        let route = self
            .routing
            .as_ref()
            .map_or(OperatorRoute::Default, |routing| {
                routing.judge(ecosystem, project)
            });
        match route {
            OperatorRoute::Index(index) => match &self.index_queries {
                IndexQueries::Withheld => OperatorRoute::NotPublic(index.setting),
                IndexQueries::Anonymous if index.logins.url.is_some() => {
                    OperatorRoute::NotPublic(index.setting)
                }
                IndexQueries::Anonymous => OperatorRoute::Index(index.anonymous()),
                IndexQueries::WithLogins(_) => OperatorRoute::Index(index),
            },
            OperatorRoute::Search(search) => match &self.index_queries {
                IndexQueries::Withheld | IndexQueries::Anonymous => {
                    OperatorRoute::NotPublic(search.setting().clone())
                }
                IndexQueries::WithLogins(_) => OperatorRoute::Search(search),
            },
            route @ (OperatorRoute::Default | OperatorRoute::NotPublic(_)) => route,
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
            NoticeSubject::Setting {
                setting: setting.clone(),
                cause: SettingCause::Rerouted,
            },
        );
    }

    /// Records that `source` was not read and packages of `ecosystem` were looked up as if it
    /// named no index.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::EcosystemId;
    /// use deps_core::operator_routing::{OperatorNoticeCause, OperatorRoutes, UnreadSource};
    ///
    /// let routes = OperatorRoutes::default();
    /// routes.note_unread(EcosystemId::Pypi, UnreadSource::new("${BASE}/pins.txt"));
    /// assert_eq!(routes.take_notices()[0].cause(), OperatorNoticeCause::SourceUnread);
    /// ```
    pub fn note_unread(&self, ecosystem: EcosystemId, source: UnreadSource) {
        record(
            &self.notices,
            ecosystem,
            NoticeSubject::Unread(source.into()),
        );
    }

    /// Records that `source` was not read, so packages of `ecosystem` were not looked up at the
    /// index `setting` names. The notice's cause is [`OperatorNoticeCause::Rerouted`].
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::EcosystemId;
    /// use deps_core::config_trust::OperatorEnvName;
    /// use deps_core::operator_routing::{OperatorRoutes, OperatorSetting, UnreadSource};
    ///
    /// let routes = OperatorRoutes::default();
    /// let setting = OperatorSetting::Variable(OperatorEnvName::fixed("PIP_INDEX_URL"));
    /// routes.note_index_unread(EcosystemId::Pypi, &setting, UnreadSource::new("${BASE}/x.txt"));
    /// assert_eq!(
    ///     routes.take_notices()[0].to_string(),
    ///     "${BASE}/x.txt was not read, so the PyPI index set by PIP_INDEX_URL is not queried \
    ///      and packages were not checked"
    /// );
    /// ```
    pub fn note_index_unread(
        &self,
        ecosystem: EcosystemId,
        setting: &OperatorSetting,
        source: UnreadSource,
    ) {
        record(
            &self.notices,
            ecosystem,
            NoticeSubject::IndexUnread {
                setting: setting.clone(),
                source: source.into(),
            },
        );
    }

    /// The source a package of `ecosystem` has at the operator's index, under the settings that
    /// apply to the directory `project`, or `None` for unsaved text. `register` is that of
    /// [`Self::apply_with_index`].
    ///
    /// `Some` only when the settings replace the default index, this handle answers
    /// [`OperatorRoute::Index`] and `register` returns a key; the source is then a
    /// [`DependencySource::AlternateRegistry`] that does not mirror the public registry.
    /// Records no notice.
    ///
    /// Blocking: it reads files.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::EcosystemId;
    /// use deps_core::operator_routing::OperatorRoutes;
    ///
    /// let routes = OperatorRoutes::default().with_index_queries();
    /// let found = routes.index_source(EcosystemId::Dart, None, |_, _| Some("key".into()));
    /// assert_eq!(found, None);
    /// ```
    #[must_use]
    pub fn index_source(
        &self,
        ecosystem: EcosystemId,
        project: Option<&Path>,
        register: impl FnOnce(&OperatorIndex, IndexReporter) -> Option<String>,
    ) -> Option<DependencySource> {
        let OperatorRoute::Index(index) = self.judge(ecosystem, project) else {
            return None;
        };
        let key = register(&index, self.index_reporter(ecosystem, &index))?;
        Some(DependencySource::AlternateRegistry {
            index: key,
            mirrors_public_registry: false,
        })
    }

    /// Where lookups at `index` report that they gave no data.
    #[must_use]
    pub fn index_reporter(&self, ecosystem: EcosystemId, index: &OperatorIndex) -> IndexReporter {
        IndexReporter {
            ecosystem,
            setting: index.setting.clone(),
            notices: Arc::clone(&self.notices),
            access: match &self.index_queries {
                IndexQueries::WithLogins(access) => Some(access.clone()),
                IndexQueries::Withheld | IndexQueries::Anonymous => None,
            },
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
        self.apply_with_index(ecosystem, manifest, sources, |_, _| None);
    }

    /// Like [`Self::apply`], for an ecosystem that looks packages up at an operator's index:
    /// under an [`OperatorRoute::Index`] the registry sources become the
    /// [`DependencySource::AlternateRegistry`] that `register` answers with for that index.
    /// When it answers `None`, and under an [`OperatorRoute::Search`], they become
    /// unresolved, as under any other reroute.
    ///
    /// Blocking: it reads files.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::{DependencySource, EcosystemId};
    /// use deps_core::operator_routing::OperatorRoutes;
    ///
    /// let routes = OperatorRoutes::default();
    /// let mut source = DependencySource::Registry;
    /// let manifest = url::Url::parse("untitled:pubspec.yaml").unwrap();
    /// routes.apply_with_index(EcosystemId::Dart, &manifest, [&mut source], |_, _| None);
    /// assert_eq!(source, DependencySource::Registry);
    /// ```
    pub fn apply_with_index<'a, S>(
        &self,
        ecosystem: EcosystemId,
        manifest: &Url,
        sources: impl IntoIterator<Item = &'a mut S>,
        register: impl FnOnce(&OperatorIndex, IndexReporter) -> Option<String>,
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
        let key = match &route {
            OperatorRoute::Index(index) => register(index, self.index_reporter(ecosystem, index)),
            OperatorRoute::Default | OperatorRoute::NotPublic(_) | OperatorRoute::Search(_) => None,
        };
        let moved = if let Some(index) = key {
            DependencySource::AlternateRegistry {
                index,
                mirrors_public_registry: false,
            }
        } else {
            self.note_rerouted(ecosystem, setting);
            DependencySource::UnresolvedRepository
        };
        for source in registry {
            *source = S::from(moved.clone());
        }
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
        assert_eq!(notices[0].setting(), Some(&OperatorSetting::PipConfig));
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

    #[test]
    fn an_index_source_is_answered_only_for_a_registered_opted_in_index() {
        let routes = OperatorRoutes::new(Arc::new(Replaced));
        let register = |_: &OperatorIndex, _: IndexReporter| Some("key".to_owned());

        assert_eq!(
            routes.index_source(EcosystemId::Pypi, None, register),
            None,
            "index queries are withheld"
        );
        let opted = routes.with_index_queries();
        assert_eq!(
            opted.index_source(EcosystemId::Pypi, None, |_, _| None),
            None
        );
        assert_eq!(
            opted.index_source(EcosystemId::Pypi, None, register),
            Some(DependencySource::AlternateRegistry {
                index: "key".to_owned(),
                mirrors_public_registry: false,
            })
        );
        assert!(opted.take_notices().is_empty());
    }

    #[test]
    fn an_unread_source_keeps_its_place_and_debug_shows_only_its_name() {
        let file = Path::new("/srv/secret-dir/base.txt");
        let included = UnreadSource::included_by("https://u:hunter2@r.example/p.txt", file);
        assert_eq!(included.place(), UnreadPlace::IncludedBy(file));
        assert_eq!(UnreadSource::file(file).place(), UnreadPlace::File(file));
        assert_eq!(UnreadSource::new("x.txt").place(), UnreadPlace::Manifest);
        assert_eq!(
            format!("{included:?}"),
            r#"UnreadSource("https://***@r.example/p.txt")"#
        );
        assert_eq!(format!("{:?}", included.place()), "IncludedBy(..)");
    }

    /// The `?` of a Windows verbatim prefix is no start of a query.
    #[test]
    fn a_verbatim_path_is_shown_and_still_redacted() {
        for (name, shown) in [
            (r"\\?\C:\pins\a.txt", r"C:\pins\a.txt"),
            (r"\\?\C:\pins\a.txt?sig=hunter2", r"C:\pins\a.txt"),
            (r"\\?\UNC\host\share\a.txt", r"UNC\host\share\a.txt"),
        ] {
            assert_eq!(UnreadSource::new(name).to_string(), shown, "{name}");
        }
        let path = Path::new(r"\\?\C:\pins\a.txt");
        for source in [
            UnreadSource::file(path),
            UnreadSource::unrecognised_option(path),
        ] {
            assert_eq!(source.to_string(), r"C:\pins\a.txt");
            assert_eq!(source.named(), NamedPlace::Path(path));
        }
    }

    #[test]
    fn sources_that_show_alike_are_noticed_once_per_kind_of_notice() {
        let routes = OperatorRoutes::default();
        let setting = index().setting().clone();
        for source in [
            UnreadSource::new("${BASE}/x.txt"),
            UnreadSource::included_by("${BASE}/x.txt", Path::new("/srv/a.txt")),
        ] {
            routes.note_unread(EcosystemId::Pypi, source.clone());
            routes.note_index_unread(EcosystemId::Pypi, &setting, source);
        }
        let notices: Vec<_> = routes
            .take_notices()
            .iter()
            .map(|notice| (notice.cause(), notice.setting().cloned()))
            .collect();
        assert_eq!(
            notices,
            [
                (OperatorNoticeCause::SourceUnread, None),
                (OperatorNoticeCause::Rerouted, Some(setting)),
            ]
        );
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
                "the PyPI index set by PIP_INDEX_URL refused access and no credentials for it were \
                 found, so packages were not checked",
            ]
        );
    }

    #[test]
    fn a_refused_url_name_is_not_reported_as_no_credentials() {
        for (refusal, names_keyring) in [
            (Refusal::NameRefused, false),
            (Refusal::NameRefusedKeyringSkipped, true),
        ] {
            let routes = OperatorRoutes::default();
            record(
                &routes.notices,
                EcosystemId::Pypi,
                NoticeSubject::Setting {
                    setting: OperatorSetting::PipConfig,
                    cause: refusal.into(),
                },
            );
            let notice = routes.take_notices().remove(0);

            assert_eq!(notice.cause(), OperatorNoticeCause::IndexLoginRejected);
            let text = notice.to_string();
            assert!(text.contains("rejected the user name or token"), "{text}");
            assert!(!text.contains("no credentials"), "{text}");
            assert_eq!(
                text.contains("PIP_KEYRING_PROVIDER=subprocess"),
                names_keyring
            );
        }
    }
}
