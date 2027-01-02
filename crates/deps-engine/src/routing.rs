//! Whether a package may be named to a public registry (spec 110, NFR-SEC-007).
//!
//! [`RoutingOracle`] reads what a package manager would read: the project's own files and the
//! operator's settings (environment variables and user-level configuration). Anything that
//! sends a default-registry name elsewhere, or that cannot be determined, makes the name
//! [`Routing::Private`]. Only [`Routing::Public`] carries a [`PublicName`], which is what a
//! request to a public registry is built from, so a skipped check does not compile.
//!
//! The verdict is for requests made on an agent's behalf; nothing read here is logged or
//! returned, only the verdict.
//!
//! A file that is read but holds a shape this module does not know keeps the name private. So
//! does one that pulls in another file, unless that path is written out and leads to a file
//! inside the workspace, which is then judged the same way.
//!
//! Not covered, because no file or variable read here holds it: command-line flags, a parent POM
//! that exists only in a repository, Gradle `buildSrc` and convention plugins, Maven extensions,
//! custom `MSBuild` SDKs, `SwiftPM` `mirrors.json` and machine-wide `NuGet` configuration.

mod cargo;
mod follow;
mod gradle;
mod javascript;
mod jvm;
#[cfg(feature = "nuget")]
mod msbuild;
mod packages;
mod python;
mod repository;
mod search;
mod xml;

pub use search::{ManifestText, SearchSettings};

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use deps_core::config_trust::{
    EnvPath, MachineFile, OperatorEnvName, OperatorEnvVar, OperatorPath, SystemRoot,
};
use deps_core::fs_probe::{self, ConfigFile, EntryKind, read_config};
use deps_core::lsp_helpers::exemption::WorkspaceRoots;
use deps_core::net_policy::EnvSource;
use deps_core::operator_routing::{
    IndexFile, LoginPrompts, LoginScope, OperatorIndex, OperatorRoute, OperatorRoutes,
    OperatorRouting, OperatorSetting, WorkspaceFolders, is_public_pypi_index,
    is_public_pypi_index_ignoring_login,
};
use deps_core::{EcosystemId, PackageName};

/// Most entries listed from one directory of configuration files.
const MAX_LISTED_ENTRIES: usize = 4096;

/// A package name proven to be requestable from its ecosystem's public registry.
///
/// Only [`RoutingOracle::route`] creates one.
///
/// # Examples
///
/// ```
/// use std::sync::Arc;
/// use deps_core::net_policy::ProcessEnv;
/// use deps_core::{EcosystemId, PackageName};
/// use deps_engine::routing::{Routing, RoutingOracle, RoutingScope};
///
/// let oracle = RoutingOracle::new("/nonexistent".into(), None, Arc::new(ProcessEnv));
/// let name = PackageName::new("apple/swift-nio");
/// let Routing::Public(public) =
///     oracle.route(EcosystemId::Swift, &name, RoutingScope::WorkspaceRoot)
/// else {
///     panic!("nothing reroutes this package");
/// };
/// assert_eq!(public.name(), &name);
/// assert_eq!(public.ecosystem(), EcosystemId::Swift);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicName {
    ecosystem: EcosystemId,
    name: PackageName,
}

impl PublicName {
    /// The ecosystem whose public registry may be asked.
    #[must_use]
    pub const fn ecosystem(&self) -> EcosystemId {
        self.ecosystem
    }

    /// The name that may be sent.
    #[must_use]
    pub const fn name(&self) -> &PackageName {
        &self.name
    }

    /// A `PublicName` for tests of code that consumes one.
    #[cfg(test)]
    pub(crate) const fn for_test(ecosystem: EcosystemId, name: PackageName) -> Self {
        Self { ecosystem, name }
    }
}

/// The verdict of [`RoutingOracle::route`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Routing {
    /// Nothing sends the name elsewhere.
    Public(PublicName),
    /// The name is routed to another source, or where it goes cannot be determined. It must
    /// not be sent to a public host.
    Private,
}

/// Which files decide the routing of a name.
#[derive(Debug, Clone, Copy)]
pub enum RoutingScope<'a> {
    /// The manifest at `path` with the text `content`, and the configuration above it.
    Manifest {
        /// Where the manifest is; configuration is looked for from its directory upwards.
        path: &'a Path,
        /// The manifest's text.
        content: &'a str,
    },
    /// No manifest was named: what a package manager started in the workspace root would use.
    WorkspaceRoot,
}

/// Why a name is, or is not, allowed to a public host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Evidence {
    Default,
    Rerouted,
    Unknown,
}

impl Evidence {
    const fn rerouted_if(rerouted: bool) -> Self {
        if rerouted {
            Self::Rerouted
        } else {
            Self::Default
        }
    }

    /// The first evidence against the public registry, evaluating no further than it.
    fn first(evidence: impl IntoIterator<Item = Self>) -> Self {
        evidence
            .into_iter()
            .find(|found| *found != Self::Default)
            .unwrap_or(Self::Default)
    }
}

const fn unknown_if(unknown: bool) -> Evidence {
    if unknown {
        Evidence::Unknown
    } else {
        Evidence::Default
    }
}

/// The first operator setting speaking against the public registry, with what it says.
type Finding = Option<(OperatorSetting, Evidence)>;

fn finding(setting: OperatorSetting, evidence: Evidence) -> Finding {
    (evidence != Evidence::Default).then_some((setting, evidence))
}

const fn variable(name: &'static str) -> OperatorSetting {
    OperatorSetting::Variable(OperatorEnvName::fixed(name))
}

/// The route `found` amounts to: where a setting speaks against the public registry, the
/// index `sole` finds those settings to replace it with, else nowhere public.
fn route_of(found: Finding, sole: impl FnOnce() -> Option<OperatorIndex>) -> OperatorRoute {
    route_to(found, || sole().map(OperatorRoute::Index))
}

/// [`route_of`] where `named` may name more than one index.
fn route_to(found: Finding, named: impl FnOnce() -> Option<OperatorRoute>) -> OperatorRoute {
    let Some((setting, _)) = found else {
        return OperatorRoute::Default;
    };
    named().unwrap_or(OperatorRoute::NotPublic(setting))
}

/// The one index all of `declared` name, `None` when there is none or they disagree.
fn agreed(declared: Vec<OperatorIndex>) -> Option<OperatorIndex> {
    let mut declared = declared.into_iter();
    let mut index = declared.next()?;
    declared.all(|other| index.merge(&other)).then_some(index)
}

fn verdict(finding: Finding) -> Evidence {
    finding.map_or(Evidence::Default, |(_, evidence)| evidence)
}

/// Applies `check` to the file at `path`; a missing file is no evidence.
fn check_file(path: &Path, check: impl FnOnce(&str) -> Evidence) -> Evidence {
    match read_config(path) {
        ConfigFile::Missing => Evidence::Default,
        ConfigFile::Unreadable => Evidence::Unknown,
        ConfigFile::Text(text) => check(&text),
    }
}

/// [`check_file`] over `paths`, stopping at the first evidence.
fn check_files(
    paths: impl IntoIterator<Item = PathBuf>,
    check: impl Fn(&str) -> Evidence,
) -> Evidence {
    Evidence::first(paths.into_iter().map(|path| check_file(&path, &check)))
}

/// The files of `dir` whose name `wanted` accepts, sorted. A directory that is not there holds
/// none; one that cannot be listed completely is an error.
fn files_in(dir: &Path, wanted: impl Fn(&str) -> bool) -> Result<Vec<PathBuf>, Evidence> {
    let (entries, gaps) = fs_probe::read_dir_bounded(dir, MAX_LISTED_ENTRIES).split(dir);
    if !gaps.is_empty() {
        return Err(Evidence::Unknown);
    }
    let mut files: Vec<PathBuf> = entries
        .into_iter()
        .filter(|entry| entry.kind != EntryKind::Directory)
        .filter(|entry| entry.name.to_str().is_some_and(&wanted))
        .map(|entry| entry.path)
        .collect();
    files.sort();
    Ok(files)
}

/// Where a file the environment points at lies relative to the project.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Placement {
    /// Outside the project and its repository.
    Outside,
    /// Inside, so its content is the repository's word and not the operator's.
    Inside,
    /// There is no project directory to judge by.
    Unjudgeable,
}

/// A configuration file a package manager reads.
enum ConfigSource {
    /// The operator's, whose index can be used, with the logins its scope allows.
    Usable(OperatorPath, LoginScope),
    /// Any other: an index it names only keeps the public one from being asked.
    Other(PathBuf),
}

impl ConfigSource {
    /// The index this file of kind `kind` names as `value`, `None` when it cannot be used.
    fn index(&self, kind: IndexFile, value: &str) -> Option<OperatorIndex> {
        match self {
            Self::Usable(path, _) => OperatorIndex::from_file(path, kind, value),
            Self::Other(_) => None,
        }
    }

    /// A file where a tool looks by default.
    const fn standard(path: OperatorPath) -> Self {
        Self::Usable(path, LoginScope::Any)
    }

    fn when(usable: bool, path: OperatorPath, scope: LoginScope) -> Self {
        if usable {
            Self::Usable(path, scope)
        } else {
            Self::Other(path.as_path().to_path_buf())
        }
    }

    fn path(&self) -> &Path {
        match self {
            Self::Usable(path, _) => path.as_path(),
            Self::Other(path) => path,
        }
    }
}

/// Whether `value` is one of the `public` URLs, ignoring a trailing slash.
fn is_public_url(value: &str, public: &[&str]) -> bool {
    let value = value.trim().trim_end_matches('/');
    public.iter().any(|url| value.eq_ignore_ascii_case(url))
}

/// One manifest the routing is judged by.
struct Manifest {
    path: PathBuf,
    content: String,
}

impl Manifest {
    fn file_name(&self) -> &str {
        self.path
            .file_name()
            .and_then(std::ffi::OsStr::to_str)
            .unwrap_or_default()
    }
}

/// The directory a package manager would start in, and the manifests it would read there.
struct Project<'a> {
    dir: PathBuf,
    /// Whether the caller named the manifest, so no setting can point the tool at another one.
    manifest_named: bool,
    manifests: Vec<Manifest>,
    name: &'a str,
}

impl Project<'_> {
    /// Whether the text of a named manifest stands for the file at `path`, which may be older
    /// or half written.
    fn supersedes(&self, path: &Path) -> bool {
        self.manifests.iter().any(|manifest| manifest.path == path)
    }
}

/// What a login written into the URL of the public `PyPI` index makes of that URL.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum PublicUrlLogin {
    /// Another source, for an adapter that reads no login.
    #[default]
    Reroutes,
    /// Still the public index: an adapter that reads logins never sends one there.
    Dropped,
}

impl PublicUrlLogin {
    fn is_public(self, value: &str) -> bool {
        match self {
            Self::Reroutes => is_public_pypi_index(value),
            Self::Dropped => is_public_pypi_index_ignoring_login(value),
        }
    }
}

/// Decides whether a package name may be sent to its ecosystem's public registry.
///
/// Reads files and the environment on every call, so call [`Self::route`] off the async workers.
pub struct RoutingOracle {
    root: PathBuf,
    home: Option<OperatorPath>,
    env: Arc<dyn EnvSource + Send + Sync>,
    system_root: SystemRoot,
    /// The folders no credential is read from, whose files are not the operator's either.
    workspace: WorkspaceFolders,
    public_url_login: PublicUrlLogin,
    #[cfg(any(feature = "npm", feature = "deno"))]
    npm_cache: deps_npm::config::NpmConfigCache,
    #[cfg(feature = "nuget")]
    nuget_cache: deps_nuget::config::NuGetConfigCache,
}

impl std::fmt::Debug for RoutingOracle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RoutingOracle").finish_non_exhaustive()
    }
}

impl RoutingOracle {
    /// An oracle for the workspace at `root`, reading operator settings from `env` and `home`.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::sync::Arc;
    /// use deps_core::config_trust::OperatorPath;
    /// use deps_core::net_policy::ProcessEnv;
    /// use deps_engine::routing::RoutingOracle;
    ///
    /// let oracle = RoutingOracle::new("/work".into(), OperatorPath::home(), Arc::new(ProcessEnv));
    /// ```
    #[must_use]
    pub fn new(
        root: PathBuf,
        home: Option<OperatorPath>,
        env: Arc<dyn EnvSource + Send + Sync>,
    ) -> Self {
        Self {
            root,
            home,
            env,
            system_root: SystemRoot::host(),
            workspace: WorkspaceFolders::default(),
            public_url_login: PublicUrlLogin::default(),
            #[cfg(any(feature = "npm", feature = "deno"))]
            npm_cache: deps_npm::config::NpmConfigCache::new(),
            #[cfg(feature = "nuget")]
            nuget_cache: deps_nuget::config::NuGetConfigCache::new(),
        }
    }

    /// Looks for machine-wide configuration such as `/etc/pip.conf` under `system_root` instead
    /// of `/`, so a host's own settings cannot reach a test.
    ///
    /// # Examples
    ///
    /// ```
    /// # #[cfg(feature = "test-util")]
    /// # {
    /// use std::sync::Arc;
    /// use deps_core::net_policy::ProcessEnv;
    /// use deps_engine::routing::RoutingOracle;
    ///
    /// let oracle = RoutingOracle::new("/work".into(), None, Arc::new(ProcessEnv))
    ///     .with_system_root("/sandbox".into());
    /// # }
    /// ```
    #[cfg(any(test, feature = "test-util"))]
    #[cfg_attr(docsrs, doc(cfg(feature = "test-util")))]
    #[must_use]
    pub fn with_system_root(mut self, system_root: PathBuf) -> Self {
        self.system_root = SystemRoot::for_test(system_root);
        self
    }

    /// Whether `name` of `ecosystem` may be sent to the public registry.
    ///
    /// It only ever adds [`Routing::Private`]: the source a parser or
    /// `Ecosystem::registry_lookup` gives a dependency still applies.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::path::Path;
    /// use std::sync::Arc;
    /// use deps_core::net_policy::ProcessEnv;
    /// use deps_core::{EcosystemId, PackageName};
    /// use deps_engine::routing::{Routing, RoutingOracle, RoutingScope};
    ///
    /// let oracle = RoutingOracle::new("/nonexistent".into(), None, Arc::new(ProcessEnv));
    /// let pom = "<repositories><repository><url>https://r.example/</url></repository></repositories>";
    /// let scope = RoutingScope::Manifest { path: Path::new("/nonexistent/pom.xml"), content: pom };
    /// let name = PackageName::new("com.example:widget");
    /// assert_eq!(oracle.route(EcosystemId::Maven, &name, scope), Routing::Private);
    /// ```
    #[must_use]
    pub fn route(
        &self,
        ecosystem: EcosystemId,
        name: &PackageName,
        scope: RoutingScope<'_>,
    ) -> Routing {
        let evidence = self.judge(ecosystem, name, scope);
        match evidence {
            Evidence::Default => Routing::Public(PublicName {
                ecosystem,
                name: name.clone(),
            }),
            Evidence::Rerouted | Evidence::Unknown => {
                tracing::debug!(ecosystem = ecosystem.id(), verdict = ?evidence, "not sent to a public registry");
                Routing::Private
            }
        }
    }

    /// Whether the project's own files leave `name` at the default source of `ecosystem`, so
    /// that an operator setting alone may move it. Operator settings are not judged.
    ///
    /// `true` only when the manifests of `scope` are readable and declare nothing else, and only
    /// for `PyPI`, Bundler, Dart, Composer and Maven, whose default an operator's index can
    /// replace for every project.
    ///
    /// Blocking: it reads files.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::path::Path;
    /// use std::sync::Arc;
    /// use deps_core::net_policy::ProcessEnv;
    /// use deps_core::{EcosystemId, PackageName};
    /// use deps_engine::routing::{RoutingOracle, RoutingScope};
    ///
    /// let oracle = RoutingOracle::new("/nonexistent".into(), None, Arc::new(ProcessEnv));
    /// let name = PackageName::new("widget");
    /// let path = Path::new("/nonexistent/Gemfile");
    /// let plain = RoutingScope::Manifest { path, content: "gem 'widget'" };
    /// assert!(oracle.project_keeps_default(EcosystemId::Bundler, &name, plain));
    /// let moved = RoutingScope::Manifest { path, content: "source 'https://r.example/'" };
    /// assert!(!oracle.project_keeps_default(EcosystemId::Bundler, &name, moved));
    /// ```
    #[must_use]
    pub fn project_keeps_default(
        &self,
        ecosystem: EcosystemId,
        name: &PackageName,
        scope: RoutingScope<'_>,
    ) -> bool {
        self.project(ecosystem, name.as_str(), scope)
            .is_ok_and(|project| self.declared(ecosystem, &project) == Some(Evidence::Default))
    }

    /// What the project's own files say, `None` for an ecosystem without a replaceable default.
    fn declared(&self, ecosystem: EcosystemId, project: &Project<'_>) -> Option<Evidence> {
        match ecosystem {
            EcosystemId::Pypi => Some(python::manifests(project)),
            EcosystemId::Bundler => Some(packages::bundler_project(self, project)),
            // No file of a project moves pub.dev for a plain declaration.
            EcosystemId::Dart => Some(Evidence::Default),
            EcosystemId::Composer => Some(packages::composer_project(project)),
            EcosystemId::Maven => Some(jvm::maven_project(self, project)),
            EcosystemId::Cargo
            | EcosystemId::Npm
            | EcosystemId::Deno
            | EcosystemId::Go
            | EcosystemId::Gradle
            | EcosystemId::Swift
            | EcosystemId::NuGet
            | EcosystemId::GithubActions
            | EcosystemId::GitlabCi
            | EcosystemId::PreCommit => None,
        }
    }

    fn judge(
        &self,
        ecosystem: EcosystemId,
        name: &PackageName,
        scope: RoutingScope<'_>,
    ) -> Evidence {
        self.project(ecosystem, name.as_str(), scope).map_or_else(
            |unreadable| unreadable,
            |project| self.evidence(ecosystem, &project),
        )
    }

    fn evidence(&self, ecosystem: EcosystemId, project: &Project<'_>) -> Evidence {
        match ecosystem {
            EcosystemId::Cargo => cargo::evidence(self, project),
            EcosystemId::Npm => javascript::npm(self, project, project.name),
            EcosystemId::Deno => javascript::deno(self, project),
            EcosystemId::Pypi => python::evidence(self, project),
            EcosystemId::Bundler => packages::bundler(self, project),
            EcosystemId::Dart => packages::dart(self),
            EcosystemId::Composer => packages::composer(self, project),
            EcosystemId::NuGet => packages::nuget(self, project),
            EcosystemId::Maven => jvm::maven(self, project),
            EcosystemId::Gradle => jvm::gradle(self, project),
            EcosystemId::Swift => repository::swift(project),
            EcosystemId::GithubActions => repository::workflow(project),
            EcosystemId::PreCommit => repository::pre_commit(project),
            // `Ecosystem::registry_lookup` already applies `GOPRIVATE` and `GOPROXY`, and a
            // GitLab component names its host.
            EcosystemId::Go | EcosystemId::GitlabCi => Evidence::Default,
        }
    }

    fn project<'a>(
        &self,
        ecosystem: EcosystemId,
        name: &'a str,
        scope: RoutingScope<'_>,
    ) -> Result<Project<'a>, Evidence> {
        let (dir, manifests) = match scope {
            RoutingScope::Manifest { path, content } => (
                path.parent().unwrap_or(&self.root).to_path_buf(),
                vec![Manifest {
                    path: path.to_path_buf(),
                    content: content.to_string(),
                }],
            ),
            RoutingScope::WorkspaceRoot => (self.root.clone(), self.root_manifests(ecosystem)?),
        };
        Ok(Project {
            dir,
            manifest_named: matches!(scope, RoutingScope::Manifest { .. }),
            manifests,
            name,
        })
    }

    /// The root's own manifests that can declare where names come from.
    fn root_manifests(&self, ecosystem: EcosystemId) -> Result<Vec<Manifest>, Evidence> {
        let named = |names: &[&str]| names.iter().map(|name| self.root.join(name)).collect();
        let paths: Vec<PathBuf> = match ecosystem {
            EcosystemId::Pypi => {
                let requirements =
                    |name: &str| name.starts_with("requirements") && name.ends_with(".txt");
                let mut paths: Vec<PathBuf> = named(&["pyproject.toml", "Pipfile"]);
                paths.extend(files_in(&self.root, requirements)?);
                paths.extend(files_in(&self.root.join("requirements"), |name| {
                    name.ends_with(".txt")
                })?);
                paths
            }
            EcosystemId::Bundler => named(&["Gemfile", "gems.rb"]),
            EcosystemId::Maven => named(&["pom.xml"]),
            EcosystemId::Composer => named(&["composer.json"]),
            EcosystemId::PreCommit => named(&[".pre-commit-config.yaml"]),
            EcosystemId::Swift => {
                let mut paths: Vec<PathBuf> = named(&["Package.swift"]);
                paths.extend(files_in(&self.root, |name| {
                    name.starts_with("Package@swift-") && name.ends_with(".swift")
                })?);
                paths
            }
            EcosystemId::GithubActions => files_in(&self.root.join(".github/workflows"), |name| {
                name.ends_with(".yml") || name.ends_with(".yaml")
            })?,
            // Their configuration walk reads the root's files already, or no manifest
            // declares routing for names it does not list.
            EcosystemId::Cargo
            | EcosystemId::Npm
            | EcosystemId::Deno
            | EcosystemId::Go
            | EcosystemId::Dart
            | EcosystemId::Gradle
            | EcosystemId::NuGet
            | EcosystemId::GitlabCi => Vec::new(),
        };
        paths
            .into_iter()
            .filter_map(|path| match read_config(&path) {
                ConfigFile::Missing => None,
                ConfigFile::Unreadable => Some(Err(Evidence::Unknown)),
                ConfigFile::Text(content) => Some(Ok(Manifest { path, content })),
            })
            .collect()
    }

    /// The value of variable `name`, `None` when unset or empty. A value that is not Unicode
    /// could name anything.
    fn var(&self, name: &str) -> Result<Option<String>, Evidence> {
        self.env
            .var_os(name)
            .filter(|value| !value.is_empty())
            .map(|value| value.into_string().map_err(|_| Evidence::Unknown))
            .transpose()
    }

    /// The directory or file variable `name` points at. A relative one depends on where the tool
    /// is started, so it cannot be judged.
    fn var_path(&self, name: &str) -> Result<Option<PathBuf>, Evidence> {
        let Some(path) = self.var(name)?.map(PathBuf::from) else {
            return Ok(None);
        };
        if path.is_absolute() {
            Ok(Some(path))
        } else {
            Err(Evidence::Unknown)
        }
    }

    /// The names of the set variables starting with `prefix`, sorted.
    fn var_names(&self, prefix: &str) -> BTreeSet<String> {
        self.env.var_names_with_prefix(prefix).into_iter().collect()
    }

    fn home(&self) -> Option<&Path> {
        self.home.as_ref().map(OperatorPath::as_path)
    }

    /// `relative` under the home directory.
    fn in_home(&self, relative: &str) -> Option<PathBuf> {
        self.home().map(|home| home.join(relative))
    }

    /// The machine-wide file at `relative` from the system root.
    fn system(&self, relative: &str) -> PathBuf {
        self.system_root.join(relative)
    }

    /// The machine-wide `file`, whose index can be used when its path is absolute: a relative
    /// one, as `/` is on Windows, resolves against whatever drive or directory is current.
    fn machine(&self, file: MachineFile) -> ConfigSource {
        let path = OperatorPath::machine(&self.system_root, file);
        let usable = path.as_path().is_absolute();
        ConfigSource::when(usable, path, LoginScope::Any)
    }

    /// The directory or file variable `var` points at, judged like [`Self::var_path`].
    fn env_path(&self, var: OperatorEnvVar) -> Result<Option<OperatorPath>, Evidence> {
        match OperatorPath::from_env(self.env.as_ref(), var) {
            EnvPath::Path(path) => Ok(Some(path)),
            EnvPath::Unset => Ok(None),
            EnvPath::Ignored => Err(Evidence::Unknown),
        }
    }

    /// Where `path` lies relative to the project at `dir` and its repository.
    fn placement(&self, path: &Path, dir: Option<&Path>) -> Placement {
        if self.workspace.encloses(path, self.home.as_ref()) {
            return Placement::Inside;
        }
        let roots = WorkspaceRoots::new(dir.map(Path::to_path_buf), self.home.as_ref());
        if roots.is_empty() {
            Placement::Unjudgeable
        } else if roots.contains(path) {
            Placement::Inside
        } else {
            Placement::Outside
        }
    }

    /// What may be sent to the index of a file a variable points at: one that shares a folder
    /// with a project may have been written by that project.
    fn login_scope(&self, path: &Path, dir: Option<&Path>) -> LoginScope {
        if self
            .workspace
            .shares_a_folder(path, dir, self.home.as_ref())
        {
            LoginScope::HostBound
        } else {
            LoginScope::Any
        }
    }

    /// A file a variable names: usable only when it is known to lie outside the project.
    fn named_by_variable(&self, path: OperatorPath, dir: Option<&Path>) -> ConfigSource {
        let usable = self.placement(path.as_path(), dir) == Placement::Outside;
        let scope = self.login_scope(path.as_path(), dir);
        ConfigSource::when(usable, path, scope)
    }

    /// A file under a variable's configuration directory: usable unless it lies inside the
    /// project.
    fn under_variable(&self, path: OperatorPath, dir: Option<&Path>) -> ConfigSource {
        let usable = self.placement(path.as_path(), dir) != Placement::Inside;
        let scope = self.login_scope(path.as_path(), dir);
        ConfigSource::when(usable, path, scope)
    }

    /// `app`'s `file` in the per-user configuration directory, `XDG_CONFIG_HOME` or `~/.config`.
    fn user_config(
        &self,
        dir: Option<&Path>,
        app: &'static str,
        file: &'static str,
    ) -> Result<Option<ConfigSource>, Evidence> {
        Ok(match self.env_path(OperatorEnvVar::XdgConfigHome)? {
            Some(config) => Some(self.under_variable(config.join(app).join(file), dir)),
            None => self
                .home
                .as_ref()
                .map(|home| ConfigSource::standard(home.join(".config").join(app).join(file))),
        })
    }
}

/// [`OperatorRouting`] read from the operator's environment and configuration files, for the
/// parsers of `deps-lsp` and `deps-cli`.
///
/// It runs the checks of [`RoutingOracle`] that read no manifest, so a dependency a parser
/// reports as coming from the public registry agrees with what the oracle would refuse.
///
/// # Examples
///
/// ```
/// use std::sync::Arc;
/// use deps_core::EcosystemId;
/// use deps_core::net_policy::MapEnv;
/// use deps_core::operator_routing::{OperatorRoute, OperatorRoutes, OperatorRouting};
/// use deps_engine::routing::OperatorConfig;
///
/// let env = MapEnv::new().with_var("PUB_HOSTED_URL", "https://pub.example");
/// let config = OperatorConfig::new(None, Arc::new(env));
/// assert_ne!(config.judge(EcosystemId::Dart, None), OperatorRoute::Default);
///
/// let routes = OperatorRoutes::new(Arc::new(config));
/// ```
#[derive(Debug)]
pub struct OperatorConfig {
    /// Rootless: only the checks that read no manifest are reachable.
    oracle: RoutingOracle,
}

impl OperatorConfig {
    /// Reads operator settings from `env` and `home`.
    #[must_use]
    pub fn new(home: Option<OperatorPath>, env: Arc<dyn EnvSource + Send + Sync>) -> Self {
        Self {
            oracle: RoutingOracle::new(PathBuf::new(), home, env),
        }
    }

    /// For an adapter that reads index logins: takes no index from a configuration file that a
    /// variable places inside `folders`, the workspace, and takes the public index's URL with a
    /// login for the public index.
    #[must_use]
    pub(crate) fn with_workspace(mut self, folders: WorkspaceFolders) -> Self {
        self.oracle.workspace = folders;
        self.oracle.public_url_login = PublicUrlLogin::Dropped;
        self
    }

    /// [`RoutingOracle::with_system_root`] for these checks.
    #[cfg(any(test, feature = "test-util"))]
    #[cfg_attr(docsrs, doc(cfg(feature = "test-util")))]
    #[must_use]
    pub fn with_system_root(mut self, system_root: PathBuf) -> Self {
        self.oracle = self.oracle.with_system_root(system_root);
        self
    }
}

/// The [`OperatorRoutes`] of this process: the settings of `env`, the invoking user's home
/// directory and the machine's configuration files.
///
/// Every driving adapter builds its routes here. Index queries are off: one that sends
/// requests to an operator's index says so with [`OperatorRoutes::with_index_queries`].
///
/// # Examples
///
/// ```
/// use std::sync::Arc;
/// use deps_core::net_policy::ProcessEnv;
/// use deps_engine::routing::process_operator_routes;
///
/// let routes = process_operator_routes(Arc::new(ProcessEnv)).with_index_queries();
/// ```
#[must_use]
pub fn process_operator_routes(env: Arc<dyn EnvSource + Send + Sync>) -> OperatorRoutes {
    OperatorRoutes::new(Arc::new(OperatorConfig::new(OperatorPath::home(), env)))
}

/// [`process_operator_routes`] that also reads and sends index logins.
///
/// `folders` are the checked projects: no login, program or configuration file a variable
/// points at is taken from them. `prompts` says whether `keyring` can ask for a password.
///
/// # Examples
///
/// ```
/// use std::sync::Arc;
/// use deps_core::net_policy::ProcessEnv;
/// use deps_core::operator_routing::{LoginPrompts, WorkspaceFolders};
/// use deps_engine::routing::process_operator_routes_with_logins;
///
/// let folders = WorkspaceFolders::default();
/// let routes = process_operator_routes_with_logins(
///     Arc::new(ProcessEnv),
///     LoginPrompts::Unanswerable,
///     folders.clone(),
/// );
/// folders.set(Vec::new());
/// ```
#[must_use]
pub fn process_operator_routes_with_logins(
    env: Arc<dyn EnvSource + Send + Sync>,
    prompts: LoginPrompts,
    folders: WorkspaceFolders,
) -> OperatorRoutes {
    let config = OperatorConfig::new(OperatorPath::home(), env).with_workspace(folders.clone());
    OperatorRoutes::new(Arc::new(config)).with_full_index_access(prompts, folders)
}

impl OperatorRouting for OperatorConfig {
    fn judge(&self, ecosystem: EcosystemId, project: Option<&Path>) -> OperatorRoute {
        let oracle = &self.oracle;
        match ecosystem {
            EcosystemId::Pypi => python::route(oracle, project),
            EcosystemId::Dart => packages::dart_route(oracle),
            EcosystemId::Bundler => packages::bundler_route(oracle, project),
            EcosystemId::Composer => packages::composer_route(oracle, project),
            EcosystemId::Maven => jvm::maven_route(oracle, project),
            EcosystemId::Gradle => jvm::gradle_route(oracle),
            // The Cargo, npm, Deno and NuGet parsers read the operator's configuration
            // themselves, Go applies `GOPRIVATE` and `GOPROXY` at lookup, and the others have
            // no setting that moves their registry.
            EcosystemId::Cargo
            | EcosystemId::Npm
            | EcosystemId::Deno
            | EcosystemId::NuGet
            | EcosystemId::Go
            | EcosystemId::Swift
            | EcosystemId::GithubActions
            | EcosystemId::GitlabCi
            | EcosystemId::PreCommit => OperatorRoute::Default,
        }
    }
}

#[cfg(test)]
#[cfg(feature = "pypi")]
mod declaration_agreement;
#[cfg(test)]
mod tests;
