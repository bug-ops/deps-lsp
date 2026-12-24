//! Config-value trust tiers and `${VAR}`/`%VAR%` env-var interpolation (issue #1434).
//!
//! [`ConfigTier`] records a config value's provenance. This
//! module gates **env-var interpolation only**:
//! [`Project`](crate::config_trust::ConfigTier::Project) values never have placeholders
//! expanded. It is NOT a secret-binding gate — a
//! [`User`](crate::config_trust::ConfigTier::User) value is not by itself authorization to
//! attach a credential; callers keep their own credential-tier enforcement (e.g. deps-nuget's
//! C2 binding).
//!
//! [`OperatorPath`] records a different kind of provenance:
//! that a config *file* was located through the operator's own home directory or an absolute
//! operator environment variable, never through the workspace. Together with
//! [`OperatorRegistries`](crate::net_policy::OperatorRegistries) it anchors the one URL-alone
//! registry trust rule (spec 084).
//!
//! `Windows` + `Project` has no production caller today (deps-nuget reaches this only for
//! `User`-tier credentials, and rejects `Project`-tier credentials before expansion ever runs);
//! covered by unit tests only.
//!
//! [`OperatorEnvValue`] is the environment counterpart of
//! `OperatorPath`: proof that a declaration came from the process environment. `deps-cargo`
//! (`CARGO_REGISTRIES_*`) and `deps-go` (`GOPROXY`) declare operator registries from it with
//! [`OperatorRegistries::declared_by_env`](crate::net_policy::OperatorRegistries::declared_by_env).

use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::net_policy::EnvSource;

/// Whether something may be at `path`: `false` only when the filesystem says nothing is there.
///
/// A config reader that gets nothing from a path uses this to tell an absent file, which declares
/// nothing, from one it could not read, which may declare anything.
///
/// # Examples
///
/// ```
/// use deps_core::config_trust::may_exist;
/// use std::path::Path;
///
/// assert!(!may_exist(Path::new("/nonexistent/.npmrc")));
/// ```
#[must_use]
pub fn may_exist(path: &Path) -> bool {
    // Does not follow links, so a dangling one still counts.
    path.symlink_metadata().map_or_else(
        |error| {
            !matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            )
        },
        |_| true,
    )
}

/// The environment variables that may locate an operator-owned config file.
///
/// A closed set, not a free variable name: a caller cannot mint an operator path from
/// `PWD` or any other variable a repository-scoped tool might control (#1822).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OperatorEnvVar {
    /// `GOENV`: the Go environment file.
    Goenv,
    /// `GOROOT`: the Go installation root holding the `go.env` defaults file.
    Goroot,
    /// `XDG_CONFIG_HOME`: the base directory of per-user config on Unix.
    XdgConfigHome,
    /// `APPDATA`: the roaming profile directory on Windows.
    AppData,
    /// `CARGO_HOME`: the directory holding Cargo's operator-owned `config.toml`.
    CargoHome,
    /// `NPM_CONFIG_USERCONFIG`: the file npm reads instead of `~/.npmrc`. Matched in any letter
    /// case by [`OperatorPath::from_env_ignore_ascii_case`].
    NpmConfigUserconfig,
    /// `NPM_CONFIG_GLOBALCONFIG`: the file npm reads instead of `$PREFIX/etc/npmrc`. Matched in
    /// any letter case by [`OperatorPath::from_env_ignore_ascii_case`].
    NpmConfigGlobalconfig,
    /// `NPM_CONFIG_PREFIX`: the npm prefix directory holding `etc/npmrc`. Matched in any letter
    /// case by [`OperatorPath::from_env_ignore_ascii_case`].
    NpmConfigPrefix,
    /// `PREFIX`: the default global prefix npm reads, in exactly this spelling.
    Prefix,
    /// `PIP_CONFIG_FILE`: one more configuration file pip reads.
    PipConfigFile,
    /// `UV_CONFIG_FILE`: the configuration file uv reads.
    UvConfigFile,
    /// `LOCALAPPDATA`: the local profile directory on Windows.
    LocalAppData,
    /// `COMPOSER_HOME`: the directory holding Composer's global `config.json`.
    ComposerHome,
    /// `BUNDLE_USER_HOME`: the directory holding Bundler's user configuration.
    BundleUserHome,
    /// `BUNDLE_USER_CONFIG`: Bundler's user configuration file.
    BundleUserConfig,
}

impl OperatorEnvVar {
    /// The variable as an [`OperatorEnvName`].
    #[must_use]
    pub const fn env_name(self) -> OperatorEnvName {
        OperatorEnvName::fixed(self.name())
    }

    /// The variable's name in the process environment.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Goenv => "GOENV",
            Self::Goroot => "GOROOT",
            Self::XdgConfigHome => "XDG_CONFIG_HOME",
            Self::AppData => "APPDATA",
            Self::CargoHome => "CARGO_HOME",
            Self::NpmConfigUserconfig => "NPM_CONFIG_USERCONFIG",
            Self::NpmConfigGlobalconfig => "NPM_CONFIG_GLOBALCONFIG",
            Self::NpmConfigPrefix => "NPM_CONFIG_PREFIX",
            Self::Prefix => "PREFIX",
            Self::PipConfigFile => "PIP_CONFIG_FILE",
            Self::UvConfigFile => "UV_CONFIG_FILE",
            Self::LocalAppData => "LOCALAPPDATA",
            Self::ComposerHome => "COMPOSER_HOME",
            Self::BundleUserHome => "BUNDLE_USER_HOME",
            Self::BundleUserConfig => "BUNDLE_USER_CONFIG",
        }
    }
}

/// The root the machine-wide configuration files sit under: `/`, or a fixture directory in
/// tests. It cannot be built from any other path.
///
/// # Examples
///
/// ```
/// use deps_core::config_trust::{MachineFile, OperatorPath, SystemRoot};
/// use std::path::Path;
///
/// let file = OperatorPath::machine(&SystemRoot::host(), MachineFile::PipConf);
/// assert_eq!(file.as_path(), Path::new("/etc/pip.conf"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemRoot(PathBuf);

impl SystemRoot {
    /// The root of the machine the process runs on.
    #[must_use]
    pub fn host() -> Self {
        Self(PathBuf::from("/"))
    }

    /// `relative` under this root, for files that are read but never trusted with an index.
    #[must_use]
    pub fn join(&self, relative: &str) -> PathBuf {
        self.0.join(relative)
    }

    /// A fixture directory in the place of `/`, for tests.
    #[cfg(any(test, feature = "test-util"))]
    #[cfg_attr(docsrs, doc(cfg(feature = "test-util")))]
    #[must_use]
    pub fn for_test(path: impl Into<PathBuf>) -> Self {
        Self(path.into())
    }
}

/// The machine-wide configuration files whose content is the operator's: a closed set of fixed
/// places only an administrator writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MachineFile {
    /// `/etc/pip.conf`.
    PipConf,
    /// `/etc/xdg/pip/pip.conf`.
    XdgPipConf,
    /// `/Library/Application Support/pip/pip.conf`.
    LibraryPipConf,
    /// `/etc/uv/uv.toml`.
    UvToml,
    /// `/etc/maven/settings.xml`.
    MavenSettings,
}

impl MachineFile {
    const fn relative(self) -> &'static str {
        match self {
            Self::PipConf => "etc/pip.conf",
            Self::XdgPipConf => "etc/xdg/pip/pip.conf",
            Self::LibraryPipConf => "Library/Application Support/pip/pip.conf",
            Self::UvToml => "etc/uv/uv.toml",
            Self::MavenSettings => "etc/maven/settings.xml",
        }
    }
}

/// An absolute path located through the operator's own home directory, config directory or
/// operator environment variable, never through the workspace.
///
/// Has no public constructor from an arbitrary path: an `OperatorPath` is proof of provenance.
/// A relative path (a relative `GOENV`, `XDG_CONFIG_HOME` or home) would resolve against whatever
/// directory the server runs in, which a repository can influence, so it is never operator-owned.
///
/// # Examples
///
/// ```
/// use deps_core::config_trust::{EnvPath, OperatorEnvVar, OperatorPath};
/// use deps_core::net_policy::MapEnv;
///
/// let dir = tempfile::tempdir().unwrap();
/// let env = MapEnv::new().with_var("XDG_CONFIG_HOME", dir.path().to_str().unwrap());
/// let EnvPath::Path(xdg) = OperatorPath::from_env(&env, OperatorEnvVar::XdgConfigHome) else {
///     panic!("an absolute path is accepted");
/// };
/// assert_eq!(xdg.join("NuGet").as_path(), dir.path().join("NuGet"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct OperatorPath(PathBuf);

/// What [`OperatorPath::from_env`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnvPath {
    /// The variable is not set, or is empty (the XDG convention, and what Go does for `GOENV`).
    Unset,
    /// The variable is set to a relative path: it names no operator-owned location, because it
    /// would resolve against a directory a repository can influence. What happens next is the
    /// caller's rule: Go uses no file, NuGet skips it and tries the home-based defaults, Swift
    /// treats its user tier as unusable. An empty value is [`Self::Unset`], not this.
    Ignored,
    /// The variable names an absolute operator-owned path.
    Path(OperatorPath),
}

impl OperatorPath {
    /// The user's home directory, when the platform reports an absolute one.
    #[must_use]
    pub fn home() -> Option<Self> {
        crate::UserHome::current().map(|home| Self(home.path().to_path_buf()))
    }

    /// The machine-wide `file` under `root`.
    #[must_use]
    pub fn machine(root: &SystemRoot, file: MachineFile) -> Self {
        Self(root.join(file.relative()))
    }

    /// The path named by `var` in `source`; see [`EnvPath`].
    #[must_use]
    pub fn from_env(source: &(impl EnvSource + ?Sized), var: OperatorEnvVar) -> EnvPath {
        source
            .var_os(var.name())
            .map_or(EnvPath::Unset, Self::classify)
    }

    /// The paths named by every variable of `source` whose name equals `var`'s ignoring ASCII
    /// case, sorted by name, each classified like [`Self::from_env`]; unset and empty variables
    /// are left out. For tools that match their variable names case-insensitively (npm matches
    /// `npm_config_` in any case).
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::config_trust::{EnvPath, OperatorEnvVar, OperatorPath};
    /// use deps_core::net_policy::MapEnv;
    /// use std::assert_matches;
    ///
    /// let dir = tempfile::tempdir().unwrap();
    /// let env = MapEnv::new().with_var("Npm_Config_Userconfig", dir.path().to_str().unwrap());
    /// let found =
    ///     OperatorPath::from_env_ignore_ascii_case(&env, OperatorEnvVar::NpmConfigUserconfig);
    /// assert_matches!(found.as_slice(), [EnvPath::Path(_)]);
    /// ```
    #[must_use]
    pub fn from_env_ignore_ascii_case(
        source: &(impl EnvSource + ?Sized),
        var: OperatorEnvVar,
    ) -> Vec<EnvPath> {
        OperatorEnvName::matching_ignore_ascii_case(source, var.name())
            .iter()
            .filter_map(|name| source.var_os(name.as_str()))
            .map(Self::classify)
            .filter(|path| *path != EnvPath::Unset)
            .collect()
    }

    fn classify(value: std::ffi::OsString) -> EnvPath {
        if value.is_empty() {
            EnvPath::Unset
        } else if !Path::new(&value).is_absolute() {
            EnvPath::Ignored
        } else {
            EnvPath::Path(Self(PathBuf::from(value)))
        }
    }

    /// The path an operator-owned config file names in `value`: an absolute path as is, or
    /// `~/rest` resolved against `home`. `None` for anything else (relative, empty, `~user`), so
    /// a value cannot resolve against a directory a repository can influence.
    ///
    /// `file` is proof that `value` was read from an operator-owned file; a value of any other
    /// origin breaks the provenance this type records.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::config_trust::OperatorPath;
    /// use std::path::Path;
    ///
    /// let root = if cfg!(windows) { r"C:\home\me" } else { "/home/me" };
    /// let file = OperatorPath::for_test(Path::new(root).join(".npmrc"));
    /// let home = OperatorPath::for_test(root);
    /// let abs_path = if cfg!(windows) { r"C:\opt\npm" } else { "/opt/npm" };
    /// let abs = OperatorPath::declared_in(&file, abs_path, Some(&home)).unwrap();
    /// assert_eq!(abs.as_path(), Path::new(abs_path));
    /// let tilde = OperatorPath::declared_in(&file, "~/npm", Some(&home)).unwrap();
    /// assert_eq!(tilde.as_path(), Path::new(root).join("npm"));
    /// assert!(OperatorPath::declared_in(&file, "rel/npm", Some(&home)).is_none());
    /// ```
    #[must_use]
    pub fn declared_in(_file: &Self, value: &str, home: Option<&Self>) -> Option<Self> {
        match (value.strip_prefix("~/"), home) {
            (Some(rest), Some(home)) if !rest.is_empty() => Some(Self(home.0.join(rest))),
            (Some(_), _) => None,
            (None, _) => Path::new(value)
                .is_absolute()
                .then(|| Self(PathBuf::from(value))),
        }
    }

    /// The platform's per-user config directory (`os.UserConfigDir()` for Go), when absolute.
    #[must_use]
    pub fn user_config_dir() -> Option<Self> {
        dirs::config_dir().filter(|dir| dir.is_absolute()).map(Self)
    }

    /// This path with one more component. Takes a `&'static str`, which keeps a workspace-controlled
    /// string out of an operator path by convention; it is not otherwise enforced by the type.
    #[must_use]
    pub fn join(&self, segment: &'static str) -> Self {
        Self(self.0.join(segment))
    }

    /// The underlying absolute path.
    #[must_use]
    pub fn as_path(&self) -> &Path {
        &self.0
    }

    /// An operator path for `path`, without the absoluteness check: for tests, whose fixtures
    /// live in temp directories and must also compile on platforms where `/x` is not absolute.
    #[cfg(any(test, feature = "test-util"))]
    #[must_use]
    pub fn for_test(path: impl Into<PathBuf>) -> Self {
        Self(path.into())
    }
}

/// The name of a process environment variable that a repository cannot choose.
///
/// Has no constructor from an arbitrary string: a name is either a compile-time constant
/// ([`Self::fixed`]), anchored on a fixed prefix and suffix around a normalised alias
/// ([`Self::prefixed`]), or discovered in the environment itself under a fixed prefix
/// ([`Self::discovered`]). Workspace-influenced variables (`PWD`, `INIT_CWD`, editor CWD
/// variables) are therefore unreachable, the same closure [`OperatorEnvVar`] gives file
/// locations (#1822). A name is not a secret; `Debug` and `Display` print it.
///
/// # Examples
///
/// ```
/// use deps_core::config_trust::OperatorEnvName;
///
/// let name = OperatorEnvName::prefixed("CARGO_REGISTRIES_", "my-corp", "INDEX");
/// assert_eq!(name.as_str(), "CARGO_REGISTRIES_MY_CORP_INDEX");
/// assert_eq!(OperatorEnvName::fixed("GOPROXY").as_str(), "GOPROXY");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct OperatorEnvName(std::borrow::Cow<'static, str>);

impl std::fmt::Display for OperatorEnvName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl OperatorEnvName {
    /// A compile-time constant name.
    #[must_use]
    pub const fn fixed(name: &'static str) -> Self {
        Self(std::borrow::Cow::Borrowed(name))
    }

    /// `{prefix}{ALIAS}_{suffix}`, where `ALIAS` is `alias` upper-cased with `-` mapped to `_`
    /// (the spelling Cargo derives for `CARGO_REGISTRIES_<ALIAS>_INDEX`). Distinct aliases can
    /// derive one name; callers that care detect the collision.
    #[must_use]
    pub fn prefixed(prefix: &'static str, alias: &str, suffix: &'static str) -> Self {
        let alias = alias.to_uppercase().replace('-', "_");
        Self(std::borrow::Cow::Owned(format!("{prefix}{alias}_{suffix}")))
    }

    /// The names under `prefix` that `source` itself reports as set and ending in `suffix`,
    /// sorted. They come from the environment, not from workspace content.
    #[must_use]
    pub fn discovered(
        source: &(impl EnvSource + ?Sized),
        prefix: &'static str,
        suffix: &'static str,
    ) -> Vec<Self> {
        let mut names: Vec<Self> = source
            .var_names_with_prefix(prefix)
            .into_iter()
            .filter(|name| name.ends_with(suffix))
            .map(|name| Self(std::borrow::Cow::Owned(name)))
            .collect();
        names.sort();
        names
    }

    /// The names `source` reports as set that equal `name` ignoring ASCII case, sorted. Only whole
    /// names match: a longer name that merely contains `name` does not.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::config_trust::OperatorEnvName;
    /// use deps_core::net_policy::MapEnv;
    ///
    /// let env = MapEnv::new()
    ///     .with_var("NPM_CONFIG_REGISTRY", "https://npm.example/")
    ///     .with_var("npm_config_metrics-registry", "https://metrics.example/");
    /// let found = OperatorEnvName::matching_ignore_ascii_case(&env, "npm_config_registry");
    /// let found: Vec<&str> = found.iter().map(OperatorEnvName::as_str).collect();
    /// assert_eq!(found, ["NPM_CONFIG_REGISTRY"]);
    /// ```
    #[must_use]
    pub fn matching_ignore_ascii_case(
        source: &(impl EnvSource + ?Sized),
        name: &'static str,
    ) -> Vec<Self> {
        Self::matching(source, |candidate| candidate.eq_ignore_ascii_case(name))
    }

    /// The names `source` reports as set that start with `prefix` and end with `suffix`,
    /// ignoring ASCII case, sorted and deduplicated. The prefix and suffix may not overlap.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::config_trust::OperatorEnvName;
    /// use deps_core::net_policy::MapEnv;
    ///
    /// let env = MapEnv::new()
    ///     .with_var("NPM_CONFIG_@Corp:REGISTRY", "https://npm.example/")
    ///     .with_var("npm_config_registry", "https://other.example/");
    /// let found = OperatorEnvName::discovered_ignore_ascii_case(&env, "npm_config_", ":registry");
    /// let found: Vec<&str> = found.iter().map(OperatorEnvName::as_str).collect();
    /// assert_eq!(found, ["NPM_CONFIG_@Corp:REGISTRY"]);
    /// ```
    #[must_use]
    pub fn discovered_ignore_ascii_case(
        source: &(impl EnvSource + ?Sized),
        prefix: &'static str,
        suffix: &'static str,
    ) -> Vec<Self> {
        Self::matching(source, |candidate| {
            let bytes = candidate.as_bytes();
            let tail_start = bytes.len().checked_sub(suffix.len());
            bytes.len() >= prefix.len() + suffix.len()
                && bytes
                    .get(..prefix.len())
                    .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
                && tail_start
                    .and_then(|start| bytes.get(start..))
                    .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix.as_bytes()))
        })
    }

    fn matching(source: &(impl EnvSource + ?Sized), keep: impl Fn(&str) -> bool) -> Vec<Self> {
        let mut names: Vec<Self> = source
            .var_names_with_prefix("")
            .into_iter()
            .filter(|name| keep(name))
            .map(|name| Self(std::borrow::Cow::Owned(name)))
            .collect();
        names.sort();
        names.dedup();
        names
    }

    /// This name with its trailing `old` replaced by `new`, or `None` when it does not end in
    /// `old`. Keeps the fixed-prefix anchoring of the original name.
    #[must_use]
    pub fn with_suffix_replaced(&self, old: &'static str, new: &'static str) -> Option<Self> {
        self.0
            .strip_suffix(old)
            .map(|stem| Self(std::borrow::Cow::Owned(format!("{stem}{new}"))))
    }

    /// The name as text, for looking it up in an [`EnvSource`].
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The text of a process environment variable, as proof that a declaration came from the
/// operator's environment rather than from the workspace.
///
/// Has no public constructor besides [`Self::read`]. The value is a declaration (a registry URL,
/// a proxy chain, a glob list), never a secret: tokens keep their own `Redacted` path. `Debug`
/// prints the length only, because a declaration can still carry userinfo or a query string.
///
/// # Examples
///
/// ```
/// use deps_core::config_trust::{OperatorEnvName, OperatorEnvValue};
/// use deps_core::net_policy::MapEnv;
///
/// let env = MapEnv::new().with_var("GOPROXY", "https://proxy.corp.example");
/// let value = OperatorEnvValue::read(&env, &OperatorEnvName::fixed("GOPROXY")).unwrap();
/// assert_eq!(value.as_str(), "https://proxy.corp.example");
/// assert!(OperatorEnvValue::read(&env, &OperatorEnvName::fixed("GOPRIVATE")).is_none());
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct OperatorEnvValue(String);

impl std::fmt::Debug for OperatorEnvValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OperatorEnvValue")
            .field("len", &self.0.len())
            .finish()
    }
}

impl OperatorEnvValue {
    /// The value of variable `name` in `source`, or `None` when it is unset or not valid
    /// Unicode. An empty value is kept: whether empty means unset is each caller's rule.
    ///
    /// `name` is an [`OperatorEnvName`], which cannot be built from workspace-chosen text.
    #[must_use]
    pub fn read(source: &(impl EnvSource + ?Sized), name: &OperatorEnvName) -> Option<Self> {
        source
            .var_os(name.as_str())
            .and_then(|value| value.into_string().ok())
            .map(Self)
    }

    /// The variable's text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether the variable is set to the empty string.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// The canonical path of an executable found on `PATH`.
///
/// Never an [`OperatorPath`]: npm scripts and editors put workspace directories
/// (`node_modules/.bin`) first on `PATH`, so a file located beside such a binary is read with
/// project-tier trust. Callers check the canonical file name themselves, since a version manager
/// shim resolves to the manager's own binary.
///
/// # Examples
///
/// ```
/// use deps_core::config_trust::PathExecutable;
/// use deps_core::net_policy::MapEnv;
///
/// assert!(PathExecutable::find_all(&MapEnv::new(), "node").is_empty());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathExecutable(PathBuf);

impl PathExecutable {
    /// Every executable `stem` (`stem.exe` on Windows) held by an absolute `PATH` entry of
    /// `source`, in `PATH` order, canonicalized. Relative entries are skipped and no process is
    /// run. Yields every hit, so a caller that rejects one (a shim) can go on to the next.
    #[must_use]
    pub fn find_all(source: &(impl EnvSource + ?Sized), stem: &'static str) -> Vec<Self> {
        Self::hits(source, stem).collect()
    }

    /// The first hit of [`Self::find_all`]; later `PATH` entries are not examined.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::config_trust::PathExecutable;
    /// use deps_core::net_policy::MapEnv;
    ///
    /// assert!(PathExecutable::find(&MapEnv::new(), "node").is_none());
    /// ```
    #[must_use]
    pub fn find(source: &(impl EnvSource + ?Sized), stem: &'static str) -> Option<Self> {
        Self::hits(source, stem).next()
    }

    /// The hits in `PATH` order, each checked and canonicalized only when the iterator reaches it.
    fn hits(source: &(impl EnvSource + ?Sized), stem: &'static str) -> impl Iterator<Item = Self> {
        let file = if cfg!(windows) {
            format!("{stem}.exe")
        } else {
            stem.to_owned()
        };
        let dirs: Vec<PathBuf> = source
            .var_os("PATH")
            .map(|path| std::env::split_paths(&path).collect())
            .unwrap_or_default();
        dirs.into_iter()
            .filter(|dir| dir.is_absolute())
            .map(move |dir| dir.join(&file))
            .filter(|candidate| candidate.is_file())
            .filter_map(|candidate| candidate.canonicalize().ok())
            .map(Self)
    }

    /// The canonical path.
    #[must_use]
    pub fn as_path(&self) -> &Path {
        &self.0
    }

    /// A `PathExecutable` for `path`, without any filesystem lookup: for tests.
    #[cfg(any(test, feature = "test-util"))]
    #[must_use]
    pub fn for_test(path: impl Into<PathBuf>) -> Self {
        Self(path.into())
    }
}

/// Whether the process environment shows that a package manager script is running this process.
///
/// npm and pnpm copy a project's own `.npmrc` keys (`prefix`, `globalconfig`, `userconfig`) into
/// the environment of every script as `npm_config_*` variables, so under a script such a variable
/// names a path a repository chose. Callers read those paths with project-tier trust.
///
/// # Examples
///
/// ```
/// use deps_core::config_trust::ScriptContext;
/// use deps_core::net_policy::MapEnv;
///
/// assert_eq!(ScriptContext::detect(&MapEnv::new()), ScriptContext::Standalone);
/// let env = MapEnv::new().with_var("npm_lifecycle_event", "precommit");
/// assert_eq!(ScriptContext::detect(&env), ScriptContext::PackageManagerScript);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScriptContext {
    /// No package manager script marker is set.
    Standalone,
    /// A marker that npm or pnpm sets for scripts is present.
    PackageManagerScript,
}

impl ScriptContext {
    /// The variables npm and pnpm set for a script, matched in any letter case.
    const MARKERS: [&'static str; 5] = [
        "npm_lifecycle_event",
        "npm_execpath",
        "npm_command",
        "npm_package_json",
        "PNPM_SCRIPT_SRC_DIR",
    ];

    /// The context `source` shows.
    #[must_use]
    pub fn detect(source: &(impl EnvSource + ?Sized)) -> Self {
        let marked = Self::MARKERS
            .into_iter()
            .any(|name| !OperatorEnvName::matching_ignore_ascii_case(source, name).is_empty());
        if marked {
            Self::PackageManagerScript
        } else {
            Self::Standalone
        }
    }
}

/// Which tier a config value was read from — records provenance for [`expand_env_vars`]'s
/// interpolation gate. Not a secret-binding gate on its own; see this module's doc.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ConfigTier {
    /// A committed or ancestor-walked config file — attacker-controlled the instant a hostile
    /// repository is cloned. Never interpolated.
    Project,
    /// A user-home config file (e.g. `~/.npmrc`, a user-profile `NuGet.Config`).
    ///
    /// Not attacker-controlled the way a cloned repository's own files are. Interpolation is
    /// permitted.
    User,
}

/// Which placeholder grammar a config value uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EnvVarSyntax {
    /// `${NAME}` (npm's `.npmrc`). The scanner performs no name validation; an unterminated
    /// `${` is kept as literal text, and `${}` looks up the empty name.
    Shell,
    /// `%NAME%` (`NuGet.Config`).
    ///
    /// A well-formed reference requires `NAME` to be non-empty and `[A-Za-z0-9_]+`; anything
    /// else (including a bare `%`, which is URL percent-encoding) is kept as literal text and
    /// scanning resumes just past it.
    Windows,
}

/// Why [`expand_env_vars`] failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EnvExpansionError {
    /// A referenced environment variable is not set. The whole expansion fails — never a
    /// partial substitution.
    #[error("environment variable {name:?} referenced in config value is not set")]
    UndefinedVar {
        /// The undefined variable's name.
        name: String,
    },
    /// `raw` was [`ConfigTier::Project`] and contained an env-var placeholder.
    ///
    /// Interpolation reads the server's own process environment, so a project-tier value
    /// (attacker-controlled the instant a hostile repository is cloned) could otherwise
    /// exfiltrate an arbitrary environment variable to a URL the value is later used to build.
    #[error("env-var expansion is not permitted in a project-tier config value")]
    NotAllowedInProjectTier,
}

/// The `${` token opening a [`EnvVarSyntax::Shell`] placeholder — the single source of truth
/// for both the scanner and the project-tier gate, so a future placeholder syntax addition
/// cannot silently update one without the other.
const SHELL_PLACEHOLDER_START: &str = "${";

/// One resolved segment of a scan — literal text (borrowed from the input) or a looked-up
/// value.
///
/// Building the output as a list of segments, then allocating the result buffer at its exact
/// final capacity in one pass, avoids a `String`/`Zeroizing<String>` reallocation ever leaving
/// a stale, un-zeroized copy of secret material on the heap.
enum Segment<'a> {
    Literal(&'a str),
    Value(Zeroizing<String>),
}

fn assemble(segments: &[Segment<'_>]) -> Zeroizing<String> {
    let total_len: usize = segments
        .iter()
        .map(|segment| match segment {
            Segment::Literal(s) => s.len(),
            Segment::Value(v) => v.len(),
        })
        .sum();
    let mut out = Zeroizing::new(String::with_capacity(total_len));
    for segment in segments {
        match segment {
            Segment::Literal(s) => out.push_str(s),
            Segment::Value(v) => out.push_str(v.as_str()),
        }
    }
    out
}

// All indices come from `find(SHELL_PLACEHOLDER_START)`/`find('}')`, both ASCII tokens, so
// every slice bound is always a char boundary.
fn scan_shell(
    raw: &str,
    lookup: &impl Fn(&str) -> Option<Zeroizing<String>>,
) -> Result<Zeroizing<String>, EnvExpansionError> {
    let mut segments = Vec::new();
    let mut rest = raw;
    while let Some(start) = rest.find(SHELL_PLACEHOLDER_START) {
        if start > 0 {
            #[expect(
                clippy::string_slice,
                reason = "offsets come from `find` of ASCII tokens, so they are char boundaries"
            )]
            segments.push(Segment::Literal(&rest[..start]));
        }
        #[expect(
            clippy::string_slice,
            reason = "offsets come from `find` of ASCII tokens, so they are char boundaries"
        )]
        let after = &rest[start + SHELL_PLACEHOLDER_START.len()..];
        let Some(end) = after.find('}') else {
            // No closing brace: keep the rest of the string literal.
            #[expect(
                clippy::string_slice,
                reason = "offsets come from `find` of ASCII tokens, so they are char boundaries"
            )]
            segments.push(Segment::Literal(&rest[start..]));
            rest = "";
            break;
        };
        #[expect(
            clippy::string_slice,
            reason = "offsets come from `find` of ASCII tokens, so they are char boundaries"
        )]
        let var_name = &after[..end];
        let value = lookup(var_name).ok_or_else(|| EnvExpansionError::UndefinedVar {
            name: var_name.to_string(),
        })?;
        segments.push(Segment::Value(value));
        #[expect(
            clippy::string_slice,
            reason = "offsets come from `find` of ASCII tokens, so they are char boundaries"
        )]
        let tail = &after[end + 1..];
        rest = tail;
    }
    if !rest.is_empty() {
        segments.push(Segment::Literal(rest));
    }
    Ok(assemble(&segments))
}

// All indices come from `find('%')`, an ASCII byte, so every slice bound is always a char
// boundary.
fn scan_windows(
    raw: &str,
    lookup: &impl Fn(&str) -> Option<Zeroizing<String>>,
) -> Result<Zeroizing<String>, EnvExpansionError> {
    let mut segments = Vec::new();
    let mut rest = raw;
    while let Some(pct) = rest.find('%') {
        #[expect(
            clippy::string_slice,
            reason = "offsets come from `find` of ASCII tokens, so they are char boundaries"
        )]
        let literal = &rest[..pct];
        #[expect(
            clippy::string_slice,
            reason = "offsets come from `find` of ASCII tokens, so they are char boundaries"
        )]
        let after = &rest[pct + 1..];
        if let Some(end) = after.find('%') {
            #[expect(
                clippy::string_slice,
                reason = "offsets come from `find` of ASCII tokens, so they are char boundaries"
            )]
            let name = &after[..end];
            if !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                if !literal.is_empty() {
                    segments.push(Segment::Literal(literal));
                }
                let value = lookup(name).ok_or_else(|| EnvExpansionError::UndefinedVar {
                    name: name.to_string(),
                })?;
                segments.push(Segment::Value(value));
                #[expect(
                    clippy::string_slice,
                    reason = "offsets come from `find` of ASCII tokens, so they are char boundaries"
                )]
                let tail = &after[end + 1..];
                rest = tail;
                continue;
            }
        }
        // Not a well-formed `%NAME%` reference: keep everything up to and including this `%`
        // as literal text, then keep scanning from just past it.
        #[expect(
            clippy::string_slice,
            reason = "offsets come from `find` of ASCII tokens, so they are char boundaries"
        )]
        segments.push(Segment::Literal(&rest[..=pct]));
        #[expect(
            clippy::string_slice,
            reason = "offsets come from `find` of ASCII tokens, so they are char boundaries"
        )]
        let tail = &rest[pct + 1..];
        rest = tail;
    }
    if !rest.is_empty() {
        segments.push(Segment::Literal(rest));
    }
    Ok(assemble(&segments))
}

/// Whether `raw` contains a well-formed [`EnvVarSyntax::Windows`] placeholder.
///
/// Runs [`scan_windows`] with a detecting lookup rather than a second, independently-maintained
/// predicate, so the project-tier gate always agrees with the scanner about what counts as a
/// reference (e.g. `%x!%A%` is detected via the well-formed `%A%` found once scanning resumes
/// past the malformed `%x!%`).
fn windows_has_placeholder(raw: &str) -> bool {
    let detected = std::cell::Cell::new(false);
    let _: Result<_, _> = scan_windows(raw, &|_name| {
        detected.set(true);
        None
    });
    detected.get()
}

/// Expands every env-var placeholder in `raw` (grammar selected by `syntax`) against `lookup`.
///
/// [`ConfigTier::Project`] values are never interpolated: if `raw` contains a placeholder (even
/// a malformed/unterminated one, for [`EnvVarSyntax::Shell`]), this returns
/// [`EnvExpansionError::NotAllowedInProjectTier`] before `lookup` is ever called.
/// [`ConfigTier::Project`] with no placeholder returns the value unchanged (`Ok`) — this is a
/// passthrough, not a secret filter (see this module's doc).
///
/// For [`ConfigTier::User`], every referenced variable is looked up left to right; the first
/// unset variable fails the whole expansion closed via
/// [`EnvExpansionError::UndefinedVar`] — never a partial substitution, and `lookup` is never
/// called for a placeholder after that point. A looked-up value is never itself re-scanned for
/// placeholders (no recursive expansion).
///
/// # Errors
///
/// Returns [`EnvExpansionError::NotAllowedInProjectTier`] for a project-tier value containing a
/// placeholder, or [`EnvExpansionError::UndefinedVar`] naming the first placeholder whose
/// variable `lookup` does not resolve.
///
/// # Examples
///
/// ```
/// # use std::assert_matches;
/// use deps_core::config_trust::{ConfigTier, EnvVarSyntax, expand_env_vars};
/// use zeroize::Zeroizing;
///
/// let value = expand_env_vars("${HOME}/repo", EnvVarSyntax::Shell, ConfigTier::User, |name| {
///     (name == "HOME").then(|| Zeroizing::new("/home/user".to_string()))
/// })
/// .unwrap();
/// assert_eq!(value.as_str(), "/home/user/repo");
///
/// // A project-tier value containing a placeholder is rejected before `lookup` ever runs.
/// let err = expand_env_vars("${HOME}/repo", EnvVarSyntax::Shell, ConfigTier::Project, |_| {
///     panic!("lookup must not be called for a project-tier value")
/// })
/// .unwrap_err();
/// assert_matches!(
///     err,
///     deps_core::config_trust::EnvExpansionError::NotAllowedInProjectTier
/// );
/// ```
pub fn expand_env_vars(
    raw: &str,
    syntax: EnvVarSyntax,
    tier: ConfigTier,
    lookup: impl Fn(&str) -> Option<Zeroizing<String>>,
) -> Result<Zeroizing<String>, EnvExpansionError> {
    if tier == ConfigTier::Project {
        let has_placeholder = match syntax {
            EnvVarSyntax::Shell => raw.contains(SHELL_PLACEHOLDER_START),
            EnvVarSyntax::Windows => windows_has_placeholder(raw),
        };
        if has_placeholder {
            return Err(EnvExpansionError::NotAllowedInProjectTier);
        }
        return Ok(Zeroizing::new(raw.to_owned()));
    }

    match syntax {
        EnvVarSyntax::Shell => scan_shell(raw, &lookup),
        EnvVarSyntax::Windows => scan_windows(raw, &lookup),
    }
}

/// Looks up `name` in the current process environment.
///
/// The production `lookup` for [`expand_env_vars`] in both `deps-npm` and `deps-nuget`. A
/// non-UTF-8 value is treated as unset, same as [`std::env::var`].
///
/// # Examples
///
/// ```
/// use deps_core::config_trust::process_env;
///
/// assert!(process_env("DEPS_LSP_CONFIG_TRUST_DOCTEST_UNSET_VAR_XYZ").is_none());
/// ```
#[must_use]
pub fn process_env(name: &str) -> Option<Zeroizing<String>> {
    std::env::var(name).ok().map(Zeroizing::new)
}

/// A variable lookup over `source` for [`expand_env_vars`], so expansion reads an injected
/// environment instead of the process one. A name that is unset or not valid Unicode is absent.
///
/// # Examples
///
/// ```
/// use deps_core::config_trust::{ConfigTier, EnvVarSyntax, env_lookup, expand_env_vars};
/// use deps_core::net_policy::MapEnv;
///
/// let env = MapEnv::new().with_var("REGISTRY_HOST", "npm.corp.example");
/// let expanded = expand_env_vars(
///     "https://${REGISTRY_HOST}/",
///     EnvVarSyntax::Shell,
///     ConfigTier::User,
///     env_lookup(&env),
/// )
/// .unwrap();
/// assert_eq!(expanded.as_str(), "https://npm.corp.example/");
/// ```
pub fn env_lookup(
    source: &(impl EnvSource + ?Sized),
) -> impl Fn(&str) -> Option<Zeroizing<String>> + '_ {
    |name| {
        source
            .var_os(name)
            .and_then(|value| value.into_string().ok())
            .map(Zeroizing::new)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net_policy::MapEnv;

    fn z(s: &str) -> Zeroizing<String> {
        Zeroizing::new(s.to_string())
    }

    #[test]
    fn env_names_match_ignoring_ascii_case_only_when_whole() {
        let env = MapEnv::new()
            .with_var("Npm_Config_Registry", "a")
            .with_var("NPM_CONFIG_REGISTRY", "b")
            .with_var("npm_config_metrics-registry", "c")
            .with_var("npm_config_@s:Registry", "d")
            .with_var("npm_config_:registry", "e")
            .with_var("registry", "f");
        let exact = OperatorEnvName::matching_ignore_ascii_case(&env, "npm_config_registry");
        let exact: Vec<_> = exact.iter().map(OperatorEnvName::as_str).collect();
        assert_eq!(exact, ["NPM_CONFIG_REGISTRY", "Npm_Config_Registry"]);
        let scoped =
            OperatorEnvName::discovered_ignore_ascii_case(&env, "npm_config_", ":registry");
        let scoped: Vec<_> = scoped.iter().map(OperatorEnvName::as_str).collect();
        assert_eq!(scoped, ["npm_config_:registry", "npm_config_@s:Registry"]);
    }

    #[test]
    fn from_env_ignore_ascii_case_classifies_each_variable() {
        let abs = if cfg!(windows) { r"C:\abs" } else { "/abs" };
        let env = MapEnv::new()
            .with_var("PREFIX", abs)
            .with_var("Prefix", "rel")
            .with_var("prefix", "");
        let found = OperatorPath::from_env_ignore_ascii_case(&env, OperatorEnvVar::Prefix);
        assert_eq!(found.len(), 2);
        assert!(found.contains(&EnvPath::Ignored));
        assert!(found.contains(&EnvPath::Path(OperatorPath::for_test(abs))));
    }

    #[test]
    fn declared_in_rejects_relative_and_tilde_without_home() {
        let file = OperatorPath::for_test("/h/.npmrc");
        let home = OperatorPath::for_test("/h");
        let declared = |value, home| OperatorPath::declared_in(&file, value, home);
        assert!(declared("", Some(&home)).is_none());
        assert!(declared("~/", Some(&home)).is_none());
        assert!(declared("~/x", None).is_none());
        assert!(declared("~root/x", Some(&home)).is_none());
        assert!(declared("x/y", Some(&home)).is_none());
    }

    #[test]
    fn operator_env_value_read_keeps_empty_and_skips_unset() {
        let env = MapEnv::new().with_var("EMPTY", "").with_var("SET", "x");
        let read = |name| OperatorEnvValue::read(&env, &OperatorEnvName::fixed(name));
        assert!(read("EMPTY").unwrap().is_empty());
        assert_eq!(read("SET").unwrap().as_str(), "x");
        assert!(read("MISSING").is_none());
    }

    #[test]
    fn operator_env_name_prefixed_matches_cargo_spelling() {
        let name = OperatorEnvName::prefixed("CARGO_REGISTRIES_", "my-corp.x", "INDEX");
        assert_eq!(name.as_str(), "CARGO_REGISTRIES_MY_CORP.X_INDEX");
        assert_eq!(name.to_string(), name.as_str());
        assert_eq!(
            OperatorEnvName::prefixed("P_", "a-b", "T"),
            OperatorEnvName::prefixed("P_", "A_B", "T")
        );
    }

    #[test]
    fn operator_env_name_discovered_filters_sorts_and_rewrites_suffix() {
        let env = MapEnv::new()
            .with_var("CARGO_REGISTRIES_B_INDEX", "x")
            .with_var("CARGO_REGISTRIES_A_INDEX", "x")
            .with_var("CARGO_REGISTRIES_A_TOKEN", "x")
            .with_var("PWD", "/x");
        let names = OperatorEnvName::discovered(&env, "CARGO_REGISTRIES_", "_INDEX");
        let texts: Vec<_> = names.iter().map(OperatorEnvName::as_str).collect();
        assert_eq!(
            texts,
            ["CARGO_REGISTRIES_A_INDEX", "CARGO_REGISTRIES_B_INDEX"]
        );
        let token = names[0].with_suffix_replaced("_INDEX", "_TOKEN").unwrap();
        assert_eq!(token.as_str(), "CARGO_REGISTRIES_A_TOKEN");
        assert!(names[0].with_suffix_replaced("_TOKEN", "_X").is_none());
        assert_eq!(OperatorEnvVar::Goenv.env_name().as_str(), "GOENV");
    }

    #[test]
    fn operator_env_value_debug_prints_length_only() {
        let env = MapEnv::new().with_var("V", "https://user:pw@h.example/");
        let name = OperatorEnvName::fixed("V");
        let rendered = format!("{:?}", OperatorEnvValue::read(&env, &name).unwrap());
        assert!(!rendered.contains("pw"));
        assert!(rendered.contains("len"));
    }

    // --- Shell syntax ---

    #[test]
    fn shell_no_placeholder_passthrough() {
        assert_eq!(
            expand_env_vars(
                "https://npm.example/",
                EnvVarSyntax::Shell,
                ConfigTier::User,
                |_| None
            )
            .unwrap()
            .as_str(),
            "https://npm.example/"
        );
    }

    #[test]
    fn shell_defined_var_expands() {
        let result = expand_env_vars(
            "${NPM_REGISTRY}/",
            EnvVarSyntax::Shell,
            ConfigTier::User,
            |name| (name == "NPM_REGISTRY").then(|| z("https://npm.mycorp.example")),
        );
        assert_eq!(result.unwrap().as_str(), "https://npm.mycorp.example/");
    }

    #[test]
    fn shell_undefined_var_errors() {
        let result = expand_env_vars(
            "${UNDEFINED_VAR}",
            EnvVarSyntax::Shell,
            ConfigTier::User,
            |_| None,
        );
        assert_eq!(
            result,
            Err(EnvExpansionError::UndefinedVar {
                name: "UNDEFINED_VAR".to_string()
            })
        );
    }

    #[test]
    fn shell_unterminated_placeholder_is_literal() {
        assert_eq!(
            expand_env_vars("a${B", EnvVarSyntax::Shell, ConfigTier::User, |_| {
                panic!("lookup must not be called")
            })
            .unwrap()
            .as_str(),
            "a${B"
        );
    }

    #[test]
    fn shell_empty_name_is_undefined() {
        let result = expand_env_vars("${}", EnvVarSyntax::Shell, ConfigTier::User, |name| {
            assert_eq!(name, "");
            None
        });
        assert_eq!(
            result,
            Err(EnvExpansionError::UndefinedVar {
                name: String::new()
            })
        );
    }

    #[test]
    fn shell_adjacent_placeholders() {
        let lookup = |name: &str| match name {
            "A" => Some(z("1")),
            "B" => Some(z("2")),
            _ => None,
        };
        assert_eq!(
            expand_env_vars("${A}${B}", EnvVarSyntax::Shell, ConfigTier::User, lookup)
                .unwrap()
                .as_str(),
            "12"
        );
    }

    #[test]
    fn shell_dollar_before_placeholder() {
        let lookup = |name: &str| (name == "A").then(|| z("1"));
        assert_eq!(
            expand_env_vars("$${A}", EnvVarSyntax::Shell, ConfigTier::User, lookup)
                .unwrap()
                .as_str(),
            "$1"
        );
    }

    #[test]
    fn shell_trailing_brace_is_literal() {
        let lookup = |name: &str| (name == "A").then(|| z("1"));
        assert_eq!(
            expand_env_vars("${A}}", EnvVarSyntax::Shell, ConfigTier::User, lookup)
                .unwrap()
                .as_str(),
            "1}"
        );
    }

    #[test]
    fn shell_surrounding_literal_text() {
        let lookup = |name: &str| (name == "A").then(|| z("1"));
        assert_eq!(
            expand_env_vars("pre${A}post", EnvVarSyntax::Shell, ConfigTier::User, lookup)
                .unwrap()
                .as_str(),
            "pre1post"
        );
    }

    #[test]
    fn shell_looked_up_value_is_not_recursively_expanded() {
        let lookup = |name: &str| (name == "A").then(|| z("${B}"));
        assert_eq!(
            expand_env_vars("${A}", EnvVarSyntax::Shell, ConfigTier::User, lookup)
                .unwrap()
                .as_str(),
            "${B}"
        );
    }

    #[test]
    fn shell_first_unset_var_short_circuits() {
        let calls = std::cell::RefCell::new(Vec::new());
        let lookup = |name: &str| {
            calls.borrow_mut().push(name.to_string());
            None
        };
        let result = expand_env_vars("${A}${B}", EnvVarSyntax::Shell, ConfigTier::User, lookup);
        assert_eq!(
            result,
            Err(EnvExpansionError::UndefinedVar {
                name: "A".to_string()
            })
        );
        assert_eq!(*calls.borrow(), vec!["A".to_string()]);
    }

    // --- Windows syntax ---

    #[test]
    fn windows_set_and_unset() {
        let set = expand_env_vars(
            "%CORP_FEED_PAT%",
            EnvVarSyntax::Windows,
            ConfigTier::User,
            |name| (name == "CORP_FEED_PAT").then(|| z("secret-pat")),
        );
        assert_eq!(set.unwrap().as_str(), "secret-pat");

        let unset = expand_env_vars(
            "%CORP_FEED_PAT%",
            EnvVarSyntax::Windows,
            ConfigTier::User,
            |_| None,
        );
        assert_eq!(
            unset,
            Err(EnvExpansionError::UndefinedVar {
                name: "CORP_FEED_PAT".to_string()
            })
        );
    }

    #[test]
    fn windows_edge_cases() {
        let lookup = |name: &str| match name {
            "A" => Some(z("1")),
            "B" => Some(z("2")),
            _ => None,
        };
        assert_eq!(
            expand_env_vars(
                "pre-%A%-post",
                EnvVarSyntax::Windows,
                ConfigTier::User,
                lookup
            )
            .unwrap()
            .as_str(),
            "pre-1-post"
        );
        assert_eq!(
            expand_env_vars("%A%%B%", EnvVarSyntax::Windows, ConfigTier::User, lookup)
                .unwrap()
                .as_str(),
            "12"
        );
        assert_eq!(
            expand_env_vars(
                "abc%1bad!name%def",
                EnvVarSyntax::Windows,
                ConfigTier::User,
                lookup
            )
            .unwrap()
            .as_str(),
            "abc%1bad!name%def"
        );
        assert_eq!(
            expand_env_vars("abc%A", EnvVarSyntax::Windows, ConfigTier::User, lookup)
                .unwrap()
                .as_str(),
            "abc%A"
        );
        assert_eq!(
            expand_env_vars("%%", EnvVarSyntax::Windows, ConfigTier::User, lookup)
                .unwrap()
                .as_str(),
            "%%"
        );
        assert_eq!(
            expand_env_vars(
                "pre-%UNSET%-post",
                EnvVarSyntax::Windows,
                ConfigTier::User,
                lookup
            ),
            Err(EnvExpansionError::UndefinedVar {
                name: "UNSET".to_string()
            })
        );
    }

    #[test]
    fn windows_malformed_then_well_formed() {
        let lookup = |name: &str| (name == "A").then(|| z("1"));
        assert_eq!(
            expand_env_vars("%x!%A%", EnvVarSyntax::Windows, ConfigTier::User, lookup)
                .unwrap()
                .as_str(),
            "%x!1"
        );
    }

    #[test]
    fn windows_looked_up_value_is_not_recursively_expanded() {
        let lookup = |name: &str| (name == "A").then(|| z("%B%"));
        assert_eq!(
            expand_env_vars("%A%", EnvVarSyntax::Windows, ConfigTier::User, lookup)
                .unwrap()
                .as_str(),
            "%B%"
        );
    }

    #[test]
    fn windows_first_unset_var_short_circuits() {
        let calls = std::cell::RefCell::new(Vec::new());
        let lookup = |name: &str| {
            calls.borrow_mut().push(name.to_string());
            None
        };
        let result = expand_env_vars("%A%%B%", EnvVarSyntax::Windows, ConfigTier::User, lookup);
        assert_eq!(
            result,
            Err(EnvExpansionError::UndefinedVar {
                name: "A".to_string()
            })
        );
        assert_eq!(*calls.borrow(), vec!["A".to_string()]);
    }

    // --- project-tier gate ---

    #[test]
    fn shell_project_tier_rejects_unterminated_placeholder() {
        let result = expand_env_vars("a${B", EnvVarSyntax::Shell, ConfigTier::Project, |_| {
            panic!("lookup must not be called for a project-tier value")
        });
        assert_eq!(result, Err(EnvExpansionError::NotAllowedInProjectTier));
    }

    #[test]
    fn shell_project_tier_rejects_defined_var() {
        let result = expand_env_vars("${PATH}", EnvVarSyntax::Shell, ConfigTier::Project, |_| {
            panic!("lookup must not be called for a project-tier value")
        });
        assert_eq!(result, Err(EnvExpansionError::NotAllowedInProjectTier));
    }

    #[test]
    fn shell_project_tier_no_placeholder_is_passthrough() {
        let result = expand_env_vars(
            "https://npm.example/",
            EnvVarSyntax::Shell,
            ConfigTier::Project,
            |_| panic!("lookup must not be called"),
        );
        assert_eq!(result.unwrap().as_str(), "https://npm.example/");
    }

    #[test]
    fn windows_project_tier_rejects_well_formed_placeholder() {
        let result = expand_env_vars("%A%", EnvVarSyntax::Windows, ConfigTier::Project, |_| {
            panic!("lookup must not be called for a project-tier value")
        });
        assert_eq!(result, Err(EnvExpansionError::NotAllowedInProjectTier));
    }

    #[test]
    fn windows_project_tier_rejects_malformed_then_well_formed() {
        let result = expand_env_vars("%x!%A%", EnvVarSyntax::Windows, ConfigTier::Project, |_| {
            panic!("lookup must not be called for a project-tier value")
        });
        assert_eq!(result, Err(EnvExpansionError::NotAllowedInProjectTier));
    }

    #[test]
    fn windows_project_tier_percent_encoding_not_rejected() {
        let result = expand_env_vars("%20", EnvVarSyntax::Windows, ConfigTier::Project, |_| {
            panic!("lookup must not be called: %20 is not a well-formed placeholder")
        });
        assert_eq!(result.unwrap().as_str(), "%20");
    }

    // --- OperatorPath ---

    #[test]
    fn operator_path_from_env_unset_empty_relative_and_absolute() {
        let abs = std::env::temp_dir();
        let env = MapEnv::new()
            .with_var("GOENV", "")
            .with_var("XDG_CONFIG_HOME", "relative/config")
            .with_var("APPDATA", abs.to_str().unwrap());

        assert_eq!(
            OperatorPath::from_env(&env, OperatorEnvVar::Goenv),
            EnvPath::Unset,
            "empty means unset"
        );
        assert_eq!(
            OperatorPath::from_env(&env, OperatorEnvVar::XdgConfigHome),
            EnvPath::Ignored
        );
        assert_eq!(
            OperatorPath::from_env(&env, OperatorEnvVar::AppData),
            EnvPath::Path(OperatorPath(abs))
        );
        assert_eq!(
            OperatorPath::from_env(&MapEnv::new(), OperatorEnvVar::Goenv),
            EnvPath::Unset
        );
    }

    #[test]
    fn operator_path_goenv_off_is_not_an_absolute_path() {
        let env = MapEnv::new().with_var("GOENV", "off");
        assert_eq!(
            OperatorPath::from_env(&env, OperatorEnvVar::Goenv),
            EnvPath::Ignored
        );
    }

    #[test]
    fn operator_path_join_appends_one_component() {
        let base = OperatorPath(std::env::temp_dir());
        assert_eq!(
            base.join("go").join("env").as_path(),
            std::env::temp_dir().join("go").join("env")
        );
    }

    #[test]
    fn operator_env_var_names_are_the_real_variables() {
        assert_eq!(OperatorEnvVar::Goenv.name(), "GOENV");
        assert_eq!(OperatorEnvVar::XdgConfigHome.name(), "XDG_CONFIG_HOME");
        assert_eq!(OperatorEnvVar::AppData.name(), "APPDATA");
        assert_eq!(OperatorEnvVar::CargoHome.name(), "CARGO_HOME");
    }

    // --- process_env ---

    #[test]
    fn process_env_unset_var_is_none() {
        assert!(process_env("DEPS_LSP_CONFIG_TRUST_TEST_UNSET_VAR_XYZ").is_none());
    }
}
