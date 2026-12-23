//! Operator settings that send a default-registry name elsewhere (#2614).
//!
//! An environment variable or a user- or machine-level configuration file can reroute every
//! package of an ecosystem without the manifest saying so. A name routed that way is private
//! and must not reach a public registry, so the ecosystem parsers ask an [`OperatorRouting`]
//! (implemented by the composition root, which knows each package manager's configuration)
//! and demote the affected dependencies to [`DependencySource::UnresolvedRepository`].
//!
//! Nothing here carries a setting's value, a host or a path: a verdict names only which setting
//! is responsible.

use std::collections::HashSet;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

use url::Url;

use crate::config_trust::OperatorEnvName;
use crate::{DependencySource, EcosystemId};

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

/// One notice to show the operator: a setting kept an ecosystem's packages unchecked.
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
        write!(
            f,
            "{} may send {packages} packages to another source, so they were not checked \
             against public registries",
            self.setting
        )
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
    noted: HashSet<OperatorSetting>,
}

/// The handle the ecosystems hold on an [`OperatorRouting`].
///
/// Clones share their pending notices. The default judges nothing, so every dependency keeps
/// the source its parser gave it.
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
}

impl OperatorRoutes {
    /// A handle that judges by `routing`.
    #[must_use]
    pub fn new(routing: Arc<dyn OperatorRouting>) -> Self {
        Self {
            routing: Some(routing),
            notices: Arc::default(),
        }
    }

    /// Where `ecosystem`'s packages go, as [`OperatorRouting::judge`] says it.
    ///
    /// Blocking: it reads files.
    #[must_use]
    pub fn judge(&self, ecosystem: EcosystemId, project: Option<&Path>) -> OperatorRoute {
        self.routing
            .as_ref()
            .map_or(OperatorRoute::Default, |routing| {
                routing.judge(ecosystem, project)
            })
    }

    /// Turns every [`DependencySource::Registry`] among `sources` into
    /// [`DependencySource::UnresolvedRepository`] when the operator's settings reroute
    /// `ecosystem`, and records a notice when at least one changed.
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
        let public = S::from(DependencySource::Registry);
        self.apply_reaching_public(ecosystem, manifest, sources, |source| *source == public);
    }

    /// [`Self::apply`] for an ecosystem in which a source other than
    /// [`DependencySource::Registry`] can ask the public registry too, such as a chain of
    /// indexes ending there: every source `reaches_public` accepts is turned.
    ///
    /// Blocking: it reads files.
    pub fn apply_reaching_public<'a, S>(
        &self,
        ecosystem: EcosystemId,
        manifest: &Url,
        sources: impl IntoIterator<Item = &'a mut S>,
        reaches_public: impl Fn(&S) -> bool,
    ) where
        S: From<DependencySource> + 'a,
    {
        if self.routing.is_none() {
            return;
        }
        let mut registry = sources
            .into_iter()
            .filter(|source| reaches_public(source))
            .peekable();
        if registry.peek().is_none() {
            return;
        }
        let file = manifest.to_file_path().ok();
        let project = file.as_deref().and_then(Path::parent);
        let OperatorRoute::NotPublic(setting) = self.judge(ecosystem, project) else {
            return;
        };
        for source in registry {
            *source = S::from(DependencySource::UnresolvedRepository);
        }
        let mut notices = self.notices.lock().unwrap_or_else(PoisonError::into_inner);
        if notices.noted.insert(setting.clone()) {
            notices.pending.push(OperatorNotice { ecosystem, setting });
        }
    }

    /// The notices not yet handed out; each setting is noticed once for this handle and its
    /// clones.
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
}
