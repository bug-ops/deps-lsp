use crate::config::IndexDeclaration;
use deps_core::position::Range;

/// Parsed dependency from pyproject.toml with position tracking.
///
/// Stores all information about a Python dependency declaration, including its name,
/// version requirement, extras, environment markers, and source positions for LSP operations.
/// Positions are critical for features like hover, completion, and inlay hints.
///
/// # Examples
///
/// ```no_run
/// # use std::assert_matches;
/// use deps_pypi::PypiParser;
/// use deps_pypi::types::PypiDependencySection;
/// use url::Url;
///
/// let toml = "[project]\ndependencies = [\"requests>=2.28.0,<3.0\"]";
/// let uri = Url::from_file_path("/test/pyproject.toml").unwrap();
/// let result = PypiParser::new().parse_content(toml, &uri).unwrap();
/// let dep = &result.dependencies[0];
///
/// assert_eq!(dep.name, "requests");
/// assert_matches!(dep.section, PypiDependencySection::Dependencies);
/// ```
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq)]
pub struct PypiDependency {
    /// The package name **as produced by the parse path that created this
    /// dependency** — normalization is non-uniform, not a property callers
    /// can rely on directly:
    ///
    /// - PEP 508 string paths (PEP 621 `[project] dependencies`, PEP 735
    ///   dependency groups, `requirements.txt`) — already PEP 503-normalized,
    ///   because `pep508_rs::PackageName` normalizes at construction.
    /// - Poetry table-key paths (`[tool.poetry.dependencies]`,
    ///   `[tool.poetry.group.*.dependencies]`) — the **verbatim** TOML key,
    ///   unnormalized.
    ///
    /// Callers must therefore never assume a normalized name. Apply
    /// [`crate::name::normalize`] (via
    /// `EcosystemFormatter::normalize_package_name`) at lookup time.
    pub name: deps_core::PackageName,
    /// LSP range of the package name
    pub name_range: Range,
    /// PEP 440 version specifier (e.g., ">=2.28.0,<3.0")
    pub version_req: Option<deps_core::VersionReq>,
    /// LSP range of the version specifier
    pub version_range: Option<Range>,
    /// PEP 508 extras (e.g., ["security", "socks"])
    pub extras: Vec<String>,
    /// LSP range of the extras specification
    pub extras_range: Option<Range>,
    /// PEP 508 environment markers (e.g., "python_full_version >= '3.8'"; `pep508_rs`
    /// canonicalizes `python_version` comparisons to `python_full_version` on serialization)
    pub markers: Option<String>,
    /// LSP range of the markers specification
    pub markers_range: Option<Range>,
    /// Section where this dependency is declared
    pub section: PypiDependencySection,
    /// Source of the dependency (PyPI, Git, Path, URL)
    pub source: PypiDependencySource,
    /// How the declared index configuration routed this dependency; `None` when it stayed on
    /// plain public PyPI or is not a registry dependency.
    pub(crate) index_route: Option<PypiIndexRoute>,
    /// Whether the manifest says where this dependency comes from; only a silent one may
    /// move to an operator's index.
    pub(crate) index_declaration: IndexDeclaration,
    /// The uv release-age window that applies to this dependency, resolved at parse time from
    /// `exclude-newer`/`exclude-newer-package`; `None` when no window applies or reading it is
    /// turned off.
    pub(crate) native_cooldown: Option<deps_core::native_cooldown::NativeCooldown>,
    /// The uv index this dependency is pinned to by `[tool.uv.sources]`, by PEP 503-normalized
    /// name; selects an index-level `exclude-newer`. `None` when it is not pinned.
    pub(crate) uv_index: Option<deps_core::native_cooldown::UvIndexLabel>,
    /// Set for each element of Poetry's multiple-constraints form, which bulk writers must not
    /// rewrite.
    pub(crate) rewrite_restriction: Option<deps_core::RewriteRestriction>,
    /// The whitespace written inside the specifier, which a rewrite keeps.
    pub(crate) spacing: SpecifierSpacing,
}

/// Whitespace inside a PEP 508 specifier: after each clause's operator and after a comma.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct SpecifierSpacing {
    after_operator: Vec<(String, String)>,
    after_comma: String,
}

const fn is_operator(c: char) -> bool {
    matches!(c, '=' | '<' | '>' | '!' | '~')
}

fn leading_blanks(text: &str) -> String {
    text.chars()
        .take_while(|c| matches!(c, ' ' | '\t'))
        .collect()
}

/// Splits a clause into its operator and the rest.
fn split_operator(clause: &str) -> (&str, &str) {
    let end = clause.find(|c| !is_operator(c)).unwrap_or(clause.len());
    clause.split_at(end)
}

impl SpecifierSpacing {
    /// Reads the spacing of `specifier` as written.
    pub(crate) fn of(specifier: &str) -> Self {
        Self {
            after_operator: specifier
                .split(',')
                .map(|clause| {
                    let (operator, rest) = split_operator(clause.trim_start());
                    (operator.to_owned(), leading_blanks(rest))
                })
                .collect(),
            after_comma: specifier
                .split_once(',')
                .map_or_default(|(_, rest)| leading_blanks(rest)),
        }
    }

    /// The gap written after `operator`, or after the first operator when it is new.
    fn gap(&self, operator: &str) -> &str {
        self.after_operator
            .iter()
            .find(|(written, _)| written == operator)
            .or_else(|| self.after_operator.first())
            .map_or("", |(_, gap)| gap)
    }

    /// Respaces a rendered specifier, which carries no whitespace of its own.
    pub(crate) fn apply(&self, rendered: &str) -> String {
        rendered
            .split(',')
            .map(|clause| match split_operator(clause) {
                ("", _) => clause.to_owned(),
                (operator, version) => format!("{operator}{}{version}", self.gap(operator)),
            })
            .collect::<Vec<_>>()
            .join(&format!(",{}", self.after_comma))
    }
}

/// How a PyPI index declaration routes a dependency away from the public index.
///
/// Every route makes the skipped OSV scan a reported coverage gap, as an unverified mirror of
/// the public index (#1947, #2372).
///
/// # Examples
///
/// ```
/// use deps_pypi::types::PypiIndexRoute;
///
/// assert_ne!(PypiIndexRoute::ReplacesPublic, PypiIndexRoute::SupplementsPublic);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PypiIndexRoute {
    /// A primary `index-url` or uv `default = true` index replaces public PyPI and no hop of
    /// the chain is public: plausibly an unverified mirror of it.
    ReplacesPublic,
    /// An extras-only chain, or a chain that still contains the public index.
    SupplementsPublic,
    /// A Poetry `source =` / uv `index =` named source.
    NamedSource,
}

impl PypiIndexRoute {
    pub(crate) const ALL: [Self; 3] = [
        Self::ReplacesPublic,
        Self::SupplementsPublic,
        Self::NamedSource,
    ];
}

const _: fn(PypiIndexRoute) = |route| match route {
    PypiIndexRoute::ReplacesPublic
    | PypiIndexRoute::SupplementsPublic
    | PypiIndexRoute::NamedSource => {}
};

impl PypiDependency {
    /// How the declared index configuration routed this dependency, or `None` when it stayed
    /// on plain public PyPI or is not a registry dependency.
    #[must_use]
    pub const fn index_route(&self) -> Option<PypiIndexRoute> {
        self.index_route
    }
}

/// Section in pyproject.toml where a dependency is declared.
///
/// Python projects use different sections for different types of dependencies:
/// - `[project.dependencies]`: Runtime dependencies (PEP 621)
/// - `[project.optional-dependencies.*]`: Optional dependency groups (PEP 621)
/// - `[tool.poetry.dependencies]`: Runtime dependencies (Poetry)
/// - `[tool.poetry.group.*.dependencies]`: Dependency groups (Poetry)
///
/// # Examples
///
/// ```
/// # use std::assert_matches;
/// use deps_pypi::types::PypiDependencySection;
///
/// let section = PypiDependencySection::Dependencies;
/// assert_matches!(section, PypiDependencySection::Dependencies);
/// ```
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum PypiDependencySection {
    /// PEP 517/518 build system requires (`[build-system.requires]`)
    BuildSystem,
    /// PEP 621 runtime dependencies (`[project.dependencies]`)
    Dependencies,
    /// PEP 621 optional dependency group (`[project.optional-dependencies.{group}]`)
    OptionalDependencies {
        /// Name of the optional-dependency group.
        group: String,
    },
    /// PEP 735 dependency group (`[dependency-groups.{group}]`)
    DependencyGroup {
        /// Name of the dependency group.
        group: String,
    },
    /// Poetry runtime dependencies (`[tool.poetry.dependencies]`)
    PoetryDependencies,
    /// Poetry dependency group (`[tool.poetry.group.{group}.dependencies]`)
    PoetryGroup {
        /// Name of the Poetry dependency group.
        group: String,
    },
    /// A line in a `requirements.txt`- or `constraints.txt`-format file (pip's
    /// requirements file format). Both file kinds map to this single variant —
    /// nothing downstream distinguishes a constraint from a requirement.
    Requirements,
    /// Pipfile runtime dependencies (`[packages]`)
    PipfilePackages,
    /// Pipfile development dependencies (`[dev-packages]`)
    PipfileDevPackages,
}

pub use deps_core::parser::DependencySource as PypiDependencySource;

/// PEP 792 `project-status.status` lifecycle states recognized by the PyPI Simple API.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pep792Status {
    /// Project is active.
    Active,
    /// Project is archived (read-only / unmaintained).
    Archived,
    /// Project is deprecated.
    Deprecated,
    /// Project is quarantined by the index (security / malware).
    Quarantined,
}

/// Version information for a package from PyPI.
///
/// Retrieved from the PyPI JSON API at `https://pypi.org/pypi/{package}/json`.
/// Contains version number, yanked status, and prerelease detection.
///
/// # Examples
///
/// ```
/// use deps_pypi::types::PypiVersion;
///
/// let version = PypiVersion::available("2.28.2".into());
///
/// assert!(!version.yanked);
/// assert!(!version.is_prerelease());
/// ```
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct PypiVersion {
    /// Version string (PEP 440 compliant)
    pub version: deps_core::ConcreteVersion,
    /// Whether this version has been yanked from PyPI
    pub yanked: bool,
    /// Earliest `upload-time` across this version's release files.
    ///
    /// `None` when no file reports one, or every reported value fails to
    /// parse as RFC 3339 — degrades gracefully, per
    /// [US-003](https://github.com/bug-ops/deps-lsp/issues/145).
    pub published_at: Option<deps_core::PublishTime>,
    /// Project-level deprecation from the PEP 792 `project-status`, shared by every version
    /// of the project.
    ///
    /// `Some` only for a `deprecated` or `archived` project; never carries a replacement,
    /// because PEP 792 has no structured successor field.
    pub deprecation: Option<std::sync::Arc<deps_core::Deprecation>>,
    /// Project-level quarantine from the PEP 792 `project-status`, shared by every version
    /// of the project.
    pub quarantine: Option<std::sync::Arc<deps_core::Quarantine>>,
}

impl PypiVersion {
    /// Constructs a non-yanked `PypiVersion`, with [`Self::published_at`] left `None` —
    /// chain [`Self::with_published_at`] to attach it.
    ///
    /// Needed because [`Self`] is `#[non_exhaustive]`: a struct literal only works inside
    /// this crate, so every other crate must go through this constructor (or
    /// [`Self::yanked`]) instead. A named constructor pair, rather than a single `new` taking
    /// a positional `yanked: bool`, so a call site reads unambiguously without checking the
    /// argument's name.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_pypi::types::PypiVersion;
    ///
    /// let version = PypiVersion::available("2.28.2".into());
    /// assert!(!version.yanked);
    /// ```
    #[must_use]
    pub const fn available(version: deps_core::ConcreteVersion) -> Self {
        Self {
            version,
            yanked: false,
            published_at: None,
            deprecation: None,
            quarantine: None,
        }
    }

    /// Constructs a yanked `PypiVersion`, with [`Self::published_at`] left `None` — chain
    /// [`Self::with_published_at`] to attach it. See [`Self::available`] for the non-yanked
    /// counterpart.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_pypi::types::PypiVersion;
    ///
    /// let version = PypiVersion::yanked("2.28.2".into());
    /// assert!(version.yanked);
    /// ```
    #[must_use]
    pub const fn yanked(version: deps_core::ConcreteVersion) -> Self {
        Self {
            version,
            yanked: true,
            published_at: None,
            deprecation: None,
            quarantine: None,
        }
    }

    /// Attaches the earliest `upload-time` across this version's release files. See
    /// [`Self::published_at`].
    #[must_use]
    pub const fn with_published_at(mut self, published_at: deps_core::PublishTime) -> Self {
        self.published_at = Some(published_at);
        self
    }

    /// Check if this version is a prerelease (alpha, beta, rc, or development release).
    ///
    /// Uses PEP 440 version parsing for accurate prerelease detection.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_pypi::types::PypiVersion;
    ///
    /// let stable = PypiVersion::available("1.0.0".into());
    /// let alpha = PypiVersion::available("1.0.0a1".into());
    /// let beta = PypiVersion::available("1.0.0b2".into());
    /// let rc = PypiVersion::available("1.0.0rc1".into());
    /// let dev = PypiVersion::available("1.0.0.dev1".into());
    ///
    /// assert!(!stable.is_prerelease());
    /// assert!(alpha.is_prerelease());
    /// assert!(beta.is_prerelease());
    /// assert!(rc.is_prerelease());
    /// assert!(dev.is_prerelease());
    /// ```
    ///
    /// Do not rename or remove this method without updating the
    /// `Version` impl below, which delegates to it by name and relies on inherent-beats-trait method
    /// resolution to reach it.
    pub fn is_prerelease(&self) -> bool {
        use pep440_rs::Version;
        use std::str::FromStr;

        Version::from_str(self.version.as_str())
            .map(|v| v.any_prerelease())
            .unwrap_or(false)
    }
}

// Hand-written rather than `impl_version!` so `is_prerelease` is the PEP 440-aware inherent
// method, not the trait's hyphen-substring default, and `deprecation` is carried (#322, #2308).
//
// `self.is_prerelease()` below resolves to the inherent method (defined above, on the concrete
// `PypiVersion` type) because inherent methods take priority over trait methods for the same
// receiver — this is deliberate delegation, not a mistake. If that inherent method is ever
// renamed or removed, this call would silently rebind to the trait method being defined right
// here, causing unbounded recursion; keep the two in sync.
impl deps_core::Version for PypiVersion {
    fn version_string(&self) -> &deps_core::ConcreteVersion {
        &self.version
    }

    fn removal_status(&self) -> deps_core::RemovalStatus {
        deps_core::RemovalStatus::from_yanked(self.yanked)
    }

    fn published_at(&self) -> Option<deps_core::PublishTime> {
        self.published_at
    }

    fn deprecation(&self) -> Option<&deps_core::Deprecation> {
        self.deprecation.as_deref()
    }

    fn quarantine(&self) -> Option<&deps_core::Quarantine> {
        self.quarantine.as_deref()
    }

    fn is_prerelease(&self) -> bool {
        self.is_prerelease()
    }
}

/// Package metadata from PyPI.
///
/// Contains basic information about a PyPI package for display in completion
/// suggestions. Retrieved from `https://pypi.org/pypi/{package}/json`.
///
/// # Examples
///
/// ```
/// use deps_pypi::types::PypiPackage;
///
/// let pkg = PypiPackage::new(deps_core::PackageName::new("requests"), "2.28.2".into())
///     .with_summary("Python HTTP for Humans.")
///     .with_project_urls(vec![
///         ("Homepage".into(), "https://requests.readthedocs.io".into()),
///         ("Repository".into(), "https://github.com/psf/requests".into()),
///     ]);
///
/// assert_eq!(pkg.name, "requests");
/// ```
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct PypiPackage {
    /// Package name (canonical form)
    pub name: deps_core::PackageName,
    /// Short package summary/description
    pub summary: Option<String>,
    /// Project URLs (homepage, repository, documentation, etc.)
    pub project_urls: Vec<(String, String)>,
    /// Latest stable version
    pub latest_version: deps_core::ConcreteVersion,
}

impl PypiPackage {
    /// Constructs a `PypiPackage` from its required fields, with [`Self::summary`] left
    /// `None` and [`Self::project_urls`] left empty — chain [`Self::with_summary`] and/or
    /// [`Self::with_project_urls`] to attach them.
    ///
    /// Needed because [`Self`] is `#[non_exhaustive]`: a struct literal only works inside
    /// this crate, so every other crate must go through this constructor instead.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_pypi::types::PypiPackage;
    ///
    /// let pkg = PypiPackage::new(deps_core::PackageName::new("requests"), "2.28.2".into());
    /// assert_eq!(pkg.name, "requests");
    /// ```
    #[must_use]
    pub const fn new(
        name: deps_core::PackageName,
        latest_version: deps_core::ConcreteVersion,
    ) -> Self {
        Self {
            name,
            summary: None,
            project_urls: Vec::new(),
            latest_version,
        }
    }

    /// Attaches a short package summary/description. See [`Self::summary`].
    #[must_use]
    pub fn with_summary(mut self, summary: impl Into<String>) -> Self {
        self.summary = Some(summary.into());
        self
    }

    /// Attaches project URLs (homepage, repository, documentation, etc.). See
    /// [`Self::project_urls`].
    #[must_use]
    pub fn with_project_urls(mut self, project_urls: Vec<(String, String)>) -> Self {
        self.project_urls = project_urls;
        self
    }
}

// Implemented by hand rather than via `deps_core::impl_dependency!`: `features()` returns
// real extras data (`&self.extras`, not the trait's empty default) and `markers()`/
// `markers_range()` are overridden too — none of these are expressible through the macro's
// fixed field set.
impl deps_core::Dependency for PypiDependency {
    fn name(&self) -> &deps_core::PackageName {
        &self.name
    }

    fn kind(&self) -> Option<deps_core::DependencyKind> {
        use deps_core::DependencyKind;
        match &self.section {
            PypiDependencySection::BuildSystem => Some(DependencyKind::Build),
            PypiDependencySection::Dependencies
            | PypiDependencySection::PoetryDependencies
            | PypiDependencySection::PipfilePackages => Some(DependencyKind::Normal),
            PypiDependencySection::OptionalDependencies { .. } => Some(DependencyKind::Optional),
            PypiDependencySection::DependencyGroup { .. }
            | PypiDependencySection::PoetryGroup { .. }
            | PypiDependencySection::PipfileDevPackages => Some(DependencyKind::Development),
            PypiDependencySection::Requirements => None,
        }
    }

    fn native_cooldown(&self) -> Option<&deps_core::native_cooldown::NativeCooldown> {
        self.native_cooldown.as_ref()
    }

    fn rewrite_restriction(&self) -> Option<deps_core::RewriteRestriction> {
        self.rewrite_restriction
    }

    fn name_range(&self) -> Range {
        self.name_range
    }

    fn version_requirement(&self) -> Option<&deps_core::VersionReq> {
        self.version_req.as_ref()
    }

    fn version_range(&self) -> Option<Range> {
        self.version_range
    }

    fn source(&self) -> deps_core::parser::DependencySource {
        self.source.clone()
    }

    fn is_from_operator_index(&self) -> bool {
        // Only the operator's route gives an alternate registry to a manifest declaring none.
        self.index_declaration == IndexDeclaration::Silent
            && matches!(
                self.source,
                deps_core::parser::DependencySource::AlternateRegistry { .. }
            )
    }

    fn features(&self) -> &[String] {
        &self.extras
    }

    fn markers(&self) -> Option<&str> {
        self.markers.as_deref()
    }

    fn markers_range(&self) -> Option<Range> {
        self.markers_range
    }
}

impl deps_core::Metadata for PypiPackage {
    fn name(&self) -> &deps_core::PackageName {
        &self.name
    }

    fn description(&self) -> Option<&str> {
        self.summary.as_deref()
    }

    fn repository(&self) -> Option<&str> {
        self.project_urls
            .iter()
            .find(|(key, _)| {
                key.eq_ignore_ascii_case("repository")
                    || key.eq_ignore_ascii_case("source")
                    || key.eq_ignore_ascii_case("code")
            })
            .map(|(_, url)| url.as_str())
    }

    fn documentation(&self) -> Option<&str> {
        self.project_urls
            .iter()
            .find(|(key, _)| {
                key.eq_ignore_ascii_case("documentation")
                    || key.eq_ignore_ascii_case("docs")
                    || key.eq_ignore_ascii_case("homepage")
            })
            .map(|(_, url)| url.as_str())
    }

    fn latest_version(&self) -> &deps_core::ConcreteVersion {
        &self.latest_version
    }
}

/// Builds a neutral dependency for the cross-ecosystem `non_public_route` guard; see
/// [`ProbeDependency`](deps_core::lsp_helpers::ProbeDependency).
impl deps_core::lsp_helpers::ProbeDependency for PypiDependency {
    fn probe(name: deps_core::PackageName, source: deps_core::parser::DependencySource) -> Self {
        Self {
            name,
            name_range: Range::default(),
            version_req: None,
            version_range: None,
            extras: Vec::new(),
            extras_range: None,
            markers: None,
            markers_range: None,
            section: PypiDependencySection::Dependencies,
            source,
            index_route: None,
            index_declaration: IndexDeclaration::Silent,
            native_cooldown: None,
            uv_index: None,
            rewrite_restriction: None,
            spacing: crate::types::SpecifierSpacing::default(),
        }
    }

    fn route_probes(name: deps_core::PackageName) -> Vec<Self> {
        PypiIndexRoute::ALL
            .into_iter()
            .map(|route| Self {
                index_route: Some(route),
                native_cooldown: None,
                uv_index: None,
                rewrite_restriction: None,
                ..Self::probe(name.clone(), deps_core::parser::DependencySource::Registry)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use deps_core::{Metadata, Version};
    use std::assert_matches;

    #[test]
    fn test_pypi_dependency_features_maps_to_extras() {
        use deps_core::Dependency;

        let dep = PypiDependency {
            name: "requests".into(),
            name_range: Range::default(),
            version_req: None,
            version_range: None,
            extras: vec!["security".into(), "socks".into()],
            extras_range: None,
            markers: None,
            markers_range: None,
            section: PypiDependencySection::Dependencies,
            source: PypiDependencySource::Registry,
            index_route: None,
            index_declaration: IndexDeclaration::Silent,
            native_cooldown: None,
            uv_index: None,
            rewrite_restriction: None,
            spacing: crate::types::SpecifierSpacing::default(),
        };

        assert_eq!(
            dep.features(),
            &["security".to_string(), "socks".to_string()]
        );
    }

    #[test]
    fn test_dependency_section_variants() {
        let deps = PypiDependencySection::Dependencies;
        let opt_deps = PypiDependencySection::OptionalDependencies {
            group: "dev".into(),
        };
        let dep_group = PypiDependencySection::DependencyGroup {
            group: "dev".into(),
        };
        let poetry_deps = PypiDependencySection::PoetryDependencies;
        let poetry_group = PypiDependencySection::PoetryGroup {
            group: "test".into(),
        };

        assert_matches!(deps, PypiDependencySection::Dependencies);
        assert_matches!(opt_deps, PypiDependencySection::OptionalDependencies { .. });
        assert_matches!(dep_group, PypiDependencySection::DependencyGroup { .. });
        assert_matches!(poetry_deps, PypiDependencySection::PoetryDependencies);
        assert_matches!(poetry_group, PypiDependencySection::PoetryGroup { .. });
    }

    #[test]
    fn test_dependency_source_variants() {
        let registry = PypiDependencySource::Registry;
        let git = PypiDependencySource::Git {
            url: "https://github.com/user/repo.git".into(),
            rev: Some("main".into()),
        };
        let path = PypiDependencySource::Path {
            path: "../local".into(),
        };
        let url = PypiDependencySource::Url {
            url: "https://example.com/package.whl".into(),
        };

        assert!(registry.is_registry());
        assert_matches!(git, PypiDependencySource::Git { .. });
        assert_matches!(path, PypiDependencySource::Path { .. });
        assert!(!url.is_registry());
    }

    #[test]
    fn test_pypi_version_prerelease_detection() {
        let stable = PypiVersion {
            version: "1.0.0".into(),
            yanked: false,
            published_at: None,
            deprecation: None,
            quarantine: None,
        };
        let alpha = PypiVersion {
            version: "1.0.0a1".into(),
            yanked: false,
            published_at: None,
            deprecation: None,
            quarantine: None,
        };
        let beta = PypiVersion {
            version: "1.0.0b2".into(),
            yanked: false,
            published_at: None,
            deprecation: None,
            quarantine: None,
        };
        let rc = PypiVersion {
            version: "1.0.0rc1".into(),
            yanked: false,
            published_at: None,
            deprecation: None,
            quarantine: None,
        };

        assert!(!stable.is_prerelease());
        assert!(alpha.is_prerelease());
        assert!(beta.is_prerelease());
        assert!(rc.is_prerelease());
    }

    #[test]
    fn test_pypi_version_prerelease_detection_through_version_trait() {
        // Regression test for #322: `impl_version!` must not shadow the
        // PEP 440-aware inherent `is_prerelease` with the deps-core default
        // hyphen-substring heuristic once boxed as `dyn deps_core::Version`.
        let rc: Box<dyn Version> = Box::new(PypiVersion {
            version: "1.0.0rc1".into(),
            yanked: false,
            published_at: None,
            deprecation: None,
            quarantine: None,
        });
        let stable: Box<dyn Version> = Box::new(PypiVersion {
            version: "1.0.0".into(),
            yanked: false,
            published_at: None,
            deprecation: None,
            quarantine: None,
        });

        assert!(rc.is_prerelease());
        assert!(!rc.is_stable());
        assert!(!stable.is_prerelease());
        assert!(stable.is_stable());
    }

    #[test]
    fn test_pypi_version_trait() {
        let version = PypiVersion {
            version: "2.28.2".into(),
            yanked: true,
            published_at: None,
            deprecation: None,
            quarantine: None,
        };

        assert_eq!(version.version_string(), "2.28.2");
        assert!(version.removal_status().blocks_resolution());
    }

    #[test]
    fn test_pypi_package_metadata_trait() {
        let pkg = PypiPackage {
            name: "flask".into(),
            summary: Some("A micro web framework".into()),
            project_urls: vec![
                (
                    "Documentation".into(),
                    "https://flask.palletsprojects.com/".into(),
                ),
                (
                    "Repository".into(),
                    "https://github.com/pallets/flask".into(),
                ),
            ],
            latest_version: "3.0.0".into(),
        };

        assert_eq!(pkg.name(), "flask");
        assert_eq!(pkg.description(), Some("A micro web framework"));
        assert_eq!(pkg.repository(), Some("https://github.com/pallets/flask"));
        assert_eq!(
            pkg.documentation(),
            Some("https://flask.palletsprojects.com/")
        );
        assert_eq!(pkg.latest_version(), "3.0.0");
    }

    #[test]
    fn test_package_url_fallbacks() {
        let pkg = PypiPackage {
            name: "test".into(),
            summary: None,
            project_urls: vec![
                ("Homepage".into(), "https://example.com".into()),
                ("Source".into(), "https://github.com/test/test".into()),
            ],
            latest_version: "1.0.0".into(),
        };

        assert_eq!(pkg.repository(), Some("https://github.com/test/test"));
        assert_eq!(pkg.documentation(), Some("https://example.com"));
    }
}
