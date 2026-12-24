//! Domain types for NuGet/.NET project dependencies.

use deps_core::position::Range;

/// Whether a NuGet manifest entry is governed by direct per-project versioning or
/// Central Package Management (CPM).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum PackageManagement {
    /// Version is managed in the manifest itself (`packages.config`, project without CPM, or
    /// `<ManagePackageVersionsCentrally>false</ManagePackageVersionsCentrally>`).
    #[default]
    Direct,
    /// Version is managed centrally via `Directory.Packages.props`.
    Central,
    /// Declared by an imported MSBuild file, so the manifest holds no text to edit.
    Inherited,
}

/// A single `PackageReference` / `PackageVersion` / `package` entry from a manifest.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NuGetDependency {
    /// Package name.
    pub name: deps_core::PackageName,
    /// Document range of the package name, for hover/diagnostic positioning.
    pub name_range: Range,
    /// Absent when the manifest omits an explicit version — central package management
    /// entries and unresolvable MSBuild property expressions (`$(...)`) both degrade to
    /// `None` rather than a bogus or unresolved-looking requirement.
    pub version_requirement: Option<deps_core::VersionReq>,
    /// Document range of the version string.
    pub version_range: Option<Range>,
    /// Resolved against the manifest's `NuGet.Config` `<packageSources>`/
    /// `<packageSourceMapping>` (issue #523) by `NuGetEcosystem::parse_manifest`, after
    /// parsing — every parser in `parser.rs` stays config-blind and always constructs this as
    /// `DependencySource::Registry`.
    pub source: deps_core::parser::DependencySource,
    /// How the `NuGet.Config` feed configuration routed this dependency; `None` when it stayed
    /// on plain public nuget.org.
    pub(crate) feed_route: Option<NuGetFeedRoute>,
    /// `Some` when the item's `Version` is conditional or declared more than once: this
    /// dependency is one of several candidates for the same package, so a bulk update must
    /// not collapse them into one version. Per-position actions may still rewrite it.
    pub(crate) rewrite_restriction: Option<deps_core::RewriteRestriction>,
    /// Whether the version range holds the version text.
    pub(crate) version_site: VersionSite,
    /// Whether this entry is governed by Central Package Management (`Central`) or direct
    /// per-file versioning (`Direct`).
    pub(crate) management: PackageManagement,
    /// How the version is spelled when the manifest text is not the version itself.
    pub(crate) indirect_version: Option<deps_core::IndirectVersion>,
}

/// How a `NuGet.Config` routes a dependency away from the public nuget.org feed.
///
/// Every route makes the skipped OSV scan a reported coverage gap: a plain chain as an
/// unverified mirror (#1947, #2372), a `<packageSourceMapping>` group as a private registry
/// (#2423).
///
/// # Examples
///
/// ```
/// use deps_nuget::types::NuGetFeedRoute;
///
/// assert_ne!(NuGetFeedRoute::ReplacesPublic, NuGetFeedRoute::SupplementsPublic);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NuGetFeedRoute {
    /// A plain source chain with no implicit nuget.org fallback and no nuget.org hop
    /// (`<clear/>` or `<remove key="nuget.org"/>` merged root to leaf): plausibly an
    /// unverified mirror of nuget.org.
    ReplacesPublic,
    /// A plain source chain that still contains nuget.org, implicitly or explicitly.
    SupplementsPublic,
    /// A `<packageSourceMapping>` group routed the package to its own sources.
    Mapped,
}

impl NuGetFeedRoute {
    pub(crate) const ALL: [Self; 3] = [Self::ReplacesPublic, Self::SupplementsPublic, Self::Mapped];
}

const _: fn(NuGetFeedRoute) = |route| match route {
    NuGetFeedRoute::ReplacesPublic | NuGetFeedRoute::SupplementsPublic | NuGetFeedRoute::Mapped => {
    }
};

/// Where the text of a dependency's version is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum VersionSite {
    /// At the dependency's own version range.
    Literal,
    /// Not there: the range only anchors findings.
    Elsewhere,
    /// Nowhere in any manifest: the requirement is a lock file's resolved version.
    LockFile,
    /// Like [`Self::LockFile`], for an extra resolved version (another target framework) of a
    /// package whose own entry already carries the newer-version finding.
    LockFileSibling,
}

impl NuGetDependency {
    /// A package the manifest does not declare itself; the caller anchors it.
    pub(crate) fn inherited(name: &str, requirement: &str) -> Self {
        Self {
            name: name.into(),
            name_range: Range::default(),
            version_requirement: Some(requirement.into()),
            version_range: None,
            source: deps_core::parser::DependencySource::Registry,
            feed_route: None,
            rewrite_restriction: None,
            version_site: VersionSite::LockFile,
            management: PackageManagement::Inherited,
            indirect_version: None,
        }
    }

    /// Anchors the version findings of a dependency whose version text is not editable here
    /// (shared by an `Include` list, or in another file) on its own name range. Findings are
    /// told apart by range, and [`VersionSite::Elsewhere`] keeps every writer off the span.
    pub(crate) fn report_on_name(&mut self) {
        if self.version_site == VersionSite::Literal {
            self.version_site = VersionSite::Elsewhere;
        }
        self.version_range = self
            .version_requirement
            .is_some()
            .then_some(self.name_range);
        self.indirect_version = None;
    }

    /// How the `NuGet.Config` feed configuration routed this dependency, or `None` when it
    /// stayed on plain public nuget.org.
    #[must_use]
    pub const fn feed_route(&self) -> Option<NuGetFeedRoute> {
        self.feed_route
    }
}

// Implemented by hand rather than via `deps_core::impl_dependency!`: `rewrite_restriction()`
// is not expressible through the macro's fixed field set.
impl deps_core::Dependency for NuGetDependency {
    fn name(&self) -> &deps_core::PackageName {
        &self.name
    }

    fn name_range(&self) -> Range {
        self.name_range
    }

    fn version_requirement(&self) -> Option<&deps_core::VersionReq> {
        self.version_requirement.as_ref()
    }

    fn version_range(&self) -> Option<Range> {
        self.version_range
    }

    fn source(&self) -> deps_core::parser::DependencySource {
        self.source.clone()
    }

    fn kind(&self) -> Option<deps_core::DependencyKind> {
        deps_core::normal_kind(self)
    }

    fn rewrite_restriction(&self) -> Option<deps_core::RewriteRestriction> {
        use deps_core::RewriteRestriction;
        // No version and no property reference: the central file owns it.
        if self.management == PackageManagement::Central
            && self.version_requirement.is_none()
            && self.indirect_version.is_none()
            && self.rewrite_restriction != Some(RewriteRestriction::VersionSelector)
        {
            return Some(RewriteRestriction::CentralVersion);
        }
        match (self.version_site, self.rewrite_restriction) {
            // A superseded version is not even checked, wherever it is written.
            (
                VersionSite::Elsewhere | VersionSite::LockFile | VersionSite::LockFileSibling,
                Some(RewriteRestriction::VersionSelector),
            )
            | (VersionSite::Literal, _) => self.rewrite_restriction,
            (VersionSite::Elsewhere | VersionSite::LockFile | VersionSite::LockFileSibling, _) => {
                Some(RewriteRestriction::VersionElsewhere)
            }
        }
    }

    fn supports_single_file_rename(&self) -> bool {
        matches!(self.management, PackageManagement::Direct)
    }

    fn indirect_version(&self) -> Option<deps_core::IndirectVersion> {
        self.indirect_version
    }
}

/// A single version of a package, as returned by the NuGet flat-container endpoint.
///
/// Deliberately a single field. `removal_status` always reports `Available` (the
/// trait default, no override here) because the flat container carries no `listed`
/// flag — unlisted detection requires the registration hive and is deferred (spec
/// §1, follow-up D1) to hover-only enrichment.
///
/// Hand-writes `deps_core::Version` instead of using `impl_version!` because the macro's
/// `is_prerelease` cannot be overridden and the shared default (a keyword sniff for
/// `-alpha|-beta|-rc|-dev|-pre|-snapshot|-canary|-nightly`) does not recognize standard
/// .NET prerelease labels (`-rtm`, `-servicing.23`, `-CI-*`, `-final`, ...). This follows
/// the same precedent as `deps-maven`'s and `deps-go`'s hand-written `Version` impls for
/// ecosystems with a structural (non-keyword) prerelease convention.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct NuGetVersion {
    /// The parsed version number.
    pub version: deps_core::ConcreteVersion,
    /// Publish timestamp, populated only when `Registry::get_versions_with` is called with
    /// freshness enabled and the version was covered by the registration-hive walk.
    pub published_at: Option<deps_core::PublishTime>,
    /// This version's registration `catalogEntry.deprecation`, populated whenever the feed
    /// exposes a registration hive and the version was covered by the walk.
    ///
    /// `replacement` is set only from the structured `alternatePackage.id` and only for the
    /// public nuget.org feed.
    pub deprecation: Option<deps_core::Deprecation>,
}

impl deps_core::Version for NuGetVersion {
    fn version_string(&self) -> &deps_core::ConcreteVersion {
        &self.version
    }

    fn is_prerelease(&self) -> bool {
        crate::version::is_prerelease(self.version.as_str())
    }

    fn published_at(&self) -> Option<deps_core::PublishTime> {
        self.published_at
    }

    fn deprecation(&self) -> Option<&deps_core::Deprecation> {
        self.deprecation.as_ref()
    }
}

/// Package metadata from a NuGet search result.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct PackageInfo {
    /// Package name.
    pub name: deps_core::PackageName,
    /// Short package description.
    pub description: Option<String>,
    /// Source repository URL.
    pub repository: Option<String>,
    /// Documentation URL.
    pub documentation: Option<String>,
    /// Latest published version.
    pub latest_version: deps_core::ConcreteVersion,
}

impl PackageInfo {
    /// Constructs a `PackageInfo` from its required fields, with [`Self::description`],
    /// [`Self::repository`], and [`Self::documentation`] left `None` — chain the
    /// corresponding `with_*` setters to attach them.
    ///
    /// Needed because [`Self`] is `#[non_exhaustive]`: a struct literal only works inside
    /// this crate, so every other crate must go through this constructor instead.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_nuget::types::PackageInfo;
    ///
    /// let info = PackageInfo::new(deps_core::PackageName::new("Newtonsoft.Json"), "13.0.3".into())
    ///     .with_description("Popular high-performance JSON framework for .NET");
    ///
    /// assert_eq!(info.name, "Newtonsoft.Json");
    /// ```
    #[must_use]
    pub const fn new(
        name: deps_core::PackageName,
        latest_version: deps_core::ConcreteVersion,
    ) -> Self {
        Self {
            name,
            description: None,
            repository: None,
            documentation: None,
            latest_version,
        }
    }

    /// Attaches a short package description. See [`Self::description`].
    #[must_use]
    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    /// Attaches the source repository URL. See [`Self::repository`].
    #[must_use]
    pub fn with_repository(mut self, repository: impl Into<String>) -> Self {
        self.repository = Some(repository.into());
        self
    }

    /// Attaches the documentation URL. See [`Self::documentation`].
    #[must_use]
    pub fn with_documentation(mut self, documentation: impl Into<String>) -> Self {
        self.documentation = Some(documentation.into());
        self
    }
}

deps_core::impl_metadata!(PackageInfo {
    name: name,
    description: description,
    repository: repository,
    documentation: documentation,
    latest_version: latest_version,
});

/// Builds a neutral dependency for the cross-ecosystem `non_public_route` guard; see
/// [`ProbeDependency`](deps_core::lsp_helpers::ProbeDependency).
impl deps_core::lsp_helpers::ProbeDependency for NuGetDependency {
    fn probe(name: deps_core::PackageName, source: deps_core::parser::DependencySource) -> Self {
        Self {
            name,
            name_range: Range::default(),
            version_requirement: None,
            version_range: None,
            source,
            feed_route: None,
            rewrite_restriction: None,
            version_site: crate::types::VersionSite::Literal,
            management: PackageManagement::Direct,
            indirect_version: None,
        }
    }

    fn route_probes(name: deps_core::PackageName) -> Vec<Self> {
        NuGetFeedRoute::ALL
            .into_iter()
            .map(|route| Self {
                feed_route: Some(route),
                ..Self::probe(name.clone(), deps_core::parser::DependencySource::Registry)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use deps_core::position::Position;
    use std::assert_matches;

    fn test_dep() -> NuGetDependency {
        NuGetDependency {
            name: "Newtonsoft.Json".into(),
            name_range: Range::new(Position::new(2, 4), Position::new(2, 20)),
            version_requirement: Some("13.0.3".into()),
            version_range: Some(Range::new(Position::new(2, 30), Position::new(2, 36))),
            source: deps_core::parser::DependencySource::Registry,
            feed_route: None,
            rewrite_restriction: None,
            version_site: crate::types::VersionSite::Literal,
            management: PackageManagement::Direct,
            indirect_version: None,
        }
    }

    #[test]
    fn test_dependency_trait() {
        use deps_core::Dependency;

        let dep = test_dep();
        assert_eq!(dep.name(), "Newtonsoft.Json");
        assert_eq!(
            dep.version_requirement().map(deps_core::VersionReq::as_str),
            Some("13.0.3")
        );
        assert!(dep.features().is_empty());
        assert_matches!(dep.source(), deps_core::parser::DependencySource::Registry);
    }

    #[test]
    fn test_dependency_without_version() {
        use deps_core::Dependency;

        let dep = NuGetDependency {
            name: "MyCompany.Shared".into(),
            name_range: Range::default(),
            version_requirement: None,
            version_range: None,
            source: deps_core::parser::DependencySource::Registry,
            feed_route: None,
            rewrite_restriction: None,
            version_site: crate::types::VersionSite::Literal,
            management: PackageManagement::Direct,
            indirect_version: None,
        };
        assert!(dep.version_requirement().is_none());
        assert!(dep.version_range().is_none());
    }

    #[test]
    fn test_version_trait() {
        use deps_core::Version;

        let ver = NuGetVersion {
            version: "13.0.3".into(),
            published_at: None,
            deprecation: None,
        };
        assert_eq!(ver.version_string(), "13.0.3");
        assert!(!ver.removal_status().blocks_resolution());
        assert!(!ver.is_prerelease());
    }

    #[test]
    fn test_version_prerelease_dotnet_label() {
        use deps_core::Version;

        // Real .NET label that the shared keyword-sniff default would misclassify as stable.
        let ver = NuGetVersion {
            version: "13.0.0-rtm".into(),
            published_at: None,
            deprecation: None,
        };
        assert!(ver.is_prerelease());
        assert!(!ver.is_stable());
    }

    #[test]
    fn test_version_never_yanked() {
        use deps_core::Version;

        let ver = NuGetVersion {
            version: "1.0.0".into(),
            published_at: None,
            deprecation: None,
        };
        assert!(!ver.removal_status().blocks_resolution());
    }

    #[test]
    fn test_metadata_trait() {
        use deps_core::Metadata;

        let info = PackageInfo {
            name: "Newtonsoft.Json".into(),
            description: Some("Popular high-performance JSON framework".into()),
            repository: None,
            documentation: None,
            latest_version: "13.0.3".into(),
        };
        assert_eq!(info.name(), "Newtonsoft.Json");
        assert_eq!(
            info.description(),
            Some("Popular high-performance JSON framework")
        );
        assert_eq!(info.latest_version(), "13.0.3");
        assert!(info.repository().is_none());
    }
}
