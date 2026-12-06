//! Domain types for Maven/pom.xml dependencies.

use deps_core::position::Range;

/// A single `<dependency>` declaration parsed from a `pom.xml`.
#[non_exhaustive]
#[derive(Clone, PartialEq, Eq, deps_core::redact_debug::RedactingDebug)]
pub struct MavenDependency {
    /// Maven `groupId`.
    #[redact(key)]
    pub group_id: String,
    /// Maven `artifactId`.
    #[redact(key)]
    pub artifact_id: String,
    /// Canonical identifier: "{groupId}:{artifactId}"
    #[raw]
    pub name: deps_core::PackageName,
    /// Document range of the coordinate, for hover/diagnostic positioning.
    #[raw]
    pub name_range: Range,
    /// Version requirement, if the `pom.xml` specifies one.
    #[raw]
    pub version_req: Option<deps_core::VersionReq>,
    /// Document range of the version string.
    #[raw]
    pub version_range: Option<Range>,
    /// Maven dependency scope (`compile`, `test`, `runtime`, etc.).
    #[raw]
    pub scope: MavenScope,
    /// Resolved source: `Path` for a `scope: system` dependency's `<systemPath>` (#1202, an
    /// explicit, per-dependency local-jar binding), or for a dependency whose jar is found at
    /// the standard Maven repository layout under a declared `<repositories>/<repository>
    /// <url>file://...</url>` directory (#1503, a per-package filesystem probe — Maven's
    /// `<repository>` element has no per-package binding to key off of directly, so this
    /// probes each dependency individually instead of reclassifying the whole document).
    /// `Registry` otherwise.
    #[raw]
    pub source: deps_core::parser::DependencySource,
    /// How the version is spelled when the manifest text is not the version itself.
    #[raw]
    pub indirect_version: Option<deps_core::IndirectVersion>,
}

/// Maven dependency scope (the `<scope>` element).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum MavenScope {
    /// Default scope: available in all classpaths, propagated to dependents.
    #[default]
    Compile,
    /// Available only for test compilation and execution.
    Test,
    /// Required at runtime but not for compilation.
    Runtime,
    /// Expected to be provided by the JDK or a container at runtime.
    Provided,
    /// System-path dependency (deprecated by Maven, but still declarable).
    System,
    /// Imports the dependency management section of another POM (BOM).
    Import,
}

impl std::str::FromStr for MavenScope {
    type Err = std::convert::Infallible;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        Ok(match s.to_lowercase().as_str() {
            "test" => Self::Test,
            "runtime" => Self::Runtime,
            "provided" => Self::Provided,
            "system" => Self::System,
            "import" => Self::Import,
            _ => Self::Compile,
        })
    }
}

/// A single published version of a Maven artifact.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct MavenVersion {
    /// The parsed version number.
    pub version: deps_core::ConcreteVersion,
    /// When this version was published, from the `repo1.maven.org` directory listing.
    ///
    /// `None` whenever the listing could not be fetched or parsed (Google Maven and the
    /// Gradle Plugin Portal never carry a date, and the fetch is disabled by
    /// `FreshnessSettings::Disabled`) — this is graceful degradation, not an error.
    pub published_at: Option<deps_core::PublishTime>,
}

impl MavenVersion {
    /// Constructs a `MavenVersion` from its required field, with [`Self::published_at`]
    /// left `None` — chain [`Self::with_published_at`] to attach it.
    ///
    /// Needed because [`Self`] is `#[non_exhaustive]`: a struct literal only works inside
    /// this crate, so every other crate — including `deps-gradle`, which reuses this type
    /// as `GradleVersion` — must go through this constructor instead.
    ///
    /// # Arguments
    ///
    /// * `version` - The parsed version number
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_maven::types::MavenVersion;
    ///
    /// let version = MavenVersion::new("3.2.0".into());
    /// assert_eq!(version.version.as_str(), "3.2.0");
    /// ```
    #[must_use]
    pub const fn new(version: deps_core::ConcreteVersion) -> Self {
        Self {
            version,
            published_at: None,
        }
    }

    /// Attaches the publish timestamp. See [`Self::published_at`].
    #[must_use]
    pub const fn with_published_at(mut self, published_at: deps_core::PublishTime) -> Self {
        self.published_at = Some(published_at);
        self
    }
}

/// Artifact metadata as returned by Maven Central's search API.
#[non_exhaustive]
#[derive(Clone, deps_core::redact_debug::RedactingDebug)]
pub struct ArtifactInfo {
    /// Maven `groupId`.
    #[redact(key)]
    pub group_id: String,
    /// Maven `artifactId`.
    #[redact(key)]
    pub artifact_id: String,
    /// "{groupId}:{artifactId}"
    #[raw]
    pub name: deps_core::PackageName,
    /// Short artifact description, if available.
    #[raw]
    pub description: Option<String>,
    /// Latest published version.
    #[raw]
    pub latest_version: deps_core::ConcreteVersion,
    /// Source repository URL, if known.
    #[raw]
    pub repository: Option<String>,
}

impl ArtifactInfo {
    /// Constructs an `ArtifactInfo` from its required fields, with [`Self::description`] and
    /// [`Self::repository`] left `None` — chain [`Self::with_description`] and/or
    /// [`Self::with_repository`] to attach them.
    ///
    /// Needed because [`Self`] is `#[non_exhaustive]`: a struct literal only works inside
    /// this crate, so every other crate must go through this constructor instead.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_maven::types::ArtifactInfo;
    ///
    /// let info = ArtifactInfo::new(
    ///     "com.google.guava".into(),
    ///     "guava".into(),
    ///     deps_core::PackageName::new("com.google.guava:guava"),
    ///     "33.0.0-jre".into(),
    /// )
    /// .with_description("Google core libraries for Java")
    /// .with_repository("https://github.com/google/guava");
    ///
    /// assert_eq!(info.group_id, "com.google.guava");
    /// ```
    #[must_use]
    pub const fn new(
        group_id: String,
        artifact_id: String,
        name: deps_core::PackageName,
        latest_version: deps_core::ConcreteVersion,
    ) -> Self {
        Self {
            group_id,
            artifact_id,
            name,
            description: None,
            latest_version,
            repository: None,
        }
    }

    /// Attaches a short artifact description. See [`Self::description`].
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
}

fn dependency_kind(dependency: &MavenDependency) -> Option<deps_core::DependencyKind> {
    match dependency.scope {
        MavenScope::Compile | MavenScope::Runtime | MavenScope::Provided | MavenScope::System => {
            Some(deps_core::DependencyKind::Normal)
        }
        MavenScope::Test => Some(deps_core::DependencyKind::Development),
        MavenScope::Import => None,
    }
}

impl deps_core::Dependency for MavenDependency {
    fn name(&self) -> &deps_core::PackageName {
        &self.name
    }

    fn name_range(&self) -> deps_core::position::Range {
        self.name_range
    }

    fn version_requirement(&self) -> Option<&deps_core::VersionReq> {
        self.version_req.as_ref()
    }

    fn version_range(&self) -> Option<deps_core::position::Range> {
        self.version_range
    }

    fn source(&self) -> deps_core::parser::DependencySource {
        self.source.clone()
    }

    fn kind(&self) -> Option<deps_core::DependencyKind> {
        dependency_kind(self)
    }

    fn indirect_version(&self) -> Option<deps_core::IndirectVersion> {
        self.indirect_version
    }
}

impl deps_core::Version for MavenVersion {
    fn version_string(&self) -> &deps_core::ConcreteVersion {
        &self.version
    }

    // No `removal_status` override: Maven Central does not support version
    // retraction, so the default `RemovalStatus::Available` is correct.
    fn is_prerelease(&self) -> bool {
        crate::version::is_prerelease(self.version.as_str())
    }

    fn features(&self) -> Vec<String> {
        vec![]
    }

    fn published_at(&self) -> Option<deps_core::PublishTime> {
        self.published_at
    }
}

impl deps_core::Metadata for ArtifactInfo {
    fn name(&self) -> &deps_core::PackageName {
        &self.name
    }

    fn description(&self) -> Option<&str> {
        self.description.as_deref()
    }

    fn repository(&self) -> Option<&str> {
        self.repository.as_deref()
    }

    fn documentation(&self) -> Option<&str> {
        None
    }

    fn latest_version(&self) -> &deps_core::ConcreteVersion {
        &self.latest_version
    }
}

/// Builds a neutral dependency for the cross-ecosystem `non_public_route` guard; see
/// [`ProbeDependency`](deps_core::lsp_helpers::ProbeDependency).
impl deps_core::lsp_helpers::ProbeDependency for MavenDependency {
    fn probe(name: deps_core::PackageName, source: deps_core::parser::DependencySource) -> Self {
        let (group_id, artifact_id) = name.as_str().split_once(':').map_or_else(
            || (name.as_str().to_owned(), String::new()),
            |(group, artifact)| (group.to_owned(), artifact.to_owned()),
        );
        Self {
            group_id,
            artifact_id,
            name,
            name_range: Range::default(),
            version_req: None,
            version_range: None,
            scope: MavenScope::default(),
            source,
            indirect_version: None,
        }
    }

    fn route_probes(_name: deps_core::PackageName) -> Vec<Self> {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use deps_core::position::Position;
    use std::assert_matches;

    fn test_dep() -> MavenDependency {
        MavenDependency {
            group_id: "org.apache.commons".into(),
            artifact_id: "commons-lang3".into(),
            name: "org.apache.commons:commons-lang3".into(),
            name_range: Range::new(Position::new(5, 4), Position::new(5, 17)),
            version_req: Some("3.14.0".into()),
            version_range: Some(Range::new(Position::new(7, 13), Position::new(7, 19))),
            scope: MavenScope::Compile,
            source: deps_core::parser::DependencySource::Registry,
            indirect_version: None,
        }
    }

    #[test]
    fn test_scope_variants() {
        use std::str::FromStr;
        assert_matches!("test".parse::<MavenScope>().unwrap(), MavenScope::Test);
        assert_matches!(
            "runtime".parse::<MavenScope>().unwrap(),
            MavenScope::Runtime
        );
        assert_matches!(
            "provided".parse::<MavenScope>().unwrap(),
            MavenScope::Provided
        );
        assert_matches!("system".parse::<MavenScope>().unwrap(), MavenScope::System);
        assert_matches!("import".parse::<MavenScope>().unwrap(), MavenScope::Import);
        assert_matches!(
            "compile".parse::<MavenScope>().unwrap(),
            MavenScope::Compile
        );
        assert_matches!(
            "unknown".parse::<MavenScope>().unwrap(),
            MavenScope::Compile
        );
        let _ = MavenScope::from_str; // ensure trait is accessible
    }

    #[test]
    fn test_scope_default() {
        assert_matches!(MavenScope::default(), MavenScope::Compile);
    }

    #[test]
    fn test_dependency_trait() {
        use deps_core::Dependency;

        let dep = test_dep();
        assert_eq!(dep.name(), "org.apache.commons:commons-lang3");
        assert_eq!(
            dep.version_requirement().map(deps_core::VersionReq::as_str),
            Some("3.14.0")
        );
        assert!(dep.features().is_empty());
        assert_matches!(dep.source(), deps_core::parser::DependencySource::Registry);
    }

    #[test]
    fn test_dependency_info_trait() {
        use deps_core::Dependency;

        let dep = test_dep();
        assert_eq!(dep.name(), "org.apache.commons:commons-lang3");
        assert!(dep.version_range().is_some());
        assert_matches!(dep.source(), deps_core::parser::DependencySource::Registry);
    }

    #[test]
    fn test_dependency_without_version() {
        use deps_core::Dependency;

        let dep = MavenDependency {
            group_id: "com.example".into(),
            artifact_id: "test".into(),
            name: "com.example:test".into(),
            name_range: Range::default(),
            version_req: None,
            version_range: None,
            scope: MavenScope::Compile,
            source: deps_core::parser::DependencySource::Registry,
            indirect_version: None,
        };
        assert!(dep.version_requirement().is_none());
        assert!(dep.version_range().is_none());
    }

    #[test]
    fn test_version_trait() {
        use deps_core::Version;

        let ver = MavenVersion {
            version: "3.14.0".into(),
            published_at: Some(deps_core::PublishTime::from_unix_secs(1_699_000_000)),
        };
        assert_eq!(ver.version_string(), "3.14.0");
        assert!(!ver.removal_status().blocks_resolution());
        assert!(!ver.is_prerelease());
        assert!(ver.features().is_empty());
        assert_eq!(
            ver.published_at(),
            Some(deps_core::PublishTime::from_unix_secs(1_699_000_000))
        );
    }

    #[test]
    fn test_version_prerelease() {
        use deps_core::Version;

        let ver = MavenVersion {
            version: "1.0.0-SNAPSHOT".into(),
            published_at: None,
        };
        assert!(ver.is_prerelease());

        let ver = MavenVersion {
            version: "2.0.0-M1".into(),
            published_at: None,
        };
        assert!(ver.is_prerelease());
    }

    #[test]
    fn test_metadata_trait() {
        use deps_core::Metadata;

        let info = ArtifactInfo {
            group_id: "org.apache.commons".into(),
            artifact_id: "commons-lang3".into(),
            name: deps_core::PackageName::new("org.apache.commons:commons-lang3"),
            description: Some("Apache Commons Lang".into()),
            latest_version: "3.14.0".into(),
            repository: None,
        };
        assert_eq!(info.name(), "org.apache.commons:commons-lang3");
        assert_eq!(info.description(), Some("Apache Commons Lang"));
        assert_eq!(info.latest_version(), "3.14.0");
        assert!(info.repository().is_none());
        assert!(info.documentation().is_none());
    }

    #[test]
    fn test_maven_dependency_debug_redacts_credential_shaped_group_id() {
        let dep = MavenDependency {
            group_id: "org.example:secretA@hostA.internal".into(),
            artifact_id: "artifact:secretB@hostB.internal".into(),
            name: "org.example:artifact".into(),
            name_range: Range::default(),
            version_req: None,
            version_range: None,
            scope: MavenScope::Compile,
            source: deps_core::parser::DependencySource::Registry,
            indirect_version: None,
        };
        let rendered = format!("{dep:?}");
        assert!(!rendered.contains("secretA"));
        assert!(!rendered.contains("secretB"));
        assert!(rendered.contains(r#"group_id: "***@hostA.internal""#));
        assert!(rendered.contains(r#"artifact_id: "***@hostB.internal""#));
    }

    #[test]
    fn test_artifact_info_debug_redacts_credential_shaped_group_id() {
        let info = ArtifactInfo {
            group_id: "org.example:secretA@hostA.internal".into(),
            artifact_id: "artifact:secretB@hostB.internal".into(),
            name: deps_core::PackageName::new("org.example:artifact"),
            description: None,
            latest_version: "1.0.0".into(),
            repository: None,
        };
        let rendered = format!("{info:?}");
        assert!(!rendered.contains("secretA"));
        assert!(!rendered.contains("secretB"));
        assert!(rendered.contains(r#"group_id: "***@hostA.internal""#));
        assert!(rendered.contains(r#"artifact_id: "***@hostB.internal""#));
    }
}
