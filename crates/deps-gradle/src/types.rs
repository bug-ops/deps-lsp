//! Domain types for Gradle dependencies.

use deps_core::position::Range;

pub use deps_maven::MavenVersion as GradleVersion;

/// A configuration name the parser recognizes (`implementation`, `kaptTest`, ...), classified
/// once when it is built.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigurationName {
    name: String,
    kind: deps_core::DependencyKind,
}

impl ConfigurationName {
    /// Returns `None` if `name` is not a Gradle dependency configuration.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        crate::parser::dependency_configuration_kind(name).map(|kind| Self {
            name: name.to_string(),
            kind,
        })
    }

    /// A name the build script declares a dependency under without it being a known
    /// configuration: a custom one, or the quoted or `add(...)` form.
    pub(crate) fn declared(name: &str) -> Self {
        Self::parse(name).unwrap_or_else(|| Self {
            name: name.to_string(),
            kind: crate::parser::custom_configuration_kind(name),
        })
    }

    /// The name as written in the build script.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.name
    }
}

/// Where a Gradle dependency was declared.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GradleConfiguration {
    /// A build script's `dependencies { }` entry.
    Declared(ConfigurationName),
    /// A `plugins { }` entry or a version catalog `[plugins]` entry.
    Plugin,
    /// A version catalog entry, which names no configuration.
    VersionCatalog,
}

impl GradleConfiguration {
    /// The configuration word: `"plugin"` for a plugin, empty for a catalog entry.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Declared(name) => name.as_str(),
            Self::Plugin => "plugin",
            Self::VersionCatalog => "",
        }
    }

    const fn kind(&self) -> Option<deps_core::DependencyKind> {
        match self {
            Self::Declared(name) => Some(name.kind),
            Self::Plugin | Self::VersionCatalog => None,
        }
    }
}

/// A single dependency declaration parsed from a Gradle build script.
#[non_exhaustive]
#[derive(Clone, PartialEq, Eq, deps_core::redact_debug::RedactingDebug)]
pub struct GradleDependency {
    /// Canonical identifier: "{groupId}:{artifactId}"
    #[redact(key)]
    pub name: deps_core::PackageName,
    /// Document range of the coordinate, for hover/diagnostic positioning.
    #[raw]
    pub name_range: Range,
    /// Version requirement, if the build script specifies one.
    #[raw]
    pub version_req: Option<deps_core::VersionReq>,
    /// Document range of the version string.
    #[raw]
    pub version_range: Option<Range>,
    /// Gradle configuration (e.g. "implementation", "api", "testImplementation")
    #[raw]
    pub configuration: GradleConfiguration,
    /// Resolved source (#1212): `Registry` unless a `repositories { }` block declares a
    /// repository whose `content { includeGroup(...) }` (or `includeGroupByRegex`/
    /// `includeModule`) restriction statically binds this dependency's group/module to it
    /// (see `parser::parse_repository_content_restrictions`). General-purpose `repositories
    /// { }` evaluation (an arbitrary repo with no content filter) has no static per-package
    /// binding in the Gradle DSL at all, so those stay `Registry`.
    #[raw]
    pub source: deps_core::parser::DependencySource,
    /// [`deps_core::LockScope::BuildScript`] for a dependency declared inside a `buildscript { }` block
    /// (locked in `buildscript-gradle.lockfile`), else [`deps_core::LockScope::Project`]. Set at parse
    /// time from the block's position, never from the configuration name.
    #[raw]
    pub lock_scope: deps_core::LockScope,
    /// How the version is spelled when the manifest text is not the version itself.
    #[raw]
    pub indirect_version: Option<deps_core::IndirectVersion>,
}

impl GradleDependency {
    /// Maven `groupId`: the part of [`Self::name`] before the first `:`.
    #[must_use]
    pub fn group_id(&self) -> &str {
        let name = self.name.as_str();
        name.split_once(':').map_or(name, |(group, _)| group)
    }

    /// Maven `artifactId`: the part of [`Self::name`] after the first `:`.
    #[must_use]
    pub fn artifact_id(&self) -> &str {
        self.name
            .as_str()
            .split_once(':')
            .map_or("", |(_, artifact)| artifact)
    }
}

impl deps_core::Dependency for GradleDependency {
    fn name(&self) -> &deps_core::PackageName {
        &self.name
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

    fn lock_scope(&self) -> deps_core::LockScope {
        self.lock_scope
    }

    fn kind(&self) -> Option<deps_core::DependencyKind> {
        self.configuration.kind()
    }

    fn indirect_version(&self) -> Option<deps_core::IndirectVersion> {
        self.indirect_version
    }
}

/// Builds a neutral dependency for the cross-ecosystem `non_public_route` guard; see
/// [`ProbeDependency`](deps_core::lsp_helpers::ProbeDependency).
impl deps_core::lsp_helpers::ProbeDependency for GradleDependency {
    fn probe(name: deps_core::PackageName, source: deps_core::parser::DependencySource) -> Self {
        Self {
            name,
            name_range: Range::default(),
            version_req: None,
            version_range: None,
            configuration: crate::types::GradleConfiguration::VersionCatalog,
            source,
            lock_scope: deps_core::LockScope::Project,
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

    #[test]
    fn configuration_kind_matches_test_as_a_word_not_a_substring() {
        use deps_core::DependencyKind::{Build, Development, Normal};

        let rows = [
            ("testImplementation", Some(Development)),
            ("testRuntimeOnly", Some(Development)),
            ("androidTestImplementation", Some(Development)),
            ("debugAndroidTestImplementation", Some(Development)),
            ("latestApi", Some(Normal)),
            ("contestImplementation", Some(Normal)),
            ("implementation", Some(Normal)),
            ("kapt", Some(Build)),
            ("annotationProcessor", Some(Build)),
            ("debugAnnotationProcessor", Some(Build)),
            ("provided", Some(Normal)),
            ("custom", None),
        ];
        for (configuration, expected) in rows {
            assert_eq!(
                crate::parser::dependency_configuration_kind(configuration),
                expected,
                "{configuration}"
            );
        }
    }

    fn test_dep() -> GradleDependency {
        GradleDependency {
            name: "org.springframework.boot:spring-boot-starter".into(),
            name_range: Range::new(Position::new(5, 4), Position::new(5, 30)),
            version_req: Some("3.2.0".into()),
            version_range: Some(Range::new(Position::new(5, 35), Position::new(5, 40))),
            configuration: crate::types::GradleConfiguration::Declared(
                crate::types::ConfigurationName::parse("implementation").unwrap(),
            ),
            source: deps_core::parser::DependencySource::Registry,
            lock_scope: deps_core::LockScope::Project,
            indirect_version: None,
        }
    }

    #[test]
    fn test_dependency_trait() {
        use deps_core::Dependency;

        let dep = test_dep();
        assert_eq!(dep.name(), "org.springframework.boot:spring-boot-starter");
        assert_eq!(
            dep.version_requirement().map(deps_core::VersionReq::as_str),
            Some("3.2.0")
        );
        assert!(dep.features().is_empty());
        assert_matches!(dep.source(), deps_core::parser::DependencySource::Registry);
    }

    #[test]
    fn test_dependency_info_trait() {
        use deps_core::Dependency;

        let dep = test_dep();
        assert_eq!(dep.name(), "org.springframework.boot:spring-boot-starter");
        assert!(dep.version_range().is_some());
        assert_matches!(dep.source(), deps_core::parser::DependencySource::Registry);
    }

    #[test]
    fn test_dependency_without_version() {
        use deps_core::Dependency;

        let dep = GradleDependency {
            name: "com.example:test".into(),
            name_range: Range::default(),
            version_req: None,
            version_range: None,
            configuration: crate::types::GradleConfiguration::Declared(
                crate::types::ConfigurationName::parse("api").unwrap(),
            ),
            source: deps_core::parser::DependencySource::Registry,
            lock_scope: deps_core::LockScope::Project,
            indirect_version: None,
        };
        assert!(dep.version_requirement().is_none());
        assert!(dep.version_range().is_none());
    }

    /// `GradleVersion` is a re-export of `deps_maven::MavenVersion` (see the `pub use` at
    /// the top of this module), not a type this crate defines — so `published_at` is wired
    /// by construction rather than by anything `deps-gradle` implements itself. This test
    /// exists so a future change that breaks the re-export (e.g. swapping it for a
    /// gradle-specific newtype) fails loudly here instead of silently losing freshness data.
    #[test]
    fn test_gradle_version_published_at_is_wired_through_the_maven_reexport() {
        use deps_core::Version;

        let published = deps_core::PublishTime::parse_rfc3339("2026-07-18T23:05:13Z").unwrap();
        let version = GradleVersion::new("3.2.0".into()).with_published_at(published);

        assert_eq!(version.published_at(), Some(published));
    }

    #[test]
    fn test_gradle_dependency_debug_redacts_credential_shaped_name() {
        let dep = GradleDependency {
            name: "artifact:secretB@hostB.internal".into(),
            ..test_dep()
        };
        let rendered = format!("{dep:?}");
        assert!(!rendered.contains("secretB"));
        assert!(rendered.contains("***@hostB.internal"));
    }
}
