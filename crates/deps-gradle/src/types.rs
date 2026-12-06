//! Domain types for Gradle dependencies.

use deps_core::position::Range;

pub use deps_maven::MavenVersion as GradleVersion;

/// A single dependency declaration parsed from a Gradle build script.
#[non_exhaustive]
#[derive(Clone, PartialEq, Eq, deps_core::redact_debug::RedactingDebug)]
pub struct GradleDependency {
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
    /// Version requirement, if the build script specifies one.
    #[raw]
    pub version_req: Option<deps_core::VersionReq>,
    /// Document range of the version string.
    #[raw]
    pub version_range: Option<Range>,
    /// Gradle configuration (e.g. "implementation", "api", "testImplementation")
    #[raw]
    pub configuration: String,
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
        configuration_kind(&self.configuration)
    }

    fn indirect_version(&self) -> Option<deps_core::IndirectVersion> {
        self.indirect_version
    }
}

/// Whether a camelCase configuration name has a standalone `test` word (`testImplementation`,
/// `androidTestImplementation`), so a name that merely contains the letters (`latestApi`) is
/// not a test configuration.
fn has_test_word(configuration: &str) -> bool {
    let mut word = String::new();
    let mut previous_lower_or_digit = false;
    for ch in configuration.chars().chain(std::iter::once('_')) {
        let boundary =
            !ch.is_ascii_alphanumeric() || (ch.is_ascii_uppercase() && previous_lower_or_digit);
        if boundary {
            if word.eq_ignore_ascii_case("test") {
                return true;
            }
            word.clear();
        }
        if ch.is_ascii_alphanumeric() {
            word.push(ch);
        }
        previous_lower_or_digit = ch.is_ascii_lowercase() || ch.is_ascii_digit();
    }
    false
}

/// Classifies a Gradle configuration name, checked in this order: a configuration with a
/// `test` word is development, build-time classpaths are build, the common production
/// configurations (matched case-insensitively) are normal, anything else is unknown.
fn configuration_kind(configuration: &str) -> Option<deps_core::DependencyKind> {
    use deps_core::DependencyKind;
    let name = configuration.to_ascii_lowercase();
    if has_test_word(configuration) {
        Some(DependencyKind::Development)
    } else if name.contains("classpath")
        || ["annotationprocessor", "kapt", "ksp"]
            .iter()
            .any(|prefix| name.starts_with(prefix))
    {
        Some(DependencyKind::Build)
    } else if [
        "implementation",
        "api",
        "compileonly",
        "runtimeonly",
        "compile",
        "runtime",
    ]
    .iter()
    .any(|suffix| name.ends_with(suffix))
    {
        Some(DependencyKind::Normal)
    } else {
        None
    }
}

/// Builds a neutral dependency for the cross-ecosystem `non_public_route` guard; see
/// [`ProbeDependency`](deps_core::lsp_helpers::ProbeDependency).
impl deps_core::lsp_helpers::ProbeDependency for GradleDependency {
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
            configuration: String::from("implementation"),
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
            ("custom", None),
        ];
        for (configuration, expected) in rows {
            assert_eq!(
                configuration_kind(configuration),
                expected,
                "{configuration}"
            );
        }
    }

    fn test_dep() -> GradleDependency {
        GradleDependency {
            group_id: "org.springframework.boot".into(),
            artifact_id: "spring-boot-starter".into(),
            name: "org.springframework.boot:spring-boot-starter".into(),
            name_range: Range::new(Position::new(5, 4), Position::new(5, 30)),
            version_req: Some("3.2.0".into()),
            version_range: Some(Range::new(Position::new(5, 35), Position::new(5, 40))),
            configuration: "implementation".into(),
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
            group_id: "com.example".into(),
            artifact_id: "test".into(),
            name: "com.example:test".into(),
            name_range: Range::default(),
            version_req: None,
            version_range: None,
            configuration: "api".into(),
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
    fn test_gradle_dependency_debug_redacts_credential_shaped_group_id() {
        let dep = GradleDependency {
            group_id: "org.example:secretA@hostA.internal".into(),
            artifact_id: "artifact:secretB@hostB.internal".into(),
            name: "org.example:artifact".into(),
            name_range: Range::default(),
            version_req: None,
            version_range: None,
            configuration: "implementation".into(),
            source: deps_core::parser::DependencySource::Registry,
            lock_scope: deps_core::LockScope::Project,
            indirect_version: None,
        };
        let rendered = format!("{dep:?}");
        assert!(!rendered.contains("secretA"));
        assert!(!rendered.contains("secretB"));
        assert!(rendered.contains(r#"group_id: "***@hostA.internal""#));
        assert!(rendered.contains(r#"artifact_id: "***@hostB.internal""#));
    }
}
