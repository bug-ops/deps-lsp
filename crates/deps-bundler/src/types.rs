//! Domain types for Bundler dependencies.

use deps_core::position::Range;

/// Parsed dependency from Gemfile with position tracking.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundlerDependency {
    /// Gem name.
    pub name: deps_core::PackageName,
    /// Document range of the gem name, for hover/diagnostic positioning.
    pub name_range: Range,
    /// Version requirement, if the `Gemfile` specifies one.
    pub version_req: Option<deps_core::VersionReq>,
    /// Document range of the version requirement string.
    pub version_range: Option<Range>,
    /// Raw source text spanned by `version_range`, when it differs from `version_req` — set
    /// only for a multi-constraint declaration (`gem "x", ">= 1.0", "< 2.0"`, #1366), where
    /// `version_req` is the `", "`-joined comparator (`">= 1.0, < 2.0"`) but `version_range`
    /// spans the raw multi-literal text including the quotes/comma between constraints. See
    /// [`deps_core::Dependency::version_literal`]'s doc for why the two can diverge and what
    /// this feeds (the literal-span guard shared by code actions/completion).
    pub version_literal: Option<String>,
    /// Which `Gemfile` group this gem was declared under.
    pub group: DependencyGroup,
    /// Where this gem resolves from (rubygems, git, path, etc.).
    pub source: DependencySource,
    /// Platform constraints from a `platforms:` argument, if any.
    pub platforms: Vec<String>,
    /// The `require:` argument, if the gem specifies a custom require path.
    pub require: Option<String>,
    /// How [`Self::source`] was declared; tells a private `source ... do` block from a mirror.
    pub source_scope: SourceScope,
}

/// Where a gem's [`DependencySource`] came from in the `Gemfile`.
///
/// Only a [`DependencySource::CustomRegistry`] gem is told apart by it: a top-level or
/// per-gem `source` replaces rubygems.org (a mirror), while a `source "..." do` block is the
/// documented way to pull specific gems from a private server (#2377).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SourceScope {
    /// A file-level `source` line, an inline `source:` option, or the implicit default.
    #[default]
    File,
    /// An enclosing `source "..." do ... end` block.
    Block,
}

pub use deps_core::parser::DependencySource;

/// Gem group classification.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum DependencyGroup {
    /// No explicit group (runtime dependency)
    #[default]
    Default,
    /// :development group
    Development,
    /// :test group
    Test,
    /// :production group
    Production,
    /// Custom group name
    Custom(String),
}

/// Version information for a gem from rubygems.org.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct BundlerVersion {
    /// The parsed version number.
    pub number: deps_core::ConcreteVersion,
    /// Whether rubygems.org marks this version as a prerelease.
    pub prerelease: bool,
    /// Whether this version has been yanked from rubygems.org.
    pub yanked: bool,
    /// Publish timestamp, parsed eagerly from the API's `created_at` field.
    ///
    /// `None` when the response omits it or the value fails to parse as
    /// RFC 3339 — degrades gracefully, per
    /// [US-003](https://github.com/bug-ops/deps-lsp/issues/145).
    pub published_at: Option<deps_core::PublishTime>,
    /// Target platform string (e.g. `"ruby"`, `"x86_64-linux"`).
    pub platform: String,
}

impl BundlerVersion {
    /// Returns true if this is a stable (non-prerelease) version.
    pub fn is_stable(&self) -> bool {
        !self.prerelease && !self.yanked
    }
}

/// Gem metadata from rubygems.org.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct GemInfo {
    /// Gem name.
    pub name: deps_core::PackageName,
    /// Short gem description.
    pub info: Option<String>,
    /// Homepage URL.
    pub homepage_uri: Option<String>,
    /// Source repository URL.
    pub source_code_uri: Option<String>,
    /// Documentation URL.
    pub documentation_uri: Option<String>,
    /// Latest published version.
    pub version: deps_core::ConcreteVersion,
    /// SPDX license identifiers declared for this gem.
    pub licenses: Vec<String>,
    /// Author names, as a single comma-separated string.
    pub authors: Option<String>,
    /// Total download count reported by rubygems.org.
    pub downloads: u64,
}

impl GemInfo {
    /// Constructs a `GemInfo` from its required fields, with every other field left at its
    /// empty/default value — chain the corresponding `with_*` setters to attach them.
    ///
    /// Needed because [`Self`] is `#[non_exhaustive]`: a struct literal only works inside
    /// this crate, so every other crate must go through this constructor instead.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_bundler::types::GemInfo;
    ///
    /// let gem = GemInfo::new(deps_core::PackageName::new("rails"), "7.1.0".into())
    ///     .with_info("Full-stack web application framework")
    ///     .with_downloads(500_000_000);
    ///
    /// assert_eq!(gem.name, "rails");
    /// assert_eq!(gem.downloads, 500_000_000);
    /// ```
    #[must_use]
    pub const fn new(name: deps_core::PackageName, version: deps_core::ConcreteVersion) -> Self {
        Self {
            name,
            info: None,
            homepage_uri: None,
            source_code_uri: None,
            documentation_uri: None,
            version,
            licenses: Vec::new(),
            authors: None,
            downloads: 0,
        }
    }

    /// Attaches a short gem description. See [`Self::info`].
    #[must_use]
    pub fn with_info(mut self, info: impl Into<String>) -> Self {
        self.info = Some(info.into());
        self
    }

    /// Attaches the homepage URL. See [`Self::homepage_uri`].
    #[must_use]
    pub fn with_homepage_uri(mut self, homepage_uri: impl Into<String>) -> Self {
        self.homepage_uri = Some(homepage_uri.into());
        self
    }

    /// Attaches the source repository URL. See [`Self::source_code_uri`].
    #[must_use]
    pub fn with_source_code_uri(mut self, source_code_uri: impl Into<String>) -> Self {
        self.source_code_uri = Some(source_code_uri.into());
        self
    }

    /// Attaches the documentation URL. See [`Self::documentation_uri`].
    #[must_use]
    pub fn with_documentation_uri(mut self, documentation_uri: impl Into<String>) -> Self {
        self.documentation_uri = Some(documentation_uri.into());
        self
    }

    /// Attaches the SPDX license identifiers declared for this gem. See [`Self::licenses`].
    #[must_use]
    pub fn with_licenses(mut self, licenses: Vec<String>) -> Self {
        self.licenses = licenses;
        self
    }

    /// Attaches the author names. See [`Self::authors`].
    #[must_use]
    pub fn with_authors(mut self, authors: impl Into<String>) -> Self {
        self.authors = Some(authors.into());
        self
    }

    /// Attaches the total download count. See [`Self::downloads`].
    #[must_use]
    pub const fn with_downloads(mut self, downloads: u64) -> Self {
        self.downloads = downloads;
        self
    }
}

fn dependency_kind(dependency: &BundlerDependency) -> Option<deps_core::DependencyKind> {
    match &dependency.group {
        DependencyGroup::Default | DependencyGroup::Production => {
            Some(deps_core::DependencyKind::Normal)
        }
        DependencyGroup::Development | DependencyGroup::Test => {
            Some(deps_core::DependencyKind::Development)
        }
        DependencyGroup::Custom(_) => None,
    }
}

deps_core::impl_dependency!(BundlerDependency {
    name: name,
    name_range: name_range,
    version: version_req,
    version_range: version_range,
    source: source,
    version_literal: version_literal,
    kind: dependency_kind,
});

/// Builds a neutral dependency for the cross-ecosystem `non_public_route` guard; see
/// [`ProbeDependency`](deps_core::lsp_helpers::ProbeDependency).
impl deps_core::lsp_helpers::ProbeDependency for BundlerDependency {
    fn probe(name: deps_core::PackageName, source: deps_core::parser::DependencySource) -> Self {
        Self {
            name,
            name_range: Range::default(),
            version_req: None,
            version_range: None,
            version_literal: None,
            group: DependencyGroup::default(),
            source,
            platforms: Vec::new(),
            require: None,
            source_scope: SourceScope::default(),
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

    fn create_test_dependency(source: DependencySource) -> BundlerDependency {
        BundlerDependency {
            name: "test_gem".into(),
            name_range: Range::new(Position::new(1, 5), Position::new(1, 13)),
            version_req: Some("~> 1.0".into()),
            version_range: Some(Range::new(Position::new(1, 17), Position::new(1, 23))),
            version_literal: None,
            group: DependencyGroup::Default,
            source,
            platforms: vec![],
            require: None,
            source_scope: SourceScope::default(),
        }
    }

    #[test]
    fn test_dependency_source_variants() {
        let registry = DependencySource::Registry;
        let git = DependencySource::Git {
            url: "https://github.com/rails/rails".into(),
            rev: Some("main".into()),
        };
        let path = DependencySource::Path {
            path: "../local".into(),
        };
        let custom = DependencySource::CustomRegistry {
            url: "https://custom.gem.source".into(),
        };

        assert!(registry.is_registry());
        assert!(!git.is_registry());
        assert!(!path.is_registry());
        assert!(custom.is_registry());
    }

    #[test]
    fn test_dependency_group_variants() {
        let default = DependencyGroup::Default;
        let dev = DependencyGroup::Development;
        let test = DependencyGroup::Test;
        let prod = DependencyGroup::Production;
        let custom = DependencyGroup::Custom("staging".into());

        assert_matches!(default, DependencyGroup::Default);
        assert_matches!(dev, DependencyGroup::Development);
        assert_matches!(test, DependencyGroup::Test);
        assert_matches!(prod, DependencyGroup::Production);
        assert_matches!(custom, DependencyGroup::Custom(_));
    }

    #[test]
    fn test_dependency_group_default() {
        let group = DependencyGroup::default();
        assert_matches!(group, DependencyGroup::Default);
    }

    #[test]
    fn test_bundler_version_prerelease() {
        let version = BundlerVersion {
            number: "7.1.0.beta1".into(),
            prerelease: true,
            yanked: false,
            published_at: None,
            platform: "ruby".into(),
        };

        assert!(version.prerelease);
        assert!(!version.is_stable());
    }

    #[test]
    fn test_bundler_version_yanked() {
        let version = BundlerVersion {
            number: "1.0.0".into(),
            prerelease: false,
            yanked: true,
            published_at: None,
            platform: "ruby".into(),
        };

        assert!(version.yanked);
        assert!(!version.is_stable());
    }

    #[test]
    fn test_bundler_dependency_trait() {
        use deps_core::Dependency;

        let dep = BundlerDependency {
            name: "rails".into(),
            name_range: Range::new(Position::new(1, 5), Position::new(1, 10)),
            version_req: Some("~> 7.0".into()),
            version_range: Some(Range::new(Position::new(1, 14), Position::new(1, 20))),
            version_literal: None,
            group: DependencyGroup::Default,
            source: DependencySource::Registry,
            platforms: vec![],
            require: None,
            source_scope: SourceScope::default(),
        };

        assert_eq!(dep.name(), "rails");
        assert_eq!(
            dep.version_requirement().map(deps_core::VersionReq::as_str),
            Some("~> 7.0")
        );
    }

    #[test]
    fn test_dependency_info_trait_registry() {
        use deps_core::Dependency;

        let dep = create_test_dependency(DependencySource::Registry);
        assert_eq!(dep.name(), "test_gem");
        assert_eq!(dep.name_range().start.line, 1);
        assert_eq!(
            dep.version_requirement().map(deps_core::VersionReq::as_str),
            Some("~> 1.0")
        );
        assert!(dep.version_range().is_some());
        assert!(dep.features().is_empty());
        assert!(dep.source().is_registry());
    }

    #[test]
    fn test_dependency_info_trait_git() {
        use deps_core::Dependency;

        let dep = create_test_dependency(DependencySource::Git {
            url: "https://github.com/rails/rails".into(),
            rev: Some("abc123".into()),
        });

        match dep.source() {
            deps_core::parser::DependencySource::Git { url, rev } => {
                assert_eq!(url, "https://github.com/rails/rails");
                assert_eq!(rev, Some("abc123".to_string()));
            }
            _ => panic!("Expected Git source"),
        }
    }

    #[test]
    fn test_dependency_info_trait_path() {
        use deps_core::Dependency;

        let dep = create_test_dependency(DependencySource::Path {
            path: "../local_gem".into(),
        });

        match dep.source() {
            deps_core::parser::DependencySource::Path { path } => {
                assert_eq!(path, "../local_gem");
            }
            _ => panic!("Expected Path source"),
        }
    }

    #[test]
    fn test_dependency_info_trait_custom_source() {
        use deps_core::Dependency;

        let dep = create_test_dependency(DependencySource::CustomRegistry {
            url: "https://gems.example.com".into(),
        });

        assert!(dep.source().is_registry());
    }

    #[test]
    fn test_dependency_trait_source_conversions() {
        use deps_core::Dependency;

        let sources = vec![
            DependencySource::Registry,
            DependencySource::Git {
                url: "https://github.com/test/repo".into(),
                rev: Some("v1.0".into()),
            },
            DependencySource::Path {
                path: "./local".into(),
            },
            DependencySource::CustomRegistry {
                url: "https://custom.example.com".into(),
            },
        ];

        for source in sources {
            let dep = create_test_dependency(source);
            let _ = dep.source();
        }
    }

    #[test]
    fn test_dependency_without_version() {
        use deps_core::Dependency;

        let dep = BundlerDependency {
            name: "test".into(),
            name_range: Range::default(),
            version_req: None,
            version_range: None,
            version_literal: None,
            group: DependencyGroup::Default,
            source: DependencySource::Registry,
            platforms: vec![],
            require: None,
            source_scope: SourceScope::default(),
        };

        assert_eq!(dep.name(), "test");
        assert!(dep.version_requirement().is_none());
        assert!(dep.version_range().is_none());
    }

    #[test]
    fn test_version_trait_implementation() {
        use deps_core::Version;

        let version = BundlerVersion {
            number: "1.2.3".into(),
            prerelease: false,
            yanked: false,
            published_at: Some(deps_core::PublishTime::from_unix_secs(1_704_067_200)),
            platform: "ruby".into(),
        };

        assert_eq!(version.version_string(), "1.2.3");
        assert!(!version.removal_status().blocks_resolution());
        assert!(version.features().is_empty());
    }

    #[test]
    fn test_version_trait_yanked() {
        use deps_core::Version;

        let version = BundlerVersion {
            number: "1.0.0".into(),
            prerelease: false,
            yanked: true,
            published_at: None,
            platform: "ruby".into(),
        };

        assert!(version.removal_status().blocks_resolution());
    }

    #[test]
    fn test_metadata_trait_full() {
        use deps_core::Metadata;

        let gem = GemInfo {
            name: "rails".into(),
            info: Some("Full-stack web application framework".into()),
            homepage_uri: Some("https://rubyonrails.org".into()),
            source_code_uri: Some("https://github.com/rails/rails".into()),
            documentation_uri: Some("https://api.rubyonrails.org".into()),
            version: "7.0.8".into(),
            licenses: vec!["MIT".into()],
            authors: Some("DHH".into()),
            downloads: 500_000_000,
        };

        assert_eq!(gem.name(), "rails");
        assert_eq!(
            gem.description(),
            Some("Full-stack web application framework")
        );
        assert_eq!(gem.repository(), Some("https://github.com/rails/rails"));
        assert_eq!(gem.documentation(), Some("https://api.rubyonrails.org"));
        assert_eq!(gem.latest_version(), "7.0.8");
    }

    #[test]
    fn test_metadata_trait_minimal() {
        use deps_core::Metadata;

        let gem = GemInfo {
            name: "minimal".into(),
            info: None,
            homepage_uri: None,
            source_code_uri: None,
            documentation_uri: None,
            version: "0.1.0".into(),
            licenses: vec![],
            authors: None,
            downloads: 0,
        };

        assert_eq!(gem.name(), "minimal");
        assert!(gem.description().is_none());
        assert!(gem.repository().is_none());
        assert!(gem.documentation().is_none());
        assert_eq!(gem.latest_version(), "0.1.0");
    }

    #[test]
    fn test_gem_info_fields() {
        let gem = GemInfo {
            name: "test".into(),
            info: Some("Test gem".into()),
            homepage_uri: Some("https://example.com".into()),
            source_code_uri: Some("https://github.com/test/test".into()),
            documentation_uri: Some("https://docs.example.com".into()),
            version: "1.0.0".into(),
            licenses: vec!["MIT".into(), "Apache-2.0".into()],
            authors: Some("Test Author".into()),
            downloads: 1000,
        };

        assert_eq!(gem.licenses.len(), 2);
        assert_eq!(gem.authors, Some("Test Author".into()));
        assert_eq!(gem.downloads, 1000);
    }
}
