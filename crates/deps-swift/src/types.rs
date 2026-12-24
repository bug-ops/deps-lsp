//! Swift/SPM dependency types.

use deps_core::parser::DependencySource;
use deps_core::position::Range;

use crate::scm::{SwiftOrigin, SwiftRequirementForm};

/// A repository URL exactly as `Package.swift` writes it, including scp-like `git@host:path`
/// forms that are not valid URLs. Its `Debug` output redacts credentials.
#[derive(Clone, PartialEq, Eq)]
pub struct RepositoryUrl(String);

impl RepositoryUrl {
    /// The URL as written. May carry a credential; never log it.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        &self.0
    }
}

impl<T: Into<String>> From<T> for RepositoryUrl {
    fn from(url: T) -> Self {
        Self(url.into())
    }
}

impl std::fmt::Debug for RepositoryUrl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        deps_core::redact::url_for_tracing(&self.0).fmt(f)
    }
}

/// Parsed dependency from Package.swift with position tracking.
///
/// Package names use `owner/repo` format derived from the Git URL.
/// Position tracking enables hover, completion, and inlay hints.
#[non_exhaustive]
#[derive(Clone, PartialEq, Eq, deps_core::redact_debug::RedactingDebug)]
pub struct SwiftDependency {
    /// Package identity: owner/repo (e.g. "apple/swift-nio"); `scope.name` for `id:` deps
    #[raw]
    pub name: deps_core::PackageName,
    /// LSP range of the URL string content (excluding quotes)
    #[raw]
    pub name_range: Range,
    /// Normalized version requirement or None for branch/revision/path deps
    #[raw]
    pub version_req: Option<deps_core::VersionReq>,
    /// LSP range of the version string content (excluding quotes), None for non-registry deps
    #[raw]
    pub version_range: Option<Range>,
    /// The bare literal text `version_range` spans (e.g. `"4.50.0"`), when it differs from
    /// `version_req` — every registry-form syntax synthesizes a comparator requirement
    /// (`.exact("4.50.0")` -> `"=4.50.0"`, `.upToNextMajor(from: "4.77.0")` ->
    /// `">=4.77.0, <5.0.0"`) that never matches the bare literal text at `version_range`.
    /// `None` for branch/revision/path deps, which have no `version_range` to guard.
    #[raw]
    pub version_literal: Option<String>,
    /// Repository URL as written in Package.swift; `None` for `id:` and `path:` deps
    #[raw]
    pub url: Option<RepositoryUrl>,
    /// Dependency source (registry, git, or path)
    #[raw]
    pub source: DependencySource,
    /// How the requirement is written; only a `Version` requirement can be swizzled to a
    /// registry identity
    #[raw]
    pub requirement_form: SwiftRequirementForm,
    /// Whether the manifest declares this identity or it was swapped in from a repository URL
    /// (`url` then still holds the URL as written)
    #[raw]
    pub(crate) origin: SwiftOrigin,
}

deps_core::impl_dependency!(SwiftDependency {
    name: name,
    name_range: name_range,
    version: version_req,
    version_range: version_range,
    source: source,
    version_literal: version_literal,
    kind: deps_core::normal_kind,
});

/// Version information for a Swift package (GitHub tag or SE-0292 registry release).
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct SwiftVersion {
    /// Semver version string (v prefix stripped)
    pub version: deps_core::ConcreteVersion,
    /// Always false for GitHub tags; true for an SE-0292 release that carries a `problem`
    pub yanked: bool,
    /// GitHub Release publish time for this tag, if a matching Release exists
    /// among the newest ~100 (see `SwiftRegistry::release_dates`). `None` for a
    /// tag-only version or one outside that window — never a wrong date (#223).
    pub published_at: Option<deps_core::PublishTime>,
    /// Whether the tag's semver `pre` component is non-empty, computed once
    /// from the `semver::Version` already parsed by `tags_to_versions` (#327 M5).
    pub prerelease: bool,
}

// Threaded from the semver parse `tags_to_versions` already performs, instead of
// re-parsing on every call (#327 M5) — reflects the real `pre` component rather than
// deps-core's default hyphen-substring heuristic (#322).
deps_core::impl_version!(SwiftVersion {
    version: version,
    status: |v: &SwiftVersion| deps_core::RemovalStatus::from_yanked(v.yanked),
    published_at: published_at,
    prerelease: |v: &SwiftVersion| v.prerelease,
});

/// Package metadata from GitHub API.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct SwiftPackage {
    /// owner/repo identity
    pub name: deps_core::PackageName,
    /// GitHub repo description
    pub description: Option<String>,
    /// GitHub URL
    pub repository: Option<String>,
    /// GitHub URL (same as repository)
    pub homepage: Option<String>,
    /// Latest semver tag
    pub latest_version: deps_core::ConcreteVersion,
}

impl SwiftPackage {
    /// Constructs a `SwiftPackage` from its required fields, with [`Self::description`],
    /// [`Self::repository`], and [`Self::homepage`] left `None` — chain the corresponding
    /// `with_*` setters to attach them.
    ///
    /// Needed because [`Self`] is `#[non_exhaustive]`: a struct literal only works inside
    /// this crate, so every other crate must go through this constructor instead.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_swift::types::SwiftPackage;
    ///
    /// let pkg = SwiftPackage::new(
    ///     deps_core::PackageName::new("apple/swift-algorithms"),
    ///     "1.2.0".into(),
    /// )
    /// .with_description("Commonly used sequence and collection algorithms");
    ///
    /// assert_eq!(pkg.name, "apple/swift-algorithms");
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
            homepage: None,
            latest_version,
        }
    }

    /// Attaches the GitHub repo description. See [`Self::description`].
    #[must_use]
    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    /// Attaches the GitHub repository URL. See [`Self::repository`].
    #[must_use]
    pub fn with_repository(mut self, repository: impl Into<String>) -> Self {
        self.repository = Some(repository.into());
        self
    }

    /// Attaches the homepage URL. See [`Self::homepage`].
    #[must_use]
    pub fn with_homepage(mut self, homepage: impl Into<String>) -> Self {
        self.homepage = Some(homepage.into());
        self
    }
}

deps_core::impl_metadata!(SwiftPackage {
    name: name,
    description: description,
    repository: repository,
    documentation: homepage,
    latest_version: latest_version,
});

/// Builds a neutral dependency for the cross-ecosystem `non_public_route` guard; see
/// [`ProbeDependency`](deps_core::lsp_helpers::ProbeDependency).
impl deps_core::lsp_helpers::ProbeDependency for SwiftDependency {
    fn probe(name: deps_core::PackageName, source: deps_core::parser::DependencySource) -> Self {
        // The advisory name is built only for a GitHub URL, and a bare `owner/repo` means one.
        let url = crate::formatter::is_valid_owner_repo(name.as_str())
            .then(|| RepositoryUrl::from(format!("https://github.com/{}", name.as_str())));
        Self {
            name,
            name_range: Range::default(),
            version_req: None,
            version_range: None,
            version_literal: None,
            url,
            source,
            requirement_form: SwiftRequirementForm::Version,
            origin: SwiftOrigin::Declared,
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
    use deps_core::{Dependency, Metadata, Version};
    use std::assert_matches;

    #[test]
    fn name_only_probe_points_at_github_for_owner_repo_alone() {
        use deps_core::lsp_helpers::ProbeDependency;

        let url_of = |name: &str| {
            SwiftDependency::probe(name.into(), DependencySource::Registry)
                .url
                .map(|url| url.expose_secret().to_string())
        };

        assert_eq!(
            url_of("Apple/Swift-NIO").as_deref(),
            Some("https://github.com/Apple/Swift-NIO")
        );
        assert_eq!(url_of("mona.LinkedList"), None);
        assert_eq!(url_of("https://gitlab.com/acme/widget"), None);
    }

    #[test]
    fn repository_url_debug_hides_userinfo_query_and_fragment() {
        let raw = "https://user:s3cr3tpass@github.com/apple/swift-nio?token=s3cr3tquery#s3cr3tfrag";
        let url = RepositoryUrl::from(raw);

        let debug = format!("{url:?} {:?}", Some(&url));
        assert!(!debug.contains("s3cr3t"), "{debug}");
        assert!(debug.contains("github.com"), "{debug}");
        assert_eq!(url.expose_secret(), raw);
    }

    #[test]
    fn test_swift_dependency_registry() {
        let dep = SwiftDependency {
            name: "apple/swift-nio".into(),
            name_range: Range::new(Position::new(0, 0), Position::new(0, 15)),
            version_req: Some(">=2.0.0, <3.0.0".into()),
            version_range: Some(Range::new(Position::new(0, 20), Position::new(0, 27))),
            version_literal: Some("2.0.0".into()),
            url: Some("https://github.com/apple/swift-nio.git".into()),
            source: DependencySource::Registry,
            requirement_form: SwiftRequirementForm::Version,
            origin: SwiftOrigin::Declared,
        };

        assert_eq!(dep.name(), "apple/swift-nio");
        assert_eq!(
            dep.version_requirement().map(deps_core::VersionReq::as_str),
            Some(">=2.0.0, <3.0.0")
        );
        assert_matches!(dep.source(), DependencySource::Registry);
    }

    deps_core::debug_redaction_conformance!(
        test_swift_dependency_debug_redacts_credentials,
        1,
        SwiftDependency {
            name: "apple/swift-nio".into(),
            name_range: Range::new(Position::new(0, 0), Position::new(0, 15)),
            version_req: None,
            version_range: None,
            version_literal: None,
            url: Some(deps_core::conformance::CREDENTIAL_PROBE_URL.into()),
            source: DependencySource::Registry,
            requirement_form: SwiftRequirementForm::Version,
            origin: SwiftOrigin::Declared,
        },
    );

    #[test]
    fn test_swift_dependency_debug_redacts_ssh_form_url() {
        // Accepted over-redaction (security audit #1222): `RedactedUrl` has no
        // credential-shape gate, so a legitimate SCP-style SSH remote also gets `***@`-mangled.
        let dep = SwiftDependency {
            name: "apple/swift-nio".into(),
            name_range: Range::new(Position::new(0, 0), Position::new(0, 15)),
            version_req: None,
            version_range: None,
            version_literal: None,
            url: Some("git@github.com:apple/swift-nio.git".into()),
            source: DependencySource::Registry,
            requirement_form: SwiftRequirementForm::Version,
            origin: SwiftOrigin::Declared,
        };
        let rendered = format!("{dep:?}");
        assert!(rendered.contains(r#"url: Some("***@github.com:***/swift-nio.git")"#));
    }

    #[test]
    fn test_swift_version() {
        let ver = SwiftVersion {
            version: "2.40.0".into(),
            yanked: false,
            published_at: None,
            prerelease: false,
        };
        assert_eq!(ver.version_string(), "2.40.0");
        assert!(!ver.removal_status().blocks_resolution());
    }

    #[test]
    fn test_swift_version_is_prerelease() {
        let stable = SwiftVersion {
            version: "2.40.0".into(),
            yanked: false,
            published_at: None,
            prerelease: false,
        };
        let prerelease = SwiftVersion {
            version: "2.40.0-beta.1".into(),
            yanked: false,
            published_at: None,
            prerelease: true,
        };

        assert!(!stable.is_prerelease());
        assert!(stable.is_stable());
        assert!(prerelease.is_prerelease());
        assert!(!prerelease.is_stable());
    }

    #[test]
    fn test_swift_package_metadata() {
        let pkg = SwiftPackage {
            name: "apple/swift-nio".into(),
            description: Some("Networking framework".into()),
            repository: Some("https://github.com/apple/swift-nio".into()),
            homepage: Some("https://github.com/apple/swift-nio".into()),
            latest_version: "2.62.0".into(),
        };
        assert_eq!(pkg.name(), "apple/swift-nio");
        assert_eq!(pkg.description(), Some("Networking framework"));
        assert_eq!(pkg.latest_version(), "2.62.0");
    }
}
