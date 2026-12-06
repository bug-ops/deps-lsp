//! composer.lock parser.
//!
//! Parses composer.lock files to extract resolved dependency versions.
//! Supports both production (`packages`) and development (`packages-dev`) sections.

use deps_core::error::{DepsError, Result};
use deps_core::lockfile::{
    LockFileProvider, ResolvedPackage, ResolvedPackages, ResolvedSource,
    locate_lockfile_for_manifest, read_and_parse_lockfile,
};
use serde::Deserialize;
use std::path::{Path, PathBuf};
use url::Url;

/// composer.lock file parser.
///
/// Implements lock file parsing for the Composer package manager.
/// Supports project-level and workspace-level lock files.
///
/// # Lock File Location
///
/// The parser searches for composer.lock in the following order:
/// 1. Same directory as composer.json
/// 2. Parent directories (up to 5 levels) for workspace root
pub struct ComposerLockParser;

impl ComposerLockParser {
    const LOCKFILE_NAMES: &'static [&'static str] = &["composer.lock"];
}

/// composer.lock structure (partial).
#[derive(Debug, Deserialize)]
struct ComposerLock {
    #[serde(default)]
    packages: Vec<LockPackage>,
    #[serde(rename = "packages-dev", default)]
    packages_dev: Vec<LockPackage>,
}

/// Individual package entry in composer.lock.
#[derive(Debug, Deserialize)]
struct LockPackage {
    name: String,
    version: String,
    #[serde(default)]
    source: Option<LockSource>,
    #[serde(rename = "notification-url", default)]
    notification_url: Option<String>,
}

/// Source entry in composer.lock package.
#[derive(Debug, Deserialize)]
struct LockSource {
    #[serde(rename = "type")]
    source_type: String,
    url: String,
    reference: Option<String>,
}

impl LockFileProvider for ComposerLockParser {
    fn locate_lockfile(&self, manifest_uri: &Url) -> Option<PathBuf> {
        locate_lockfile_for_manifest(manifest_uri, Self::LOCKFILE_NAMES)
    }

    fn parse_lockfile<'a>(
        &'a self,
        lockfile_path: &'a Path,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<ResolvedPackages>> + Send + 'a>>
    {
        Box::pin(async move {
            tracing::debug!("Parsing composer.lock: {}", lockfile_path.display());

            let packages =
                read_and_parse_lockfile(lockfile_path, "composer.lock", parse_composer_lock)
                    .await?;

            tracing::info!(
                "Parsed composer.lock: {} packages from {}",
                packages.len(),
                lockfile_path.display()
            );

            Ok(packages)
        })
    }
}

/// Whether a lock entry's `notification-url` is the public Packagist download endpoint.
///
/// Composer copies the repository's `notify-batch` URL into each lock entry. Packagist
/// advertises `https://packagist.org/downloads/`, whereas VCS repositories advertise none,
/// so this separates a Packagist package from a private VCS package that also carries a
/// git `source` and a tag `dist`. Anything else (private Composer repositories, absent
/// field) stays fail-closed as non-registry.
fn is_packagist_notification_url(raw: &str) -> bool {
    Url::parse(raw).is_ok_and(|u| u.scheme() == "https" && u.host_str() == Some("packagist.org"))
}

/// Parses `composer.lock` content (already read and size-capped) into resolved packages.
///
/// The CPU-bound half of [`ComposerLockParser::parse_lockfile`], run inside
/// [`deps_core::lockfile::read_and_parse_lockfile`]'s `spawn_blocking`.
fn parse_composer_lock(content: String) -> Result<ResolvedPackages> {
    let lock_data: ComposerLock = deps_core::parse_json_checked(content.as_bytes())
        .map_err(|e| DepsError::parse_error("composer.lock", &e))?;

    let mut packages = ResolvedPackages::new();

    for pkg in lock_data.packages.into_iter().chain(lock_data.packages_dev) {
        let has_registry_evidence = pkg
            .notification_url
            .as_deref()
            .is_some_and(is_packagist_notification_url);
        let source = match pkg.source {
            Some(s) if s.source_type == "path" => ResolvedSource::Path { path: s.url },
            Some(s) if s.source_type == "git" && !has_registry_evidence => ResolvedSource::Git {
                url: s.url,
                rev: s.reference.unwrap_or_default(),
            },
            Some(LockSource { url, .. }) => ResolvedSource::Registry {
                url,
                checksum: String::new(),
            },
            None => ResolvedSource::Registry {
                url: String::new(),
                checksum: String::new(),
            },
        };

        packages.insert(ResolvedPackage::new(
            pkg.name.to_lowercase(),
            pkg.version,
            source,
        ));
    }

    Ok(packages)
}

/// Fuzz-only entry point for [`parse_composer_lock`] (issue #1404). Gated on the `fuzzing`
/// Cargo feature (never enabled by this crate's own default set) so this stays out of the
/// crate's public API surface in a normal build.
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub fn fuzz_parse_composer_lock(content: String) {
    let _ = parse_composer_lock(content);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;

    #[tokio::test]
    async fn test_parse_composer_lock() {
        let content = r#"{
  "packages": [
    {
      "name": "symfony/console",
      "version": "6.0.0",
      "source": {
        "type": "git",
        "url": "https://github.com/symfony/console.git",
        "reference": "abc123"
      }
    }
  ],
  "packages-dev": [
    {
      "name": "phpunit/phpunit",
      "version": "10.0.0"
    }
  ]
}"#;

        let temp_dir = tempfile::tempdir().unwrap();
        let lock_path = temp_dir.path().join("composer.lock");
        tokio::fs::write(&lock_path, content).await.unwrap();

        let parser = ComposerLockParser;
        let resolved = parser.parse_lockfile(&lock_path).await.unwrap();

        assert_eq!(resolved.len(), 2);
        assert_eq!(resolved.version("symfony/console"), Some("6.0.0"));
        assert_eq!(resolved.version("phpunit/phpunit"), Some("10.0.0"));
    }

    #[tokio::test]
    async fn test_parse_git_source() {
        let content = r#"{
  "packages": [
    {
      "name": "vendor/package",
      "version": "1.0.0",
      "source": {
        "type": "git",
        "url": "https://github.com/vendor/package.git",
        "reference": "deadbeef"
      }
    }
  ],
  "packages-dev": []
}"#;

        let temp_dir = tempfile::tempdir().unwrap();
        let lock_path = temp_dir.path().join("composer.lock");
        tokio::fs::write(&lock_path, content).await.unwrap();

        let parser = ComposerLockParser;
        let resolved = parser.parse_lockfile(&lock_path).await.unwrap();

        let pkg = resolved.get("vendor/package").unwrap();
        match &pkg.source {
            ResolvedSource::Git { url, rev } => {
                assert_eq!(url, "https://github.com/vendor/package.git");
                assert_eq!(rev, "deadbeef");
            }
            _ => panic!("Expected Git source"),
        }
    }

    #[test]
    fn test_packagist_notification_url_marks_registry_source() {
        let content = r#"{"packages": [
 {"name": "monolog/monolog", "version": "3.0.0",
  "source": {"type": "git", "url": "https://github.com/Seldaek/monolog.git", "reference": "60ad"},
  "dist": {"type": "zip", "url": "https://api.github.com/x", "reference": "60ad"},
  "notification-url": "https://packagist.org/downloads/"},
 {"name": "acme/private", "version": "1.2.0",
  "source": {"type": "git", "url": "ssh://git@git.acme.internal/private.git", "reference": "1"},
  "dist": {"type": "zip", "url": "https://git.acme.internal/private/zipball/1", "reference": "1"}},
 {"name": "acme/corp", "version": "1.0.0",
  "source": {"type": "git", "url": "https://git.acme.internal/corp.git", "reference": "2"},
  "notification-url": "https://repo.corp.example/downloads/"}
], "packages-dev": []}"#;
        let resolved = parse_composer_lock(content.to_string()).unwrap();
        assert!(
            resolved
                .get("monolog/monolog")
                .unwrap()
                .source
                .is_registry()
        );
        assert_matches!(
            resolved.get("acme/private").unwrap().source,
            ResolvedSource::Git { .. }
        );
        assert_matches!(
            resolved.get("acme/corp").unwrap().source,
            ResolvedSource::Git { .. }
        );
    }

    // #758: shared `LockFileProvider` conformance, replacing test_locate_lockfile and
    // test_parse_malformed_lock.
    deps_core::lockfile_conformance! {
        mod composer_lockfile_conformance;
        build: ComposerLockParser;
        manifest: "composer.json" => r#"{"name": "test/project"}"#;
        lockfiles: [
            "composer.lock" => r#"{"packages": [], "packages-dev": []}"#,
        ];
        malformed: "not json";
    }

    // #758: the shared JSON-nesting-depth cap, replacing test_nesting_at_max_depth_accepted/
    // test_nesting_over_max_depth_rejected — `parse_composer_lock` takes an owned `String`,
    // not `&[u8]`, so the closure re-owns the bytes via `String::from_utf8_lossy` first.
    deps_core::json_depth_conformance! {
        mod composer_lockfile_json_depth_conformance;
        parse: |bytes: &[u8]| parse_composer_lock(String::from_utf8_lossy(bytes).into_owned());
        wrap: |nested: &str| format!(r#"{{"packages": [], "extra": {nested}}}"#);
    }
}
