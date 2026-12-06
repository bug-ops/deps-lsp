//! Gemfile.lock file parsing.
//!
//! Parses Gemfile.lock files to extract resolved dependency versions.

use deps_core::error::Result;
use deps_core::lockfile::{
    LockFileProvider, ResolvedPackage, ResolvedPackages, ResolvedSource,
    locate_lockfile_for_manifest, read_and_parse_lockfile,
};
use regex::Regex;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use url::Url;

/// Gemfile.lock parser.
pub struct GemfileLockParser;

impl GemfileLockParser {
    const LOCKFILE_NAMES: &'static [&'static str] = &["Gemfile.lock"];
}

// Matches "    gemname (version)". Compile-time-constant pattern; a malformed literal is a
// build-visible programmer error, not attacker-influenceable input.
#[expect(clippy::expect_used, reason = "constant regex literal")]
static GEM_SPEC_PATTERN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s{4}([A-Za-z0-9._-]+)\s+\(([^)]+)\)").expect("Invalid regex"));

#[derive(Debug, Clone, Copy, PartialEq)]
enum Section {
    None,
    Gem,
    Git,
    Path,
    Platforms,
    Dependencies,
    BundledWith,
    RubyVersion,
}

impl LockFileProvider for GemfileLockParser {
    fn locate_lockfile(&self, manifest_uri: &Url) -> Option<PathBuf> {
        locate_lockfile_for_manifest(manifest_uri, Self::LOCKFILE_NAMES)
    }

    fn parse_lockfile<'a>(
        &'a self,
        lockfile_path: &'a Path,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<ResolvedPackages>> + Send + 'a>>
    {
        Box::pin(async move {
            tracing::debug!("Parsing Gemfile.lock: {}", lockfile_path.display());

            read_and_parse_lockfile(lockfile_path, "Gemfile.lock", |content| {
                parse_gemfile_lock(&content)
            })
            .await
        })
    }
}

/// Parses Gemfile.lock content and extracts resolved packages.
///
/// # Errors
///
/// Currently infallible: malformed or unrecognized lines are skipped rather than
/// erroring. Returns `Result` for interface consistency with other `LockFileProvider`
/// implementations.
pub fn parse_gemfile_lock(content: &str) -> Result<ResolvedPackages> {
    let mut packages = ResolvedPackages::new();
    let mut current_section = Section::None;
    let mut current_source = ResolvedSource::Registry {
        url: "https://rubygems.org".to_string(),
        checksum: String::new(),
    };
    let mut in_specs = false;

    for line in content.lines() {
        if let Some(section) = detect_section(line) {
            current_section = section;
            in_specs = false;

            current_source = match section {
                Section::Gem => ResolvedSource::Registry {
                    url: "https://rubygems.org".to_string(),
                    checksum: String::new(),
                },
                Section::Git => ResolvedSource::Git {
                    url: String::new(),
                    rev: String::new(),
                },
                Section::Path => ResolvedSource::Path {
                    path: String::new(),
                },
                _ => current_source.clone(),
            };
            continue;
        }

        if line.trim() == "specs:" {
            in_specs = true;
            continue;
        }

        if line.starts_with("  remote:") {
            let url = line.trim_start_matches("  remote:").trim().to_string();
            current_source = match current_section {
                Section::Gem => ResolvedSource::Registry {
                    url,
                    checksum: String::new(),
                },
                Section::Git => ResolvedSource::Git {
                    url,
                    rev: String::new(),
                },
                Section::Path => ResolvedSource::Path { path: url },
                _ => current_source.clone(),
            };
            continue;
        }

        if line.starts_with("  revision:") {
            if let ResolvedSource::Git { url, .. } = &current_source {
                let rev = line.trim_start_matches("  revision:").trim().to_string();
                current_source = ResolvedSource::Git {
                    url: url.clone(),
                    rev,
                };
            }
            continue;
        }

        if in_specs
            && matches!(current_section, Section::Gem | Section::Git | Section::Path)
            && let Some(caps) = GEM_SPEC_PATTERN.captures(line)
        {
            let name = caps[1].to_string();
            let version = strip_platform_suffix(&caps[2]).to_string();

            let already_listed = packages
                .all(&name)
                .is_some_and(|known| known.iter().any(|p| p.version == version));
            if !already_listed {
                packages.insert(ResolvedPackage::new(name, version, current_source.clone()));
            }
        }
    }

    tracing::info!("Parsed Gemfile.lock: {} packages", packages.len());

    Ok(packages)
}

/// Drops the `-<platform>` suffix Bundler appends to platform-specific specs
/// (`1.16.0-x86_64-linux`); RubyGems versions never contain `-` themselves.
fn strip_platform_suffix(version: &str) -> &str {
    version.split_once('-').map_or(version, |(v, _)| v)
}

fn detect_section(line: &str) -> Option<Section> {
    match line.trim() {
        "GEM" => Some(Section::Gem),
        "GIT" => Some(Section::Git),
        "PATH" => Some(Section::Path),
        "PLATFORMS" => Some(Section::Platforms),
        "DEPENDENCIES" => Some(Section::Dependencies),
        "BUNDLED WITH" => Some(Section::BundledWith),
        "RUBY VERSION" => Some(Section::RubyVersion),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_simple_gemfile_lock() {
        let lockfile = r"GEM
  remote: https://rubygems.org/
  specs:
    rails (7.0.8)
    pg (1.5.4)
    puma (6.4.0)

PLATFORMS
  ruby
  x86_64-linux

DEPENDENCIES
  pg (>= 1.1)
  puma (~> 6.0)
  rails (~> 7.0)

BUNDLED WITH
   2.5.3
";

        let packages = parse_gemfile_lock(lockfile).unwrap();
        assert_eq!(packages.len(), 3);
        assert_eq!(packages.version("rails"), Some("7.0.8"));
        assert_eq!(packages.version("pg"), Some("1.5.4"));
        assert_eq!(packages.version("puma"), Some("6.4.0"));
    }

    #[test]
    fn test_platform_suffix_stripped_and_deduplicated() {
        let lockfile = r"GEM
  remote: https://rubygems.org/
  specs:
    nokogiri (1.16.0-x86_64-linux)
      racc (~> 1.4)
    nokogiri (1.16.0-arm64-darwin)
      racc (~> 1.4)
    ffi (1.17.0-java)
    racc (1.7.3)

PLATFORMS
  arm64-darwin
  x86_64-linux
";
        let packages = parse_gemfile_lock(lockfile).unwrap();
        assert_eq!(packages.version("nokogiri"), Some("1.16.0"));
        assert_eq!(packages.all("nokogiri").map(<[_]>::len), Some(1));
        assert_eq!(packages.version("ffi"), Some("1.17.0"));
        assert_eq!(packages.version("racc"), Some("1.7.3"));
    }

    #[test]
    fn test_dotted_gem_name_parsed() {
        let lockfile = r"GEM
  remote: https://rubygems.org/
  specs:
    jquery.fileupload-rails (1.0.0)
";
        let packages = parse_gemfile_lock(lockfile).unwrap();
        assert_eq!(packages.version("jquery.fileupload-rails"), Some("1.0.0"));
    }

    #[test]
    fn test_parse_git_source() {
        let lockfile = r"GIT
  remote: https://github.com/rails/rails.git
  revision: abc123
  specs:
    rails (7.1.0.alpha)

GEM
  remote: https://rubygems.org/
  specs:
    pg (1.5.4)

DEPENDENCIES
  rails!
  pg

BUNDLED WITH
   2.5.3
";

        let packages = parse_gemfile_lock(lockfile).unwrap();
        assert_eq!(packages.len(), 2);
        assert_eq!(packages.version("rails"), Some("7.1.0.alpha"));

        let rails = packages.get("rails").unwrap();
        match &rails.source {
            ResolvedSource::Git { url, rev } => {
                assert_eq!(url, "https://github.com/rails/rails.git");
                assert_eq!(rev, "abc123");
            }
            _ => panic!("Expected Git source"),
        }
    }

    #[test]
    fn test_parse_path_source() {
        let lockfile = r"PATH
  remote: ../my_gem
  specs:
    my_gem (0.1.0)

GEM
  remote: https://rubygems.org/
  specs:
    pg (1.5.4)

DEPENDENCIES
  my_gem!
  pg

BUNDLED WITH
   2.5.3
";

        let packages = parse_gemfile_lock(lockfile).unwrap();
        assert_eq!(packages.len(), 2);

        let my_gem = packages.get("my_gem").unwrap();
        match &my_gem.source {
            ResolvedSource::Path { path } => {
                assert_eq!(path, "../my_gem");
            }
            _ => panic!("Expected Path source"),
        }
    }

    #[test]
    fn test_parse_empty_lockfile() {
        let lockfile = "";
        let packages = parse_gemfile_lock(lockfile).unwrap();
        assert!(packages.is_empty());
    }

    // #758: shared `LockFileProvider` conformance, replacing test_locate_lockfile_same_directory
    // and test_locate_lockfile_not_found.
    deps_core::lockfile_conformance! {
        mod bundler_lockfile_conformance;
        build: GemfileLockParser;
        manifest: "Gemfile" => "source 'https://rubygems.org'";
        lockfiles: [
            "Gemfile.lock" => "GEM\n  remote: https://rubygems.org/\n  specs:\n    rails (7.0.8)\n",
        ];
        malformed: "not a valid gemfile.lock !!!";
    }

    #[tokio::test]
    async fn test_parse_lockfile_file() {
        let temp_dir = tempfile::tempdir().unwrap();
        let lockfile_path = temp_dir.path().join("Gemfile.lock");

        let content = r"GEM
  remote: https://rubygems.org/
  specs:
    rails (7.0.8)

DEPENDENCIES
  rails

BUNDLED WITH
   2.5.3
";
        std::fs::write(&lockfile_path, content).unwrap();

        let parser = GemfileLockParser;
        let packages = parser.parse_lockfile(&lockfile_path).await.unwrap();

        assert_eq!(packages.len(), 1);
        assert_eq!(packages.version("rails"), Some("7.0.8"));
    }
}
