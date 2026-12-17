//! Whether the project's own files send default-registry dependencies somewhere else, in which
//! case their names must not reach the public registry (NFR-SEC-007). Unknown counts as yes.

use std::path::{Path, PathBuf};

use deps_core::EcosystemId;
use deps_core::fs_probe::{self, MAX_CONFIG_ANCESTOR_DEPTH};

/// Largest configuration file that is read.
const MAX_CONFIG_BYTES: u64 = 4 * 1024 * 1024;

const CENTRAL: [&str; 2] = [
    "https://repo.maven.apache.org/maven2",
    "https://repo1.maven.org/maven2",
];

/// Whether the project declares a repository or source replacement of its own.
///
/// Looked for in `content`, the manifest at `manifest`, and in the configuration files above it:
/// Maven `<repositories>` other than Central, a Gradle `maven`, `ivy` or `flatDir` repository, or
/// a Cargo `replace-with`.
///
/// The check is textual and errs towards `true`. Reads files; call it off the async workers.
///
/// # Examples
///
/// ```
/// use std::path::Path;
/// use deps_core::EcosystemId;
/// use deps_engine::library_docs::reroutes_default_registry;
///
/// let pom = "<repositories><repository><url>https://r.example/</url></repository></repositories>";
/// assert!(reroutes_default_registry(EcosystemId::Maven, Path::new("/nonexistent/pom.xml"), pom));
/// ```
#[must_use]
pub fn reroutes_default_registry(ecosystem: EcosystemId, manifest: &Path, content: &str) -> bool {
    match ecosystem {
        EcosystemId::Cargo => {
            let home = std::env::var_os("CARGO_HOME")
                .map(PathBuf::from)
                .or_else(|| std::env::home_dir().map(|home| home.join(".cargo")));
            let configs = |dir: &Path| {
                ["config.toml", "config"]
                    .map(|name| dir.join(name))
                    .to_vec()
            };
            any_file(
                ancestors(manifest)
                    .flat_map(|dir| configs(&dir.join(".cargo")))
                    .chain(home.iter().flat_map(|home| configs(home))),
                replaces_source,
            )
        }
        EcosystemId::Maven => {
            declares_repository(content)
                || any_file(
                    ancestors(manifest).map(|dir| dir.join("pom.xml")),
                    declares_repository,
                )
        }
        EcosystemId::Gradle => {
            declares_gradle_repository(content)
                || any_file(
                    ancestors(manifest).flat_map(|dir| {
                        [
                            "settings.gradle",
                            "settings.gradle.kts",
                            "build.gradle",
                            "build.gradle.kts",
                        ]
                        .map(|name| dir.join(name))
                    }),
                    declares_gradle_repository,
                )
        }
        EcosystemId::Npm
        | EcosystemId::Deno
        | EcosystemId::Pypi
        | EcosystemId::Go
        | EcosystemId::Bundler
        | EcosystemId::Dart
        | EcosystemId::Composer
        | EcosystemId::NuGet
        | EcosystemId::Swift
        | EcosystemId::GithubActions
        | EcosystemId::GitlabCi
        | EcosystemId::PreCommit => false,
    }
}

fn ancestors(manifest: &Path) -> impl Iterator<Item = &Path> {
    manifest.ancestors().skip(1).take(MAX_CONFIG_ANCESTOR_DEPTH)
}

fn any_file(paths: impl Iterator<Item = PathBuf>, declares: fn(&str) -> bool) -> bool {
    paths.into_iter().any(
        |path| match fs_probe::read_to_string_capped(&path, MAX_CONFIG_BYTES) {
            Ok(Some(content)) => declares(&content),
            Ok(None) => true,
            Err(error) => !matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ),
        },
    )
}

fn replaces_source(config: &str) -> bool {
    config
        .lines()
        .any(|line| !line.trim_start().starts_with('#') && line.contains("replace-with"))
}

fn declares_repository(pom: &str) -> bool {
    pom.split("<repositories>").skip(1).any(|rest| {
        let block = rest.split("</repositories>").next().unwrap_or_default();
        let repositories = block.matches("<repository>").count();
        let central = block
            .split("<url>")
            .skip(1)
            .filter_map(|rest| rest.split("</url>").next())
            .filter(|url| CENTRAL.contains(&url.trim().trim_end_matches('/')))
            .count();
        central < repositories
    })
}

fn declares_gradle_repository(script: &str) -> bool {
    let compact: String = script.chars().filter(|c| !c.is_whitespace()).collect();
    ["maven{", "maven(", "ivy{", "ivy(", "flatDir"]
        .iter()
        .any(|declaration| compact.contains(declaration))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_repositories_do_not_reroute() {
        let manifest = Path::new("/nonexistent/build.gradle");
        let script = "repositories { mavenCentral(); google() }\nplugins { id(\"maven-publish\") }";
        assert!(!reroutes_default_registry(
            EcosystemId::Gradle,
            manifest,
            script
        ));
        let pom = "<repositories><repository><url>https://repo1.maven.org/maven2/</url>\
                   </repository></repositories>";
        assert!(!reroutes_default_registry(
            EcosystemId::Maven,
            manifest,
            pom
        ));
    }

    #[test]
    fn configuration_above_the_manifest_reroutes() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join(".cargo")).unwrap();
        std::fs::write(
            dir.path().join(".cargo/config.toml"),
            "[source.crates-io]\nreplace-with = \"vendored\"\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("settings.gradle.kts"),
            "maven { url = uri(\"x\") }",
        )
        .unwrap();
        let manifest = dir.path().join("app/Cargo.toml");
        assert!(reroutes_default_registry(EcosystemId::Cargo, &manifest, ""));
        assert!(reroutes_default_registry(
            EcosystemId::Gradle,
            &manifest,
            ""
        ));
    }
}
