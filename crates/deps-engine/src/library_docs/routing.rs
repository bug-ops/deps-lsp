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
/// a Cargo `replace-with` or `include`. `cargo_home` is the operator's Cargo home, whose configuration counts
/// as well.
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
/// assert!(reroutes_default_registry(EcosystemId::Maven, Path::new("/nonexistent/pom.xml"), pom, None));
/// ```
#[must_use]
pub fn reroutes_default_registry(
    ecosystem: EcosystemId,
    manifest: &Path,
    content: &str,
    cargo_home: Option<&Path>,
) -> bool {
    match ecosystem {
        EcosystemId::Cargo => {
            let configs = |dir: &Path| {
                ["config.toml", "config"]
                    .map(|name| dir.join(name))
                    .to_vec()
            };
            any_file(
                ancestors(manifest)
                    .flat_map(|dir| configs(&dir.join(".cargo")))
                    .chain(cargo_home.into_iter().flat_map(configs)),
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
    paths.into_iter().any(|path| match read_config(&path) {
        Ok(Some(content)) => declares(&content),
        Ok(None) => true,
        Err(error) => !matches!(
            error.kind(),
            std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
        ),
    })
}

/// Reads the configuration at `path`, through symlinks to a regular file only: anything else
/// could block the read or be this process's own input, so it is an error and never opened.
fn read_config(path: &Path) -> std::io::Result<Option<String>> {
    // Fails with `NotFound` only when nothing is at `path`, not for a dangling link.
    std::fs::symlink_metadata(path)?;
    let unreadable = |_| std::io::Error::from(std::io::ErrorKind::InvalidInput);
    let target = std::fs::canonicalize(path).map_err(unreadable)?;
    if !std::fs::metadata(&target).map_err(unreadable)?.is_file() {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    fs_probe::read_to_string_capped_regular_no_follow(&target, MAX_CONFIG_BYTES)
}

fn replaces_source(config: &str) -> bool {
    config.lines().any(|line| {
        let line = line.trim_start();
        // An included file is not read, and it can replace the source.
        let includes = line
            .trim_start_matches(['[', '"', '\'', ' ', '\t'])
            .strip_prefix("include")
            .is_some_and(|rest| rest.trim_start().starts_with(['=', ']', '.', '"', '\'']));
        !line.starts_with('#') && (includes || line.contains("replace-with"))
    })
}

fn declares_repository(pom: &str) -> bool {
    // `<repository >` is the same tag.
    let pom = pom
        .split('>')
        .map(str::trim_end)
        .collect::<Vec<_>>()
        .join(">");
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
    let compact = without_publishing(&compact);
    ["maven{", "maven(", "ivy{", "ivy(", "flatDir"]
        .iter()
        .any(|declaration| compact.contains(declaration))
}

/// `compact` without its `publishing` blocks, which say where the project is published to, not
/// where its dependencies come from. A block whose end cannot be found stays.
#[expect(
    clippy::string_slice,
    reason = "bounds are ASCII positions or come from char-boundary searches"
)]
fn without_publishing(compact: &str) -> String {
    const OPENINGS: [&str; 3] = [
        "publishing{",
        "publishing.repositories{",
        "publishing.publications{",
    ];
    let mut out = String::with_capacity(compact.len());
    let mut rest = compact;
    while let Some((start, body)) = OPENINGS
        .iter()
        .filter_map(|opening| rest.find(opening).map(|at| (at, at + opening.len())))
        .min()
    {
        let mut depth = 1_usize;
        let end = rest[body..].bytes().position(|b| {
            match b {
                b'{' => depth += 1,
                b'}' => depth -= 1,
                _ => {}
            }
            depth == 0
        });
        let Some(end) = end else { break };
        out.push_str(&rest[..start]);
        rest = &rest[body + end + 1..];
    }
    out.push_str(rest);
    // A publication, not a repository.
    out.replace("maven(MavenPublication)", "")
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
            script,
            None
        ));
        let pom = "<repositories><repository><url>https://repo1.maven.org/maven2/</url>\
                   </repository></repositories>";
        assert!(!reroutes_default_registry(
            EcosystemId::Maven,
            manifest,
            pom,
            None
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
        assert!(reroutes_default_registry(
            EcosystemId::Cargo,
            &manifest,
            "",
            None
        ));
        assert!(reroutes_default_registry(
            EcosystemId::Gradle,
            &manifest,
            "",
            None
        ));
    }

    #[test]
    fn a_replacement_in_the_cargo_home_reroutes() {
        let home = tempfile::tempdir().unwrap();
        std::fs::write(
            home.path().join("config.toml"),
            "[source.crates-io]\nreplace-with = \"mirror\"\n",
        )
        .unwrap();
        let manifest = Path::new("/nonexistent/Cargo.toml");
        let reroutes =
            |home| reroutes_default_registry(EcosystemId::Cargo, manifest, "", Some(home));

        assert!(reroutes(home.path()));
        assert!(!reroutes(Path::new("/nonexistent")));
    }

    #[test]
    fn whitespace_inside_a_tag_does_not_hide_a_repository() {
        let pom = "<repositories ><repository ><url>https://r.example/</url></repository >\
                   </repositories >";
        assert!(declares_repository(pom));
    }

    #[cfg(unix)]
    #[test]
    fn links_are_followed_to_regular_files_only() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("real.xml");
        std::fs::write(&target, "<project/>").unwrap();
        let reads = |name: &str, to: &Path| {
            let link = dir.path().join(name);
            symlink(to, &link).unwrap();
            read_config(&link)
        };

        assert_eq!(reads("ok", &target).unwrap().as_deref(), Some("<project/>"));
        for (name, to) in [
            ("device", "/dev/null"),
            ("stdin", "/dev/stdin"),
            ("dangling", "/nonexistent/x"),
        ] {
            let error = reads(name, Path::new(to)).unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput, "{name}");
        }
    }

    #[test]
    fn publishing_blocks_name_no_dependency_repository() {
        for script in [
            "publishing { publications { maven(MavenPublication) { from(components[\"java\"]) } } }",
            "publishing {\n  repositories {\n    maven { url = \"${repo}\" }\n  }\n}",
            "publishing.repositories { maven { url = uri(\"x\") } }",
            "publications.maven(MavenPublication)",
        ] {
            assert!(!declares_gradle_repository(script), "{script}");
        }
        for script in [
            "publishing { repositories { maven {} } }\nrepositories { maven { url = uri(\"x\") } }",
            "publishing { \nrepositories { maven { url = uri(\"x\") } }",
        ] {
            assert!(declares_gradle_repository(script), "{script}");
        }
    }

    #[test]
    fn a_cargo_include_counts_as_a_replacement() {
        for config in [
            "include = [\"mirror.toml\"]",
            "include=\"mirror.toml\"",
            "\"include\" = [\"mirror.toml\"]",
            "[[include]]\npath = \"mirror.toml\"",
            "[[ include ]]\npath = \"mirror.toml\"",
        ] {
            assert!(replaces_source(config), "{config}");
        }
        for config in [
            "# include = []",
            "[build]\nincluded = 1",
            "rustflags = [\"include\"]",
        ] {
            assert!(!replaces_source(config), "{config}");
        }
    }
}
