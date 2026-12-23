//! Maven and Gradle: repositories of the project, its parent POMs, and the operator's settings
//! and init scripts.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use deps_core::fs_probe::{config_ancestors, lexically_normalize};
use deps_core::operator_routing::OperatorSetting;

use super::xml::{self, Element};
use super::{
    ConfigFile, Evidence, Finding, Manifest, Project, RoutingOracle, check_file, check_files,
    files_in, finding, gradle, is_public_url, read_config, unknown_if, variable, verdict,
};

/// The property Maven 4 takes the address of Central from.
const CENTRAL_PROPERTY: &str = "maven.repo.central";

/// What Maven 4 ships as the value of [`CENTRAL_PROPERTY`].
const CENTRAL_DEFAULT: &str = "${env.MAVEN_REPO_CENTRAL:-https://repo.maven.apache.org/maven2}";

const CENTRAL: [&str; 2] = [
    "https://repo.maven.apache.org/maven2",
    "https://repo1.maven.org/maven2",
];

/// Most parent POMs followed through `<relativePath>`.
const MAX_PARENT_DEPTH: usize = 16;

pub(super) fn maven(oracle: &RoutingOracle, project: &Project<'_>) -> Evidence {
    let declared = |pom: &str| {
        xml::parse(pom).map_or(Evidence::Unknown, |pom| {
            Evidence::rerouted_if(declares_repository(&pom, is_central))
        })
    };
    let above = config_ancestors(&project.dir).map(|dir| dir.join("pom.xml"));
    Evidence::first(
        std::iter::once_with(|| verdict(maven_operator(oracle, Some(&project.dir))))
            .chain(project.manifests.iter().map(|m| declared(&m.content)))
            .chain(std::iter::once_with(|| check_files(above, declared)))
            .chain(
                project
                    .manifests
                    .iter()
                    .map(|manifest| parents(oracle, manifest)),
            ),
    )
}

/// The operator's settings and property files, and whether the command line is redirected to
/// other ones. Without a project directory its `.mvn` files are not read.
pub(super) fn maven_operator(oracle: &RoutingOracle, dir: Option<&Path>) -> Finding {
    let judged = |name: &'static str, check: fn(&str) -> Evidence| {
        let evidence = oracle.var(name).map_or_else(
            |unknown| unknown,
            |value| value.map_or(Evidence::Default, |value| check(&value)),
        );
        finding(variable(name), evidence)
    };
    let mut installed = Vec::new();
    for name in ["MAVEN_HOME", "M2_HOME"] {
        match oracle.var_path(name) {
            Ok(home) => installed.extend(home.map(|home| home.join("conf"))),
            Err(unknown) => return finding(variable(name), unknown),
        }
    }
    let project: Vec<PathBuf> = dir
        .into_iter()
        .flat_map(config_ancestors)
        .map(|dir| dir.join(".mvn"))
        .collect();
    judged("MAVEN_ARGS", command_line)
        // It holds options of the JVM, not of Maven.
        .or_else(|| judged("MAVEN_OPTS", jvm_options))
        .or_else(|| finding(variable("MAVEN_REPO_CENTRAL"), central_variable(oracle)))
        .or_else(|| {
            let configured = project.iter().map(|dir| dir.join("maven.config"));
            let jvm = project.iter().map(|dir| dir.join("jvm.config"));
            let evidence = Evidence::first([
                check_files(configured, command_line),
                check_files(jvm, jvm_options),
            ]);
            finding(OperatorSetting::MavenConfig, evidence)
        })
        .or_else(|| {
            let evidence = central_properties(oracle, &installed, &project);
            finding(OperatorSetting::MavenProperties, evidence)
        })
        .or_else(|| {
            let mut settings = vec![oracle.system("etc/maven/settings.xml")];
            settings.extend(oracle.in_home(".m2/settings.xml"));
            // Maven 4 reads the project's own settings.
            settings.extend(project.iter().map(|dir| dir.join("settings.xml")));
            settings.extend(installed.iter().map(|dir| dir.join("settings.xml")));
            finding(
                OperatorSetting::MavenSettings,
                check_files(settings, maven_settings),
            )
        })
}

/// Options of the JVM, where only the property giving Central another address counts.
fn jvm_options(options: &str) -> Evidence {
    Evidence::rerouted_if(options.contains(CENTRAL_PROPERTY))
}

/// The arguments of a Maven command line.
fn command_line(arguments: &str) -> Evidence {
    if arguments.contains(CENTRAL_PROPERTY) {
        Evidence::Rerouted
    } else {
        unknown_if(names_settings(arguments))
    }
}

fn central_variable(oracle: &RoutingOracle) -> Evidence {
    match oracle.var("MAVEN_REPO_CENTRAL") {
        Ok(url) => Evidence::rerouted_if(url.is_some_and(|url| !is_public_url(&url, &CENTRAL))),
        Err(unknown) => unknown,
    }
}

/// The property files Maven 4 reads: the installation's `conf`, the user's and the project's
/// `.mvn`.
fn central_properties(
    oracle: &RoutingOracle,
    installed: &[PathBuf],
    project: &[PathBuf],
) -> Evidence {
    const NAMES: [&str; 3] = [
        "maven.properties",
        "maven-user.properties",
        "maven-system.properties",
    ];
    let installed = installed
        .iter()
        .flat_map(|dir| NAMES.map(|name| dir.join(name)));
    let own = oracle
        .home()
        .map(|home| home.join(".m2"))
        .into_iter()
        .chain(project.iter().cloned())
        .flat_map(|dir| NAMES.map(|name| dir.join(name)));
    Evidence::first([
        check_files(installed, |content| {
            Evidence::rerouted_if(moves_central(content))
        }),
        check_files(own, |content| {
            // An included file is not read.
            if content.contains("${includes}") {
                Evidence::Unknown
            } else {
                Evidence::rerouted_if(moves_central(content))
            }
        }),
    ])
}

/// Whether a property file gives Central another address.
fn moves_central(properties: &str) -> bool {
    properties.lines().any(|line| {
        line.trim_start()
            .strip_prefix(CENTRAL_PROPERTY)
            .is_some_and(|rest| {
                let value = rest.trim_start_matches([' ', '\t', '=', ':']).trim_end();
                value != CENTRAL_DEFAULT && !is_public_url(value, &CENTRAL)
            })
    })
}

/// Whether the arguments name a settings file, which would not be the one read here.
fn names_settings(arguments: &str) -> bool {
    // A short flag takes its file apart or attached, a long one apart or after `=`.
    const SHORT: [&str; 4] = ["-s", "-gs", "-ps", "-is"];
    const LONG: [&str; 4] = [
        "--settings",
        "--global-settings",
        "--project-settings",
        "--install-settings",
    ];
    arguments.split_whitespace().any(|argument| {
        let argument = argument.trim_matches(['"', '\'']);
        SHORT.iter().any(|flag| argument.starts_with(flag))
            || LONG.iter().any(|flag| {
                argument
                    .strip_prefix(flag)
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with('='))
            })
    })
}

/// A `settings.xml`: mirrors, and repositories of any profile.
fn maven_settings(content: &str) -> Evidence {
    let Some(settings) = xml::parse(content) else {
        return Evidence::Unknown;
    };
    let mirrored = settings
        .descendants()
        .any(|element| match element.name.as_str() {
            "mirror" => !is_harmless_mirror(element),
            "mirrors" => element.children.iter().any(|child| child.name != "mirror"),
            _ => false,
        });
    // Maven 4's own settings name Central by the property, which is judged where it is set.
    let central = |url: &Element| is_central(url) || url.text() == "${maven.repo.central}";
    Evidence::rerouted_if(mirrored || declares_repository(&settings, central))
}

fn is_central(url: &Element) -> bool {
    is_public_url(url.text(), &CENTRAL)
}

/// A mirror that is Central, or Maven's own default that only blocks plain HTTP. Any other
/// blocked mirror says the operator does not want Central asked.
fn is_harmless_mirror(mirror: &Element) -> bool {
    let blocked = mirror
        .children
        .iter()
        .any(|child| child.name == "blocked" && !child.text().eq_ignore_ascii_case("false"));
    if blocked {
        mirror
            .only("mirrorOf")
            .is_some_and(|of| of.text() == "external:http:*")
    } else {
        mirror.only("url").is_some_and(is_central)
    }
}

/// Whether `document` lists a repository, or plugin repository, other than one `central`
/// accepts, or gives Central another address.
fn declares_repository(document: &Element, central: impl Fn(&Element) -> bool) -> bool {
    let moved = document
        .descendants()
        .any(|element| element.name == CENTRAL_PROPERTY && !is_central(element));
    moved
        || document
            .descendants()
            .filter(|list| matches!(list.name.as_str(), "repositories" | "pluginRepositories"))
            .flat_map(|list| &list.children)
            .any(|entry| {
                !matches!(entry.name.as_str(), "repository" | "pluginRepository")
                    || !entry.only("url").is_some_and(&central)
            })
}

/// Where the local file of the parent POM is, `None` when the parent is only remote.
fn parent_path(document: &Element) -> Option<&str> {
    let parent = document
        .children
        .iter()
        .find_map(|project| project.child("parent"))?;
    let path = parent
        .child("relativePath")
        .map_or("../pom.xml", Element::text);
    (!path.is_empty()).then_some(path)
}

/// The parent POMs reached from `manifest` through `<relativePath>`. One outside both the
/// workspace and the manifest's ancestors is not read.
fn parents(oracle: &RoutingOracle, manifest: &Manifest) -> Evidence {
    let root = std::fs::canonicalize(&oracle.root).unwrap_or_else(|_| oracle.root.clone());
    let start = manifest.path.parent().unwrap_or(&oracle.root);
    let start = std::fs::canonicalize(start).unwrap_or_else(|_| start.to_path_buf());
    let allowed = |pom: &Path| {
        pom.starts_with(&root) || pom.parent().is_some_and(|dir| start.starts_with(dir))
    };

    let mut seen = HashSet::new();
    let mut dir: PathBuf = start.clone();
    let Some(mut pom) = xml::parse(&manifest.content) else {
        return Evidence::Unknown;
    };
    for _ in 0..MAX_PARENT_DEPTH {
        let Some(relative) = parent_path(&pom) else {
            return Evidence::Default;
        };
        // Maven would interpolate or reject such a path; the file it means is not known.
        if relative.contains('$') {
            return Evidence::Unknown;
        }
        let Some(mut target) = lexically_normalize(&dir.join(relative)) else {
            return Evidence::Unknown;
        };
        if target.is_dir() {
            target.push("pom.xml");
        }
        let target = match std::fs::canonicalize(&target) {
            Ok(target) => target,
            // Maven takes such a parent from a repository.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Evidence::Default;
            }
            Err(_) => return Evidence::Unknown,
        };
        if !allowed(&target) {
            return Evidence::Unknown;
        }
        if !seen.insert(target.clone()) {
            return Evidence::Default;
        }
        pom = match read_config(&target) {
            ConfigFile::Missing => return Evidence::Default,
            ConfigFile::Unreadable => return Evidence::Unknown,
            ConfigFile::Text(content) => match xml::parse(&content) {
                Some(parent) => parent,
                None => return Evidence::Unknown,
            },
        };
        if declares_repository(&pom, is_central) {
            return Evidence::Rerouted;
        }
        dir = target.parent().map_or(dir, Path::to_path_buf);
    }
    Evidence::Unknown
}

pub(super) fn gradle(oracle: &RoutingOracle, project: &Project<'_>) -> Evidence {
    let judged = |path: &Path, content: &str| gradle::script(oracle, &project.dir, path, content);
    let above = config_ancestors(&project.dir).flat_map(|dir| {
        [
            "settings.gradle",
            "settings.gradle.kts",
            "build.gradle",
            "build.gradle.kts",
        ]
        .map(|name| dir.join(name))
    });
    // A version catalog is a manifest too, and declares no repository.
    let scripts = || {
        project
            .manifests
            .iter()
            .filter(|manifest| is_script(manifest.file_name()))
    };
    let named = scripts().map(|manifest| judged(&manifest.path, &manifest.content));
    let above = above.map(|path| check_file(&path, |content| judged(&path, content)));
    // Without a build script named, any included project may be the one asking.
    let included = std::iter::once_with(|| {
        if scripts().next().is_some() {
            Evidence::Default
        } else {
            gradle::included_projects(oracle, &project.dir)
        }
    });
    Evidence::first(
        named
            .chain(above)
            .chain(included)
            .chain(std::iter::once_with(|| verdict(gradle_operator(oracle)))),
    )
}

fn is_script(name: &str) -> bool {
    Path::new(name)
        .extension()
        .is_some_and(|extension| extension == "gradle")
        || name.ends_with(".gradle.kts")
}

pub(super) fn gradle_operator(oracle: &RoutingOracle) -> Finding {
    finding(OperatorSetting::GradleInitScript, init_scripts(oracle))
}

/// The scripts Gradle runs before every build of this operator.
fn init_scripts(oracle: &RoutingOracle) -> Evidence {
    let mut user_homes = Vec::new();
    let mut scripts = Vec::new();
    let mut script_dirs = Vec::new();
    match oracle.var_path("GRADLE_USER_HOME") {
        Ok(home) => user_homes.extend(home),
        Err(unknown) => return unknown,
    }
    user_homes.extend(oracle.in_home(".gradle"));
    for home in &user_homes {
        scripts.extend(["init.gradle", "init.gradle.kts"].map(|name| home.join(name)));
        script_dirs.push(home.join("init.d"));
    }
    match oracle.var_path("GRADLE_HOME") {
        Ok(home) => script_dirs.extend(home.map(|home| home.join("init.d"))),
        Err(unknown) => return unknown,
    }
    for dir in script_dirs {
        match files_in(&dir, is_script) {
            Ok(found) => scripts.extend(found),
            Err(unknown) => return unknown,
        }
    }
    Evidence::first(
        scripts
            .iter()
            .map(|script| check_file(script, gradle::operator_script)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whitespace_inside_a_tag_does_not_hide_a_repository() {
        let pom = "<repositories ><repository ><url>https://r.example/</url></repository >\
                   </repositories >";
        assert!(declares_repository(&xml::parse(pom).unwrap(), is_central));
    }

    #[test]
    fn settings_mirrors_and_profiles_reroute_unless_harmless() {
        let mirror =
            |body: &str| format!("<settings><mirrors><mirror>{body}</mirror></mirrors></settings>");
        for settings in [
            mirror("<mirrorOf>*</mirrorOf><url>https://m.example/</url>"),
            mirror("<mirrorOf>*</mirrorOf><url>http://0.0.0.0/</url><blocked>true</blocked>"),
            mirror("<url>https://repo1.maven.org/maven2/</url><url>https://m.example/</url>"),
            "<settings><mirrors><mirror combine.self=\"override\"><url>https://m.example/</url>\
             </mirror></mirrors></settings>"
                .to_string(),
            "<profiles><profile><repositories><repository><url>https://r.example/</url>\
             </repository></repositories></profile></profiles>"
                .to_string(),
        ] {
            assert_eq!(maven_settings(&settings), Evidence::Rerouted, "{settings}");
        }
        for settings in [
            format!("<!-- {} -->", mirror("<url>https://m.example/</url>")),
            mirror(
                "<mirrorOf>external:http:*</mirrorOf><url>http://0.0.0.0/</url><blocked>true</blocked>",
            ),
            mirror("<mirrorOf>central</mirrorOf><url>https://repo1.maven.org/maven2/</url>"),
        ] {
            assert_eq!(maven_settings(&settings), Evidence::Default, "{settings}");
        }
        assert_eq!(maven_settings("<!-- open"), Evidence::Unknown);
    }
}
