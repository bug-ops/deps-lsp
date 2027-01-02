//! Maven and Gradle: repositories of the project, its parent POMs, and the operator's settings
//! and init scripts.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use deps_core::config_trust::MachineFile;
use deps_core::fs_probe::{config_ancestors, lexically_normalize};
use deps_core::operator_routing::{
    CredentialSources, IndexFile, IndexReach, IndexVariable, LoginScope, OperatorIndex,
    OperatorRoute, OperatorSetting,
};

use super::xml::{self, Element};
use super::{
    ConfigFile, ConfigSource, Evidence, Finding, Manifest, Project, RoutingOracle, agreed,
    check_file, check_files, files_in, finding, gradle, is_public_url, read_config, route_of,
    unknown_if, variable, verdict,
};

/// The property Maven 4 takes the address of Central from.
const CENTRAL_PROPERTY: &str = "maven.repo.central";

/// What Maven 4 ships as the value of [`CENTRAL_PROPERTY`].
const CENTRAL_DEFAULT: &str = "${env.MAVEN_REPO_CENTRAL:-https://repo.maven.apache.org/maven2}";

const CENTRAL: [&str; 2] = [
    "https://repo.maven.apache.org/maven2",
    "https://repo1.maven.org/maven2",
];

/// The system properties and Maven 4 properties that move where settings are read from.
const SETTINGS_LOCATIONS: [&str; 12] = [
    "user.home",
    "maven.home",
    "maven.conf",
    "classworlds.conf",
    "maven.installation.conf",
    "maven.user.conf",
    "maven.project.conf",
    "maven.installation.settings",
    "maven.user.settings",
    "maven.project.settings",
    "org.apache.maven.global-settings",
    "org.apache.maven.user-settings",
];

/// The system properties that move where Gradle looks for its init scripts.
const GRADLE_LOCATIONS: [&str; 2] = ["gradle.user.home", "user.home"];

/// The variables only the Maven launcher gives its JVM.
const MAVEN_VARIABLES: [&str; 2] = ["MAVEN_OPTS", "MAVEN_DEBUG_OPTS"];

/// The variables only the Gradle launcher gives its JVM.
const GRADLE_VARIABLES: [&str; 2] = ["GRADLE_OPTS", "JAVA_OPTS"];

/// The variables whose options a JVM takes by itself: `HotSpot`'s, then `OpenJ9`'s.
const JVM_VARIABLES: [&str; 5] = [
    "JAVA_TOOL_OPTIONS",
    "JDK_JAVA_OPTIONS",
    "_JAVA_OPTIONS",
    "OPENJ9_JAVA_OPTIONS",
    "IBM_JAVA_OPTIONS",
];

/// The short options of Maven that take no value, so another can follow in the same argument.
const MAVEN_FLAGS: [char; 12] = ['B', 'c', 'C', 'e', 'h', 'o', 'q', 'U', 'v', 'V', 'X', 'N'];

/// The JVM options naming a file of further options, system properties included: `HotSpot`'s and
/// `OpenJ9`'s.
const OPTIONS_FILE_OPTIONS: [&str; 2] = ["-XX:VMOptionsFile=", "-Xoptionsfile="];

/// Most parent POMs followed through `<relativePath>`.
const MAX_PARENT_DEPTH: usize = 16;

pub(super) fn maven(oracle: &RoutingOracle, project: &Project<'_>) -> Evidence {
    Evidence::first(
        std::iter::once_with(|| verdict(maven_operator(oracle, Some(&project.dir))))
            .chain(std::iter::once_with(|| maven_project(oracle, project))),
    )
}

/// The repositories of the project's POMs and of their parents.
pub(super) fn maven_project(oracle: &RoutingOracle, project: &Project<'_>) -> Evidence {
    let declared = |pom: &str| {
        xml::parse(pom).map_or(Evidence::Unknown, |pom| {
            Evidence::rerouted_if(declares_repository(&pom, is_central))
        })
    };
    let above = config_ancestors(&project.dir)
        .map(|dir| dir.join("pom.xml"))
        .filter(|path| !project.supersedes(path));
    Evidence::first(
        project
            .manifests
            .iter()
            .map(|m| declared(&m.content))
            .chain(std::iter::once_with(|| check_files(above, declared)))
            .chain(
                project
                    .manifests
                    .iter()
                    .map(|manifest| parents(oracle, manifest)),
            ),
    )
}

/// Where Maven's settings send artifacts: to the mirror that stands in for Central, else away
/// from the public registry.
pub(super) fn maven_route(oracle: &RoutingOracle, dir: Option<&Path>) -> OperatorRoute {
    route_of(maven_operator(oracle, dir), || maven_mirror(oracle, dir))
}

/// The one mirror `MAVEN_REPO_CENTRAL` and the user's and machine's `settings.xml` name for
/// Central, when no other setting says anything.
fn maven_mirror(oracle: &RoutingOracle, dir: Option<&Path>) -> Option<OperatorIndex> {
    let mut declared = Vec::new();
    match central_variable(oracle) {
        Evidence::Default => {}
        Evidence::Rerouted => declared.push(OperatorIndex::from_env(
            oracle.env.as_ref(),
            IndexVariable::MavenRepoCentral,
        )?),
        // It may name Central's address, so no other mirror stands in for it.
        Evidence::Unknown => return None,
    }
    if maven_scan(oracle, dir, Some(&mut declared)).is_some() {
        return None;
    }
    agreed(declared)
}

/// The operator's settings and property files, and whether the command line is redirected to
/// other ones. Without a project directory its `.mvn` files are not read.
pub(super) fn maven_operator(oracle: &RoutingOracle, dir: Option<&Path>) -> Finding {
    maven_scan(oracle, dir, None)
}

/// [`maven_operator`]; with `declared`, a mirror a usable setting names is collected there
/// instead of counting against the public registry, and `MAVEN_REPO_CENTRAL` is passed over.
fn maven_scan(
    oracle: &RoutingOracle,
    dir: Option<&Path>,
    mut declared: Option<&mut Vec<OperatorIndex>>,
) -> Finding {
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
    // `MAVEN_CONFIG` holds arguments for the wrapper scripts.
    ["MAVEN_ARGS", "MAVEN_CONFIG"]
        .into_iter()
        .find_map(|name| judged(oracle, name, command_line))
        // These hold options of the JVM, not of Maven.
        .or_else(|| {
            MAVEN_VARIABLES
                .into_iter()
                .chain(JVM_VARIABLES)
                .find_map(|name| judged(oracle, name, jvm_options))
        })
        // It moves the directory whose `.mvn` files the launcher reads.
        .or_else(|| judged(oracle, "MAVEN_BASEDIR", |_| Evidence::Unknown))
        .or_else(|| {
            let scripts = [
                Some(oracle.system("usr/local/etc/mavenrc")),
                Some(oracle.system("etc/mavenrc")),
                oracle.in_home(".mavenrc"),
            ];
            let evidence = check_files(scripts.into_iter().flatten(), launcher_script);
            finding(OperatorSetting::MavenConfig, evidence)
        })
        .or_else(|| {
            let evidence = if declared.is_some() {
                Evidence::Default
            } else {
                central_variable(oracle)
            };
            finding(variable("MAVEN_REPO_CENTRAL"), evidence)
        })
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
            let mut sources = vec![oracle.machine(MachineFile::MavenSettings)];
            sources.extend(
                oracle
                    .home
                    .as_ref()
                    .map(|home| ConfigSource::standard(home.join(".m2").join("settings.xml"))),
            );
            // Maven 4 reads the project's own settings.
            sources.extend(
                project
                    .iter()
                    .chain(&installed)
                    .map(|dir| ConfigSource::Other(dir.join("settings.xml"))),
            );
            let evidence = Evidence::first(sources.iter().map(|source| {
                check_file(source.path(), |content| {
                    maven_settings(content, |url, reach| {
                        declared.as_deref_mut().is_some_and(|declared| {
                            source
                                .index(IndexFile::MavenSettings, url)
                                .map(|index| declared.push(index.with_reach(reach)))
                                .is_some()
                        })
                    })
                })
            }));
            finding(OperatorSetting::MavenSettings, evidence)
        })
}

/// What `check` says about the value of variable `name`, if it is set.
fn judged(oracle: &RoutingOracle, name: &'static str, check: fn(&str) -> Evidence) -> Finding {
    let evidence = oracle.var(name).map_or_else(
        |unknown| unknown,
        |value| value.map_or(Evidence::Default, |value| check(&value)),
    );
    finding(variable(name), evidence)
}

/// Options of the JVM: the property giving Central another address, and those moving the
/// settings.
fn jvm_options(options: &str) -> Evidence {
    if unquoted(options).contains(CENTRAL_PROPERTY) {
        Evidence::Rerouted
    } else {
        let words = words(options);
        unknown_if(reads_argument_file(options) || defines_any(&words, &SETTINGS_LOCATIONS))
    }
}

/// The arguments of a Maven command line, where another POM leaves the manifest unused.
fn command_line(arguments: &str) -> Evidence {
    Evidence::first([
        redirected_arguments(arguments),
        unknown_if(names_pom(arguments)),
    ])
}

/// The arguments that give Central another address or move the settings.
fn redirected_arguments(arguments: &str) -> Evidence {
    if unquoted(arguments).contains(CENTRAL_PROPERTY) {
        Evidence::Rerouted
    } else {
        let words = words(arguments);
        unknown_if(
            reads_argument_file(arguments)
                || words.iter().any(|word| is_settings_option(word))
                || defines_any(&words, &SETTINGS_LOCATIONS),
        )
    }
}

/// A shell script the Maven launcher sources, which can set any of its variables.
fn launcher_script(script: &str) -> Evidence {
    let lines: Vec<&str> = script
        .lines()
        .map(str::trim)
        .filter(|line| !line.starts_with('#'))
        .collect();
    // Another file, or the output of a command, is not read.
    let unread = lines.iter().any(|line| {
        line.split_whitespace()
            .any(|word| word == "." || word == "source")
            || holds_argument_file(line)
            || (line.contains("MAVEN_") && (line.contains("$(") || line.contains('`')))
    });
    let body = lines.join("\n").replace("\\\n", " ");
    // Elsewhere in a script `-f` is mostly a file test.
    let pom = body.lines().any(|line| {
        (line.contains("MAVEN_ARGS") || line.contains("MAVEN_CONFIG")) && names_pom(line)
    });
    Evidence::first([redirected_arguments(&body), unknown_if(unread || pom)])
}

/// Whether the arguments name the POM to build.
fn names_pom(arguments: &str) -> bool {
    // Backslashes are kept too, as removing one turns `-f\ae` into the `-fae` flag.
    let written = arguments.replace(['"', '\''], "");
    words(arguments)
        .iter()
        .map(String::as_str)
        .chain(split_words(&written))
        .any(is_pom_option)
}

/// Whether `word` is `-f` or `--file`, in any spelling [`is_settings_option`] describes.
fn is_pom_option(word: &str) -> bool {
    // The other options starting with `f`.
    const OTHER: [&str; 9] = [
        "ff",
        "fae",
        "fn",
        "fos",
        "fail-fast",
        "fail-at-end",
        "fail-never",
        "fail-on-severity",
        "force-interactive",
    ];
    let Some(option) = word.strip_prefix('-') else {
        return false;
    };
    if let Some(name) = option.strip_prefix('-') {
        return !name.is_empty() && "file".starts_with(name);
    }
    let grouped = option.trim_start_matches(MAVEN_FLAGS);
    grouped.starts_with('f') && !OTHER.contains(&grouped)
}

/// Whether a shell line holds an `@argfile` once its parameter expansions are cut out, as any of
/// them can be empty or end in a space, which puts what follows at the start of a word. The value
/// of an option, such as `-Drev=@x`, is not one; the spaced `-D rev=@x` reads as a variable
/// assignment and is refused out of caution.
fn holds_argument_file(line: &str) -> bool {
    unquoted(line)
        .split(|c: char| c.is_whitespace() || matches!(c, ';' | '&' | '|' | '(' | ')'))
        .map(|token| match token.split_once('=') {
            Some((name, value)) if !name.starts_with('-') => value,
            _ => token,
        })
        .filter(|word| !word.starts_with('-'))
        .flat_map(literal_pieces)
        .any(|piece| piece.starts_with('@'))
}

/// What stays of `word` without its parameter expansions, the words they default to included.
fn literal_pieces(word: &str) -> impl Iterator<Item = &str> {
    let mut parts = word.split('$');
    parts
        .next()
        .into_iter()
        .chain(parts.map(after_parameter))
        .flat_map(|part| part.split('}'))
}

/// What follows the parameter, and its operator, that `text` after a `$` starts with.
fn after_parameter(text: &str) -> &str {
    let braced = text.strip_prefix('{');
    let name = braced.unwrap_or(text);
    let mut rest = name.trim_start_matches(|c: char| c.is_ascii_alphanumeric() || c == '_');
    // The `@` of `$@` and `${x[@]}` names no file.
    if rest.len() == name.len() {
        rest = rest.strip_prefix(['@', '*']).unwrap_or(rest);
    }
    if braced.is_none() {
        return rest;
    }
    let rest = rest
        .strip_prefix("[@]")
        .or_else(|| rest.strip_prefix("[*]"))
        .unwrap_or(rest);
    let rest = rest.strip_prefix(':').unwrap_or(rest);
    rest.strip_prefix(['-', '=', '+', '?']).unwrap_or(rest)
}

/// `text` as a launcher may pass it on: shells, and `xargs` in Maven 4's, drop quotes and
/// escaping backslashes.
fn unquoted(text: &str) -> String {
    text.replace(['"', '\'', '\\'], "")
}

/// The words of arguments however a launcher splits them: [`unquoted`], and `=` parts an option
/// from its value.
fn words(arguments: &str) -> Vec<String> {
    split_words(&unquoted(arguments))
        .map(str::to_string)
        .collect()
}

fn split_words(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| c.is_whitespace() || c == '=')
        .filter(|word| !word.is_empty())
}

/// Whether an argument names a file holding further arguments or JVM options.
fn reads_argument_file(arguments: &str) -> bool {
    let arguments = unquoted(arguments);
    // Matched anywhere, as a variable assignment can prefix it.
    OPTIONS_FILE_OPTIONS
        .iter()
        .any(|option| arguments.contains(option))
        || arguments
            .split_whitespace()
            .any(|argument| argument.starts_with('@'))
}

/// Whether one of `words` defines one of the system `properties`.
fn defines_any(words: &[String], properties: &[&str]) -> bool {
    words.iter().enumerate().any(|(at, word)| {
        let Some(option) = word.strip_prefix('-') else {
            return false;
        };
        // `--define` can be abbreviated.
        let long = option
            .strip_prefix('-')
            .is_some_and(|name| !name.is_empty() && "define".starts_with(name));
        let attached = option
            .trim_start_matches('-')
            .trim_start_matches(MAVEN_FLAGS)
            .strip_prefix('D');
        let name = match attached {
            Some(name) if !name.is_empty() => Some(name),
            Some(_) => words.get(at + 1).map(String::as_str),
            None if long => words.get(at + 1).map(String::as_str),
            None => None,
        };
        name.is_some_and(|name| properties.contains(&name))
    })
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
            if moves_central(content) {
                Evidence::Rerouted
            } else {
                // An included file is not read.
                unknown_if(content.contains("${includes}") || moves_settings(content))
            }
        }),
    ])
}

/// Whether a property file moves where settings are read from.
fn moves_settings(properties: &str) -> bool {
    properties.lines().any(|line| {
        line.split(['=', ':', ' ', '\t'])
            .find(|key| !key.is_empty())
            .is_some_and(|key| SETTINGS_LOCATIONS.contains(&key))
    })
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

/// Whether `word` names a settings file, which would not be the one read here. Maven's parsers
/// accept a long option abbreviated or behind one dash, and a short one grouped after flags or
/// with its value attached.
fn is_settings_option(word: &str) -> bool {
    const SHORT: [&str; 4] = ["s", "gs", "ps", "is"];
    const LONG: [&str; 4] = [
        "settings",
        "global-settings",
        "project-settings",
        "install-settings",
    ];
    let Some(option) = word.strip_prefix('-') else {
        return false;
    };
    let long = option.strip_prefix('-');
    let name = long.unwrap_or(option);
    if !name.is_empty() && LONG.iter().any(|known| known.starts_with(name)) {
        return true;
    }
    long.is_none() && {
        let grouped = option.trim_start_matches(MAVEN_FLAGS);
        SHORT.iter().any(|flag| grouped.starts_with(flag))
    }
}

/// A `settings.xml`: mirrors, and repositories of any profile. `declare` is offered the URL
/// of the one mirror standing in for Central and what it stands in for, and answers whether it
/// is used.
fn maven_settings(content: &str, declare: impl FnOnce(&str, IndexReach) -> bool) -> Evidence {
    let Some(settings) = xml::parse(content) else {
        return Evidence::Unknown;
    };
    // Maven 4's own settings name Central by the property, which is judged where it is set.
    let central = |url: &Element| is_central(url) || url.text() == "${maven.repo.central}";
    let malformed = settings.descendants().any(|element| {
        element.name == "mirrors" && element.children.iter().any(|child| child.name != "mirror")
    });
    if malformed || declares_repository(&settings, central) {
        return Evidence::Rerouted;
    }
    let mut mirrors = settings
        .descendants()
        .filter(|element| element.name == "mirror" && !is_harmless_mirror(element));
    let Some(mirror) = mirrors.next() else {
        return Evidence::Default;
    };
    let used = mirrors.next().is_none()
        && replaces_central(mirror).is_some_and(|(url, reach)| declare(url, reach));
    Evidence::rerouted_if(!used)
}

/// The URL of an unblocked `mirror` of Central, and whether it stands in for Central only.
fn replaces_central(mirror: &Element) -> Option<(&str, IndexReach)> {
    let unblocked = mirror
        .children
        .iter()
        .all(|child| child.name != "blocked" || child.text().eq_ignore_ascii_case("false"));
    let reach = match mirror.only("mirrorOf")?.text() {
        "*" | "external:*" => IndexReach::Every,
        "central" => IndexReach::CentralRepository,
        _ => return None,
    };
    if !unblocked {
        return None;
    }
    Some((mirror.only("url")?.text(), reach))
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
    let above = above
        .filter(|path| !project.supersedes(path))
        .map(|path| check_file(&path, |content| judged(&path, content)));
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

/// Where Gradle's default repositories are moved: to the mirror the operator names for this tool,
/// which stands for whatever init scripts and JVM options say, else away from the public registry.
pub(super) fn gradle_route(oracle: &RoutingOracle) -> OperatorRoute {
    route_of(gradle_operator(oracle), || {
        let env = oracle.env.as_ref();
        // The variable names the index itself.
        let sources =
            CredentialSources::in_home(oracle.home.as_ref(), LoginScope::Any).with_netrc(env);
        OperatorIndex::from_env(env, IndexVariable::GradleMirror)
            .map(|index| index.with_credentials(sources))
    })
}

/// The first of the mirror variable, the JVM options and the init scripts that speaks against the
/// public repositories.
fn gradle_operator(oracle: &RoutingOracle) -> Finding {
    judged(oracle, IndexVariable::GradleMirror.name(), |_| {
        Evidence::Rerouted
    })
    .or_else(|| {
        GRADLE_VARIABLES
            .into_iter()
            .chain(JVM_VARIABLES)
            .find_map(|name| judged(oracle, name, gradle_options))
    })
    .or_else(|| finding(OperatorSetting::GradleInitScript, init_scripts(oracle)))
}

/// Options of the JVM running Gradle, where those moving the user home count.
fn gradle_options(options: &str) -> Evidence {
    unknown_if(reads_argument_file(options) || defines_any(&words(options), &GRADLE_LOCATIONS))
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
    use std::sync::Arc;

    use deps_core::config_trust::OperatorPath;
    use deps_core::net_policy::MapEnv;
    use deps_core::{EcosystemId, PackageName};

    use super::super::{Routing, RoutingScope};
    use super::*;

    #[test]
    fn whitespace_inside_a_tag_does_not_hide_a_repository() {
        let pom = "<repositories ><repository ><url>https://r.example/</url></repository >\
                   </repositories >";
        assert!(declares_repository(&xml::parse(pom).unwrap(), is_central));
    }

    fn evidence(settings: &str) -> Evidence {
        maven_settings(settings, |_, _| false)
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
            assert_eq!(evidence(&settings), Evidence::Rerouted, "{settings}");
        }
        for settings in [
            format!("<!-- {} -->", mirror("<url>https://m.example/</url>")),
            mirror(
                "<mirrorOf>external:http:*</mirrorOf><url>http://0.0.0.0/</url><blocked>true</blocked>",
            ),
            mirror("<mirrorOf>central</mirrorOf><url>https://repo1.maven.org/maven2/</url>"),
        ] {
            assert_eq!(evidence(&settings), Evidence::Default, "{settings}");
        }
        assert_eq!(evidence("<!-- open"), Evidence::Unknown);
    }

    fn route(ecosystem: EcosystemId, variables: &[(&str, &str)], home: &[(&str, &str)]) -> Routing {
        let [root, user, system] = [(); 3].map(|()| tempfile::tempdir().expect("temp dir"));
        for (file, content) in home {
            let path = user.path().join(file);
            std::fs::create_dir_all(path.parent().expect("parent")).expect("dir");
            std::fs::write(path, content).expect("file");
        }
        let env = variables.iter().fold(MapEnv::new(), |env, (name, value)| {
            env.with_var(name, value)
        });
        let oracle = RoutingOracle::new(
            root.path().to_path_buf(),
            Some(OperatorPath::for_test(user.path().to_path_buf())),
            Arc::new(env),
        )
        .with_system_root(system.path().to_path_buf());
        let name = PackageName::new("com.acme:x");
        oracle.route(ecosystem, &name, RoutingScope::WorkspaceRoot)
    }

    fn private(ecosystem: EcosystemId, variable: &str, value: &str) -> bool {
        route(ecosystem, &[(variable, value)], &[]) == Routing::Private
    }

    #[test]
    fn arguments_moving_the_maven_settings_keep_names_private() {
        for arguments in [
            "-s x.xml",
            "-sx.xml",
            "--settings=x.xml",
            "--setting x.xml",
            "--setti x.xml",
            "-settings x.xml",
            "-global-settings x.xml",
            "-gs x.xml",
            "-ps x.xml",
            "--install-settings x.xml",
            "-Bs x.xml",
            "-Xes x.xml",
            "-B\"s\" x.xml",
            "-Duser.home=/x",
            "-D user.home=/x",
            "--define=maven.user.conf=/x",
            "-BDmaven.user.settings=/x.xml",
            "@args.txt",
        ] {
            assert!(
                private(EcosystemId::Maven, "MAVEN_ARGS", arguments),
                "{arguments}"
            );
        }
    }

    #[test]
    fn arguments_naming_another_pom_keep_names_private() {
        for arguments in [
            "-f x.xml",
            "-fx.xml",
            "-f=x.xml",
            "-f \"other dir/pom.xml\"",
            "--file x.xml",
            "--file=x.xml",
            "--fil x.xml",
            "--f x.xml",
            "-file x.xml",
            "-fi x.xml",
            "-Bf x.xml",
            "-Xefx.xml",
            // A file whose name starts with a backslash, not the `-fae` or `-fn` flag.
            r"-f\ae",
            r"-f\n",
        ] {
            for variable in ["MAVEN_ARGS", "MAVEN_CONFIG"] {
                assert!(
                    private(EcosystemId::Maven, variable, arguments),
                    "{variable}={arguments}"
                );
            }
            assert_eq!(command_line(arguments), Evidence::Unknown, "{arguments}");
        }
        for arguments in [
            "-ff",
            "-fae",
            "-fn",
            "-Bfae",
            "-fos WARN",
            "--fail-fast",
            "--fail-at-end",
            "--fail-never",
            "--fail-on-severity WARN",
            "--force-interactive",
            "-rf :module",
        ] {
            assert_eq!(command_line(arguments), Evidence::Default, "{arguments}");
        }
        for content in [
            "export MAVEN_ARGS=\"-f x.xml\"",
            "MAVEN_ARGS=\"-B \\\n  --file x.xml\"",
        ] {
            assert_eq!(launcher_script(content), Evidence::Unknown, "{content}");
        }
        assert_eq!(
            launcher_script("if [ -f \"$HOME/x\" ]; then MAVEN_OPTS=-Xmx2g; fi"),
            Evidence::Default
        );
    }

    #[test]
    fn jvm_options_moving_the_maven_settings_keep_names_private() {
        for variable in [
            "MAVEN_OPTS",
            "MAVEN_DEBUG_OPTS",
            "JAVA_TOOL_OPTIONS",
            "JDK_JAVA_OPTIONS",
            "_JAVA_OPTIONS",
            "OPENJ9_JAVA_OPTIONS",
            "IBM_JAVA_OPTIONS",
        ] {
            for options in [
                "-Duser.home=/x",
                "-Xmx1g -Dmaven.conf=/x",
                "-Dorg.apache.maven.global-settings=/x.xml",
                "\"-Dmaven.home=/x\"",
                "@jvm.args",
                "-XX:VMOptionsFile=/x/opts",
                "-Xmx1g '-XX:VMOptionsFile=opts'",
                "-XX:\"VMOptionsFile\"=opts",
                "-Xoptionsfile=opts",
                r"-XX:VMOptions\File=opts",
                r"-Duser\.home=/x",
                r"\@jvm.args",
                r"-Dmaven\.repo.central=https://m.example/",
            ] {
                assert!(
                    private(EcosystemId::Maven, variable, options),
                    "{variable}={options}"
                );
            }
        }
        assert!(private(EcosystemId::Maven, "MAVEN_BASEDIR", "/x"));
    }

    #[test]
    fn ordinary_maven_settings_stay_public() {
        for (variable, value) in [
            ("MAVEN_ARGS", "-B -V -ntp --strict-checksums"),
            (
                "MAVEN_ARGS",
                "-U -nsu -e -pl a -am --no-transfer-progress -DskipTests",
            ),
            (
                "MAVEN_ARGS",
                "-Dmaven.repo.local=${user.home}/r -Dstyle.color=always",
            ),
            ("MAVEN_OPTS", "-Xss4m -server -Dfile.encoding=UTF-8"),
            ("MAVEN_OPTS", "-XX:Flags=.hotspotrc -XX:ErrorFile=err.log"),
            (
                "MAVEN_OPTS",
                r"-Dmaven.repo.local=C:\Users\me\.m2\repository -Dx=\\host\share -Drev=@abc",
            ),
            ("JAVA_TOOL_OPTIONS", "-Dfile.encoding=UTF-8"),
            ("MAVEN_CONFIG", "/root/.m2"),
        ] {
            assert!(
                !private(EcosystemId::Maven, variable, value),
                "{variable}={value}"
            );
        }
    }

    #[test]
    fn launcher_and_property_files_moving_the_maven_settings_keep_names_private() {
        let private = |file: &str, content: &str| {
            route(EcosystemId::Maven, &[], &[(file, content)]) == Routing::Private
        };
        for content in [
            "MAVEN_ARGS=\"-s $HOME/x.xml\"",
            "export MAVEN_ARGS=--settings=x.xml",
            "MAVEN_OPTS=-Duser.home=/x",
            ". /opt/maven/env",
            "[ -f x ] && source x",
            "MAVEN_ARGS=$(cat args)",
            "MAVEN_OPTS=-XX:VMOptionsFile=/x/opts",
            "export MAVEN_OPTS=\"-XX:VMOptionsFile=$HOME/opts\"",
            "MAVEN_OPTS=@/x/opts",
            "export JDK_JAVA_OPTIONS=\"@$HOME/opts\"",
            "JAVA_HOME=/jdk;MAVEN_OPTS=@/x/opts",
            "true&&MAVEN_OPTS=\\@/x/opts",
            "export \"MAVEN_OPTS=@/x/opts\"",
            ": \"${MAVEN_OPTS:=@/x/opts}\"",
            "MAVEN_OPTS=\"${MAVEN_OPTS:-@/x/opts}\"",
            "MAVEN_OPTS=${MAVEN_OPTS-@/x/opts}",
            "MAVEN_OPTS=${A:-${B:-@/x/opts}}",
            "MAVEN_OPTS=\"${MAVEN_OPTS:+$MAVEN_OPTS }@/opt/jvm.args\"",
            "MAVEN_OPTS=\"$MAVEN_OPTS ${EXTRA:-@/x}\"",
            "MAVEN_OPTS=\"${A:+-Xmx1g}@/x/opts\"",
            "MAVEN_OPTS=${A}@/x/opts",
            "MAVEN_OPTS=$MAVEN_OPTS@/x/opts",
            "MAVEN_OPTS=\"-Xmx1g -D rev=@abc\"",
        ] {
            assert!(private(".mavenrc", content), "{content}");
        }
        for content in [
            "# -s x.xml\nMAVEN_OPTS=\"-Xmx2g\"\n",
            "MAVEN_OPTS=\"-Xmx1g -Drev=@abc\"",
            "JAVA_HOME=/jdk;MAVEN_OPTS=-Drev=@abc",
            "MAVEN_OPTS=\"${MAVEN_OPTS:--Xmx2g}\"",
            "MAVEN_OPTS=\"${MAVEN_OPTS:--Drev=@abc}\"",
            "MAVEN_OPTS=\"${MAVEN_OPTS} -Drev=@abc\"",
            "MAVEN_OPTS=\"-Duser.email=${U}@corp.example\"",
            "args=\"${ARGS[@]} ${ARGS[*]} $@\"",
        ] {
            assert!(!private(".mavenrc", content), "{content}");
        }
        assert!(private(
            ".m2/maven-user.properties",
            "maven.user.settings = /x.xml"
        ));
        assert!(!private(
            ".m2/maven-user.properties",
            "maven.repo.local = /x"
        ));
    }

    #[test]
    fn a_pom_passed_as_text_is_not_read_again() {
        let [root, user, system] = [(); 3].map(|()| tempfile::tempdir().expect("temp dir"));
        let path = root.path().join("pom.xml");
        std::fs::write(&path, "<project><").expect("file");
        let oracle = RoutingOracle::new(
            root.path().to_path_buf(),
            Some(OperatorPath::for_test(user.path().to_path_buf())),
            Arc::new(MapEnv::new()),
        )
        .with_system_root(system.path().to_path_buf());
        let scope = RoutingScope::Manifest {
            path: &path,
            content: "<project></project>",
        };
        let name = PackageName::new("com.acme:x");
        let routing = oracle.route(EcosystemId::Maven, &name, scope);
        assert_ne!(routing, Routing::Private);
    }

    #[test]
    fn jvm_options_moving_the_gradle_user_home_keep_names_private() {
        for variable in [
            "GRADLE_OPTS",
            "JAVA_OPTS",
            "JAVA_TOOL_OPTIONS",
            "JDK_JAVA_OPTIONS",
            "_JAVA_OPTIONS",
            "OPENJ9_JAVA_OPTIONS",
            "IBM_JAVA_OPTIONS",
        ] {
            for options in [
                "-Dgradle.user.home=/x",
                "-Duser.home=/x",
                "-XX:VMOptionsFile=/x/opts",
                "-Xoptionsfile=/x/opts",
                "@jvm.args",
                r"-Duser\.home=/x",
            ] {
                assert!(
                    private(EcosystemId::Gradle, variable, options),
                    "{variable}={options}"
                );
            }
            assert!(
                !private(EcosystemId::Gradle, variable, "-Xmx2g"),
                "{variable}"
            );
        }
    }

    const MIRROR_VARIABLE: &str = "DEPS_LSP_GRADLE_MIRROR";

    fn gradle_route_with(variables: &[(&str, &str)], init: Option<&str>) -> OperatorRoute {
        let [user, system] = [(); 2].map(|()| tempfile::tempdir().expect("temp dir"));
        if let Some(init) = init {
            let dir = user.path().join(".gradle/init.d");
            std::fs::create_dir_all(&dir).expect("dir");
            std::fs::write(dir.join("mirror.gradle"), init).expect("file");
        }
        let env = variables.iter().fold(MapEnv::new(), |env, (name, value)| {
            env.with_var(name, value)
        });
        let home = OperatorPath::for_test(user.path().to_path_buf());
        let oracle = RoutingOracle::new(PathBuf::new(), Some(home), Arc::new(env))
            .with_system_root(system.path().to_path_buf());
        gradle_route(&oracle)
    }

    const INIT: &str =
        "allprojects { repositories { maven { url 'https://other.corp.invalid/m' } } }";

    #[test]
    fn the_gradle_mirror_variable_stands_for_init_scripts_and_jvm_options() {
        let route = gradle_route_with(
            &[
                (MIRROR_VARIABLE, "https://mirror.corp.invalid/maven2/"),
                ("GRADLE_OPTS", "-Dgradle.user.home=/x"),
            ],
            Some(INIT),
        );

        let OperatorRoute::Index(index) = route else {
            panic!("{route:?}");
        };
        assert_eq!(index.expose_url(), "https://mirror.corp.invalid/maven2");
        assert_eq!(index.reaches().collect::<Vec<_>>(), [IndexReach::Every]);
        assert_eq!(index.setting(), &variable(MIRROR_VARIABLE));
    }

    #[test]
    fn an_unusable_gradle_mirror_keeps_packages_off_every_repository() {
        for value in [
            "http://mirror.corp.invalid/maven2",
            "not a url",
            "https://127.0.0.1/maven2",
            "https://169.254.169.254/maven2",
            "https://mirror.corp.invalid/maven2?token=x",
            "${MIRROR}",
        ] {
            assert_eq!(
                gradle_route_with(&[(MIRROR_VARIABLE, value)], None),
                OperatorRoute::NotPublic(variable(MIRROR_VARIABLE)),
                "{value}"
            );
        }
    }

    #[test]
    fn without_the_mirror_variable_init_scripts_speak() {
        for variables in [&[][..], &[(MIRROR_VARIABLE, "")]] {
            assert_eq!(gradle_route_with(variables, None), OperatorRoute::Default);
            assert_eq!(
                gradle_route_with(variables, Some(INIT)),
                OperatorRoute::NotPublic(OperatorSetting::GradleInitScript)
            );
        }
    }

    #[test]
    fn the_gradle_mirror_variable_is_private_to_the_oracle_and_leaves_maven_alone() {
        let mirror = "https://mirror.corp.invalid/maven2";
        assert!(private(EcosystemId::Gradle, MIRROR_VARIABLE, mirror));
        assert!(!private(EcosystemId::Maven, MIRROR_VARIABLE, mirror));
    }
}
