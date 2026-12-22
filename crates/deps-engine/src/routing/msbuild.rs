//! MSBuild: the properties that change where `NuGet` restores from, in project files and in the
//! files MSBuild imports for them.

use std::path::{Path, PathBuf};

use deps_core::config_trust::may_exist;
use deps_core::fs_probe::config_ancestors;

use super::follow::{self, Findings, Pull};
use super::xml::{self, Element};
use super::{Evidence, Project, RoutingOracle, check_files, files_in};

const RESTORE_PROPERTIES: [&str; 4] = [
    "RestoreSources",
    "RestoreAdditionalProjectSources",
    "RestoreConfigFile",
    "RestoreRootConfigDirectory",
];

/// The files MSBuild imports by their name from above a project.
const IMPORTED_BY_NAME: [&str; 4] = [
    "Directory.Build.props",
    "Directory.Build.targets",
    "Directory.Packages.props",
    "Directory.Solution.props",
];

/// The properties naming where the imports shipped with MSBuild are.
const TOOL_PATHS: [&str; 6] = [
    "MSBuildToolsPath",
    "MSBuildBinPath",
    "MSBuildExtensionsPath",
    "MSBuildExtensionsPath32",
    "MSBuildExtensionsPath64",
    "VSToolsPath",
];

/// The versions a toolset path may hold further down.
const TOOL_VERSIONS: [&str; 2] = ["$(MSBuildToolsVersion)", "$(VisualStudioVersion)"];

/// What a path means to be written from the directory of the file holding it.
const THIS_DIRECTORY: &str = "$(MSBuildThisFileDirectory)";

pub(super) fn evidence(oracle: &RoutingOracle, project: &Project<'_>) -> Evidence {
    // Every environment variable is an MSBuild property, whatever its case.
    let environment = oracle
        .var_names("")
        .iter()
        .any(|name| is_restore_property(name));
    if environment {
        return Evidence::Rerouted;
    }
    // MSBuild imports `app.csproj.user` with `app.csproj`, and a manifest such as
    // `Directory.Packages.props` is restored by the projects beside it.
    let beside = match files_in(&project.dir, |name| {
        is_project_file(name.strip_suffix(".user").unwrap_or(name))
    }) {
        Ok(files) => files,
        Err(unknown) => return unknown,
    };
    let above = |name: &'static str| config_ancestors(&project.dir).map(move |dir| dir.join(name));
    let imported = IMPORTED_BY_NAME.into_iter().flat_map(above);
    let read = |path: &Path, content: &str| project_file(&project.dir, path, content);
    let judged = |path: PathBuf| follow::file(oracle, &path, read);
    Evidence::first(
        project
            .manifests
            .iter()
            .map(|manifest| follow::text(oracle, &manifest.path, &manifest.content, read))
            .chain(beside.into_iter().chain(imported).map(judged))
            .chain(std::iter::once_with(|| {
                check_files(above("Directory.Build.rsp"), response_file)
            })),
    )
}

/// Whether `name` is a C#, F# or Visual Basic project file.
fn is_project_file(name: &str) -> bool {
    Path::new(name).extension().is_some_and(|extension| {
        ["csproj", "fsproj", "vbproj"]
            .iter()
            .any(|known| extension.eq_ignore_ascii_case(known))
    })
}

fn is_restore_property(name: &str) -> bool {
    RESTORE_PROPERTIES
        .iter()
        .any(|property| name.eq_ignore_ascii_case(property))
}

/// Command-line arguments every build below the file gets.
fn response_file(content: &str) -> Evidence {
    let content = content.to_ascii_lowercase();
    if RESTORE_PROPERTIES
        .iter()
        .any(|property| content.contains(&property.to_ascii_lowercase()))
    {
        Evidence::Rerouted
    } else {
        Evidence::Default
    }
}

fn project_file(project: &Path, path: &Path, content: &str) -> Findings {
    // TODO(#2626): a property such as `DirectoryPackagesPropsPath` or
    // `CustomBeforeMicrosoftCommonProps` imports a file that is not read.
    let Some(document) = xml::parse(content) else {
        return Findings {
            own: Evidence::Unknown,
            pulls: Vec::new(),
        };
    };
    let own = document.descendants().map(|element| {
        if is_restore_property(&element.name) {
            Evidence::Rerouted
        } else if moves_tools(element) {
            Evidence::Unknown
        } else {
            Evidence::Default
        }
    });
    Findings {
        own: Evidence::first(own),
        pulls: document
            .descendants()
            .filter(|element| element.name == "Import")
            .filter_map(|element| import(project, path, element))
            .collect(),
    }
}

/// Whether `element` points a tool path, whose imports are not read, somewhere else.
fn moves_tools(element: &Element) -> bool {
    let named = |name: &str| element.name.eq_ignore_ascii_case(name);
    let value = element.text().trim();
    if named("VisualStudioVersion") {
        !value.chars().all(|c| c.is_ascii_digit() || c == '.')
    } else {
        TOOL_PATHS.into_iter().any(named) && !below_tool_path(value).is_some_and(stays_below)
    }
}

/// What follows the tool path `path` starts with.
fn below_tool_path(path: &str) -> Option<&str> {
    let (property, rest) = path.strip_prefix("$(")?.split_once(')')?;
    TOOL_PATHS
        .iter()
        .any(|known| property.eq_ignore_ascii_case(known))
        .then_some(rest)
}

/// Whether `rest` of a tool path stays below it: it climbs nowhere, names no second file and
/// takes nothing but a version from a property.
fn stays_below(rest: &str) -> bool {
    let rest = TOOL_VERSIONS
        .iter()
        .fold(rest.to_string(), |rest, version| rest.replace(version, ""));
    !rest.contains(['$', '@', '%', ';'])
        && !rest.replace('\\', "/").split('/').any(|part| part == "..")
}

/// The file an `<Import>` in the file `from` pulls in, `None` for one that needs no reading: a
/// stock one of the toolset or an SDK, or a chained `Directory.*` file, which is judged by name.
fn import(project: &Path, from: &Path, element: &Element) -> Option<Pull> {
    let path = element.attribute("Project")?;
    // With `Sdk`, the path is read from the SDK's own directory.
    let below = if element.attribute("Sdk").is_some() {
        Some(path)
    } else {
        below_tool_path(path)
    };
    if let Some(rest) = below {
        return (!stays_below(rest)).then_some(Pull::Unread);
    }
    if let Some(name) = chained(path) {
        return chain(project, from, name);
    }
    let path = written_from_this_directory(path);
    // Properties, items, escapes and wildcards are evaluated by MSBuild.
    if path.contains(['$', '@', '%', '*', '?', ';']) {
        return Some(Pull::Unread);
    }
    let path = path.replace('\\', "/");
    let beside = from.parent()?.join(&path);
    Some(if into_a_package(&path) {
        Pull::Restored(beside)
    } else {
        Pull::Local(vec![beside])
    })
}

/// The `Directory.*` file of the documented chaining import, which takes the one above the
/// directory of the importing file.
fn chained(path: &str) -> Option<&'static str> {
    let written: String = path
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| if c == '\\' { '/' } else { c })
        .collect();
    IMPORTED_BY_NAME.into_iter().find(|name| {
        let chain = format!("$([MSBuild]::GetPathOfFileAbove('{name}','{THIS_DIRECTORY}../'))");
        written.eq_ignore_ascii_case(&chain)
    })
}

/// The file `name` found from above `from`. One above the project is judged by name already.
fn chain(project: &Path, from: &Path, name: &str) -> Option<Pull> {
    let found = config_ancestors(from.parent()?.parent()?)
        .map(|dir| dir.join(name))
        .find(|file| may_exist(file))?;
    let judged = found.parent().is_some_and(|dir| project.starts_with(dir));
    (!judged).then(|| Pull::Local(vec![found]))
}

/// Whether the written path leads into a restored package, which may not be there yet.
fn into_a_package(path: &str) -> bool {
    let mut after = path.split('/').skip_while(|part| *part != "packages");
    after.next().is_some() && after.all(|part| part != "..")
}

/// `path` without a leading `$(MSBuildThisFileDirectory)`, which a relative path says already:
/// the property is reserved, so nothing can give it another value. A path starting with it is
/// therefore written out, not computed.
fn written_from_this_directory(path: &str) -> &str {
    match path.split_at_checked(THIS_DIRECTORY.len()) {
        Some((start, rest)) if start.eq_ignore_ascii_case(THIS_DIRECTORY) => {
            rest.trim_start_matches(['/', '\\'])
        }
        _ => path,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(file: &str) -> Findings {
        project_file(Path::new("/w/src"), Path::new("/w/src/app.csproj"), file)
    }

    fn pulls(path: &str) -> Vec<Pull> {
        read(&format!("<Project><Import Project=\"{path}\" /></Project>")).pulls
    }

    #[test]
    fn only_a_stock_import_needs_no_reading() {
        for path in [
            r"$(MSBuildExtensionsPath32)\Microsoft\x.targets",
            r"$(MSBuildExtensionsPath)\$(MSBuildToolsVersion)\Microsoft.Common.props",
            r"$(VSToolsPath)\Web\*.targets",
        ] {
            assert_eq!(pulls(path), [], "{path}");
        }
        for path in [
            r"$(SolutionDir).nuget\NuGet.targets",
            "$(X)",
            "eng/*.props",
            "$(MSBuildToolsPath)/../x.targets",
            "$(SolutionDir)packages/x.targets",
            "$([MSBuild]::GetPathOfFileAbove('Directory.Build.props', '$(D)../'))",
        ] {
            assert_eq!(pulls(path), [Pull::Unread], "{path}");
        }
        for path in [
            r"..\eng\feeds.props",
            r"$(MsBuildThisFileDirectory)..\eng\feeds.props",
            "$(MSBuildThisFileDirectory)/../eng/feeds.props",
        ] {
            let local = [Pull::Local(vec!["/w/src/../eng/feeds.props".into()])];
            assert_eq!(pulls(path), local, "{path}");
        }
        assert_eq!(
            pulls(r"..\packages\Lib.1.0\build\Lib.targets"),
            [Pull::Restored(
                "/w/src/../packages/Lib.1.0/build/Lib.targets".into()
            )]
        );
        let sdk = r#"<Project><Import Project="Sdk.props" Sdk="Microsoft.NET.Sdk"/></Project>"#;
        assert_eq!(read(sdk).pulls, []);
        assert_eq!(read("<Project>").own, Evidence::Unknown);
    }
}
