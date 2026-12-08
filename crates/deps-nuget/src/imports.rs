//! Follows the literal `<Import>` paths of an MSBuild file (#2496).
//!
//! MSBuild adds the package items of an imported file to the importing project, so they are
//! reported on the `<Import>` element that brings them in. Whatever cannot be followed is
//! reported as an unchecked declaration instead of being skipped.

use crate::parser::{ImportElement, ImportPath, NuGetParseResult, parse_project_file};
use crate::types::PackageManagement;
use deps_core::position::Range;
use deps_core::{InvalidDeclarationOccurrence, InvalidDeclarationReason};
use std::collections::{HashSet, VecDeque};
use std::path::{Path, PathBuf};

/// Upper bound on the files read for one manifest.
const MAX_IMPORTED_FILES: usize = 32;

// ASSUMPTION: properties pointing into the .NET or Visual Studio installation never import
// workspace files; reporting them would flag every legacy project as unchecked.
const TOOLCHAIN_PROPERTIES: [&str; 6] = [
    "$(MSBuildToolsPath)",
    "$(MSBuildBinPath)",
    "$(MSBuildExtensionsPath)",
    "$(MSBuildExtensionsPath32)",
    "$(MSBuildExtensionsPath64)",
    "$(VSToolsPath)",
];

/// Files that are manifests of their own, so a "file above" lookup of one is already checked.
const ROUTED_FILES: [&str; 3] = [
    "Directory.Build.props",
    "Directory.Build.targets",
    "Directory.Packages.props",
];

/// What to do with one `<Import>`.
enum Target {
    Read(PathBuf),
    Ignore,
    Unchecked,
}

struct Pending {
    import: ImportElement,
    /// Directory of the file holding the import; `None` for a manifest with no local path.
    dir: Option<PathBuf>,
    /// The manifest's own `<Import>` element this one descends from.
    anchor: Range,
}

/// Appends the dependencies of every file `result` imports, transitively.
pub(crate) fn follow_imports(result: &mut NuGetParseResult, manifest_path: Option<&Path>) {
    let dir = manifest_path.and_then(Path::parent);
    let mut queue: VecDeque<Pending> = std::mem::take(&mut result.imports)
        .into_iter()
        .map(|import| Pending {
            anchor: import.range,
            import,
            dir: dir.map(Path::to_path_buf),
        })
        .collect();
    let mut visited: HashSet<PathBuf> = manifest_path
        .and_then(deps_core::fs_probe::lexically_normalize)
        .into_iter()
        .collect();
    let mut files_read = 0;

    while let Some(pending) = queue.pop_front() {
        let path = match classify(&pending) {
            Target::Read(path) => path,
            Target::Ignore => continue,
            Target::Unchecked => {
                report(result, &pending);
                continue;
            }
        };
        if !visited.insert(path.clone()) {
            continue;
        }
        if files_read == MAX_IMPORTED_FILES {
            report(result, &pending);
            break;
        }
        files_read += 1;
        match read(&path) {
            Ok(Some(imported)) => merge(result, &mut queue, imported, &path, &pending),
            Ok(None) if pending.import.conditional => {}
            Ok(None) | Err(Unreadable) => report(result, &pending),
        }
    }
}

fn classify(pending: &Pending) -> Target {
    let ImportPath::Decoded(project) = &pending.import.project else {
        return Target::Unchecked;
    };
    let project = project.trim();
    if crate::parser::is_msbuild_reference(project) {
        let toolchain = TOOLCHAIN_PROPERTIES
            .iter()
            .any(|property| project.starts_with(property));
        return if toolchain || imports_routed_file_above(project) {
            Target::Ignore
        } else {
            Target::Unchecked
        };
    }
    let relative = PathBuf::from(project.replace('\\', "/"));
    let is_msbuild_file = relative.extension().is_some_and(|extension| {
        extension.eq_ignore_ascii_case("props") || extension.eq_ignore_ascii_case("targets")
    });
    // A root or drive prefix would leave the file-relative form this follows.
    let is_relative = !project.starts_with(['/', '\\']) && !project.contains(':');
    if !is_msbuild_file || !is_relative || project.contains(['*', '?']) {
        return Target::Unchecked;
    }
    pending
        .dir
        .as_ref()
        .and_then(|dir| deps_core::fs_probe::lexically_normalize(&dir.join(relative)))
        .map_or(Target::Unchecked, Target::Read)
}

/// Whether `project` is a "file above" lookup whose imported file is itself a routed manifest:
/// `$([MSBuild]::GetPathOfFileAbove('<routed>', ..))` or
/// `$([MSBuild]::GetDirectoryNameOfFileAbove(..))\<routed>`. Any other shape imports something
/// that is not checked on its own.
fn imports_routed_file_above(project: &str) -> bool {
    let Some((call, rest)) = split_leading_expression(project) else {
        return false;
    };
    let is_routed = |name: &str| {
        ROUTED_FILES
            .iter()
            .any(|file| name.eq_ignore_ascii_case(file))
    };
    if rest.is_empty() {
        strip_prefix_ignore_case(call, "[MSBuild]::GetPathOfFileAbove(")
            .and_then(|args| args.split([',', ')']).next())
            .is_some_and(|file| is_routed(file.trim().trim_matches(['\'', '"', '`'])))
    } else {
        strip_prefix_ignore_case(call, "[MSBuild]::GetDirectoryNameOfFileAbove(").is_some()
            && rest.strip_prefix(['\\', '/']).is_some_and(is_routed)
    }
}

/// Splits `$(body)rest` at the parenthesis closing the leading expression.
fn split_leading_expression(value: &str) -> Option<(&str, &str)> {
    let inner = value.strip_prefix("$(")?;
    let mut depth = 0usize;
    for (index, c) in inner.char_indices() {
        match c {
            '(' => depth += 1,
            ')' if depth == 0 => {
                return Some((inner.get(..index)?, inner.get(index + 1..)?));
            }
            ')' => depth -= 1,
            _ => {}
        }
    }
    None
}

fn strip_prefix_ignore_case<'a>(value: &'a str, prefix: &str) -> Option<&'a str> {
    value
        .get(..prefix.len())
        .filter(|head| head.eq_ignore_ascii_case(prefix))
        .and_then(|_| value.get(prefix.len()..))
}

/// An imported file that exists but could not be read or parsed.
struct Unreadable;

/// `Ok(None)` when no file is at `path`.
fn read(path: &Path) -> Result<Option<NuGetParseResult>, Unreadable> {
    match deps_core::fs_probe::metadata(path) {
        Ok(metadata) if metadata.is_file() => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Ok(_) | Err(_) => return Err(Unreadable),
    }
    let content =
        deps_core::fs_probe::read_to_string_capped(path, deps_core::MAX_CACHED_FILE_BYTES)
            .ok()
            .flatten()
            .ok_or(Unreadable)?;
    let uri = url::Url::from_file_path(path).map_err(|()| Unreadable)?;
    parse_project_file(&content, &uri)
        .map(Some)
        .map_err(|_| Unreadable)
}

fn merge(
    result: &mut NuGetParseResult,
    queue: &mut VecDeque<Pending>,
    imported: NuGetParseResult,
    path: &Path,
    pending: &Pending,
) {
    let room = deps_core::MAX_DEPENDENCIES_PER_DOCUMENT.saturating_sub(result.dependencies.len());
    if !imported.invalid_declarations.is_empty()
        || imported.dependency_truncation.is_some()
        || imported.dependencies.len() > room
    {
        report(result, pending);
    }
    for mut dep in imported.dependencies.into_iter().take(room) {
        // Findings are attributed to a dependency by range, so each one needs its own.
        let index = result
            .dependencies
            .iter()
            .filter(|other| other.name_range.start == pending.anchor.start)
            .count();
        let mut range = pending.anchor;
        range.end.character += u32::try_from(index).unwrap_or(0);
        dep.name_range = range;
        dep.version_range = None;
        dep.indirect_version = None;
        dep.management = PackageManagement::Inherited;
        result.dependencies.push(dep);
    }
    queue.extend(imported.imports.into_iter().map(|import| Pending {
        import,
        dir: path.parent().map(Path::to_path_buf),
        anchor: pending.anchor,
    }));
}

fn report(result: &mut NuGetParseResult, pending: &Pending) {
    let (ImportPath::Decoded(key) | ImportPath::Undecodable(key)) = &pending.import.project;
    let occurrence = InvalidDeclarationOccurrence {
        range: pending.anchor,
        key: key.clone(),
        reason: InvalidDeclarationReason::UnresolvedImport,
    };
    if result.invalid_declarations.len() < deps_core::MAX_DEPENDENCIES_PER_DOCUMENT
        && !result.invalid_declarations.contains(&occurrence)
    {
        result.invalid_declarations.push(occurrence);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use deps_core::Dependency;

    const PACKAGE: &str = r#"<Project><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="12.0.1" /></ItemGroup></Project>"#;

    fn follow(dir: &Path, manifest: &str) -> NuGetParseResult {
        let path = dir.join("app.csproj");
        let uri = url::Url::from_file_path(&path).unwrap();
        let mut result = parse_project_file(manifest, &uri).unwrap();
        follow_imports(&mut result, Some(&path));
        result
    }

    fn import(project: &str) -> String {
        format!(r#"<Project><Import Project="{project}" /></Project>"#)
    }

    #[test]
    fn literal_imports_are_followed_transitively_and_cycles_end() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("build")).unwrap();
        std::fs::write(
            dir.path().join("build/common.props"),
            import("inner.targets"),
        )
        .unwrap();
        std::fs::write(
            dir.path().join("build/inner.targets"),
            PACKAGE.replace(
                "<ItemGroup>",
                r#"<Import Project="common.props" /><ItemGroup>"#,
            ),
        )
        .unwrap();

        let result = follow(dir.path(), &import(r"build\common.props"));

        assert_eq!(result.dependencies.len(), 1);
        let dep = &result.dependencies[0];
        assert_eq!(dep.name, "Newtonsoft.Json");
        assert_eq!(dep.version_requirement, Some("12.0.1".into()));
        assert!(dep.version_range.is_none());
        assert!(!dep.supports_single_file_rename());
        assert!(result.invalid_declarations.is_empty());
    }

    #[test]
    fn packages_of_one_import_get_distinct_ranges() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("common.props"),
            r#"<Project><PackageReference Include="A;B" Version="1.0" /></Project>"#,
        )
        .unwrap();

        let result = follow(dir.path(), &import("common.props"));

        assert_eq!(result.dependencies.len(), 2);
        assert_ne!(
            result.dependencies[0].name_range,
            result.dependencies[1].name_range
        );
    }

    #[test]
    fn imports_that_cannot_be_followed_are_reported() {
        let dir = tempfile::tempdir().unwrap();
        for project in [
            "$(RepoRoot)common.props",
            "missing.props",
            "*.props",
            "/etc/common.props",
            r"C:\common.props",
            "common.proj",
            "a&nope;.props",
        ] {
            let result = follow(dir.path(), &import(project));
            let reasons: Vec<_> = result
                .invalid_declarations
                .iter()
                .map(|occurrence| occurrence.reason)
                .collect();
            assert_eq!(
                reasons,
                [InvalidDeclarationReason::UnresolvedImport],
                "{project}"
            );
        }
    }

    #[test]
    fn file_above_lookups_of_other_files_are_reported() {
        let dir = tempfile::tempdir().unwrap();
        for project in [
            r"$([MSBuild]::GetDirectoryNameOfFileAbove($(MSBuildThisFileDirectory), Directory.Packages.props))\build\common.props",
            r"$([MSBuild]::GetDirectoryNameOfFileAbove($(MSBuildThisFileDirectory), Directory.Build.props))\MyDirectory.Build.props",
            "$([MSBuild]::GetPathOfFileAbove('MyDirectory.Build.props', '../'))",
            "$([MSBuild]::GetPathOfFileAbove('common.props', 'Directory.Build.props'))",
            "$([MSBuild]::GetPathOfFileAbove('Directory.Build.props'))/../common.props",
        ] {
            let result = follow(dir.path(), &import(project));
            assert_eq!(result.invalid_declarations.len(), 1, "{project}");
        }
    }

    #[test]
    fn toolchain_routed_conditional_missing_and_sdk_imports_are_quiet() {
        let dir = tempfile::tempdir().unwrap();
        for manifest in [
            import(r"$(MSBuildToolsPath)\Microsoft.CSharp.targets"),
            import("$([MSBuild]::GetPathOfFileAbove('Directory.Build.props', '../'))"),
            import(r"$([MSBuild]::GetDirectoryNameOfFileAbove($(MSBuildThisFileDirectory)..,Directory.Build.targets))\Directory.Build.targets"),
            r#"<Project><Import Project="gone.props" Condition="Exists('gone.props')" /></Project>"#
                .to_owned(),
            r#"<Project><Import Project="Sdk.props" Sdk="Microsoft.NET.Sdk" /></Project>"#
                .to_owned(),
        ] {
            let result = follow(dir.path(), &manifest);
            assert!(result.invalid_declarations.is_empty(), "{manifest}");
            assert!(result.dependencies.is_empty(), "{manifest}");
        }
    }
}
