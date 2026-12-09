//! Follows the literal `<Import>` paths of an MSBuild file (#2496).
//!
//! MSBuild adds the package items of an imported file to the importing project, so they are
//! reported on the `<Import>` element that brings them in. Whatever cannot be followed is
//! reported as an unchecked declaration instead of being skipped.

use crate::lockfile::DirectPackage;
use crate::parser::{ImportElement, ImportPath, NuGetParseResult, parse_project_file};
use crate::types::{NuGetDependency, PackageManagement, VersionSite};
use deps_core::position::Range;
use deps_core::{InvalidDeclarationOccurrence, InvalidDeclarationReason};
use std::collections::{HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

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

const THIS_FILE_DIRECTORY: &str = "$(MSBuildThisFileDirectory)";

/// The parsed imported files, and which paths any manifest has imported.
pub(crate) struct ImportCache {
    /// `None` for a file that is not well-formed.
    files: deps_core::MtimeFileCache<Option<NuGetParseResult>>,
    imported: Mutex<ImportedPaths>,
}

/// The paths manifests have imported, bounded.
enum ImportedPaths {
    Tracked(HashSet<PathBuf>),
    /// More paths than are kept: any file may have been imported.
    Overflowed,
}

impl Default for ImportedPaths {
    fn default() -> Self {
        Self::Tracked(HashSet::new())
    }
}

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

impl ImportCache {
    pub(crate) fn new() -> Self {
        Self {
            files: deps_core::MtimeFileCache::new(
                deps_core::DEFAULT_MAX_CACHED_FILES,
                "nuget imports",
            ),
            imported: Mutex::default(),
        }
    }

    /// Whether some parsed manifest imports `path`, including one that did not exist then.
    /// Answers `true` for every path once too many were imported to tell.
    pub(crate) fn was_imported(&self, path: &Path) -> bool {
        deps_core::fs_probe::lexically_normalize(path).is_some_and(|path| {
            match &*self.imported.lock().unwrap_or_else(PoisonError::into_inner) {
                ImportedPaths::Tracked(paths) => paths.contains(&path),
                ImportedPaths::Overflowed => true,
            }
        })
    }

    fn remember(&self, path: &Path) {
        let mut imported = self.imported.lock().unwrap_or_else(PoisonError::into_inner);
        let ImportedPaths::Tracked(paths) = &mut *imported else {
            return;
        };
        if paths.len() < deps_core::DEFAULT_MAX_CACHED_FILES || paths.contains(path) {
            paths.insert(path.to_path_buf());
        } else {
            *imported = ImportedPaths::Overflowed;
        }
    }

    /// Appends the dependencies of every file `result` imports, transitively.
    pub(crate) fn follow(&self, result: &mut NuGetParseResult, manifest_path: Option<&Path>) {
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
            self.remember(&path);
            if !visited.insert(path.clone()) {
                continue;
            }
            if files_read == MAX_IMPORTED_FILES {
                report(result, &pending);
                break;
            }
            files_read += 1;
            match read(self, &path) {
                Ok(Some(file)) => match file.as_ref() {
                    Some(imported) => merge(result, &mut queue, imported, &path, &pending),
                    None => report(result, &pending),
                },
                Ok(None) if pending.import.conditional => {}
                Ok(None) | Err(Unreadable) => report(result, &pending),
            }
        }
    }
}

fn classify(pending: &Pending) -> Target {
    let ImportPath::Decoded(project) = &pending.import.project else {
        return Target::Unchecked;
    };
    let project = project.trim();
    // The property is the importing file's directory with a trailing separator, which is what
    // relative paths are joined to anyway.
    let project = strip_prefix_ignore_case(project, THIS_FILE_DIRECTORY)
        .map_or(project, |rest| rest.trim_start_matches(['\\', '/']));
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
fn read(
    cache: &ImportCache,
    path: &Path,
) -> Result<Option<Arc<Option<NuGetParseResult>>>, Unreadable> {
    match deps_core::fs_probe::metadata(path) {
        Ok(metadata) if metadata.is_file() => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Ok(_) | Err(_) => return Err(Unreadable),
    }
    let uri = url::Url::from_file_path(path).map_err(|()| Unreadable)?;
    let parsed = cache
        .files
        .get_or_parse(path, |content| parse_project_file(content, &uri).ok())
        .ok_or(Unreadable)?;
    Ok(Some(parsed))
}

/// Appends `dep`, which the manifest holds no text for, anchored at `anchor`.
fn push_inherited(result: &mut NuGetParseResult, mut dep: NuGetDependency, anchor: Range) {
    // Findings are attributed to a dependency by range, so each one needs its own.
    let index = result
        .dependencies
        .iter()
        .filter(|other| other.name_range.start == anchor.start)
        .count();
    let mut range = anchor;
    range.end.character += u32::try_from(index).unwrap_or(0);
    dep.name_range = range;
    dep.report_on_name();
    dep.management = PackageManagement::Inherited;
    result.dependencies.push(dep);
}

fn merge(
    result: &mut NuGetParseResult,
    queue: &mut VecDeque<Pending>,
    imported: &NuGetParseResult,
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
    for dep in imported.dependencies.iter().take(room) {
        push_inherited(result, dep.clone(), pending.anchor);
    }
    queue.extend(imported.imports.iter().map(|import| Pending {
        import: import.clone(),
        dir: path.parent().map(Path::to_path_buf),
        anchor: pending.anchor,
    }));
}

/// Appends the `locked` packages no declaration of `result` names, plus every resolved version
/// of a declared package other than its newest one (target frameworks may differ, #2529),
/// anchored on its root.
pub(crate) fn add_undeclared(result: &mut NuGetParseResult, locked: &[DirectPackage]) {
    let declared: HashSet<String> = result
        .dependencies
        .iter()
        .map(|dep| dep.name.as_str().to_lowercase())
        .collect();
    let room = deps_core::MAX_DEPENDENCIES_PER_DOCUMENT.saturating_sub(result.dependencies.len());
    let anchor = result.root_range;
    let mut undeclared = locked.iter().filter(|package| {
        !(package.is_lock_lookup_pick && declared.contains(&package.name.to_lowercase()))
    });
    // A declared package is reported at its declaration, so every entry left for it is a
    // sibling; a lock-only package reports its newest `Direct` entry, not the lock-wide pick.
    let mut newest_direct = std::collections::HashMap::<String, &str>::new();
    for package in locked {
        newest_direct
            .entry(package.name.to_lowercase())
            .and_modify(|kept| {
                if crate::version::compare_versions(&package.resolved, kept).is_gt() {
                    *kept = &package.resolved;
                }
            })
            .or_insert(&package.resolved);
    }
    for package in undeclared.by_ref().take(room) {
        let key = package.name.to_lowercase();
        let mut dep = NuGetDependency::inherited(&package.name, &package.requirement);
        let reports_finding = !declared.contains(&key)
            && newest_direct.get(&key).is_some_and(|newest| {
                crate::version::compare_versions(&package.resolved, newest).is_eq()
            });
        if !reports_finding {
            dep.version_site = VersionSite::LockFileSibling;
        }
        push_inherited(result, dep, anchor);
    }
    let dropped = undeclared.count();
    if dropped > 0 {
        let kept = result.dependencies.len();
        let already = result
            .dependency_truncation
            .map_or_default(deps_core::DependencyTruncation::omitted);
        result.dependency_truncation = Some(deps_core::DependencyTruncation {
            kept,
            total: kept + already + dropped,
        });
    }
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
        ImportCache::new().follow(&mut result, Some(&path));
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
        assert_eq!(dep.version_range, Some(dep.name_range));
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

    #[test]
    fn this_file_directory_imports_are_followed() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("build")).unwrap();
        std::fs::write(dir.path().join("build/common.props"), PACKAGE).unwrap();
        for project in [
            r"$(MSBuildThisFileDirectory)build\common.props",
            r"$(msbuildthisfiledirectory)\build\common.props",
        ] {
            let result = follow(dir.path(), &import(project));
            assert!(result.invalid_declarations.is_empty(), "{project}");
            assert_eq!(result.dependencies.len(), 1, "{project}");
        }
    }

    #[test]
    fn imported_paths_are_remembered_and_reparsed_after_a_change() {
        let dir = tempfile::tempdir().unwrap();
        let manifest = dir.path().join("app.csproj");
        let common = dir.path().join("common.props");
        std::fs::write(&common, PACKAGE).unwrap();
        let cache = ImportCache::new();
        let parse = || {
            let uri = url::Url::from_file_path(&manifest).unwrap();
            let mut result = parse_project_file(&import("common.props"), &uri).unwrap();
            cache.follow(&mut result, Some(&manifest));
            result
        };

        assert_eq!(
            parse().dependencies[0].version_requirement,
            Some("12.0.1".into())
        );
        assert!(cache.was_imported(&common));
        assert!(!cache.was_imported(&dir.path().join("other.props")));

        std::fs::write(&common, PACKAGE.replace("12.0.1", "13.0.10")).unwrap();
        assert_eq!(
            parse().dependencies[0].version_requirement,
            Some("13.0.10".into())
        );
    }

    #[test]
    fn over_cap_locked_packages_are_reported_as_truncated() {
        let dir = tempfile::tempdir().unwrap();
        let mut result = follow(dir.path(), "<Project></Project>");
        let locked: Vec<_> = (0..deps_core::MAX_DEPENDENCIES_PER_DOCUMENT + 3)
            .map(|index| DirectPackage {
                name: format!("P{index}"),
                requirement: "[1.0.0]".to_owned(),
                resolved: "1.0.0".to_owned(),
                is_lock_lookup_pick: true,
            })
            .collect();
        add_undeclared(&mut result, &locked);
        let truncation = result.dependency_truncation.expect("truncation notice");
        assert_eq!(truncation.kept, deps_core::MAX_DEPENDENCIES_PER_DOCUMENT);
        assert_eq!(truncation.omitted(), 3);
    }

    #[test]
    fn imports_past_the_cap_still_count_as_imported() {
        let dir = tempfile::tempdir().unwrap();
        let cache = ImportCache::new();
        for index in 0..=deps_core::DEFAULT_MAX_CACHED_FILES {
            cache.remember(&dir.path().join(format!("{index}.props")));
        }
        assert!(cache.was_imported(&dir.path().join("later.props")));
    }

    /// #2529: a declared package resolved to several versions across target frameworks is
    /// checked at each of them, not only at the newest.
    #[test]
    fn every_resolved_version_of_a_declared_package_is_added() {
        let dir = tempfile::tempdir().unwrap();
        let mut result = follow(
            dir.path(),
            r#"<Project><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="[12.0.1,)" /></ItemGroup></Project>"#,
        );
        let locked = crate::lockfile::direct_packages(
            r#"{"dependencies":{
                "net6.0":{"Newtonsoft.Json":{"type":"Direct","resolved":"12.0.1"}},
                "net8.0":{"Newtonsoft.Json":{"type":"Direct","resolved":"13.0.3"}}}}"#,
        );

        add_undeclared(&mut result, &locked);

        let requirements: Vec<_> = result
            .dependencies
            .iter()
            .map(|d| d.version_requirement.clone())
            .collect();
        assert_eq!(
            requirements,
            [Some("[12.0.1,)".into()), Some("[12.0.1]".into())]
        );
    }

    /// #2529: the declaration is checked at the lock lookup's pick, which spans every entry
    /// kind, so a `Direct` version below a newer `Transitive` one of another target framework
    /// is not covered by it.
    #[test]
    fn direct_version_below_a_newer_transitive_one_of_a_declared_package_is_added() {
        let dir = tempfile::tempdir().unwrap();
        let mut result = follow(
            dir.path(),
            r#"<Project><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="12.0.1" /></ItemGroup></Project>"#,
        );
        let locked = crate::lockfile::direct_packages(
            r#"{"dependencies":{
                "net6.0":{"Newtonsoft.Json":{"type":"Direct","resolved":"12.0.1"}},
                "net8.0":{"Newtonsoft.Json":{"type":"Transitive","resolved":"13.0.3"}}}}"#,
        );

        add_undeclared(&mut result, &locked);

        let requirements: Vec<_> = result
            .dependencies
            .iter()
            .map(|d| d.version_requirement.clone())
            .collect();
        assert_eq!(
            requirements,
            [Some("12.0.1".into()), Some("[12.0.1]".into())]
        );
    }

    #[test]
    fn locked_direct_packages_without_a_declaration_are_added() {
        let dir = tempfile::tempdir().unwrap();
        let mut result = follow(
            dir.path(),
            r#"<Project><ItemGroup><PackageReference Include="Serilog" Version="2.0.0" /></ItemGroup></Project>"#,
        );
        let locked = crate::lockfile::direct_packages(
            r#"{"dependencies":{"net8.0":{
                "serilog":{"type":"Direct","requested":"[2.0.0, )","resolved":"2.0.0"},
                "Newtonsoft.Json":{"type":"Direct","requested":"[12.0.1, )","resolved":"12.0.1"},
                "Microsoft.NET.ILLink.Tasks":{"type":"Direct","resolved":"8.0.0"},
                "Castle.Core":{"type":"Transitive","resolved":"5.0.0"}}}}"#,
        );

        add_undeclared(&mut result, &locked);

        let names: Vec<_> = result
            .dependencies
            .iter()
            .map(|d| d.name.as_str())
            .collect();
        assert_eq!(names, ["Serilog", "Newtonsoft.Json"]);
        let added = &result.dependencies[1];
        assert_eq!(added.version_requirement, Some("[12.0.1]".into()));
        assert_eq!(added.management, PackageManagement::Inherited);
    }
}
