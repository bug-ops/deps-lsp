//! `gradle.lockfile` provider: resolves in-use versions from Gradle dependency locking.
//!
//! Only the lock files in the manifest's own directory are read (a catalog in
//! `<project>/gradle/` also consults the project root): `gradle.lockfile` for the project's
//! dependencies and `buildscript-gradle.lockfile` for `buildscript { }` classpath dependencies,
//! kept apart by [`LockScope`]. When neither exists, the legacy
//! `<project>/gradle/dependency-locks/<configuration>.lockfile` layout supplies the lock set
//! (one file per configuration, merged); it is never read next to a unified file.

use std::collections::{BTreeSet, HashSet};
use std::path::{Path, PathBuf};

use deps_core::LockScope;
use deps_core::fs_probe::{EntryKind, WalkGaps};
use deps_core::lockfile::{
    LockFileProvider, LockfileLocation, MAX_LOCKFILE_BYTES, ResolvedPackage, ResolvedPackages,
    ResolvedSource, locate_lockfile_for_manifest_with_max_depth, read_and_parse_lockfile,
    read_lockfile_content, resolve_manifest_file_path,
};
use url::Url;

/// File name of Gradle's dependency-locking lock file.
pub const LOCKFILE_NAME: &str = "gradle.lockfile";

/// File name of the lock file Gradle writes for `buildscript { }` classpath dependencies.
pub const BUILDSCRIPT_LOCKFILE_NAME: &str = "buildscript-gradle.lockfile";

const CATALOG_DIR_NAME: &str = "gradle";

const LEGACY_LOCKS_DIR_NAME: &str = "dependency-locks";
const LEGACY_LOCKFILE_SUFFIX: &str = ".lockfile";
const BUILDSCRIPT_PREFIX: &str = "buildscript-";
const SETTINGS_PREFIX: &str = "settings-";

/// Eligible legacy lock files considered per directory.
const MAX_LEGACY_DIR_ENTRIES: usize = 1024;

/// Directory entries examined per legacy `read_dir`, so a directory stuffed with files cannot
/// make one locate or companion call unbounded.
const MAX_LEGACY_SCAN_ENTRIES: usize = 16 * 1024;

/// Legacy lock files parsed per set besides the located one.
const MAX_LEGACY_COMPANIONS: usize = 128;

/// Which of Gradle's two on-disk lock layouts a lock file belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GradleLockLayout {
    /// `gradle.lockfile` and `buildscript-gradle.lockfile` next to the build script.
    Unified,
    /// `gradle/dependency-locks/<configuration>.lockfile`, one file per configuration.
    Legacy,
}

impl GradleLockLayout {
    fn of(path: &Path) -> Self {
        let unified_name = path
            .file_name()
            .is_some_and(|name| name == LOCKFILE_NAME || name == BUILDSCRIPT_LOCKFILE_NAME);
        let in_legacy_dir = path
            .parent()
            .and_then(Path::file_name)
            .is_some_and(|dir| dir == LEGACY_LOCKS_DIR_NAME);
        if !unified_name && in_legacy_dir {
            Self::Legacy
        } else {
            Self::Unified
        }
    }
}

/// Whether `name` is a legacy per-configuration lock file name Gradle reads for dependencies
/// (`settings-*` locks belong to settings classpath resolution and are skipped).
fn is_legacy_lock_name(name: &str) -> bool {
    name.ends_with(LEGACY_LOCKFILE_SUFFIX) && !name.starts_with(SETTINGS_PREFIX)
}

/// Eligible legacy lock files among the first [`MAX_LEGACY_SCAN_ENTRIES`] entries of `dir`,
/// together with any directory-walk gaps encountered.
///
/// Classified by [`std::fs::DirEntry::file_type`] without a `stat`; only a symlink is resolved
/// (via `fs_probe::is_file`), so a link to a directory or FIFO is never eligible.
fn eligible_legacy_files(dir: &Path) -> (Vec<PathBuf>, WalkGaps) {
    let (entries, gaps) =
        deps_core::fs_probe::read_dir_bounded(dir, MAX_LEGACY_SCAN_ENTRIES).split(dir);
    let files = entries
        .into_iter()
        .filter(|entry| entry.name.to_str().is_some_and(is_legacy_lock_name))
        .filter(|entry| match entry.kind {
            EntryKind::File => true,
            EntryKind::Symlink => deps_core::fs_probe::is_file(&entry.path),
            EntryKind::Directory | EntryKind::Other => false,
        })
        .map(|entry| entry.path)
        .collect();
    (files, gaps)
}

/// The first [`MAX_LEGACY_DIR_ENTRIES`] eligible lock files of a legacy lock directory by name,
/// together with any directory-walk gaps encountered.
///
/// Eligibility is decided before the cap, so unrelated entries never crowd out lock files and
/// the located file is the name-first one whenever the directory is within the scan bound.
fn legacy_lock_files(dir: &Path) -> (Vec<PathBuf>, WalkGaps) {
    let (mut files, gaps) = eligible_legacy_files(dir);
    files.sort();
    files.truncate(MAX_LEGACY_DIR_ENTRIES);
    (files, gaps)
}

/// Lock file provider for Gradle's `gradle.lockfile` (dependency locking).
///
/// Lines have the form `group:artifact:version=config1,config2`; each is keyed by the
/// Maven coordinate `group:artifact`, matching manifest dependency names.
///
/// # Examples
///
/// ```
/// use deps_gradle::GradleLockParser;
/// use deps_gradle::lockfile::parse_gradle_lockfile;
///
/// let packages = parse_gradle_lockfile("com.google.guava:guava:32.1.2-jre=compileClasspath\n");
/// assert_eq!(packages.version("com.google.guava:guava"), Some("32.1.2-jre"));
/// let _ = GradleLockParser;
/// ```
#[derive(Debug, Clone, Copy, Default)]
pub struct GradleLockParser;

impl LockFileProvider for GradleLockParser {
    fn locate_lockfile(&self, manifest_uri: &Url) -> Option<PathBuf> {
        let loc = self.locate_lockfile_with_gaps(manifest_uri);
        loc.gaps.warn("legacy gradle lock directory");
        loc.path
    }

    fn locate_lockfile_with_gaps(&self, manifest_uri: &Url) -> LockfileLocation {
        // Only the standard `<project>/gradle/<name>.versions.toml` layout looks one level up;
        // Gradle locks per project, so any other catalog location must not borrow a
        // neighbouring project's lock file.
        let in_gradle_dir = resolve_manifest_file_path(manifest_uri).is_some_and(|path| {
            path.file_name()
                .and_then(std::ffi::OsStr::to_str)
                .is_some_and(crate::is_catalog_file_name)
                && path
                    .parent()
                    .and_then(Path::file_name)
                    .is_some_and(|dir| dir == CATALOG_DIR_NAME)
        });
        if let Some(unified) = locate_lockfile_for_manifest_with_max_depth(
            manifest_uri,
            &[LOCKFILE_NAME, BUILDSCRIPT_LOCKFILE_NAME],
            usize::from(in_gradle_dir),
        ) {
            return LockfileLocation {
                path: Some(unified),
                gaps: WalkGaps::default(),
            };
        }
        let Some(manifest_path) = resolve_manifest_file_path(manifest_uri) else {
            return LockfileLocation::default();
        };
        let Some(manifest_dir) = manifest_path.parent() else {
            return LockfileLocation::default();
        };
        let project_dir = if in_gradle_dir {
            let Some(parent) = manifest_dir.parent() else {
                return LockfileLocation::default();
            };
            parent.to_path_buf()
        } else {
            manifest_dir.to_path_buf()
        };
        let (files, gaps) = eligible_legacy_files(
            &project_dir
                .join(CATALOG_DIR_NAME)
                .join(LEGACY_LOCKS_DIR_NAME),
        );
        LockfileLocation {
            path: files.into_iter().min(),
            gaps,
        }
    }

    fn lock_set_root<'p>(&self, lockfile: &'p Path) -> Option<&'p Path> {
        match GradleLockLayout::of(lockfile) {
            GradleLockLayout::Unified => lockfile.parent(),
            // file -> dependency-locks -> gradle -> project
            GradleLockLayout::Legacy => lockfile.ancestors().nth(3),
        }
    }

    fn companion_lockfiles(&self, located: &Path) -> Vec<PathBuf> {
        if GradleLockLayout::of(located) == GradleLockLayout::Legacy {
            let Some(dir) = located.parent() else {
                return Vec::new();
            };
            let (files, gaps) = legacy_lock_files(dir);
            gaps.warn("legacy gradle lock directory");
            // The directory is a companion so its mtime stamp catches files appearing or
            // vanishing; the per-file stamps catch edits.
            return std::iter::once(dir.to_path_buf())
                .chain(
                    files
                        .into_iter()
                        .filter(|path| path != located)
                        .take(MAX_LEGACY_COMPANIONS),
                )
                .collect();
        }
        let other = match scope_of(located) {
            LockScope::Project => BUILDSCRIPT_LOCKFILE_NAME,
            LockScope::BuildScript => LOCKFILE_NAME,
        };
        located
            .parent()
            .map(|dir| dir.join(other))
            .into_iter()
            .collect()
    }

    fn companion_listing_dir(&self, located: &Path) -> Option<PathBuf> {
        match GradleLockLayout::of(located) {
            GradleLockLayout::Legacy => located.parent().map(Path::to_path_buf),
            GradleLockLayout::Unified => None,
        }
    }

    fn parse_lockfile<'a>(
        &'a self,
        lockfile_path: &'a Path,
    ) -> deps_core::ecosystem::BoxFuture<'a, deps_core::Result<ResolvedPackages>> {
        Box::pin(async move {
            let companions = self.companion_lockfiles(lockfile_path);
            self.parse_lock_set(lockfile_path, &companions).await
        })
    }

    fn parse_lock_set<'a>(
        &'a self,
        located: &'a Path,
        companions: &'a [PathBuf],
    ) -> deps_core::ecosystem::BoxFuture<'a, deps_core::Result<ResolvedPackages>> {
        Box::pin(async move {
            if GradleLockLayout::of(located) == GradleLockLayout::Legacy {
                return parse_legacy_set(located, companions).await;
            }
            let mut packages = parse_scoped_file(located).await?;
            for companion in companions {
                // Absence is normal (most projects have no buildscript locking). An unreadable
                // companion (symlink, oversized) degrades to the located file's data alone
                // rather than dropping the whole lock set.
                if deps_core::fs_probe::is_file(companion) {
                    let scoped = match parse_scoped_file(companion).await {
                        Ok(scoped) => scoped,
                        Err(e) => {
                            tracing::warn!(
                                path = %companion.display(),
                                "ignoring unreadable companion lock file: {e}"
                            );
                            continue;
                        }
                    };
                    for (_, entries) in scoped.iter_all() {
                        for entry in entries {
                            packages.insert(entry.clone());
                        }
                    }
                }
            }
            Ok(packages)
        })
    }
}

/// Reads the legacy lock set (the located file first, then its file companions), merging every
/// distinct `(scope, name, version)` once.
///
/// The total bytes read are capped at [`MAX_LOCKFILE_BYTES`]: a file that would exceed the
/// budget is dropped with a warning and what was read so far is kept.
async fn parse_legacy_set(
    located: &Path,
    companions: &[PathBuf],
) -> deps_core::Result<ResolvedPackages> {
    let mut seen: HashSet<(LockScope, String, String)> = HashSet::new();
    let mut packages = ResolvedPackages::new();
    let mut budget = MAX_LOCKFILE_BYTES;
    // The listing directory is a companion for its mtime stamp, not a file to read; a vanished
    // companion fails its read below and is skipped.
    let listing_dir = located.parent();
    let files = std::iter::once(located.to_path_buf()).chain(
        companions
            .iter()
            .filter(|path| Some(path.as_path()) != listing_dir)
            .cloned(),
    );
    for path in files {
        let content = match read_lockfile_content(&path, LOCKFILE_NAME).await {
            Ok(content) => content,
            Err(e) if path == located => return Err(e),
            Err(e) => {
                tracing::warn!(path = %path.display(), "ignoring unreadable legacy lock file: {e}");
                continue;
            }
        };
        let len = content.len() as u64;
        if len > budget {
            tracing::warn!(
                path = %path.display(),
                "legacy lock set exceeds the read budget; remaining files are ignored"
            );
            break;
        }
        budget -= len;
        let scope = scope_of(&path);
        for (name, version) in legacy_coordinates(&content) {
            if seen.insert((scope, name.clone(), version.clone())) {
                packages.insert(
                    ResolvedPackage::new(name, version, ResolvedSource::RegistryPin)
                        .with_lock_scope(scope),
                );
            }
        }
    }
    Ok(packages)
}

/// `(group:artifact, version)` of every coordinate line of a legacy lock file; the optional
/// `=config,...` suffix, comments, blank lines and malformed lines (including `empty=`) are
/// dropped.
fn legacy_coordinates(content: &str) -> impl Iterator<Item = (String, String)> + '_ {
    content
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .filter_map(|line| {
            let coordinate = line
                .split_once('=')
                .map_or(line, |(coordinate, _)| coordinate);
            parse_coordinate(coordinate)
        })
}

/// The scope a Gradle lock file's entries belong to, by its file name.
fn scope_of(path: &Path) -> LockScope {
    if path
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.starts_with(BUILDSCRIPT_PREFIX))
    {
        LockScope::BuildScript
    } else {
        LockScope::Project
    }
}

async fn parse_scoped_file(path: &Path) -> deps_core::Result<ResolvedPackages> {
    let scope = scope_of(path);
    let file_type = match scope {
        LockScope::Project => LOCKFILE_NAME,
        LockScope::BuildScript => BUILDSCRIPT_LOCKFILE_NAME,
    };
    read_and_parse_lockfile(path, file_type, move |content| {
        Ok(parse_scoped_content(&content, scope))
    })
    .await
}

/// Parses `gradle.lockfile` content into resolved packages.
///
/// Comments, blank lines, the `empty=` marker and malformed lines are skipped; every
/// distinct version of a coordinate is kept.
#[must_use]
pub fn parse_gradle_lockfile(content: &str) -> ResolvedPackages {
    parse_scoped_content(content, LockScope::Project)
}

fn parse_scoped_content(content: &str, scope: LockScope) -> ResolvedPackages {
    let distinct: BTreeSet<(String, String)> = content
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .filter_map(|line| {
            let parsed = parse_coordinate_line(line);
            if parsed.is_none() {
                tracing::debug!("skipping malformed gradle.lockfile line");
            }
            parsed
        })
        .collect();
    let mut packages = ResolvedPackages::new();
    for (name, version) in distinct {
        packages.insert(
            ResolvedPackage::new(name, version, ResolvedSource::RegistryPin).with_lock_scope(scope),
        );
    }
    packages
}

fn parse_coordinate_line(line: &str) -> Option<(String, String)> {
    let (coordinate, _configurations) = line.split_once('=')?;
    parse_coordinate(coordinate)
}

fn parse_coordinate(coordinate: &str) -> Option<(String, String)> {
    let mut parts = coordinate.split(':');
    let (group, artifact, version) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() || [group, artifact, version].iter().any(|s| s.is_empty()) {
        return None;
    }
    Some((format!("{group}:{artifact}"), version.to_owned()))
}

/// Fuzz-only entry point for the `gradle.lockfile` line parsers (unified and legacy grammars);
/// gated on the `fuzzing` feature so it stays out of the default public API.
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub fn fuzz_parse_gradle_lock(content: &str) {
    let _ = parse_gradle_lockfile(content);
    let _ = legacy_coordinates(content).count();
}
