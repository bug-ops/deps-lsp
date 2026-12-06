//! Lock file parsing abstractions.
//!
//! Provides generic types and traits for parsing lock files across different
//! package ecosystems (Cargo.lock, package-lock.json, poetry.lock, etc.).
//!
//! Lock files contain resolved dependency versions, allowing instant display
//! without network requests to registries.

use crate::error::{DepsError, Result};
use crate::fs_probe;
use crate::mtime_cache;
use dashmap::DashMap;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;
use url::Url;

/// Maximum depth to search for workspace root lock file.
const MAX_WORKSPACE_DEPTH: usize = 5;

/// Maximum lock file size [`read_lockfile_content`] reads before parsing.
///
/// Deliberately a separate, larger constant than [`crate::mtime_cache::MAX_CACHED_FILE_BYTES`]
/// — that cap is scoped to small config files (`.cargo/config.toml`, `.npmrc`, typically a
/// few KB), while a lock file records every transitively resolved package across an entire
/// dependency graph, and a large npm monorepo `package-lock.json` can legitimately run well
/// past 8 MiB. 32 MiB matches [`crate::cache`]'s `MAX_RESPONSE_BYTES` order of magnitude —
/// generous for any realistic lock file while still bounding the read against a
/// maliciously large one discovered by an unauthenticated ancestor walk over a cloned
/// repository (CWE-400).
pub const MAX_LOCKFILE_BYTES: u64 = 32 * 1024 * 1024;

/// Reads a lock file's contents, wrapping any I/O failure into a [`DepsError::ParseError`]
/// tagged with the ecosystem's `file_type` label and the file's path.
///
/// Every `LockFileProvider::parse_lockfile` implementation reads its lock file the same
/// way; this shares that boilerplate and keeps the error message format consistent
/// across ecosystems.
///
/// Bounded by [`MAX_LOCKFILE_BYTES`] via [`fs_probe::read_to_string_capped`] — a lock file
/// is discovered by an unauthenticated ancestor walk ([`locate_lockfile_for_manifest`]) over
/// a possibly hostile cloned repository, so nothing here may assume it is reasonably sized
/// or a regular file before reading it in full (CWE-400). The whole stat-then-read sequence
/// runs as one unit on the blocking-thread pool via [`tokio::task::spawn_blocking`], not on
/// the calling tokio worker thread: both steps are synchronous I/O with no `.await` of their
/// own, and every `LockFileProvider::parse_lockfile` call site sits on the LSP request path,
/// where a worker thread blocked on a `stat` or an 8+ MiB read — or indefinitely, on a FIFO —
/// would violate the project's non-blocking-handler rule (#963).
///
/// # Errors
///
/// Returns [`DepsError::ParseError`] if the file cannot be read (e.g. missing, not a
/// regular file, unreadable, invalid UTF-8), exceeds [`MAX_LOCKFILE_BYTES`], or the
/// blocking read task panicked.
///
/// # Examples
///
/// ```no_run
/// use deps_core::lockfile::read_lockfile_content;
/// use std::path::Path;
///
/// # async fn example() -> deps_core::error::Result<()> {
/// let content = read_lockfile_content(Path::new("Cargo.lock"), "Cargo.lock").await?;
/// println!("{} bytes read", content.len());
/// # Ok(())
/// # }
/// ```
#[tracing::instrument(skip_all, fields(path = %path.display(), file_type = %file_type), level = "debug")]
pub async fn read_lockfile_content(path: &Path, file_type: &str) -> Result<String> {
    let to_parse_error = |e: std::io::Error| {
        DepsError::parse_error(format!("{file_type} at {}", path.display()), &e)
    };
    let oversized_error = || {
        to_parse_error(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("exceeds {MAX_LOCKFILE_BYTES} byte size cap"),
        ))
    };

    // Entered inside the closure below so the `path`/`file_type` fields this function's
    // `#[tracing::instrument]` attaches to its span still show up on events logged from the
    // blocking pool — a span is not implicitly active on whatever thread `spawn_blocking`
    // happens to run its closure on.
    let span = tracing::Span::current();
    let path_buf = path.to_path_buf();
    let read_result = tokio::task::spawn_blocking(move || {
        let _entered = span.enter();
        // Cheap `stat` pre-filter (mirrors `MtimeFileCache::get_or_parse`): rejects a
        // non-regular file (can block indefinitely) and an oversized file before opening. The
        // capped read below still enforces the size bound regardless, closing the TOCTOU gap
        // (CWE-367) a stat-only check would leave open.
        if let Ok(metadata) = fs_probe::metadata(&path_buf) {
            if !metadata.is_file() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "not a regular file",
                ));
            }
            if metadata.len() > MAX_LOCKFILE_BYTES {
                tracing::warn!(
                    path = %path_buf.display(),
                    len = metadata.len(),
                    cap = MAX_LOCKFILE_BYTES,
                    "lock file exceeds size cap; not reading"
                );
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("exceeds {MAX_LOCKFILE_BYTES} byte size cap"),
                ));
            }
        }

        fs_probe::read_to_string_capped(&path_buf, MAX_LOCKFILE_BYTES)
    })
    .await
    .map_err(|e| to_parse_error(std::io::Error::other(e)))?;

    match read_result.map_err(to_parse_error)? {
        Some(content) => Ok(content),
        None => {
            tracing::warn!(
                path = %path.display(),
                cap = MAX_LOCKFILE_BYTES,
                "lock file exceeds size cap during read; not reading"
            );
            Err(oversized_error())
        }
    }
}

/// Reads a lock file via [`read_lockfile_content`] and runs `parse` on the blocking-thread
/// pool, returning the parsed result.
///
/// Every `LockFileProvider::parse_lockfile` implementation reads its lock file's content and
/// then parses it; this shares that second half of the boilerplate too. The parse step is
/// CPU-bound work over content bounded by the same [`MAX_LOCKFILE_BYTES`] cap as the read
/// (a `Cargo.lock`/`package-lock.json`/... TOML, JSON, or YAML document up to 32 MiB), so —
/// like the read itself — it must never run on the calling tokio worker thread: every
/// `LockFileProvider::parse_lockfile` call site sits on the LSP request path, where a worker
/// thread blocked on parsing a multi-megabyte document would violate the project's
/// non-blocking-handler rule.
///
/// # Errors
///
/// Returns whatever [`read_lockfile_content`] returns for a read failure, whatever `parse`
/// itself returns for a malformed document, or a [`DepsError::ParseError`] if the blocking
/// parse task panics or is cancelled.
///
/// # Examples
///
/// ```no_run
/// use deps_core::lockfile::{read_and_parse_lockfile, ResolvedPackages};
/// use std::path::Path;
///
/// # async fn example() -> deps_core::error::Result<()> {
/// let packages: ResolvedPackages = read_and_parse_lockfile(
///     Path::new("Cargo.lock"),
///     "Cargo.lock",
///     |content| Ok(ResolvedPackages::new()), // real parsers inspect `content`
/// )
/// .await?;
/// # Ok(())
/// # }
/// ```
#[tracing::instrument(skip_all, fields(path = %path.display(), file_type = %file_type), level = "debug")]
pub async fn read_and_parse_lockfile<T, F>(path: &Path, file_type: &str, parse: F) -> Result<T>
where
    F: FnOnce(String) -> Result<T> + Send + 'static,
    T: Send + 'static,
{
    let content = read_lockfile_content(path, file_type).await?;

    tokio::task::spawn_blocking(move || parse(content))
        .await
        .map_err(|e| DepsError::parse_error(format!("{file_type} at {}", path.display()), &e))?
}

/// [`read_and_parse_lockfile`] for a parser yielding [`ResolvedPackages`], logging the one
/// "parsed lock file" event every provider shares.
///
/// # Errors
///
/// Same as [`read_and_parse_lockfile`].
pub async fn read_and_parse_packages<F>(
    path: &Path,
    file_type: &str,
    parse: F,
) -> Result<ResolvedPackages>
where
    F: FnOnce(String) -> Result<ResolvedPackages> + Send + 'static,
{
    let packages = read_and_parse_lockfile(path, file_type, parse).await?;
    tracing::info!(
        file_type,
        packages = packages.len(),
        path = %path.display(),
        "parsed lock file"
    );
    Ok(packages)
}

/// Resolves a manifest URI to an absolute local filesystem path, rejecting a non-`file:`
/// scheme, a relative path, or a non-local host.
///
/// `url::Url::to_file_path` on its own already refuses a non-empty, non-`localhost` host (it
/// checks cannot-be-a-base and host) — but it does **not** check the URI's scheme at all, so a
/// non-`file:` URI shaped like a real path (e.g. `untitled:/etc/passwd`, VS Code's
/// untitled-buffer scheme) would otherwise silently resolve to a real local path (#1084,
/// confirmed empirically: `untitled:/etc/x`, `git:/etc/x`, `vscode-remote:/etc/x` all resolve
/// via `to_file_path`). The explicit host check here is kept as defense-in-depth alongside the
/// scheme check, rather than relying solely on `to_file_path`'s own internal host validation,
/// so both guards are visible at this one call site. The general-purpose guard for resolving
/// any client-supplied manifest/document URI to a real filesystem path before touching disk —
/// not limited to lock file discovery despite living in this module. Shared by
/// [`locate_lockfile_for_manifest`] and every ecosystem-local lock file locator that needs the
/// same manifest-path resolution, as well as non-lock-file call sites across `deps-cargo`,
/// `deps-nuget`, `deps-pypi`, `deps-npm`,
/// `deps-gradle`, and `deps-lsp` (workspace-root and config discovery, document links,
/// cold-start document loading, and watched-file-change handling) that resolve the same kind
/// of URI for the same reason (#1090) — so the guard is defined once, not re-derived per call
/// site.
///
/// # Examples
///
/// ```no_run
/// use deps_core::lockfile::resolve_manifest_file_path;
/// use url::Url;
///
/// // `no_run`: `/path/to/Cargo.toml` is not absolute on Windows (no drive prefix), so
/// // `Url::from_file_path` would return `Err` there — same reason the example right
/// // below (`locate_lockfile_for_manifest`'s) is also `no_run`.
/// let file_uri = Url::from_file_path("/path/to/Cargo.toml").unwrap();
/// assert!(resolve_manifest_file_path(&file_uri).is_some());
///
/// let non_file_uri: Url = "untitled:/path/to/Cargo.toml".parse().unwrap();
/// assert!(resolve_manifest_file_path(&non_file_uri).is_none());
/// ```
#[must_use]
pub fn resolve_manifest_file_path(manifest_uri: &Url) -> Option<PathBuf> {
    if !manifest_uri.scheme().eq_ignore_ascii_case("file") {
        return None;
    }
    if let Some(host) = manifest_uri.host_str()
        && !host.is_empty()
        && !host.eq_ignore_ascii_case("localhost")
    {
        return None;
    }
    let manifest_path = manifest_uri.to_file_path().ok()?;
    manifest_path.is_absolute().then_some(manifest_path)
}

/// Generic lock file locator.
///
/// Searches for lock files in the following order:
/// 1. Same directory as the manifest
/// 2. Parent directories (up to MAX_WORKSPACE_DEPTH levels) for workspace root
///
/// Each candidate is checked with [`fs_probe::is_file`], not a plain existence check — a
/// FIFO or socket happening to sit at a lock file's conventional name must never be
/// returned as "found", since [`read_lockfile_content`] opening one would block
/// indefinitely.
///
/// This function is ecosystem-agnostic and works with any lock file name.
///
/// # Arguments
///
/// * `manifest_uri` - URI of the manifest file
/// * `lockfile_names` - List of possible lock file names to search for, checked in the given
///   order within each directory before moving up to its parent. A caller with more than one
///   valid name for the same manifest should pass all of them in one call rather than
///   searching separately — that makes the *nearest* directory win regardless of which name
///   matches there, instead of an ancestor's unrelated file shadowing a closer, more specific
///   one.
///
/// # Returns
///
/// Path to the first found lock file, or None if not found.
///
/// # Examples
///
/// ```no_run
/// use deps_core::lockfile::locate_lockfile_for_manifest;
/// use url::Url;
///
/// let manifest_uri = Url::from_file_path("/path/to/Cargo.toml").unwrap();
/// let lockfile_names = &["Cargo.lock"];
///
/// if let Some(path) = locate_lockfile_for_manifest(&manifest_uri, lockfile_names) {
///     println!("Found lock file at: {}", path.display());
/// }
/// ```
pub fn locate_lockfile_for_manifest(
    manifest_uri: &Url,
    lockfile_names: &[&str],
) -> Option<PathBuf> {
    locate_lockfile_for_manifest_with_max_depth(manifest_uri, lockfile_names, MAX_WORKSPACE_DEPTH)
}

/// Same as [`locate_lockfile_for_manifest`], but with an explicit cap on how many ancestor
/// directories are searched after the manifest's own directory.
///
/// Most ecosystems share a lock file across a workspace, so they should keep using
/// [`locate_lockfile_for_manifest`] (which searches up to `MAX_WORKSPACE_DEPTH` ancestors).
/// An ecosystem whose lock file is genuinely per-project (e.g. NuGet's
/// `packages.lock.json`, one per `.csproj`) should pass `max_ancestor_depth: 0` here instead,
/// so an unrelated ancestor's lock file is never misattributed to a manifest that has none of
/// its own (#1357).
///
/// # Arguments
///
/// * `manifest_uri` - URI of the manifest file
/// * `lockfile_names` - List of possible lock file names to search for, checked in the given
///   order within each directory before moving up to its parent.
/// * `max_ancestor_depth` - How many parent directories to search after the manifest's own
///   directory. `0` restricts the search to the manifest's own directory only.
///
/// # Returns
///
/// Path to the first found lock file, or None if not found.
///
/// # Examples
///
/// ```no_run
/// use deps_core::lockfile::locate_lockfile_for_manifest_with_max_depth;
/// use url::Url;
///
/// let manifest_uri = Url::from_file_path("/path/to/project/project.csproj").unwrap();
/// let lockfile_names = &["packages.lock.json"];
///
/// // NuGet lock files are per-project, so restrict the search to the manifest's own
/// // directory — an unrelated ancestor project's lock file must never be picked up.
/// if let Some(path) =
///     locate_lockfile_for_manifest_with_max_depth(&manifest_uri, lockfile_names, 0)
/// {
///     println!("Found lock file at: {}", path.display());
/// }
/// ```
pub fn locate_lockfile_for_manifest_with_max_depth(
    manifest_uri: &Url,
    lockfile_names: &[&str],
    max_ancestor_depth: usize,
) -> Option<PathBuf> {
    let manifest_path = resolve_manifest_file_path(manifest_uri)?;
    let manifest_dir = manifest_path.parent()?;

    let mut lock_path = manifest_dir.to_path_buf();

    for &name in lockfile_names {
        lock_path.push(name);
        if fs_probe::is_file(&lock_path) {
            tracing::debug!("Found {} at: {}", name, lock_path.display());
            return Some(lock_path);
        }
        lock_path.pop();
    }

    // Search up the directory tree for workspace root
    let Some(mut current_dir) = manifest_dir.parent() else {
        tracing::debug!("No lock file found for: {:?}", manifest_uri);
        return None;
    };

    for depth in 0..max_ancestor_depth {
        lock_path.clear();
        lock_path.push(current_dir);

        for &name in lockfile_names {
            lock_path.push(name);
            if fs_probe::is_file(&lock_path) {
                tracing::debug!(
                    "Found workspace {} at depth {}: {}",
                    name,
                    depth + 1,
                    lock_path.display()
                );
                return Some(lock_path);
            }
            lock_path.pop();
        }

        match current_dir.parent() {
            Some(parent) => current_dir = parent,
            None => break,
        }
    }

    tracing::debug!("No lock file found for: {:?}", manifest_uri);
    None
}

/// Resolved package information from a lock file.
///
/// Contains the exact version and source information for a dependency
/// as resolved by the package manager.
#[non_exhaustive]
#[derive(Clone, PartialEq, Eq)]
pub struct ResolvedPackage {
    /// Package name
    pub name: String,
    /// Resolved version (exact version from lock file)
    pub version: String,
    /// Source information (registry URL, git commit, path)
    pub source: ResolvedSource,
    /// Dependencies of this package (for dependency tree analysis)
    pub dependencies: Vec<String>,
    placement: EntryPlacement,
    lock_scope: LockScope,
}

/// Which dependency scope a lock-file entry or a manifest dependency belongs to.
///
/// Most lock formats have a single scope ([`Self::Project`]). Gradle keeps the build-script
/// classpath (`buildscript { dependencies { classpath(..) } }`) in a separate
/// `buildscript-gradle.lockfile`, so the same coordinate can resolve to a different version
/// there than in the application's `gradle.lockfile`.
///
/// Exhaustive on purpose: every `match` must decide how each scope is treated.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum LockScope {
    /// The project's own dependencies (the default for every ecosystem).
    #[default]
    Project,
    /// Build-tool classpath dependencies, locked separately from the project's.
    BuildScript,
}

/// A set of [`LockScope`]s: which scopes' lock entries resolved to one version.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct LockScopes {
    project: bool,
    build_script: bool,
}

impl LockScopes {
    pub(crate) const fn insert(&mut self, scope: LockScope) {
        match scope {
            LockScope::Project => self.project = true,
            LockScope::BuildScript => self.build_script = true,
        }
    }

    pub(crate) const fn contains(self, scope: LockScope) -> bool {
        match scope {
            LockScope::Project => self.project,
            LockScope::BuildScript => self.build_script,
        }
    }

    /// Whether any scope other than [`LockScope::Project`] is in the set.
    pub(crate) const fn has_non_project(self) -> bool {
        self.build_script
    }
}

/// Where a lock-file entry sits relative to the project root, for lock formats that record
/// transitive-only copies of a package under a nested location (#1981).
///
/// Exhaustive on purpose: every `match` must decide how each placement is treated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EntryPlacement {
    /// The entry a root or workspace-member dependency resolves to, with the owner the lock
    /// format attributes it to. The default (with [`EntryOwner::Unattributed`]) for every lock
    /// format that records neither nested copies nor owners.
    Hoisted {
        /// Which manifest(s) this entry serves (#1993).
        owner: EntryOwner,
    },
    /// A copy installed only for a transitive consumer (`package-lock.json`
    /// `node_modules/<parent>/node_modules/<name>`). Never authoritative for a direct
    /// dependency while a [`Self::Hoisted`] entry of the same name exists, and never owned: a
    /// nested copy cannot serve a manifest.
    Nested,
}

impl Default for EntryPlacement {
    fn default() -> Self {
        Self::Hoisted {
            owner: EntryOwner::Unattributed,
        }
    }
}

/// Which workspace member(s) a hoisted lock entry serves (#1993).
///
/// Exhaustive on purpose: every `match` must decide how each owner kind selects an entry.
#[derive(Clone, PartialEq, Eq)]
pub enum EntryOwner {
    /// The lock format records no owner (flat lists, package-lock workspace-folder entries);
    /// the entry is a candidate for every manifest.
    Unattributed,
    /// The entry sits under one workspace importer (pnpm `importers.<path>`, package-lock
    /// `<member>/node_modules/<name>`, bun `<workspace>/<name>`, or the root).
    Importer(ImporterPath),
    /// The entry resolves exactly these declared requirements (yarn descriptors), compared as
    /// raw text with a manifest's declared requirement.
    Descriptors(Box<[crate::VersionReq]>),
}

impl std::fmt::Debug for EntryOwner {
    /// Manual: descriptors are raw lock-file declarations, redacted like every other
    /// declaration key.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unattributed => f.write_str("Unattributed"),
            Self::Importer(path) => f.debug_tuple("Importer").field(path).finish(),
            Self::Descriptors(descriptors) => f
                .debug_tuple("Descriptors")
                .field(
                    &descriptors
                        .iter()
                        .map(|d| crate::redact::redact_declaration_key(d.as_str()))
                        .collect::<Vec<_>>(),
                )
                .finish(),
        }
    }
}

/// Why a string is not a valid [`ImporterPath`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ImporterPathError {
    /// The path is absolute; an importer path is relative to the lock file's directory.
    #[error("importer path is absolute")]
    Absolute,
    /// The path contains a `..` component and could leave the workspace.
    #[error("importer path contains a `..` component")]
    ParentComponent,
    /// The path contains a NUL byte.
    #[error("importer path contains a NUL byte")]
    Nul,
}

/// A workspace member's directory relative to its lock file's directory (#1993).
///
/// `/`-separated with no leading, trailing or repeated separators and no `.` components; the
/// lock file's own directory (the workspace root) is the empty path. Rejecting absolute paths,
/// `..` and NUL at construction keeps every comparison a plain component comparison.
///
/// # Examples
///
/// ```
/// use deps_core::lockfile::ImporterPath;
///
/// let member = ImporterPath::parse("packages/a").unwrap();
/// assert!(ImporterPath::root().is_ancestor_or_self_of(&member));
/// assert!(!ImporterPath::parse("packages/ab").unwrap().is_ancestor_or_self_of(&member));
/// assert_eq!(ImporterPath::parse(".").unwrap(), ImporterPath::root());
/// assert!(ImporterPath::parse("../escape").is_err());
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ImporterPath(String);

impl ImporterPath {
    /// The workspace root (the lock file's own directory).
    #[must_use]
    pub const fn root() -> Self {
        Self(String::new())
    }

    /// Parses a `/`-separated relative path, treating `.` and empty components as no-ops.
    ///
    /// # Errors
    ///
    /// Returns [`ImporterPathError`] for an absolute path, a `..` component or a NUL byte.
    pub fn parse(path: &str) -> std::result::Result<Self, ImporterPathError> {
        if path.contains('\0') {
            return Err(ImporterPathError::Nul);
        }
        if path.starts_with('/') {
            return Err(ImporterPathError::Absolute);
        }
        let mut normalized = String::with_capacity(path.len());
        for component in path.split('/').filter(|c| !c.is_empty() && *c != ".") {
            if component == ".." {
                return Err(ImporterPathError::ParentComponent);
            }
            if !normalized.is_empty() {
                normalized.push('/');
            }
            normalized.push_str(component);
        }
        Ok(Self(normalized))
    }

    /// The directory of `manifest` relative to the directory of `lockfile`, or `None` when the
    /// manifest is not below the lock file's directory (or a component is not plain UTF-8).
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::lockfile::ImporterPath;
    /// use std::path::Path;
    ///
    /// let scope = ImporterPath::of_manifest(
    ///     Path::new("/ws/package-lock.json"),
    ///     Path::new("/ws/packages/a/package.json"),
    /// );
    /// assert_eq!(scope, Some(ImporterPath::parse("packages/a").unwrap()));
    /// assert_eq!(
    ///     ImporterPath::of_manifest(Path::new("/ws/a.lock"), Path::new("/elsewhere/package.json")),
    ///     None
    /// );
    /// ```
    #[must_use]
    pub fn of_manifest(lockfile: &Path, manifest: &Path) -> Option<Self> {
        let relative = manifest.parent()?.strip_prefix(lockfile.parent()?).ok()?;
        let mut segments = Vec::new();
        for component in relative.components() {
            match component {
                std::path::Component::Normal(segment) => segments.push(segment.to_str()?),
                std::path::Component::CurDir => {}
                _ => return None,
            }
        }
        Self::parse(&segments.join("/")).ok()
    }

    /// Whether `self` is `other` or one of its parent directories, comparing whole path
    /// components (`packages/a` is not an ancestor of `packages/ab`).
    #[must_use]
    pub fn is_ancestor_or_self_of(&self, other: &Self) -> bool {
        self.0.is_empty()
            || other.0 == self.0
            || other
                .0
                .strip_prefix(self.0.as_str())
                .is_some_and(|rest| rest.starts_with('/'))
    }

    /// Number of path components; the root is `0`.
    #[must_use]
    pub fn depth(&self) -> usize {
        if self.0.is_empty() {
            0
        } else {
            self.0.split('/').count()
        }
    }

    /// The normalized `/`-separated path (empty for the root).
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for ResolvedPackage {
    /// Manual, not derived: `name` and `dependencies` are raw lock-file package names (the
    /// weaker #1217 name shape), and `source`'s own `Debug` (see [`ResolvedSource`]) redacts
    /// the credential-capable URL its `Registry`/`Git` variants carry (#1237).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedPackage")
            .field(
                "name",
                &crate::net_policy::redact_declaration_key(&self.name),
            )
            .field("version", &self.version)
            .field("source", &self.source)
            .field("placement", &self.placement)
            .field("lock_scope", &self.lock_scope)
            .field(
                "dependencies",
                &self
                    .dependencies
                    .iter()
                    .map(|name| crate::net_policy::redact_declaration_key(name))
                    .collect::<Vec<_>>(),
            )
            .finish()
    }
}

impl ResolvedPackage {
    /// Constructs a `ResolvedPackage` from its three required fields, with
    /// [`Self::dependencies`] left empty — chain [`Self::with_dependencies`] to attach them.
    ///
    /// Needed because [`Self`] is `#[non_exhaustive]`: a struct literal only works inside
    /// this crate, so every other crate must go through this constructor instead.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::lockfile::{ResolvedPackage, ResolvedSource};
    ///
    /// let package = ResolvedPackage::new(
    ///     "serde".to_string(),
    ///     "1.0.195".to_string(),
    ///     ResolvedSource::Registry {
    ///         url: "https://github.com/rust-lang/crates.io-index".into(),
    ///     },
    /// );
    /// assert!(package.dependencies.is_empty());
    /// ```
    #[must_use]
    pub fn new(name: String, version: String, source: ResolvedSource) -> Self {
        Self {
            name,
            version,
            source,
            dependencies: Vec::new(),
            placement: EntryPlacement::default(),
            lock_scope: LockScope::default(),
        }
    }

    /// Marks which dependency scope this entry belongs to. See [`LockScope`].
    #[must_use]
    pub const fn with_lock_scope(mut self, lock_scope: LockScope) -> Self {
        self.lock_scope = lock_scope;
        self
    }

    /// The scope this entry belongs to ([`LockScope::Project`] unless set).
    #[must_use]
    pub const fn lock_scope(&self) -> LockScope {
        self.lock_scope
    }

    /// Marks where this entry sits. See [`EntryPlacement`].
    #[must_use]
    pub fn with_placement(mut self, placement: EntryPlacement) -> Self {
        self.placement = placement;
        self
    }

    /// Where this entry sits relative to the project root. See [`EntryPlacement`].
    #[must_use]
    pub const fn placement(&self) -> &EntryPlacement {
        &self.placement
    }

    /// Attaches this package's own dependencies. See [`Self::dependencies`].
    #[must_use]
    pub fn with_dependencies(mut self, dependencies: Vec<String>) -> Self {
        self.dependencies = dependencies;
        self
    }
}

/// The commit or tag a lock file pins a git dependency to.
///
/// # Examples
///
/// ```
/// use deps_core::lockfile::GitRev;
///
/// assert_eq!(GitRev::new("abc123").unwrap().as_str(), "abc123");
/// assert!(GitRev::new("").is_none());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitRev(String);

impl GitRev {
    /// Returns `None` for an empty string, so "no revision" has one representation.
    #[must_use]
    pub fn new(rev: impl Into<String>) -> Option<Self> {
        let rev = rev.into();
        (!rev.is_empty()).then_some(Self(rev))
    }

    /// The revision text as the lock file records it.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Source of a resolved dependency.
///
/// Indicates where the package was downloaded from or how it was resolved.
#[non_exhaustive]
#[derive(Clone, PartialEq, Eq)]
pub enum ResolvedSource {
    /// From a registry
    Registry {
        /// Registry URL
        url: String,
    },
    /// From git with commit hash
    Git {
        /// Git repository URL
        url: String,
        /// Commit SHA or tag; `None` when the lock file records none.
        rev: Option<GitRev>,
    },
    /// From local file system
    Path {
        /// Relative or absolute path
        path: String,
    },
    /// From a registry whose lock format records no registry URL
    /// (SwiftPM writes `location: ""` for an SE-0292 registry pin).
    RegistryPin,
}

impl ResolvedSource {
    /// True when the package was served by a registry (including a registry pin whose lock
    /// format records no URL), as opposed to a git checkout or a local path.
    #[must_use]
    pub const fn is_registry(&self) -> bool {
        match self {
            Self::Registry { .. } | Self::RegistryPin => true,
            Self::Git { .. } | Self::Path { .. } => false,
        }
    }
}

impl std::fmt::Debug for ResolvedSource {
    /// Manual, not derived: `Registry`/`Git`'s `url` is copied verbatim from the lock file
    /// (e.g. Cargo's `git+https://user:token@host/repo`, npm's `resolved`) and can carry a
    /// credential; `Path`'s `path` is also redacted defensively, since it is the catch-all a
    /// caller may put an unrecognized URL scheme into (e.g. Cargo's `unknown-scheme+https://`
    /// sources — `sparse+` itself is classified as `Registry` since #1320) rather than a
    /// filesystem path (CWE-532, #1237).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Registry { url } => f
                .debug_struct("Registry")
                .field("url", &crate::net_policy::RedactedUrl::new(url))
                .finish(),
            Self::Git { url, rev } => f
                .debug_struct("Git")
                .field("url", &crate::net_policy::RedactedUrl::new(url))
                .field("rev", rev)
                .finish(),
            Self::RegistryPin => f.write_str("RegistryPin"),
            Self::Path { path } => f
                .debug_struct("Path")
                .field("path", &crate::net_policy::redact_declaration_key(path))
                .finish(),
        }
    }
}

/// Collection of resolved packages from a lock file.
///
/// Supports multiple versions per package name, returning the highest
/// semver version through public API methods.
///
/// # Examples
///
/// ```
/// use deps_core::lockfile::{ResolvedPackages, ResolvedPackage, ResolvedSource};
///
/// let mut packages = ResolvedPackages::new();
/// packages.insert(
///     ResolvedPackage::new(
///         "serde".into(),
///         "1.0.195".into(),
///         ResolvedSource::Registry {
///             url: "https://github.com/rust-lang/crates.io-index".into(),
///         },
///     )
///     .with_dependencies(vec!["serde_derive".into()]),
/// );
///
/// assert_eq!(packages.version("serde"), Some("1.0.195"));
/// assert_eq!(packages.len(), 1);
/// ```
#[derive(Default, Clone)]
pub struct ResolvedPackages {
    packages: HashMap<String, Vec<ResolvedPackage>>,
}

impl std::fmt::Debug for ResolvedPackages {
    /// Manual, not derived: the `HashMap` key is the same lock-file package name
    /// [`ResolvedPackage::name`] carries, so a derived impl would print it twice — once raw
    /// (as the key) and once through whatever redaction `ResolvedPackage`'s own `Debug` applies
    /// (#1319).
    ///
    /// Renders through [`std::fmt::Formatter::debug_map`] rather than collecting redacted keys
    /// into a real `HashMap` first: two distinct names that happen to redact to the same marker
    /// (e.g. two different credentials against the same host) would otherwise collide and
    /// silently drop one package from the output.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        struct RedactedMap<'a>(&'a HashMap<String, Vec<ResolvedPackage>>);

        impl std::fmt::Debug for RedactedMap<'_> {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_map()
                    .entries(self.0.iter().map(|(name, versions)| {
                        (crate::net_policy::redact_declaration_key(name), versions)
                    }))
                    .finish()
            }
        }

        f.debug_struct("ResolvedPackages")
            .field("packages", &RedactedMap(&self.packages))
            .finish()
    }
}

/// Orders two version strings, preferring a valid semver parse over a non-parseable one and
/// falling back to a lexicographic compare when both (or neither) parse.
///
/// Shared by [`best_package`] and the per-occurrence candidate selection in
/// [`crate::lsp_helpers::resolve_in_use_version`] (issue #649) so a lock file entry with a
/// non-semver version string is never ordered by two diverging policies depending on which
/// caller is asking.
pub(crate) fn compare_lockfile_versions(a: &str, b: &str) -> std::cmp::Ordering {
    let (parsed_a, parsed_b) = (
        semver::Version::parse(a).ok(),
        semver::Version::parse(b).ok(),
    );
    compare_parsed_versions((parsed_a.as_ref(), a), (parsed_b.as_ref(), b))
}

/// [`compare_lockfile_versions`] for versions already parsed (`None` when the string is not
/// semver), so a caller comparing one list many times parses each entry once.
pub(crate) fn compare_parsed_versions(
    (parsed_a, raw_a): (Option<&semver::Version>, &str),
    (parsed_b, raw_b): (Option<&semver::Version>, &str),
) -> std::cmp::Ordering {
    match (parsed_a, parsed_b) {
        (Some(a), Some(b)) => a.cmp(b),
        (Some(_), None) => std::cmp::Ordering::Greater,
        (None, Some(_)) => std::cmp::Ordering::Less,
        (None, None) => raw_a.cmp(raw_b),
    }
}

/// Returns the package with the highest semver version.
fn best_package<'a>(
    packages: impl IntoIterator<Item = &'a ResolvedPackage>,
) -> Option<&'a ResolvedPackage> {
    packages
        .into_iter()
        .max_by(|a, b| compare_lockfile_versions(&a.version, &b.version))
}

/// Most declared requirements kept per lock entry and per distinct version.
///
/// A crafted header listing thousands of ranges must not make descriptor handling quadratic.
/// A dropped descriptor only falls back to the highest satisfying entry.
pub const MAX_ENTRY_DESCRIPTORS: usize = 256;

/// The owner a hoisted entry carries; a nested copy has none.
const fn owner_of(package: &ResolvedPackage) -> Option<&EntryOwner> {
    match &package.placement {
        EntryPlacement::Hoisted { owner } => Some(owner),
        EntryPlacement::Nested => None,
    }
}

/// The importer whose entries `scope` owns: the deepest importer that is an ancestor of, or
/// equal to, `scope` among the entries' importers.
fn owning_importer<'a>(
    packages: &[&'a ResolvedPackage],
    scope: &ImporterPath,
) -> Option<&'a ImporterPath> {
    packages
        .iter()
        .filter_map(|package| match owner_of(package) {
            Some(EntryOwner::Importer(importer)) if importer.is_ancestor_or_self_of(scope) => {
                Some(importer)
            }
            _ => None,
        })
        .max_by_key(|importer| importer.depth())
}

/// Identity of a lock version string under [`compare_parsed_versions`] equality: parsed semver
/// (build metadata included) or the raw string, which never equals a parsed one.
#[derive(Debug, PartialEq, Eq, Hash)]
enum SlotKey<'a> {
    Semver(semver::Version),
    Raw(&'a str),
}

impl<'a> SlotKey<'a> {
    fn of(version: &'a str) -> Self {
        semver::Version::parse(version).map_or(Self::Raw(version), Self::Semver)
    }
}

/// One normalized name's collapsed version and, when it has more than one distinct version,
/// its candidates (see [`ResolvedPackages::split_normalized_for`] for the rules).
fn split_one_name(
    mut packages: Vec<&ResolvedPackage>,
    scope: Option<&ImporterPath>,
) -> (
    Option<crate::ConcreteVersion>,
    Option<crate::lsp_helpers::LockCandidates>,
) {
    use crate::lsp_helpers::{LockCandidates, OwnerPreference};

    if packages.iter().any(|package| owner_of(package).is_some()) {
        packages.retain(|package| owner_of(package).is_some());
    }

    let owning = scope.and_then(|scope| owning_importer(&packages, scope));
    let is_owned = |package: &ResolvedPackage| {
        owning.is_some_and(|owning| {
            matches!(owner_of(package), Some(EntryOwner::Importer(importer)) if importer == owning)
        })
    };
    let owned: Vec<&ResolvedPackage> = packages
        .iter()
        .copied()
        .filter(|package| is_owned(package))
        .collect();
    let in_project = |package: &&ResolvedPackage| package.lock_scope == LockScope::Project;
    let has_non_project = packages.iter().any(|package| !in_project(package));
    let owned_project: Vec<&ResolvedPackage> = owned.iter().copied().filter(in_project).collect();
    // The collapsed value serves Project dependencies only; another scope's entries live in
    // the candidates alone, so a caller without candidates fails closed for them.
    let best = if owned_project.is_empty() {
        best_package(packages.iter().copied().filter(in_project))
    } else {
        best_package(owned_project.iter().copied())
    }
    .map(|best| crate::ConcreteVersion::from(best.version.clone()));

    struct Distinct<'a> {
        version: &'a str,
        owned: bool,
        scopes: LockScopes,
        descriptors: Vec<crate::VersionReq>,
        seen_descriptors: HashSet<&'a str>,
    }
    let mut distinct: Vec<Distinct<'_>> = Vec::new();
    let mut slot_index: HashMap<SlotKey<'_>, usize> = HashMap::new();
    for package in &packages {
        let version = package.version.as_str();
        let index = *slot_index.entry(SlotKey::of(version)).or_insert_with(|| {
            distinct.push(Distinct {
                version,
                owned: false,
                scopes: LockScopes::default(),
                descriptors: Vec::new(),
                seen_descriptors: HashSet::new(),
            });
            distinct.len() - 1
        });
        let Some(slot) = distinct.get_mut(index) else {
            continue;
        };
        slot.owned |= is_owned(package);
        slot.scopes.insert(package.lock_scope);
        if let Some(EntryOwner::Descriptors(declared)) = owner_of(package) {
            for descriptor in declared.iter() {
                if slot.descriptors.len() < MAX_ENTRY_DESCRIPTORS {
                    if slot.seen_descriptors.insert(descriptor.as_str()) {
                        slot.descriptors.push(descriptor.clone());
                    }
                } else {
                    break;
                }
            }
        }
    }
    if distinct.len() <= 1 && !has_non_project {
        return (best, None);
    }

    let preference = if !owned.is_empty() {
        OwnerPreference::Owned(distinct.iter().map(|d| d.owned).collect())
    } else if scope.is_some() && distinct.iter().any(|d| !d.descriptors.is_empty()) {
        OwnerPreference::Descriptors(
            distinct
                .iter()
                .map(|d| d.descriptors.clone().into_boxed_slice())
                .collect(),
        )
    } else {
        OwnerPreference::Unscoped
    };
    let versions = distinct
        .iter()
        .map(|d| crate::ConcreteVersion::from(d.version))
        .collect();
    let mut candidates = LockCandidates::with_preference(versions, preference);
    if has_non_project {
        candidates = candidates.with_scopes(distinct.iter().map(|d| d.scopes).collect());
    }
    (best, Some(candidates))
}

impl ResolvedPackages {
    /// Creates a new empty collection.
    pub fn new() -> Self {
        Self {
            packages: HashMap::new(),
        }
    }

    /// Inserts a resolved package, storing all versions per name.
    pub fn insert(&mut self, package: ResolvedPackage) {
        self.packages
            .entry(package.name.clone())
            .or_default()
            .push(package);
    }

    /// Gets the resolved package with the highest semver version.
    pub fn get(&self, name: &str) -> Option<&ResolvedPackage> {
        self.packages.get(name).and_then(best_package)
    }

    /// Gets the highest resolved version string for a package.
    pub fn version(&self, name: &str) -> Option<&str> {
        self.get(name).map(|p| p.version.as_str())
    }

    /// Returns all stored versions for a package.
    pub fn all(&self, name: &str) -> Option<&[ResolvedPackage]> {
        self.packages.get(name).map(|v| v.as_slice())
    }

    /// Returns an iterator yielding every stored version for each unique package name,
    /// unlike [`Self::iter`] which collapses each name down to `best_package`'s single
    /// pick.
    ///
    /// The building block for per-occurrence lock-file resolution (issue #649): a caller
    /// disambiguating two manifest occurrences of the same resolved package name (e.g. a
    /// Cargo `package = "..."` rename pinning an older major alongside a plain dependency
    /// on the current major) needs every retained version for that name, not just the one
    /// [`Self::iter`]/[`Self::into_map`] would collapse it to.
    pub fn iter_all(&self) -> impl Iterator<Item = (&String, &[ResolvedPackage])> {
        self.packages
            .iter()
            .map(|(name, versions)| (name, versions.as_slice()))
    }

    /// Returns the number of unique package names.
    pub fn len(&self) -> usize {
        self.packages.len()
    }

    /// Returns true if there are no resolved packages.
    pub fn is_empty(&self) -> bool {
        self.packages.is_empty()
    }

    /// Returns an iterator yielding the best version per unique package name.
    pub fn iter(&self) -> impl Iterator<Item = (&String, &ResolvedPackage)> {
        self.packages.keys().filter_map(|name| {
            self.packages
                .get(name)
                .and_then(|v| best_package(v).map(|p| (name, p)))
        })
    }

    /// Normalized names whose every lock entry is a git checkout or a local path (for example
    /// an npm workspace `link` member), so a registry lookup miss for them says nothing
    /// about the locked version (#1891).
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::lockfile::{ResolvedPackage, ResolvedPackages, ResolvedSource};
    /// use deps_core::test_util::StubFormatter;
    ///
    /// let mut resolved = ResolvedPackages::new();
    /// resolved.insert(ResolvedPackage::new(
    ///     "member".into(),
    ///     "1.0.0".into(),
    ///     ResolvedSource::Path { path: "packages/member".into() },
    /// ));
    /// let local = resolved.local_only_names(&StubFormatter::new());
    /// assert_eq!(local.len(), 1);
    /// ```
    #[must_use]
    pub fn local_only_names(
        &self,
        naming: &(impl crate::lsp_helpers::PackageNaming + ?Sized),
    ) -> HashSet<crate::NormalizedName> {
        use crate::lsp_helpers::NormalizeName;

        let mut registry_served: HashSet<crate::NormalizedName> = HashSet::new();
        let mut local: HashSet<crate::NormalizedName> = HashSet::new();
        for (name, packages) in &self.packages {
            let key = naming.normalize_package_name(&crate::PackageName::new(name.as_str()));
            if packages.iter().any(|package| package.source.is_registry()) {
                registry_served.insert(key);
            } else {
                local.insert(key);
            }
        }
        local.retain(|key| !registry_served.contains(key));
        local
    }

    /// Splits the lock file into the two per-package maps `VersionData` reads, keyed by the
    /// ecosystem-normalized name.
    ///
    /// Lock-file spellings that normalize to one name (e.g. NuGet's `Newtonsoft.Json` and
    /// `newtonsoft.json` across target frameworks) are unioned: the resolved version is the
    /// best over the union, and the candidates map holds an entry only when the union has
    /// more than one *distinct* version. A name with at least one [`EntryPlacement::Hoisted`]
    /// entry ignores its [`EntryPlacement::Nested`] ones entirely (#1981). Candidates are listed in lock-file-name order, then
    /// insertion order, so the result is deterministic.
    ///
    /// Versions are compared with the semver-first comparator `best_package` uses, with a
    /// string fallback for non-semver ones. An ecosystem whose lock versions are not
    /// semver-ordered must therefore collapse its own case variants in its lock-file parser
    /// before they reach this union.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::PackageName;
    /// use deps_core::lockfile::{ResolvedPackage, ResolvedPackages, ResolvedSource};
    /// use deps_core::lsp_helpers::{NormalizeName, PackageNaming};
    ///
    /// struct Lowercase;
    /// impl PackageNaming for Lowercase {
    ///     fn normalized_spelling(&self, name: &PackageName) -> String {
    ///         name.as_str().to_lowercase()
    ///     }
    /// }
    ///
    /// let mut resolved = ResolvedPackages::new();
    /// for (name, version) in [("Django", "4.0.0"), ("django", "4.1.0")] {
    ///     resolved.insert(ResolvedPackage::new(
    ///         name.into(),
    ///         version.into(),
    ///         ResolvedSource::Registry { url: String::new() },
    ///     ));
    /// }
    ///
    /// let (versions, candidates) = resolved.split_normalized(&Lowercase);
    /// let key = Lowercase.normalize_package_name(&PackageName::new("Django"));
    /// assert_eq!(versions.get(&key).map(|v| v.as_str()), Some("4.1.0"));
    /// assert_eq!(candidates.get(&key).map(|c| c.len()), Some(2));
    /// ```
    pub fn split_normalized(
        &self,
        naming: &(impl crate::lsp_helpers::PackageNaming + ?Sized),
    ) -> (
        crate::lsp_helpers::ResolvedVersionsMap,
        crate::lsp_helpers::ResolvedCandidatesMap,
    ) {
        self.split_with_scope(naming, None)
    }

    /// [`Self::split_normalized`] for the workspace member at `scope` (#1993).
    ///
    /// After the same nested-copy demotion, entries owned by the *deepest importer that is an
    /// ancestor of, or equal to, `scope`* are the member's own: the collapsed version is the
    /// best of those when there are any (otherwise the best overall), and each candidates entry
    /// remembers which versions are owned so a requirement is resolved against them first. A
    /// lock format that attributes entries to declared requirements (yarn) instead records
    /// those, and the collapsed version stays the best overall.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::PackageName;
    /// use deps_core::lockfile::{
    ///     EntryOwner, EntryPlacement, ImporterPath, ResolvedPackage, ResolvedPackages,
    ///     ResolvedSource,
    /// };
    /// use deps_core::lsp_helpers::{NormalizeName, PackageNaming};
    ///
    /// struct Identity;
    /// impl PackageNaming for Identity {}
    ///
    /// let registry = || ResolvedSource::Registry { url: String::new() };
    /// let owned_by = |version: &str, importer: &str| {
    ///     ResolvedPackage::new("left-pad".into(), version.into(), registry()).with_placement(
    ///         EntryPlacement::Hoisted {
    ///             owner: EntryOwner::Importer(ImporterPath::parse(importer).unwrap()),
    ///         },
    ///     )
    /// };
    /// let mut resolved = ResolvedPackages::new();
    /// resolved.insert(owned_by("1.0.0", "packages/a"));
    /// resolved.insert(owned_by("2.0.0", "packages/b"));
    ///
    /// let scope = ImporterPath::parse("packages/a").unwrap();
    /// let (versions, _) = resolved.split_normalized_for(&Identity, &scope);
    /// let key = Identity.normalize_package_name(&PackageName::new("left-pad"));
    /// assert_eq!(versions.get(&key).map(|v| v.as_str()), Some("1.0.0"));
    /// ```
    pub fn split_normalized_for(
        &self,
        naming: &(impl crate::lsp_helpers::PackageNaming + ?Sized),
        scope: &ImporterPath,
    ) -> (
        crate::lsp_helpers::ResolvedVersionsMap,
        crate::lsp_helpers::ResolvedCandidatesMap,
    ) {
        self.split_with_scope(naming, Some(scope))
    }

    fn split_with_scope(
        &self,
        naming: &(impl crate::lsp_helpers::PackageNaming + ?Sized),
        scope: Option<&ImporterPath>,
    ) -> (
        crate::lsp_helpers::ResolvedVersionsMap,
        crate::lsp_helpers::ResolvedCandidatesMap,
    ) {
        use crate::lsp_helpers::NormalizeName;

        let mut entries: Vec<(&String, &Vec<ResolvedPackage>)> = self.packages.iter().collect();
        entries.sort_unstable_by_key(|(name, _)| *name);

        let mut union: HashMap<crate::NormalizedName, Vec<&ResolvedPackage>> = HashMap::new();
        for (name, packages) in entries {
            let key = naming.normalize_package_name(&crate::PackageName::new(name.as_str()));
            union.entry(key).or_default().extend(packages);
        }

        let mut versions = HashMap::with_capacity(union.len());
        let mut candidates = HashMap::new();
        for (key, packages) in union {
            let (best, alternatives) = split_one_name(packages, scope);
            if let Some(best) = best {
                versions.insert(key.clone(), best);
            }
            if let Some(alternatives) = alternatives {
                candidates.insert(key, alternatives);
            }
        }
        (versions, candidates)
    }

    /// Converts into a HashMap with the best version per package name.
    pub fn into_map(self) -> HashMap<String, ResolvedPackage> {
        self.packages
            .into_iter()
            .filter_map(|(name, versions)| best_package(&versions).cloned().map(|p| (name, p)))
            .collect()
    }
}

/// Lock file provider trait for ecosystem-specific implementations.
///
/// Implementations parse lock files for a specific package ecosystem
/// (Cargo.lock, package-lock.json, etc.) and extract resolved versions.
///
/// # Examples
///
/// ```no_run
/// use deps_core::lockfile::{LockFileProvider, ResolvedPackages};
/// use std::path::{Path, PathBuf};
/// use url::Url;
///
/// struct MyLockParser;
///
/// impl LockFileProvider for MyLockParser {
///     fn locate_lockfile(&self, manifest_uri: &Url) -> Option<PathBuf> {
///         let manifest_path = manifest_uri.to_file_path().ok()?;
///         let lock_path = manifest_path.with_file_name("my.lock");
///         lock_path.exists().then_some(lock_path)
///     }
///
///     fn parse_lockfile<'a>(&'a self, lockfile_path: &'a Path) -> std::pin::Pin<Box<dyn std::future::Future<Output = deps_core::error::Result<ResolvedPackages>> + Send + 'a>> {
///         Box::pin(async move {
///             // Parse lock file format and extract packages
///             Ok(ResolvedPackages::new())
///         })
///     }
/// }
/// ```
pub trait LockFileProvider: Send + Sync {
    /// Locates the lock file for a given manifest URI.
    ///
    /// Returns `None` if:
    /// - Lock file doesn't exist
    /// - Manifest path cannot be determined from URI
    /// - Workspace root search fails
    ///
    /// # Arguments
    ///
    /// * `manifest_uri` - URI of the manifest file (Cargo.toml, package.json, etc.)
    ///
    /// # Returns
    ///
    /// Path to lock file if found
    fn locate_lockfile(&self, manifest_uri: &Url) -> Option<PathBuf>;

    /// Parses a lock file and extracts resolved packages.
    ///
    /// # Arguments
    ///
    /// * `lockfile_path` - Path to the lock file
    ///
    /// # Returns
    ///
    /// ResolvedPackages on success, error if parse fails
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - File cannot be read
    /// - File format is invalid
    /// - Required fields are missing
    fn parse_lockfile<'a>(
        &'a self,
        lockfile_path: &'a Path,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<ResolvedPackages>> + Send + 'a>>;

    /// Other lock files in the same logical set as `located` (the file [`Self::locate_lockfile`]
    /// returned), parsed together with it and merged into one [`ResolvedPackages`].
    ///
    /// The cache treats the set as one unit: a change to, or the appearance or disappearance
    /// of, any listed path invalidates the entry, and the file watcher refreshes documents
    /// whose companions changed. Gradle uses it for `buildscript-gradle.lockfile`.
    ///
    /// Default: none.
    fn companion_lockfiles(&self, located: &Path) -> Vec<PathBuf> {
        let _ = located;
        Vec::new()
    }

    /// Directory whose listing produces [`Self::companion_lockfiles`] for `located`.
    ///
    /// The cache stamps it before listing, so a file created while the listing runs bumps
    /// the directory's mtime past the stamp and invalidates the entry on the next lookup.
    /// It must also be present in `companion_lockfiles(located)`.
    ///
    /// Default: none.
    fn companion_listing_dir(&self, located: &Path) -> Option<PathBuf> {
        let _ = located;
        None
    }

    /// Parses `located` together with the `companions` the cache listed for this load.
    ///
    /// `companions` is this load's [`Self::companion_lockfiles`] result (it may hold
    /// directories and paths that vanished since); implementations must not list the
    /// directory again.
    ///
    /// Default: [`Self::parse_lockfile`] on `located`.
    ///
    /// # Errors
    ///
    /// Same as [`Self::parse_lockfile`].
    fn parse_lock_set<'a>(
        &'a self,
        located: &'a Path,
        companions: &'a [PathBuf],
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<ResolvedPackages>> + Send + 'a>>
    {
        let _ = companions;
        self.parse_lockfile(located)
    }

    /// The directory that identifies the lock set `lockfile` belongs to, used to find the set
    /// again when `lockfile` itself is created, edited or deleted.
    ///
    /// Default: the lock file's parent directory.
    fn lock_set_root<'p>(&self, lockfile: &'p Path) -> Option<&'p Path> {
        lockfile.parent()
    }

    /// Extra packages to resolve alongside what [`Self::parse_lockfile`] returned, derived at
    /// load time from state outside the lock file.
    ///
    /// `parsed` is the (cached) parse result, so what this returns is recomputed on every load
    /// and never goes stale in the cache. Swift uses it to name a source-control pin by the
    /// registry identity a dependency was swapped to (spec 088).
    ///
    /// Default: none.
    fn derived_packages(&self, parsed: &ResolvedPackages) -> Vec<ResolvedPackage> {
        let _ = parsed;
        Vec::new()
    }
}

/// Upper bound on a [`LockFileCache`]'s entry count.
///
/// Matches [`crate::mtime_cache::DEFAULT_MAX_CACHED_FILES`] — the same generous bound for
/// any realistic workspace's set of *distinct* lock files. Without a cap, a long-running
/// server session that opens many workspaces over time (or one pointed at a monorepo with
/// many independently-locked sub-projects) would grow this cache unboundedly, since entries
/// previously survived even a `textDocument/didClose` (#962).
///
/// Bounds this cache's worst-case retained content at `DEFAULT_MAX_CACHED_LOCKFILES *
/// MAX_LOCKFILE_BYTES` (256 * 32 MiB = 8 GiB of raw lock file content, before accounting for
/// parsed [`ResolvedPackages`] overhead) — generous headroom rather than a tight budget,
/// since a byte-accounted eviction policy (like [`crate::cache::HttpCache`]'s) is more
/// precision than this entry-count-keyed cache needs.
pub const DEFAULT_MAX_CACHED_LOCKFILES: usize = 256;

/// Cached lock file entry with staleness detection.
struct CachedLockFile {
    packages: Arc<ResolvedPackages>,
    /// The located file's mtime and each companion's mtime (`None` when it was absent at parse
    /// time), stat'ed before the parse. The entry is fresh while every one still matches.
    stamps: Vec<CompanionStamp>,
    /// When this entry was last parsed *or* served from a cache hit — the recency key
    /// [`LockFileCache::evict_oldest`] evicts by once the cache is at capacity. Refreshed on
    /// every access (not only on (re)parse), so eviction is genuinely LRU rather than
    /// FIFO-by-parse-time — otherwise a stable, frequently-read lock file would look oldest
    /// and get evicted first, while one that keeps changing (and reparsing) would never age
    /// out.
    parsed_at: Instant,
}

/// A lock-file path and its [`mtime_cache::FileStamp`] when last parsed; `None` records
/// absence.
#[derive(Clone)]
struct CompanionStamp {
    path: PathBuf,
    stamp: Option<mtime_cache::FileStamp>,
}

/// The file's stamp, or `None` when it is absent or has no mtime.
async fn current_stamp(path: &Path) -> Option<mtime_cache::FileStamp> {
    mtime_cache::FileStamp::of(&tokio::fs::metadata(path).await.ok()?)
}

impl CompanionStamp {
    /// The stamp of a companion, absence included.
    async fn of_companion(path: PathBuf) -> Self {
        let stamp = current_stamp(&path).await;
        Self { path, stamp }
    }

    /// Whether the file still looks as it did when stamped: any change of mtime or length
    /// (a rewrite, a checkout restoring an older file), or a companion appearing or
    /// vanishing, is a change.
    async fn is_fresh(&self) -> bool {
        self.stamp == current_stamp(&self.path).await
    }
}

/// Cache for parsed lock files with automatic staleness detection.
///
/// Caches parsed lock file contents and checks file modification time
/// to avoid re-parsing unchanged files. Thread-safe for concurrent access.
///
/// Bounded by a capacity ([`DEFAULT_MAX_CACHED_LOCKFILES`] by default, via [`Self::new`]; a
/// custom bound via [`Self::with_capacity`]): once full, inserting a new key evicts the
/// least-recently-used entry first, keyed by `CachedLockFile::parsed_at`, which is
/// refreshed on every cache hit as well as every (re)parse (#962).
///
/// # Examples
///
/// ```no_run
/// use deps_core::lockfile::LockFileCache;
/// use std::path::Path;
///
/// # async fn example() -> deps_core::error::Result<()> {
/// let cache = LockFileCache::new();
/// // First call parses the file
/// // Second call returns cached result if file hasn't changed
/// # Ok(())
/// # }
/// ```
pub struct LockFileCache {
    entries: DashMap<PathBuf, CachedLockFile>,
    capacity: usize,
}

impl std::fmt::Debug for LockFileCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LockFileCache")
            .field("capacity", &self.capacity)
            .field("len", &self.entries.len())
            .finish_non_exhaustive()
    }
}

impl LockFileCache {
    /// Creates a new empty lock file cache, capped at [`DEFAULT_MAX_CACHED_LOCKFILES`]
    /// entries.
    #[must_use]
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_MAX_CACHED_LOCKFILES)
    }

    /// Creates a new empty lock file cache, capped at `capacity` entries.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::lockfile::LockFileCache;
    ///
    /// let cache = LockFileCache::with_capacity(64);
    /// assert!(cache.is_empty());
    /// ```
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            entries: DashMap::new(),
            capacity,
        }
    }

    /// Evicts the least-recently-used entry, making room for one new insert.
    ///
    /// A full scan of `entries` by [`CachedLockFile::parsed_at`] — acceptable at this
    /// cache's scale (bounded by `capacity`, [`DEFAULT_MAX_CACHED_LOCKFILES`] by default),
    /// unlike [`crate::osv`]'s cache, which is sized an order of magnitude larger and batches
    /// its eviction accordingly. Logs at `warn` when eviction actually runs, mirroring
    /// [`crate::mtime_cache::MtimeFileCache`]'s own at-capacity warning.
    fn evict_oldest(&self) {
        let oldest = self
            .entries
            .iter()
            .min_by_key(|entry| entry.parsed_at)
            .map(|entry| entry.key().clone());
        if let Some(key) = oldest {
            tracing::warn!(
                path = %key.display(),
                capacity = self.capacity,
                "lock file cache capacity reached; evicting least-recently-used entry"
            );
            self.entries.remove(&key);
        }
    }

    /// Gets parsed packages from cache or parses the lock file.
    ///
    /// Checks file modification time to detect changes. If the file
    /// has been modified since last parse, re-parses it. Otherwise,
    /// returns the cached result.
    ///
    /// # Arguments
    ///
    /// * `provider` - Lock file provider implementation
    /// * `lockfile_path` - Path to the lock file
    ///
    /// # Returns
    ///
    /// Resolved packages on success, shared with the cache so a hit clones a pointer, not the
    /// map (#1968)
    ///
    /// # Errors
    ///
    /// Returns error if file cannot be read or parsed
    pub async fn get_or_parse(
        &self,
        provider: &dyn LockFileProvider,
        lockfile_path: &Path,
    ) -> Result<Arc<ResolvedPackages>> {
        // Extract owned data from the cache entry before awaiting: the DashMap shard
        // `Ref` returned by `entries.get` must not be held across `.await`, or a
        // concurrent access to the same key blocks for the duration (#350, same hazard
        // class as #333).
        let cached = self
            .entries
            .get(lockfile_path)
            .map(|entry| (entry.stamps.clone(), Arc::clone(&entry.packages)));

        if let Some((stamps, cached_packages)) = cached {
            let mut fresh = true;
            for stamp in &stamps {
                if !stamp.is_fresh().await {
                    fresh = false;
                    break;
                }
            }
            if fresh {
                tracing::debug!("Lock file cache hit: {}", lockfile_path.display());
                // Refresh the recency marker on a hit too, not only on (re)parse: otherwise
                // eviction is FIFO-by-parse-time rather than LRU, evicting a stable,
                // frequently-read lock file before one that keeps changing and reparsing.
                if let Some(mut entry) = self.entries.get_mut(lockfile_path) {
                    entry.parsed_at = Instant::now();
                }
                return Ok(cached_packages);
            }
        }

        // Stat *before* parsing and use that pre-parse mtime as the cache key's freshness
        // marker: stat'ing after would let a concurrent rewrite mid-parse store content from
        // the old version under the new version's mtime, looking fresh when stale (#359).
        // Companions get the same treatment.
        tracing::debug!("Lock file cache miss: {}", lockfile_path.display());
        let metadata = tokio::fs::metadata(lockfile_path).await?;
        metadata.modified()?;
        let mut stamps = vec![CompanionStamp {
            path: lockfile_path.to_path_buf(),
            stamp: mtime_cache::FileStamp::of(&metadata),
        }];
        // The listing directory is stamped before it is listed: a file created during the
        // listing bumps the directory's mtime past this stamp and invalidates the entry on the
        // next lookup, instead of being absorbed into a stamp taken after the fact.
        let listing_dir = provider.companion_listing_dir(lockfile_path);
        if let Some(dir) = &listing_dir {
            stamps.push(CompanionStamp::of_companion(dir.clone()).await);
        }
        let companions = provider.companion_lockfiles(lockfile_path);
        for companion in &companions {
            if listing_dir.as_ref() != Some(companion) {
                stamps.push(CompanionStamp::of_companion(companion.clone()).await);
            }
        }

        let packages = Arc::new(provider.parse_lock_set(lockfile_path, &companions).await?);

        if !self.entries.contains_key(lockfile_path) && self.entries.len() >= self.capacity {
            self.evict_oldest();
        }
        self.entries.insert(
            lockfile_path.to_path_buf(),
            CachedLockFile {
                packages: Arc::clone(&packages),
                stamps,
                parsed_at: Instant::now(),
            },
        );

        Ok(packages)
    }

    /// Invalidates cached entry for a lock file.
    ///
    /// Forces next access to re-parse the file. Use when you know
    /// the file has changed but modification time might not reflect it.
    ///
    /// Also drops every entry whose companion set includes `lockfile_path`.
    pub fn invalidate(&self, lockfile_path: &Path) {
        self.entries.remove(lockfile_path);
        self.entries
            .retain(|_, entry| entry.stamps.iter().all(|stamp| stamp.path != lockfile_path));
    }

    /// Returns the number of cached lock files.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns true if the cache is empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl Default for LockFileCache {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;
    use std::time::SystemTime;

    /// Builds a URI whose path component is `manifest_path`'s real, absolute path, with the
    /// `file://` prefix `Url::from_file_path` would produce replaced by `prefix` (e.g.
    /// `"untitled:"` or `"file://attacker.example"`).
    ///
    /// Building this via `format!("{prefix}{}", manifest_path.display())` would panic on
    /// Windows: `Path::display()` there uses `\` separators and an unescaped drive letter,
    /// neither of which is a legal URI path character, so `.parse::<Url>()` fails. Routing
    /// through `Url::from_file_path` first reuses its own drive-letter/separator/percent-
    /// encoding handling, so the resulting string parses on every platform.
    fn non_file_uri(prefix: &str, manifest_path: &std::path::Path) -> Url {
        let file_uri = Url::from_file_path(manifest_path).unwrap();
        let path_part = file_uri.as_str().strip_prefix("file://").unwrap();
        format!("{prefix}{path_part}").parse().unwrap()
    }

    #[tokio::test]
    async fn test_read_lockfile_content_success() {
        // Held per `fs_probe::snapshot_guard`'s doc: `read_lockfile_content` transitively
        // touches fs_probe, and this test runs in the same binary as other modules' (e.g.
        // `mtime_cache`'s) diffing tests.
        let _guard = fs_probe::snapshot_guard_async().await;
        let temp_dir = tempfile::tempdir().unwrap();
        let lock_path = temp_dir.path().join("Cargo.lock");
        std::fs::write(&lock_path, "version = 4").unwrap();

        let content = read_lockfile_content(&lock_path, "Cargo.lock")
            .await
            .unwrap();

        assert_eq!(content, "version = 4");
    }

    /// An oversized lock file must be rejected by the capped read rather than read into
    /// memory in full (CWE-400) — `read_lockfile_content` previously had no size gate at
    /// all (#607). Uses a sparse file (`set_len`, all-zero bytes, valid UTF-8) so the test
    /// does not need to write `MAX_LOCKFILE_BYTES` of real content to disk — `unwrap_err()`
    /// panics outright if the cap is not actually applied, since a sparse file's all-NUL
    /// content is otherwise perfectly valid `String` content for the success path to return.
    #[tokio::test]
    async fn test_read_lockfile_content_rejects_oversized_file() {
        // See the comment in `test_read_lockfile_content_success` on why this guard is
        // needed here.
        let _guard = fs_probe::snapshot_guard_async().await;
        let temp_dir = tempfile::tempdir().unwrap();
        let lock_path = temp_dir.path().join("Cargo.lock");
        let file = std::fs::File::create(&lock_path).unwrap();
        file.set_len(MAX_LOCKFILE_BYTES + 1).unwrap();

        let err = read_lockfile_content(&lock_path, "Cargo.lock")
            .await
            .unwrap_err();

        match err {
            DepsError::ParseError { file_type, .. } => {
                assert_eq!(file_type, format!("Cargo.lock at {}", lock_path.display()));
            }
            other => panic!("Expected ParseError, got: {other:?}"),
        }
    }

    /// A non-regular file (a directory here, portable across platforms unlike a FIFO) at
    /// the lock file path must be rejected by the `is_file` stat pre-filter, not handed to
    /// `File::open`/`read_to_string_capped` — the same class of hazard `fs_probe::is_file`'s
    /// own doc warns about (a FIFO would block the read indefinitely).
    #[tokio::test]
    async fn test_read_lockfile_content_rejects_non_regular_file() {
        // See the comment in `test_read_lockfile_content_success` on why this guard is
        // needed here.
        let _guard = fs_probe::snapshot_guard_async().await;
        let temp_dir = tempfile::tempdir().unwrap();
        let lock_path = temp_dir.path().join("Cargo.lock");
        std::fs::create_dir(&lock_path).unwrap();

        let err = read_lockfile_content(&lock_path, "Cargo.lock")
            .await
            .unwrap_err();

        match err {
            DepsError::ParseError { file_type, .. } => {
                assert_eq!(file_type, format!("Cargo.lock at {}", lock_path.display()));
            }
            other => panic!("Expected ParseError, got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_read_lockfile_content_missing_file_wraps_error() {
        // See the comment in `test_read_lockfile_content_success` on why this guard is
        // needed here.
        let _guard = fs_probe::snapshot_guard_async().await;
        let temp_dir = tempfile::tempdir().unwrap();
        let lock_path = temp_dir.path().join("Cargo.lock");

        let err = read_lockfile_content(&lock_path, "Cargo.lock")
            .await
            .unwrap_err();

        match err {
            DepsError::ParseError { file_type, .. } => {
                assert_eq!(file_type, format!("Cargo.lock at {}", lock_path.display()));
            }
            other => panic!("Expected ParseError, got: {other:?}"),
        }
    }

    /// The `spawn_blocking` `JoinError`→`DepsError::ParseError` mapping is issue #723's core
    /// concern (a panicking/blocking parse must not silently misbehave or unwind the caller),
    /// but had zero executable coverage — only the `no_run` doctest, which never runs. A
    /// panicking `parse` closure must surface as `Err(DepsError::ParseError)`, labeled the
    /// same way as every other `read_and_parse_lockfile` failure (`"{file_type} at {path}"`),
    /// with the panic message preserved in `source` (tokio's `JoinError: Display` carries it).
    #[tokio::test]
    async fn test_read_and_parse_lockfile_panic_in_parse_becomes_parse_error() {
        // See the comment in `test_read_lockfile_content_success` on why this guard is
        // needed here.
        let _guard = fs_probe::snapshot_guard_async().await;
        let temp_dir = tempfile::tempdir().unwrap();
        let lock_path = temp_dir.path().join("Cargo.lock");
        std::fs::write(&lock_path, "version = 4").unwrap();

        let err = read_and_parse_lockfile(&lock_path, "Cargo.lock", |_content| -> Result<()> {
            panic!("boom")
        })
        .await
        .unwrap_err();

        match err {
            DepsError::ParseError {
                file_type, source, ..
            } => {
                assert_eq!(file_type, format!("Cargo.lock at {}", lock_path.display()));
                assert!(
                    source.to_string().contains("boom"),
                    "panic message should be preserved in the error source, got: {source}"
                );
            }
            other => panic!("Expected ParseError, got: {other:?}"),
        }
    }

    /// Proves `parse` actually runs off the calling (async) thread via `spawn_blocking`, not
    /// merely that the return type happens to line up — the whole point of the fix is that
    /// CPU-bound parsing no longer executes on the tokio worker driving the LSP request.
    #[tokio::test]
    async fn test_read_and_parse_lockfile_runs_parse_off_calling_thread() {
        // See the comment in `test_read_lockfile_content_success` on why this guard is
        // needed here.
        let _guard = fs_probe::snapshot_guard_async().await;
        let temp_dir = tempfile::tempdir().unwrap();
        let lock_path = temp_dir.path().join("Cargo.lock");
        std::fs::write(&lock_path, "version = 4").unwrap();

        let calling_thread = std::thread::current().id();

        let content = read_and_parse_lockfile(&lock_path, "Cargo.lock", move |content| {
            assert_ne!(
                std::thread::current().id(),
                calling_thread,
                "parse must run on the blocking pool, not the calling thread"
            );
            Ok(content)
        })
        .await
        .unwrap();

        assert_eq!(content, "version = 4");
    }

    #[test]
    fn test_resolved_packages_new() {
        let packages = ResolvedPackages::new();
        assert!(packages.is_empty());
        assert_eq!(packages.len(), 0);
    }

    #[test]
    fn test_resolved_packages_insert_and_get() {
        let mut packages = ResolvedPackages::new();

        let pkg = ResolvedPackage {
            name: "serde".into(),
            version: "1.0.195".into(),
            source: ResolvedSource::Registry {
                url: "https://github.com/rust-lang/crates.io-index".into(),
            },
            dependencies: vec!["serde_derive".into()],
            placement: EntryPlacement::default(),
            lock_scope: LockScope::default(),
        };

        packages.insert(pkg);

        assert_eq!(packages.len(), 1);
        assert!(!packages.is_empty());
        assert_eq!(packages.version("serde"), Some("1.0.195"));

        let retrieved = packages.get("serde");
        assert!(retrieved.is_some());
        assert_eq!(retrieved.unwrap().name, "serde");
        assert_eq!(retrieved.unwrap().dependencies.len(), 1);
    }

    #[test]
    fn test_resolved_packages_get_nonexistent() {
        let packages = ResolvedPackages::new();
        assert_eq!(packages.get("nonexistent"), None);
        assert_eq!(packages.version("nonexistent"), None);
    }

    #[test]
    fn test_resolved_packages_replace() {
        let mut packages = ResolvedPackages::new();

        packages.insert(ResolvedPackage {
            name: "serde".into(),
            version: "1.0.0".into(),
            source: ResolvedSource::Registry { url: "test".into() },
            dependencies: vec![],
            placement: EntryPlacement::default(),
            lock_scope: LockScope::default(),
        });

        packages.insert(ResolvedPackage {
            name: "serde".into(),
            version: "1.0.195".into(),
            source: ResolvedSource::Registry { url: "test".into() },
            dependencies: vec![],
            placement: EntryPlacement::default(),
            lock_scope: LockScope::default(),
        });

        // Both versions stored, but len counts unique names
        assert_eq!(packages.len(), 1);
        assert_eq!(packages.version("serde"), Some("1.0.195"));
        // Both versions accessible via get_all
        assert_eq!(packages.all("serde").unwrap().len(), 2);
    }

    #[test]
    fn test_resolved_packages_multiple_versions() {
        let mut packages = ResolvedPackages::new();

        packages.insert(ResolvedPackage {
            name: "serde".into(),
            version: "1.0.195".into(),
            source: ResolvedSource::Registry { url: "test".into() },
            dependencies: vec![],
            placement: EntryPlacement::default(),
            lock_scope: LockScope::default(),
        });

        packages.insert(ResolvedPackage {
            name: "serde".into(),
            version: "0.9.0".into(),
            source: ResolvedSource::Registry { url: "test".into() },
            dependencies: vec![],
            placement: EntryPlacement::default(),
            lock_scope: LockScope::default(),
        });

        packages.insert(ResolvedPackage {
            name: "serde".into(),
            version: "2.0.0-beta.1".into(),
            source: ResolvedSource::Registry { url: "test".into() },
            dependencies: vec![],
            placement: EntryPlacement::default(),
            lock_scope: LockScope::default(),
        });

        assert_eq!(packages.len(), 1);
        assert_eq!(packages.version("serde"), Some("2.0.0-beta.1"));
        assert_eq!(packages.all("serde").unwrap().len(), 3);
    }

    #[test]
    fn test_resolved_packages_non_semver_fallback() {
        let mut packages = ResolvedPackages::new();

        packages.insert(ResolvedPackage {
            name: "weird".into(),
            version: "abc".into(),
            source: ResolvedSource::Path { path: ".".into() },
            dependencies: vec![],
            placement: EntryPlacement::default(),
            lock_scope: LockScope::default(),
        });

        packages.insert(ResolvedPackage {
            name: "weird".into(),
            version: "xyz".into(),
            source: ResolvedSource::Path { path: ".".into() },
            dependencies: vec![],
            placement: EntryPlacement::default(),
            lock_scope: LockScope::default(),
        });

        // Falls back to string comparison: "xyz" > "abc"
        assert_eq!(packages.version("weird"), Some("xyz"));
    }

    #[test]
    fn test_resolved_packages_semver_preferred_over_non_semver() {
        let mut packages = ResolvedPackages::new();

        packages.insert(ResolvedPackage {
            name: "mixed".into(),
            version: "not-a-version".into(),
            source: ResolvedSource::Path { path: ".".into() },
            dependencies: vec![],
            placement: EntryPlacement::default(),
            lock_scope: LockScope::default(),
        });

        packages.insert(ResolvedPackage {
            name: "mixed".into(),
            version: "1.0.0".into(),
            source: ResolvedSource::Path { path: ".".into() },
            dependencies: vec![],
            placement: EntryPlacement::default(),
            lock_scope: LockScope::default(),
        });

        // Parseable semver is preferred over non-parseable
        assert_eq!(packages.version("mixed"), Some("1.0.0"));
    }

    #[test]
    fn test_resolved_packages_iter() {
        let mut packages = ResolvedPackages::new();

        packages.insert(ResolvedPackage {
            name: "serde".into(),
            version: "1.0.0".into(),
            source: ResolvedSource::Registry { url: "test".into() },
            dependencies: vec![],
            placement: EntryPlacement::default(),
            lock_scope: LockScope::default(),
        });

        packages.insert(ResolvedPackage {
            name: "tokio".into(),
            version: "1.0.0".into(),
            source: ResolvedSource::Registry { url: "test".into() },
            dependencies: vec![],
            placement: EntryPlacement::default(),
            lock_scope: LockScope::default(),
        });

        let count = packages.iter().count();
        assert_eq!(count, 2);

        let names: Vec<_> = packages.iter().map(|(name, _)| name.as_str()).collect();
        assert!(names.contains(&"serde"));
        assert!(names.contains(&"tokio"));
    }

    #[test]
    fn test_resolved_packages_into_map() {
        let mut packages = ResolvedPackages::new();

        packages.insert(ResolvedPackage {
            name: "serde".into(),
            version: "1.0.0".into(),
            source: ResolvedSource::Registry { url: "test".into() },
            dependencies: vec![],
            placement: EntryPlacement::default(),
            lock_scope: LockScope::default(),
        });

        let map = packages.into_map();
        assert_eq!(map.len(), 1);
        assert!(map.contains_key("serde"));
    }

    #[test]
    fn test_lockfile_cache_new() {
        let cache = LockFileCache::new();
        assert!(cache.is_empty());
        assert_eq!(cache.len(), 0);
        assert_eq!(
            cache.capacity, DEFAULT_MAX_CACHED_LOCKFILES,
            "new() must use the documented default capacity"
        );
    }

    #[test]
    fn test_lockfile_cache_invalidate() {
        let cache = LockFileCache::new();
        let test_path = PathBuf::from("/test/Cargo.lock");

        cache.entries.insert(
            test_path.clone(),
            CachedLockFile {
                packages: Arc::default(),
                stamps: vec![CompanionStamp {
                    path: test_path.clone(),
                    stamp: None,
                }],
                parsed_at: Instant::now(),
            },
        );

        assert_eq!(cache.len(), 1);

        cache.invalidate(&test_path);
        assert_eq!(cache.len(), 0);
        assert!(cache.is_empty());
    }

    #[test]
    fn test_lockfile_cache_with_capacity() {
        let cache = LockFileCache::with_capacity(64);
        assert_eq!(cache.capacity, 64);
        assert!(cache.is_empty());
    }

    /// #962 regression: a [`LockFileCache`] at capacity must evict the least-recently-parsed
    /// entry before inserting a new key, never grow past its configured bound.
    #[tokio::test]
    async fn test_get_or_parse_evicts_oldest_entry_at_capacity() {
        // See the comment in `test_get_or_parse_cache_hit_does_not_reparse` on why this
        // guard is needed here.
        let _guard = fs_probe::snapshot_guard_async().await;
        let temp_dir = tempfile::tempdir().unwrap();
        let lock_a = temp_dir.path().join("a.lock");
        let lock_b = temp_dir.path().join("b.lock");
        let lock_c = temp_dir.path().join("c.lock");
        std::fs::write(&lock_a, "a").unwrap();
        std::fs::write(&lock_b, "b").unwrap();
        std::fs::write(&lock_c, "c").unwrap();

        let provider = CountingLockFileProvider::new();
        let cache = LockFileCache::with_capacity(2);

        cache.get_or_parse(&provider, &lock_a).await.unwrap();
        cache.get_or_parse(&provider, &lock_b).await.unwrap();
        assert_eq!(
            cache.len(),
            2,
            "cache should hold exactly `capacity` entries"
        );

        // `a` is now the oldest by `parsed_at`; inserting a third distinct key must evict
        // it rather than growing the cache past its capacity.
        cache.get_or_parse(&provider, &lock_c).await.unwrap();
        assert_eq!(
            cache.len(),
            2,
            "cache must not grow past its configured capacity"
        );
        assert!(
            cache.entries.contains_key(&lock_b),
            "the more recently parsed entry must survive eviction"
        );
        assert!(
            cache.entries.contains_key(&lock_c),
            "the newly inserted entry must be present"
        );
        assert!(
            !cache.entries.contains_key(&lock_a),
            "the least-recently-parsed entry must have been evicted"
        );

        // Re-fetching the evicted `a` must trigger a fresh parse, not a cache hit.
        let parses_before = provider.parse_count();
        cache.get_or_parse(&provider, &lock_a).await.unwrap();
        assert_eq!(
            provider.parse_count(),
            parses_before + 1,
            "an evicted entry must be re-parsed on next access"
        );
    }

    /// A repeat `get_or_parse` for an already-cached key at capacity must not trigger
    /// eviction — the cache-hit path returns before `entries.insert` is ever reached.
    #[tokio::test]
    async fn test_get_or_parse_cache_hit_at_capacity_does_not_evict() {
        // See the comment in `test_get_or_parse_cache_hit_does_not_reparse` on why this
        // guard is needed here.
        let _guard = fs_probe::snapshot_guard_async().await;
        let temp_dir = tempfile::tempdir().unwrap();
        let lock_a = temp_dir.path().join("a.lock");
        let lock_b = temp_dir.path().join("b.lock");
        std::fs::write(&lock_a, "a").unwrap();
        std::fs::write(&lock_b, "b").unwrap();

        let provider = CountingLockFileProvider::new();
        let cache = LockFileCache::with_capacity(2);

        cache.get_or_parse(&provider, &lock_a).await.unwrap();
        cache.get_or_parse(&provider, &lock_b).await.unwrap();

        // Re-fetch `a` (unchanged mtime): a cache hit, must not evict `b`.
        cache.get_or_parse(&provider, &lock_a).await.unwrap();
        assert_eq!(cache.len(), 2);
        assert!(cache.entries.contains_key(&lock_a));
        assert!(cache.entries.contains_key(&lock_b));
    }

    #[test]
    fn test_locate_lockfile_for_manifest_same_directory() {
        // Held per `fs_probe::snapshot_guard`'s doc: `locate_lockfile_for_manifest`
        // transitively touches fs_probe (via `fs_probe::is_file`), and this test runs in the
        // same binary as other modules' (e.g. `mtime_cache`'s) diffing tests.
        let _guard = fs_probe::snapshot_guard();
        let temp_dir = tempfile::tempdir().unwrap();
        let manifest_path = temp_dir.path().join("Cargo.toml");
        let lock_path = temp_dir.path().join("Cargo.lock");

        std::fs::write(&manifest_path, "[package]\nname = \"test\"").unwrap();
        std::fs::write(&lock_path, "version = 4").unwrap();

        let manifest_uri = Url::from_file_path(&manifest_path).unwrap();
        let located = locate_lockfile_for_manifest(&manifest_uri, &["Cargo.lock"]);

        assert!(located.is_some());
        assert_eq!(located.unwrap(), lock_path);
    }

    #[test]
    fn test_locate_lockfile_for_manifest_workspace_root() {
        // See the comment in `test_locate_lockfile_for_manifest_same_directory` on why this
        // guard is needed here.
        let _guard = fs_probe::snapshot_guard();
        let temp_dir = tempfile::tempdir().unwrap();
        let workspace_lock = temp_dir.path().join("Cargo.lock");
        let member_dir = temp_dir.path().join("crates").join("member");
        std::fs::create_dir_all(&member_dir).unwrap();
        let member_manifest = member_dir.join("Cargo.toml");

        std::fs::write(&workspace_lock, "version = 4").unwrap();
        std::fs::write(&member_manifest, "[package]\nname = \"member\"").unwrap();

        let manifest_uri = Url::from_file_path(&member_manifest).unwrap();
        let located = locate_lockfile_for_manifest(&manifest_uri, &["Cargo.lock"]);

        assert!(located.is_some());
        assert_eq!(located.unwrap(), workspace_lock);
    }

    /// #1357 regression guard: `max_ancestor_depth: 0` must find a same-directory lock file
    /// but never walk up to a parent's, while the existing `locate_lockfile_for_manifest`
    /// wrapper must keep finding ancestor lock files for the other ecosystem crates that rely
    /// on it (Cargo, npm, Bundler, etc.).
    #[test]
    fn test_locate_lockfile_for_manifest_with_max_depth_zero_ignores_ancestors() {
        // See the comment in `test_locate_lockfile_for_manifest_same_directory` on why this
        // guard is needed here.
        let _guard = fs_probe::snapshot_guard();
        let temp_dir = tempfile::tempdir().unwrap();
        let workspace_lock = temp_dir.path().join("Cargo.lock");
        let member_dir = temp_dir.path().join("crates").join("member");
        std::fs::create_dir_all(&member_dir).unwrap();
        let member_manifest = member_dir.join("Cargo.toml");
        let member_lock = member_dir.join("Cargo.lock");

        std::fs::write(&workspace_lock, "version = 4").unwrap();
        std::fs::write(&member_manifest, "[package]\nname = \"member\"").unwrap();

        let manifest_uri = Url::from_file_path(&member_manifest).unwrap();

        assert_eq!(
            locate_lockfile_for_manifest_with_max_depth(&manifest_uri, &["Cargo.lock"], 0),
            None,
            "depth 0 must not walk up to the workspace root's lock file"
        );
        assert_eq!(
            locate_lockfile_for_manifest(&manifest_uri, &["Cargo.lock"]),
            Some(workspace_lock),
            "the default wrapper must keep the ancestor-walk behavior for existing callers"
        );

        std::fs::write(&member_lock, "version = 4").unwrap();
        assert_eq!(
            locate_lockfile_for_manifest_with_max_depth(&manifest_uri, &["Cargo.lock"], 0),
            Some(member_lock),
            "depth 0 must still find a lock file in the manifest's own directory"
        );
    }

    /// A directory named `Cargo.lock` (portable stand-in for a FIFO, which
    /// `std::fs::exists`-style checks would also wrongly treat as "found") must not be
    /// returned as a located lock file — `fs_probe::is_file` rejects anything but a
    /// regular file, unlike the plain `Path::exists()` this locator used before the fix.
    #[test]
    fn test_locate_lockfile_for_manifest_skips_non_regular_file() {
        // See the comment in `test_locate_lockfile_for_manifest_same_directory` on why this
        // guard is needed here.
        let _guard = fs_probe::snapshot_guard();
        let temp_dir = tempfile::tempdir().unwrap();
        let manifest_path = temp_dir.path().join("Cargo.toml");
        let lock_path = temp_dir.path().join("Cargo.lock");

        std::fs::write(&manifest_path, "[package]\nname = \"test\"").unwrap();
        std::fs::create_dir(&lock_path).unwrap();

        let manifest_uri = Url::from_file_path(&manifest_path).unwrap();
        let located = locate_lockfile_for_manifest(&manifest_uri, &["Cargo.lock"]);

        assert!(
            located.is_none(),
            "a directory at the lock file path must not be treated as a found lock file"
        );
    }

    /// #1084 regression: `url::Url::to_file_path` does not check the URI's scheme, so a
    /// hierarchical non-`file:` URI shaped like a real path (e.g. VS Code's `untitled:`
    /// scheme) must be rejected before any filesystem resolution is attempted, never
    /// resolved against the real filesystem.
    #[test]
    fn test_locate_lockfile_for_manifest_rejects_non_file_uri() {
        // See the comment in `test_locate_lockfile_for_manifest_same_directory` on why this
        // guard is needed here.
        let _guard = fs_probe::snapshot_guard();
        // A real manifest + lockfile pair on disk: without the scheme guard, the unguarded
        // `to_file_path` would still find this lockfile since the path component is real —
        // unlike a nonexistent-directory URI, which would return `None` for an unrelated
        // reason regardless.
        let temp_dir = tempfile::tempdir().unwrap();
        let manifest_path = temp_dir.path().join("Cargo.toml");
        let lock_path = temp_dir.path().join("Cargo.lock");
        std::fs::write(&manifest_path, "[package]\nname = \"test\"").unwrap();
        std::fs::write(&lock_path, "version = 4").unwrap();

        let manifest_uri = non_file_uri("untitled:", &manifest_path);

        let located = locate_lockfile_for_manifest(&manifest_uri, &["Cargo.lock"]);

        assert!(
            located.is_none(),
            "a non-file-scheme URI must never resolve to a filesystem path, even when that \
             path names a real, existing lock file"
        );
    }

    /// #1084 S3: a `file://` URI carrying a non-`localhost` host must be rejected by
    /// [`resolve_manifest_file_path`], not resolved against the local filesystem as if the
    /// host were not there. `url::Url::to_file_path` already refuses this internally
    /// (verified empirically: it checks cannot-be-a-base and host), but the explicit host
    /// check in `resolve_manifest_file_path` pins the behavior at this call site regardless
    /// of that internal detail, so this test protects against either implementation
    /// drifting silently.
    ///
    /// `#[cfg(unix)]`: the WHATWG URL Standard's file-host parsing unconditionally drops a
    /// `file://` URL's host whenever the path immediately following it looks like a Windows
    /// drive letter (`url` crate's `parser.rs`: "For file URLs that have a host and whose
    /// path starts with the windows drive letter we just remove the host" — this is
    /// spec-mandated parsing behavior, not an OS-gated code path, but it only *triggers* on
    /// a real Windows machine, where `tempfile::tempdir()`'s absolute path is drive-lettered;
    /// on Unix the path never looks like a drive letter, so the host survives parsing).
    /// Concretely: `file://attacker.example/C:/x` parses with `host: None`, not
    /// `Some("attacker.example")`, on Windows — the malicious host is discarded before
    /// `resolve_manifest_file_path` ever sees it, and the URI resolves to the local
    /// drive-letter path directly, same as if no host had been specified at all. This is
    /// safe (the "remote host" never actually gets treated as a target), just not what this
    /// test's `assert!(located.is_none())` expects, so it is Unix-only rather than adjusted
    /// to a different, weaker assertion guessed at without a Windows environment to verify
    /// the exact resulting behavior against.
    #[cfg(unix)]
    #[test]
    fn test_locate_lockfile_for_manifest_rejects_remote_host_file_uri() {
        // See the comment in `test_locate_lockfile_for_manifest_same_directory` on why this
        // guard is needed here.
        let _guard = fs_probe::snapshot_guard();
        let temp_dir = tempfile::tempdir().unwrap();
        let manifest_path = temp_dir.path().join("Cargo.toml");
        let lock_path = temp_dir.path().join("Cargo.lock");
        std::fs::write(&manifest_path, "[package]\nname = \"test\"").unwrap();
        std::fs::write(&lock_path, "version = 4").unwrap();

        let manifest_uri = non_file_uri("file://attacker.example", &manifest_path);

        let located = locate_lockfile_for_manifest(&manifest_uri, &["Cargo.lock"]);

        assert!(
            located.is_none(),
            "a file: URI carrying a non-localhost host must never resolve to a filesystem path"
        );
    }

    /// A `file:` URI with an empty or `localhost` host must still resolve normally — the
    /// host guard in [`resolve_manifest_file_path`] must not reject the common, safe case.
    ///
    /// `#[cfg(unix)]`: this crate's other Windows-path tests (see `deps_core::test_util::
    /// test_uri` and the `#1071` migration handoffs) establish that `url::Url::to_file_path`
    /// needs a drive-letter-shaped first path segment to resolve on Windows at all; a bare
    /// `file://localhost/tmp/...`-style fixture with no drive letter is not a portable test
    /// input there, so this is kept Unix-only rather than guessed at without a Windows
    /// environment to verify against.
    #[cfg(unix)]
    #[test]
    fn test_locate_lockfile_for_manifest_accepts_localhost_file_uri() {
        // See the comment in `test_locate_lockfile_for_manifest_same_directory` on why this
        // guard is needed here.
        let _guard = fs_probe::snapshot_guard();
        let temp_dir = tempfile::tempdir().unwrap();
        let manifest_path = temp_dir.path().join("Cargo.toml");
        let lock_path = temp_dir.path().join("Cargo.lock");
        std::fs::write(&manifest_path, "[package]\nname = \"test\"").unwrap();
        std::fs::write(&lock_path, "version = 4").unwrap();

        let manifest_uri = non_file_uri("file://localhost", &manifest_path);

        let located = locate_lockfile_for_manifest(&manifest_uri, &["Cargo.lock"]);

        assert_eq!(located, Some(lock_path));
    }

    #[test]
    fn test_locate_lockfile_for_manifest_not_found() {
        // See the comment in `test_locate_lockfile_for_manifest_same_directory` on why this
        // guard is needed here.
        let _guard = fs_probe::snapshot_guard();
        let temp_dir = tempfile::tempdir().unwrap();
        let manifest_path = temp_dir.path().join("Cargo.toml");
        std::fs::write(&manifest_path, "[package]\nname = \"test\"").unwrap();

        let manifest_uri = Url::from_file_path(&manifest_path).unwrap();
        let located = locate_lockfile_for_manifest(&manifest_uri, &["Cargo.lock"]);

        assert!(located.is_none());
    }

    #[test]
    fn test_locate_lockfile_for_manifest_multiple_names() {
        // See the comment in `test_locate_lockfile_for_manifest_same_directory` on why this
        // guard is needed here.
        let _guard = fs_probe::snapshot_guard();
        let temp_dir = tempfile::tempdir().unwrap();
        let manifest_path = temp_dir.path().join("pyproject.toml");
        let uv_lock = temp_dir.path().join("uv.lock");

        std::fs::write(&manifest_path, "[project]\nname = \"test\"").unwrap();
        std::fs::write(&uv_lock, "version = 1").unwrap();

        let manifest_uri = Url::from_file_path(&manifest_path).unwrap();
        // poetry.lock doesn't exist, but uv.lock does - should find uv.lock
        let located = locate_lockfile_for_manifest(&manifest_uri, &["poetry.lock", "uv.lock"]);

        assert!(located.is_some());
        assert_eq!(located.unwrap(), uv_lock);
    }

    /// Stub [`LockFileProvider`] that counts `parse_lockfile` invocations and returns
    /// a package whose version is the lock file's trimmed content, so tests can
    /// observe both call count and which content was actually parsed.
    struct CountingLockFileProvider {
        parse_count: std::sync::atomic::AtomicUsize,
    }

    impl CountingLockFileProvider {
        fn new() -> Self {
            Self {
                parse_count: std::sync::atomic::AtomicUsize::new(0),
            }
        }

        fn parse_count(&self) -> usize {
            self.parse_count.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl LockFileProvider for CountingLockFileProvider {
        fn locate_lockfile(&self, _manifest_uri: &Url) -> Option<PathBuf> {
            None
        }

        fn parse_lockfile<'a>(
            &'a self,
            lockfile_path: &'a Path,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<ResolvedPackages>> + Send + 'a>,
        > {
            Box::pin(async move {
                self.parse_count
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let content = read_lockfile_content(lockfile_path, "test.lock").await?;

                let mut packages = ResolvedPackages::new();
                packages.insert(ResolvedPackage {
                    name: "test-package".into(),
                    version: content.trim().to_string(),
                    source: ResolvedSource::Path { path: ".".into() },
                    dependencies: vec![],
                    placement: EntryPlacement::default(),
                    lock_scope: LockScope::default(),
                });
                Ok(packages)
            })
        }
    }

    #[tokio::test]
    async fn test_get_or_parse_cache_hit_does_not_reparse() {
        // Held per `fs_probe::snapshot_guard`'s doc: the stub provider's `parse_lockfile`
        // calls `read_lockfile_content`, which transitively touches fs_probe.
        let _guard = fs_probe::snapshot_guard_async().await;
        let temp_dir = tempfile::tempdir().unwrap();
        let lock_path = temp_dir.path().join("test.lock");
        std::fs::write(&lock_path, "1.0.0").unwrap();

        let provider = CountingLockFileProvider::new();
        let cache = LockFileCache::new();

        let first = cache.get_or_parse(&provider, &lock_path).await.unwrap();
        let second = cache.get_or_parse(&provider, &lock_path).await.unwrap();

        assert_eq!(provider.parse_count(), 1, "second call should hit cache");
        assert!(
            Arc::ptr_eq(&first, &second),
            "a cache hit must share the parsed map, not clone it"
        );
        assert_eq!(first.version("test-package"), Some("1.0.0"));
        assert_eq!(second.version("test-package"), Some("1.0.0"));
    }

    /// A lock file that does not exist (never cached, or deleted since) must surface as an
    /// `Err`, not panic or silently return empty/stale data — `get_or_parse` has no dedicated
    /// missing-file branch of its own; its cache-miss path's `tokio::fs::metadata` stat simply
    /// propagates the failure via `?`.
    #[tokio::test]
    async fn test_get_or_parse_missing_file_returns_error() {
        // See the comment in `test_get_or_parse_cache_hit_does_not_reparse` on why this
        // guard is needed here.
        let _guard = fs_probe::snapshot_guard_async().await;
        let temp_dir = tempfile::tempdir().unwrap();
        let lock_path = temp_dir.path().join("does-not-exist.lock");

        let provider = CountingLockFileProvider::new();
        let cache = LockFileCache::new();

        let err = cache.get_or_parse(&provider, &lock_path).await.unwrap_err();

        assert_matches!(
            err,
            DepsError::Io(_),
            "expected an Io error for a missing lock file, got: {err:?}"
        );
        assert_eq!(
            provider.parse_count(),
            0,
            "parse_lockfile must not be called when the file cannot be stat'd"
        );
    }

    /// A cached entry whose backing file has since been deleted must not be served as a
    /// stale-but-valid cache hit: the freshness check's stat fails, falls through to the
    /// cache-miss path, and that path's own stat also fails, surfacing as `Err` rather than
    /// resurrecting the old cached packages.
    #[tokio::test]
    async fn test_get_or_parse_cached_entry_with_deleted_file_returns_error() {
        // See the comment in `test_get_or_parse_cache_hit_does_not_reparse` on why this
        // guard is needed here.
        let _guard = fs_probe::snapshot_guard_async().await;
        let temp_dir = tempfile::tempdir().unwrap();
        let lock_path = temp_dir.path().join("test.lock");
        std::fs::write(&lock_path, "1.0.0").unwrap();

        let provider = CountingLockFileProvider::new();
        let cache = LockFileCache::new();

        let first = cache.get_or_parse(&provider, &lock_path).await.unwrap();
        assert_eq!(first.version("test-package"), Some("1.0.0"));

        std::fs::remove_file(&lock_path).unwrap();

        let err = cache.get_or_parse(&provider, &lock_path).await.unwrap_err();

        assert_matches!(
            err,
            DepsError::Io(_),
            "expected an Io error once the cached file is deleted, got: {err:?}"
        );
    }

    #[tokio::test]
    async fn test_get_or_parse_reparses_when_mtime_advances() {
        // See the comment in `test_get_or_parse_cache_hit_does_not_reparse` on why this
        // guard is needed here.
        let _guard = fs_probe::snapshot_guard_async().await;
        let temp_dir = tempfile::tempdir().unwrap();
        let lock_path = temp_dir.path().join("test.lock");
        std::fs::write(&lock_path, "1.0.0").unwrap();

        let provider = CountingLockFileProvider::new();
        let cache = LockFileCache::new();

        let first = cache.get_or_parse(&provider, &lock_path).await.unwrap();
        assert_eq!(first.version("test-package"), Some("1.0.0"));

        std::fs::write(&lock_path, "2.0.0").unwrap();
        // Explicitly bump mtime into the future rather than relying on filesystem
        // mtime resolution (coarse on some platforms) to observe the change.
        let future_mtime = SystemTime::now() + std::time::Duration::from_secs(5);
        std::fs::OpenOptions::new()
            .write(true)
            .open(&lock_path)
            .unwrap()
            .set_modified(future_mtime)
            .unwrap();

        let second = cache.get_or_parse(&provider, &lock_path).await.unwrap();

        assert_eq!(
            provider.parse_count(),
            2,
            "stale mtime should trigger reparse"
        );
        assert_eq!(second.version("test-package"), Some("2.0.0"));
    }

    /// A lock file whose mtime moves *backward* (a restored backup, a `git checkout` of an
    /// older tree) has changed: the stamp is compared for equality, not ordering (#2296).
    #[tokio::test]
    async fn test_get_or_parse_reparses_when_mtime_moves_backward() {
        let _guard = fs_probe::snapshot_guard_async().await;
        let temp_dir = tempfile::tempdir().unwrap();
        let lock_path = temp_dir.path().join("test.lock");
        std::fs::write(&lock_path, "1.0.0").unwrap();

        let provider = CountingLockFileProvider::new();
        let cache = LockFileCache::new();

        let first = cache.get_or_parse(&provider, &lock_path).await.unwrap();
        assert_eq!(first.version("test-package"), Some("1.0.0"));

        std::fs::write(&lock_path, "2.0.0").unwrap();
        pin_mtime(
            &lock_path,
            SystemTime::now() - std::time::Duration::from_secs(3600),
        );

        let second = cache.get_or_parse(&provider, &lock_path).await.unwrap();

        assert_eq!(provider.parse_count(), 2);
        assert_eq!(second.version("test-package"), Some("2.0.0"));
    }

    /// #2296: a rewrite that keeps the mtime (one coarse timestamp tick) but changes the
    /// length is still a change.
    #[tokio::test]
    async fn test_get_or_parse_reparses_when_length_changes_under_a_pinned_mtime() {
        let _guard = fs_probe::snapshot_guard_async().await;
        let temp_dir = tempfile::tempdir().unwrap();
        let lock_path = temp_dir.path().join("test.lock");
        std::fs::write(&lock_path, "1.0.0").unwrap();
        let pinned = std::fs::metadata(&lock_path).unwrap().modified().unwrap();

        let provider = CountingLockFileProvider::new();
        let cache = LockFileCache::new();
        cache.get_or_parse(&provider, &lock_path).await.unwrap();

        std::fs::write(&lock_path, "2.0.0-rc.1").unwrap();
        pin_mtime(&lock_path, pinned);

        let second = cache.get_or_parse(&provider, &lock_path).await.unwrap();

        assert_eq!(provider.parse_count(), 2);
        assert_eq!(second.version("test-package"), Some("2.0.0-rc.1"));
    }

    fn pin_mtime(path: &Path, mtime: SystemTime) {
        std::fs::OpenOptions::new()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(mtime)
            .unwrap();
    }

    #[tokio::test]
    async fn test_companion_stamp_goes_stale_when_the_file_appears_or_vanishes() {
        let temp_dir = tempfile::tempdir().unwrap();
        let path = temp_dir.path().join("companion.lock");

        let absent = CompanionStamp::of_companion(path.clone()).await;
        assert!(absent.is_fresh().await);
        std::fs::write(&path, "1").unwrap();
        assert!(
            !absent.is_fresh().await,
            "an appearing companion is a change"
        );

        let present = CompanionStamp::of_companion(path.clone()).await;
        assert!(present.is_fresh().await);
        std::fs::remove_file(&path).unwrap();
        assert!(
            !present.is_fresh().await,
            "a vanishing companion is a change"
        );
    }

    /// Stub [`LockFileProvider`] that simulates a concurrent writer racing the parse:
    /// each `parse_lockfile` call reads the file's *current* content first, then — as
    /// a side effect before returning — rewrites the file to `"2.0.0"` and bumps its
    /// mtime into the future, then returns packages parsed from the content it read
    /// *before* that rewrite. This reproduces the only await point between the
    /// `get_or_parse` stat and cache insert, entirely under test control.
    struct RewritingDuringParseProvider {
        parse_count: std::sync::atomic::AtomicUsize,
    }

    impl RewritingDuringParseProvider {
        fn new() -> Self {
            Self {
                parse_count: std::sync::atomic::AtomicUsize::new(0),
            }
        }

        fn parse_count(&self) -> usize {
            self.parse_count.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl LockFileProvider for RewritingDuringParseProvider {
        fn locate_lockfile(&self, _manifest_uri: &Url) -> Option<PathBuf> {
            None
        }

        fn parse_lockfile<'a>(
            &'a self,
            lockfile_path: &'a Path,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<ResolvedPackages>> + Send + 'a>,
        > {
            Box::pin(async move {
                self.parse_count
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let content = read_lockfile_content(lockfile_path, "test.lock").await?;

                // Simulate a writer rewriting the lock file mid-parse.
                std::fs::write(lockfile_path, "2.0.0").unwrap();
                let future_mtime = SystemTime::now() + std::time::Duration::from_secs(5);
                std::fs::OpenOptions::new()
                    .write(true)
                    .open(lockfile_path)
                    .unwrap()
                    .set_modified(future_mtime)
                    .unwrap();

                let mut packages = ResolvedPackages::new();
                packages.insert(ResolvedPackage {
                    name: "test-package".into(),
                    version: content.trim().to_string(),
                    source: ResolvedSource::Path { path: ".".into() },
                    dependencies: vec![],
                    placement: EntryPlacement::default(),
                    lock_scope: LockScope::default(),
                });
                Ok(packages)
            })
        }
    }

    /// Regression test for #359: discriminates the stat-before-parse fix from the
    /// original stat-after-parse ordering.
    ///
    /// With the fix, `get_or_parse` stats the file *before* calling `parse_lockfile`,
    /// so the cached `modified_at` reflects the pre-rewrite mtime tied to the
    /// `"1.0.0"` content actually parsed. A second call then sees the file's mtime is
    /// newer than the cached one, so it re-parses and observes `"2.0.0"`.
    ///
    /// On the pre-fix ordering (stat after parse), the post-parse stat would pick up
    /// the mtime bump this same call just made, storing the *new* mtime alongside the
    /// *old* (`"1.0.0"`) content. The second call would then incorrectly hit cache and
    /// return stale `"1.0.0"` content without re-parsing — exactly the bug #359
    /// describes. This test would have failed on that code.
    #[tokio::test]
    async fn test_get_or_parse_detects_rewrite_during_parse() {
        // See the comment in `test_get_or_parse_cache_hit_does_not_reparse` on why this
        // guard is needed here.
        let _guard = fs_probe::snapshot_guard_async().await;
        let temp_dir = tempfile::tempdir().unwrap();
        let lock_path = temp_dir.path().join("test.lock");
        std::fs::write(&lock_path, "1.0.0").unwrap();

        let provider = RewritingDuringParseProvider::new();
        let cache = LockFileCache::new();

        let first = cache.get_or_parse(&provider, &lock_path).await.unwrap();
        assert_eq!(first.version("test-package"), Some("1.0.0"));

        let second = cache.get_or_parse(&provider, &lock_path).await.unwrap();

        assert_eq!(
            provider.parse_count(),
            2,
            "rewrite during first parse must be detected and trigger a reparse"
        );
        assert_eq!(second.version("test-package"), Some("2.0.0"));
    }

    #[test]
    fn test_locate_lockfile_for_manifest_first_match_wins() {
        // See the comment in `test_locate_lockfile_for_manifest_same_directory` on why this
        // guard is needed here.
        let _guard = fs_probe::snapshot_guard();
        let temp_dir = tempfile::tempdir().unwrap();
        let manifest_path = temp_dir.path().join("pyproject.toml");
        let poetry_lock = temp_dir.path().join("poetry.lock");
        let uv_lock = temp_dir.path().join("uv.lock");

        std::fs::write(&manifest_path, "[project]\nname = \"test\"").unwrap();
        std::fs::write(&poetry_lock, "# poetry lock").unwrap();
        std::fs::write(&uv_lock, "version = 1").unwrap();

        let manifest_uri = Url::from_file_path(&manifest_path).unwrap();
        // Both exist, poetry.lock should be found first (listed first)
        let located = locate_lockfile_for_manifest(&manifest_uri, &["poetry.lock", "uv.lock"]);

        assert!(located.is_some());
        assert_eq!(located.unwrap(), poetry_lock);
    }

    crate::debug_redaction_conformance!(
        test_resolved_package_debug_redacts_credentials,
        3,
        ResolvedPackage {
            name: crate::conformance::CREDENTIAL_PROBE_KEY.to_string(),
            version: "1.0.0".to_string(),
            source: ResolvedSource::Git {
                url: crate::conformance::CREDENTIAL_PROBE_URL.to_string(),
                rev: GitRev::new("deadbeef"),
            },
            dependencies: vec![crate::conformance::CREDENTIAL_PROBE_KEY.to_string()],
            placement: EntryPlacement::default(),
            lock_scope: LockScope::default(),
        },
    );

    crate::debug_redaction_conformance!(
        test_resolved_source_registry_debug_redacts_credentials,
        1,
        ResolvedSource::Registry {
            url: crate::conformance::CREDENTIAL_PROBE_URL.to_string(),
        },
    );

    // Regression for #1237 S3: `Path` is `parse_cargo_source`'s catch-all for any source
    // prefix it doesn't recognize (`sparse+` itself is classified as `Registry` since #1320),
    // so `Path`'s `path` field must still redact a credential for whatever unrecognized prefix
    // reaches it.
    crate::debug_redaction_conformance!(
        test_resolved_source_path_debug_redacts_unrecognized_scheme_credential,
        1,
        ResolvedSource::Path {
            path: format!(
                "unknown-scheme+{}",
                crate::conformance::CREDENTIAL_PROBE_URL
            ),
        },
    );

    // #1319 M3: plants the probe in both the map key and `ResolvedPackage.name` — the shape
    // `ResolvedPackages::insert` always produces (key == value.name) — so this also locks the
    // duplicated-name scenario the issue is about, not just an unrealistic key/name mismatch.
    crate::debug_redaction_conformance!(
        test_resolved_packages_debug_redacts_map_key,
        2,
        ResolvedPackages {
            packages: HashMap::from([(
                crate::conformance::CREDENTIAL_PROBE_KEY.to_string(),
                vec![ResolvedPackage::new(
                    crate::conformance::CREDENTIAL_PROBE_KEY.to_string(),
                    "1.0.0".to_string(),
                    ResolvedSource::Path {
                        path: String::new(),
                    },
                )],
            )]),
        },
    );

    #[test]
    fn test_resolved_packages_debug_preserves_colliding_redacted_keys() {
        // Two distinct raw names that redact to the identical marker `***@git.internal.corp`
        // (#1319 S2 regression guard): a naive `.collect::<HashMap<_, _>>()` over the redacted
        // keys would collapse both into one map entry, silently dropping a package from the
        // rendered output. The `debug_map()`-based impl must emit one entry per original
        // package regardless of redacted-key collisions.
        let name_a = "orgA:deployA:secretA@git.internal.corp";
        let name_b = "orgB.other:deployB:secretB@git.internal.corp";

        let mut packages = ResolvedPackages::new();
        packages.insert(ResolvedPackage::new(
            name_a.to_string(),
            "1.0.0".to_string(),
            ResolvedSource::Path {
                path: String::new(),
            },
        ));
        packages.insert(ResolvedPackage::new(
            name_b.to_string(),
            "2.0.0".to_string(),
            ResolvedSource::Path {
                path: String::new(),
            },
        ));

        assert_eq!(packages.len(), 2);

        let rendered = format!("{packages:?}");

        assert!(!rendered.contains("secretA"));
        assert!(!rendered.contains("secretB"));
        assert!(
            rendered.contains("1.0.0"),
            "package a's version must survive: {rendered}"
        );
        assert!(
            rendered.contains("2.0.0"),
            "package b's version must survive: {rendered}"
        );
        assert_eq!(
            rendered.matches("***@git.internal.corp").count(),
            4,
            "expected 2 redacted map keys + 2 redacted ResolvedPackage.name fields, found: {rendered}"
        );
    }

    struct Lowercase;

    impl crate::lsp_helpers::PackageNaming for Lowercase {
        fn normalized_spelling(&self, name: &crate::PackageName) -> String {
            name.as_str().to_lowercase()
        }
    }

    fn registry_pkg(name: &str, version: &str) -> ResolvedPackage {
        ResolvedPackage::new(
            name.to_string(),
            version.to_string(),
            ResolvedSource::Registry { url: String::new() },
        )
    }

    fn normalized(name: &str) -> crate::NormalizedName {
        use crate::lsp_helpers::NormalizeName;
        Lowercase.normalize_package_name(&crate::PackageName::new(name))
    }

    #[test]
    fn local_only_names_excludes_names_with_any_registry_entry() {
        let mut packages = ResolvedPackages::new();
        packages.insert(ResolvedPackage::new(
            "Member".into(),
            "1.0.0".into(),
            ResolvedSource::Path {
                path: "packages/member".into(),
            },
        ));
        packages.insert(ResolvedPackage::new(
            "forked".into(),
            "1.0.0".into(),
            ResolvedSource::Git {
                url: "https://example.invalid/forked".into(),
                rev: GitRev::new("abc"),
            },
        ));
        packages.insert(registry_pkg("mixed", "1.0.0"));
        packages.insert(ResolvedPackage::new(
            "Mixed".into(),
            "2.0.0".into(),
            ResolvedSource::Path {
                path: "vendor/mixed".into(),
            },
        ));
        packages.insert(registry_pkg("serde", "1.0.0"));

        let local = packages.local_only_names(&Lowercase);

        assert_eq!(local, [normalized("member"), normalized("forked")].into());
    }

    #[test]
    fn split_normalized_unions_case_variants_and_picks_the_best_version() {
        let mut packages = ResolvedPackages::new();
        packages.insert(registry_pkg("Django", "4.0.0"));
        packages.insert(registry_pkg("django", "4.1.0"));

        let (versions, candidates) = packages.split_normalized(&Lowercase);

        assert_eq!(versions.len(), 1);
        assert_eq!(
            versions.get(&normalized("Django")).map(|v| v.as_str()),
            Some("4.1.0")
        );
        let union: Vec<&str> = candidates[&normalized("django")]
            .versions()
            .iter()
            .map(|v| v.as_str())
            .collect();
        assert_eq!(union, ["4.0.0", "4.1.0"]);
    }

    #[test]
    fn split_normalized_has_no_candidates_entry_for_one_distinct_version() {
        let mut packages = ResolvedPackages::new();
        packages.insert(registry_pkg("Django", "4.0.0"));
        packages.insert(registry_pkg("django", "4.0.0"));
        packages.insert(registry_pkg("django", "4.0.0"));

        let (versions, candidates) = packages.split_normalized(&Lowercase);

        assert_eq!(
            versions.get(&normalized("django")).map(|v| v.as_str()),
            Some("4.0.0")
        );
        assert!(candidates.is_empty());
    }

    #[test]
    fn split_normalized_keeps_candidates_within_one_spelling() {
        let mut packages = ResolvedPackages::new();
        packages.insert(registry_pkg("serde", "0.9.15"));
        packages.insert(registry_pkg("serde", "1.0.219"));
        packages.insert(registry_pkg("tokio", "1.0.0"));

        let (versions, candidates) = packages.split_normalized(&Lowercase);

        assert_eq!(versions.len(), 2);
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[&normalized("serde")].len(), 2);
    }

    #[test]
    fn split_normalized_ignores_nested_entries_when_a_hoisted_one_exists() {
        let mut packages = ResolvedPackages::new();
        packages.insert(registry_pkg("minimist", "1.2.8"));
        packages.insert(registry_pkg("minimist", "1.2.5").with_placement(EntryPlacement::Nested));
        packages.insert(registry_pkg("foo", "1.0.0").with_placement(EntryPlacement::Nested));

        let (versions, candidates) = packages.split_normalized(&Lowercase);

        assert_eq!(
            versions.get(&normalized("minimist")).map(|v| v.as_str()),
            Some("1.2.8")
        );
        assert!(candidates.is_empty());
        assert_eq!(
            versions.get(&normalized("foo")).map(|v| v.as_str()),
            Some("1.0.0")
        );
    }

    #[test]
    fn split_normalized_keeps_all_nested_entries_when_none_is_hoisted() {
        let mut packages = ResolvedPackages::new();
        packages.insert(registry_pkg("bar", "1.0.0").with_placement(EntryPlacement::Nested));
        packages.insert(registry_pkg("bar", "2.0.0").with_placement(EntryPlacement::Nested));

        let (versions, candidates) = packages.split_normalized(&Lowercase);

        assert_eq!(
            versions.get(&normalized("bar")).map(|v| v.as_str()),
            Some("2.0.0")
        );
        assert_eq!(candidates[&normalized("bar")].len(), 2);
    }

    fn importer(path: &str) -> ImporterPath {
        ImporterPath::parse(path).unwrap()
    }

    fn owned_by(version: &str, path: &str) -> ResolvedPackage {
        registry_pkg("left-pad", version).with_placement(EntryPlacement::Hoisted {
            owner: EntryOwner::Importer(importer(path)),
        })
    }

    fn declared(version: &str, descriptors: &[&str]) -> ResolvedPackage {
        registry_pkg("left-pad", version).with_placement(EntryPlacement::Hoisted {
            owner: EntryOwner::Descriptors(
                descriptors
                    .iter()
                    .map(|d| crate::VersionReq::new(*d))
                    .collect(),
            ),
        })
    }

    fn collapsed(packages: &ResolvedPackages, scope: Option<&ImporterPath>) -> Option<String> {
        let (versions, _) = scope.map_or_else(
            || packages.split_normalized(&Lowercase),
            |scope| packages.split_normalized_for(&Lowercase, scope),
        );
        versions
            .get(&normalized("left-pad"))
            .map(|v| v.as_str().to_string())
    }

    #[test]
    fn importer_path_parse_normalizes_and_rejects_escapes() {
        assert_eq!(importer("."), ImporterPath::root());
        assert_eq!(importer("./packages//a/").as_str(), "packages/a");
        assert_eq!(
            ImporterPath::parse("/abs"),
            Err(ImporterPathError::Absolute)
        );
        assert_eq!(
            ImporterPath::parse("a/../b"),
            Err(ImporterPathError::ParentComponent)
        );
        assert_eq!(ImporterPath::parse("a\0b"), Err(ImporterPathError::Nul));
        assert_eq!(importer("packages/a").depth(), 2);
        assert_eq!(ImporterPath::root().depth(), 0);
    }

    #[test]
    fn importer_ancestry_compares_whole_components() {
        assert!(importer("packages/a").is_ancestor_or_self_of(&importer("packages/a")));
        assert!(importer("packages").is_ancestor_or_self_of(&importer("packages/a")));
        assert!(!importer("packages/a").is_ancestor_or_self_of(&importer("packages/ab")));
        assert!(!importer("packages/a").is_ancestor_or_self_of(&importer("packages")));
    }

    #[test]
    fn importer_of_manifest_is_relative_to_the_lockfile_directory() {
        let lock = Path::new("/ws/package-lock.json");
        assert_eq!(
            ImporterPath::of_manifest(lock, Path::new("/ws/package.json")),
            Some(ImporterPath::root())
        );
        assert_eq!(
            ImporterPath::of_manifest(lock, Path::new("/ws/packages/a/package.json")),
            Some(importer("packages/a"))
        );
        assert_eq!(
            ImporterPath::of_manifest(lock, Path::new("/other/package.json")),
            None
        );
    }

    #[test]
    fn scoped_split_prefers_the_members_own_entry() {
        let mut packages = ResolvedPackages::new();
        packages.insert(owned_by("1.0.0", "packages/a"));
        packages.insert(owned_by("2.0.0", "packages/b"));

        let a = importer("packages/a");
        let b = importer("packages/b");
        assert_eq!(collapsed(&packages, Some(&a)).as_deref(), Some("1.0.0"));
        assert_eq!(collapsed(&packages, Some(&b)).as_deref(), Some("2.0.0"));
        assert_eq!(
            collapsed(&packages, None).as_deref(),
            Some("2.0.0"),
            "the unscoped split keeps the best overall"
        );
    }

    #[test]
    fn scoped_split_walks_up_to_the_deepest_ancestor_importer() {
        let mut packages = ResolvedPackages::new();
        packages.insert(owned_by("1.0.0", ""));
        packages.insert(owned_by("1.5.0", "packages"));
        packages.insert(owned_by("2.0.0", "packages/b"));

        assert_eq!(
            collapsed(&packages, Some(&importer("packages/a/src"))).as_deref(),
            Some("1.5.0")
        );
        assert_eq!(
            collapsed(&packages, Some(&importer("tools"))).as_deref(),
            Some("1.0.0")
        );
    }

    #[test]
    fn scoped_split_falls_back_to_the_best_overall_without_an_owner() {
        let mut packages = ResolvedPackages::new();
        packages.insert(owned_by("1.0.0", "packages/a"));
        packages.insert(owned_by("2.0.0", "packages/b"));

        assert_eq!(
            collapsed(&packages, Some(&importer("packages/c"))).as_deref(),
            Some("2.0.0")
        );
    }

    #[test]
    fn scoped_split_ignores_a_nested_copy_even_for_its_owner_scope() {
        let mut packages = ResolvedPackages::new();
        packages.insert(owned_by("1.0.0", "packages/a"));
        packages.insert(registry_pkg("left-pad", "9.0.0").with_placement(EntryPlacement::Nested));

        let (versions, candidates) =
            packages.split_normalized_for(&Lowercase, &importer("packages/a"));
        assert_eq!(
            versions.get(&normalized("left-pad")).map(|v| v.as_str()),
            Some("1.0.0")
        );
        assert!(candidates.is_empty(), "the nested copy is demoted first");
    }

    #[test]
    fn scoped_split_marks_owned_versions_in_the_candidates() {
        use crate::lsp_helpers::OwnerPreference;

        let mut packages = ResolvedPackages::new();
        packages.insert(owned_by("1.0.0", "packages/a"));
        packages.insert(owned_by("2.0.0", "packages/b"));

        let (_, candidates) = packages.split_normalized_for(&Lowercase, &importer("packages/a"));
        let entry = &candidates[&normalized("left-pad")];
        assert_eq!(entry.versions(), ["1.0.0", "2.0.0"]);
        assert_eq!(
            entry.preference(),
            &OwnerPreference::Owned(vec![true, false].into())
        );

        let (_, unscoped) = packages.split_normalized(&Lowercase);
        assert_eq!(
            unscoped[&normalized("left-pad")].preference(),
            &OwnerPreference::Unscoped
        );
    }

    #[test]
    fn descriptors_per_version_are_deduplicated_and_capped() {
        use crate::lsp_helpers::OwnerPreference;

        let many: Vec<String> = (0..MAX_ENTRY_DESCRIPTORS * 3)
            .map(|n| format!("left-pad@>=0.0.{n}"))
            .collect();
        let refs: Vec<&str> = many.iter().map(String::as_str).collect();
        let mut packages = ResolvedPackages::new();
        packages.insert(declared("1.0.0", &refs));
        packages.insert(declared("1.0.0", &refs));
        packages.insert(declared("2.0.0", &["left-pad@^2.0.0"]));

        let (_, candidates) = packages.split_normalized_for(&Lowercase, &importer(""));
        let OwnerPreference::Descriptors(per_version) =
            candidates[&normalized("left-pad")].preference()
        else {
            panic!("a descriptor-owned name must record descriptors");
        };
        let mut lengths: Vec<usize> = per_version.iter().map(|d| d.len()).collect();
        lengths.sort_unstable();
        assert_eq!(lengths, [1, MAX_ENTRY_DESCRIPTORS]);
    }

    #[test]
    fn descriptor_owned_entries_keep_the_best_overall_and_record_descriptors() {
        use crate::lsp_helpers::OwnerPreference;

        let mut packages = ResolvedPackages::new();
        packages.insert(declared("1.0.0", &["left-pad@^1.0.0"]));
        packages.insert(declared("1.2.0", &["left-pad@^1.0.0", "left-pad@~1.2.0"]));

        let scope = importer("packages/a");
        assert_eq!(collapsed(&packages, Some(&scope)).as_deref(), Some("1.2.0"));
        let (_, candidates) = packages.split_normalized_for(&Lowercase, &scope);
        let OwnerPreference::Descriptors(per_version) =
            candidates[&normalized("left-pad")].preference()
        else {
            panic!("a descriptor-owned name must record descriptors");
        };
        assert_eq!(per_version[0].len(), 1);
        assert_eq!(per_version[1].len(), 2);
    }

    fn left_pad_candidate_versions(versions: &[&str]) -> Vec<String> {
        let mut packages = ResolvedPackages::new();
        for version in versions {
            packages.insert(registry_pkg("left-pad", version));
        }
        let (_, candidates) = packages.split_normalized(&Lowercase);
        candidates
            .get(&normalized("left-pad"))
            .map_or_else(Vec::new, |c| {
                c.versions().iter().map(|v| v.as_str().to_owned()).collect()
            })
    }

    #[test]
    fn slot_key_folds_equal_semver_and_keeps_build_metadata_distinct() {
        assert_eq!(SlotKey::of("1.0.0"), SlotKey::of("1.0.0"));
        assert_ne!(SlotKey::of("1.0.0+a"), SlotKey::of("1.0.0+b"));
        assert_ne!(SlotKey::of("1.0.0"), SlotKey::of("1.0.0+a"));
        assert_eq!(SlotKey::of("not-semver"), SlotKey::of("not-semver"));
        assert_ne!(SlotKey::of("not-semver"), SlotKey::of("other"));
        assert_ne!(SlotKey::of("1.0"), SlotKey::of("1.0.0"));
    }

    #[test]
    fn slot_key_equality_matches_compare_lockfile_versions() {
        let samples = [
            "1.0.0", "1.0.0+a", "1.0.0+b", "2.0.0", "1.0", "abc", "abd", "",
        ];
        for a in samples {
            for b in samples {
                assert_eq!(
                    SlotKey::of(a) == SlotKey::of(b),
                    compare_lockfile_versions(a, b).is_eq(),
                    "{a:?} vs {b:?}"
                );
            }
        }
    }

    #[test]
    fn split_folds_repeated_versions_and_keeps_first_seen_order() {
        let versions = left_pad_candidate_versions(&["1.0.0", "2.0.0", "1.0.0", "1.0.0+x"]);
        assert_eq!(versions.len(), 3);
        assert!(versions.iter().any(|v| v == "1.0.0+x"));
    }

    #[test]
    fn split_keeps_unparsed_versions_apart_from_parsed_ones() {
        assert_eq!(
            left_pad_candidate_versions(&["1.0.0", "1.0", "1.0", "nightly"]).len(),
            3
        );
    }

    #[test]
    fn split_scales_to_many_distinct_versions_of_one_name() {
        const DISTINCT: usize = 20_000;
        let owned: Vec<String> = (0..DISTINCT)
            .flat_map(|n| [format!("1.0.{n}"), format!("1.0.{n}")])
            .collect();
        let refs: Vec<&str> = owned.iter().map(String::as_str).collect();
        assert_eq!(left_pad_candidate_versions(&refs).len(), DISTINCT);
    }

    /// Provider whose lock set is `test.lock` plus a `companion.lock` beside it.
    struct CompanionProvider {
        inner: CountingLockFileProvider,
    }

    impl LockFileProvider for CompanionProvider {
        fn locate_lockfile(&self, _manifest_uri: &Url) -> Option<PathBuf> {
            None
        }

        fn companion_lockfiles(&self, located: &Path) -> Vec<PathBuf> {
            located
                .parent()
                .map(|dir| dir.join("companion.lock"))
                .into_iter()
                .collect()
        }

        fn parse_lockfile<'a>(
            &'a self,
            lockfile_path: &'a Path,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<ResolvedPackages>> + Send + 'a>,
        > {
            self.inner.parse_lockfile(lockfile_path)
        }
    }

    fn bump_mtime(path: &Path, secs: u64) {
        std::fs::OpenOptions::new()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(SystemTime::now() + std::time::Duration::from_secs(secs))
            .unwrap();
    }

    async fn companion_fixture() -> (tempfile::TempDir, PathBuf, PathBuf, CompanionProvider) {
        let dir = tempfile::tempdir().unwrap();
        let located = dir.path().join("test.lock");
        std::fs::write(&located, "1.0.0").unwrap();
        let companion = dir.path().join("companion.lock");
        let provider = CompanionProvider {
            inner: CountingLockFileProvider::new(),
        };
        (dir, located, companion, provider)
    }

    #[tokio::test]
    async fn companion_appearing_invalidates_the_cached_entry() {
        let _guard = fs_probe::snapshot_guard_async().await;
        let (_dir, located, companion, provider) = companion_fixture().await;
        let cache = LockFileCache::new();

        cache.get_or_parse(&provider, &located).await.unwrap();
        cache.get_or_parse(&provider, &located).await.unwrap();
        assert_eq!(provider.inner.parse_count(), 1);

        std::fs::write(&companion, "x").unwrap();
        cache.get_or_parse(&provider, &located).await.unwrap();
        assert_eq!(provider.inner.parse_count(), 2, "appearance is a change");
        cache.get_or_parse(&provider, &located).await.unwrap();
        assert_eq!(provider.inner.parse_count(), 2);
    }

    #[tokio::test]
    async fn companion_rewrite_and_removal_invalidate_the_cached_entry() {
        let _guard = fs_probe::snapshot_guard_async().await;
        let (_dir, located, companion, provider) = companion_fixture().await;
        std::fs::write(&companion, "x").unwrap();
        let cache = LockFileCache::new();

        cache.get_or_parse(&provider, &located).await.unwrap();
        std::fs::write(&companion, "y").unwrap();
        bump_mtime(&companion, 5);
        cache.get_or_parse(&provider, &located).await.unwrap();
        assert_eq!(provider.inner.parse_count(), 2, "rewrite is a change");

        std::fs::remove_file(&companion).unwrap();
        cache.get_or_parse(&provider, &located).await.unwrap();
        assert_eq!(provider.inner.parse_count(), 3, "vanishing is a change");
    }

    #[tokio::test]
    async fn invalidating_a_companion_drops_the_entry_it_belongs_to() {
        let _guard = fs_probe::snapshot_guard_async().await;
        let (_dir, located, companion, provider) = companion_fixture().await;
        let cache = LockFileCache::new();

        cache.get_or_parse(&provider, &located).await.unwrap();
        assert_eq!(cache.len(), 1);

        cache.invalidate(&companion);

        assert!(cache.is_empty());
    }

    #[test]
    fn collapsed_map_holds_project_scope_only() {
        let mut packages = ResolvedPackages::new();
        packages.insert(registry_pkg("lib", "1.0.0").with_lock_scope(LockScope::BuildScript));
        let (versions, candidates) = packages.split_normalized(&Lowercase);
        assert!(versions.is_empty());
        let candidates = &candidates[&normalized("lib")];
        assert!(candidates.has_scope(LockScope::BuildScript));
        assert!(!candidates.has_scope(LockScope::Project));

        packages.insert(registry_pkg("lib", "2.0.0"));
        let (versions, _) = packages.split_normalized(&Lowercase);
        assert_eq!(
            versions
                .get(&normalized("lib"))
                .map(crate::ConcreteVersion::as_str),
            Some("2.0.0")
        );
    }
}
