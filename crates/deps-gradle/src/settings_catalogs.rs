//! Version catalogs declared in `settings.gradle(.kts)` under names static routing misses (#2161).
//!
//! `versionCatalogs { create("x") { from(files("gradle/deps.toml")) } }` makes an arbitrary
//! `*.toml` a Gradle catalog, possibly through `..` in a directory that is not below the settings
//! file. [`SettingsCatalogCache::declares`] answers whether some settings file declares a given
//! path, comparing absolute lexical forms (`.`/`..` folded, no `canonicalize`, no symlink
//! resolution):
//!
//! 1. **Backward:** the settings files in the candidate's ancestor directories (the nearest
//!    [`MAX_SETTINGS_ANCESTORS`] settings-bearing directories).
//! 2. **Forward:** settings files in child directories of the candidate's nearest
//!    [`MAX_FORWARD_ANCESTORS`] ancestors, for sibling layouts. Bounded above by the outermost of
//!    the nearest `.git` ancestor and the caller's [`ClaimBound`]; with neither there is no
//!    forward lookup, and nothing above that limit is ever listed.
//!
//! [`SettingsCatalogCache::declaring_settings`], which finds the settings governing a catalog's
//! repositories, searches further: up to [`MAX_GOVERNANCE_DEPTH`] levels below up to
//! [`MAX_SETTINGS_ANCESTORS`] directories, also without a limit (stopping below a root or the
//! home directory), and it reports whether some settings file may have gone unseen. Routing runs
//! for any `.toml` path, so it keeps the narrower search (see [`ForwardScope`]).
//!
//! Both read settings through an mtime-gated cache. A settings file contributes at most
//! [`MAX_DECLARED_CATALOGS`] declarations; later ones are ignored (those catalogs stay
//! unrecognized) and the cap is logged once per settings change. Settings text is tokenized with
//! the shared Groovy/Kotlin code scanner, so comments and string literals never count as code.
//!
//! A forward listing is bounded by its [`ForwardScope`] (hidden and symlinked directories
//! skipped), and by a parse budget: routing shares [`MAX_RUN_PARSES`] cache-miss parses per cache
//! instance, a governance listing has [`MAX_GOVERNANCE_PARSES`] of its own. Cached settings
//! files are always consulted; only a file that would need parsing after the budget is spent is
//! skipped (so its declarations do not claim). A symlinked or unreadable directory marks the
//! listing truncated, so governance fails closed on it (#2463). Listing results are memoized per
//! ancestor (at most [`MAX_FORWARD_MEMO`], evicting one entry when full);
//! [`SettingsCatalogCache::reset_forward`] drops the memo and refills the routing budget.
//!
//! Limitations:
//! - a catalog outside both the git project and the caller's bound is not recognized by the
//!   forward lookup;
//! - routing does not find forward settings files two or more levels below an ancestor,
//!   governance more than [`MAX_GOVERNANCE_DEPTH`] levels below;
//! - only the nearest [`MAX_SETTINGS_ANCESTORS`] (64) settings-bearing ancestor directories are
//!   consulted backward, so a declaration in a settings file further up is not seen;
//! - a settings file created in an already listed child directory is seen after
//!   [`SettingsCatalogCache::reset_forward`] or by a new instance.

use deps_core::cache_policy::evict_arbitrary_from_hash_map_if_full;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::SystemTime;

use crate::parser::catalog::declares_plugin;
use crate::parser::notation::Dsl;
use crate::parser::plugins::PluginAlias;
use deps_core::ecosystem::ClaimBound;
use deps_core::fs_probe::EntryKind;
use deps_core::gradle_layout::{GradleSettingsFile, is_version_catalog_file};
use deps_core::{DEFAULT_MAX_CACHED_FILES, FileStamp, MtimeFileCache, fs_probe};

/// Most catalog declarations one settings file contributes, bounding both the memory kept per
/// cached settings file and the work an adversarial settings file can cause.
pub(crate) const MAX_DECLARED_CATALOGS: usize = 256;

/// Most settings-bearing ancestor directories one backward probe consults. Together with the
/// forward bounds below, it caps the settings files one probe can read: this covers deeply
/// nested subprojects and composite builds (#2433).
pub(crate) const MAX_SETTINGS_ANCESTORS: usize = 64;

/// Maximum directory depth below each ancestor scanned by a governance listing (#2433).
pub(crate) const MAX_GOVERNANCE_DEPTH: usize = 6;

/// Candidate ancestors whose child directories a routing probe lists.
pub(crate) const MAX_FORWARD_ANCESTORS: usize = 2;

/// Most directory entries one routing listing reads.
pub(crate) const MAX_FORWARD_ENTRIES: usize = 256;

/// Most child directories one routing listing consults.
pub(crate) const MAX_FORWARD_CHILDREN: usize = 64;

/// Most entries read from one directory of a governance listing.
pub(crate) const MAX_GOVERNANCE_ENTRIES: usize = 4096;

/// Most directories one governance listing probes for settings files.
pub(crate) const MAX_GOVERNANCE_DIRS: usize = 8192;

/// How far a forward listing looks below an ancestor; each scope is memoized apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum ForwardScope {
    /// Children only, within [`MAX_FORWARD_ENTRIES`] and [`MAX_FORWARD_CHILDREN`].
    Routing,
    /// Up to [`MAX_GOVERNANCE_DEPTH`] levels below an ancestor, within [`MAX_GOVERNANCE_ENTRIES`]
    /// per directory and [`MAX_GOVERNANCE_DIRS`] in all.
    Governance,
}

/// Most cache-miss settings parses one cache instance performs for routing probes.
pub(crate) const MAX_RUN_PARSES: usize = 256;

/// Most cache-miss settings parses one governance listing performs. Per listing and not per
/// instance, so many sample builds cannot make an undeclared catalog fail closed (#2435).
pub(crate) const MAX_GOVERNANCE_PARSES: usize = 2048;

/// Most unseen directories one listing records.
const MAX_UNSEEN: usize = 64;

/// Most ancestors, and separately directories with a known `.git` ancestor, kept memoized.
pub(crate) const MAX_FORWARD_MEMO: usize = 256;

/// A catalog path declared in a settings file: relative to the settings directory, possibly
/// through `..`, with no `$` interpolation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DeclaredCatalogFile(PathBuf);

impl DeclaredCatalogFile {
    /// Validates a declared path; `None` for absolute, empty or interpolated paths, and for any
    /// path that does not name a `.toml` file (Gradle accepts only TOML catalogs).
    pub(crate) fn parse(raw: &str) -> Option<Self> {
        if raw.contains('$') {
            return None;
        }
        let mut normalized = PathBuf::new();
        for component in Path::new(raw).components() {
            match component {
                Component::CurDir => {}
                Component::Normal(part) => normalized.push(part),
                Component::ParentDir => normalized.push(".."),
                Component::RootDir | Component::Prefix(_) => return None,
            }
        }
        is_version_catalog_file(&normalized).then_some(Self(normalized))
    }
}

/// The catalogs one settings file declares: a bounded set of relative paths. Paths without `..`
/// are matched by one hash lookup however many declarations the file holds.
#[derive(Debug, Default)]
pub(crate) struct DeclaredCatalogs {
    inside: HashSet<PathBuf>,
    traversing: HashSet<PathBuf>,
    truncated: bool,
    names: BTreeSet<String>,
    default_name: Option<String>,
}

impl DeclaredCatalogs {
    /// Adds a declaration; `false` once [`MAX_DECLARED_CATALOGS`] is reached, after which the
    /// set is marked truncated and the caller should stop scanning.
    pub(crate) fn insert(&mut self, file: DeclaredCatalogFile) -> bool {
        let traverses = file.0.components().any(|c| c == Component::ParentDir);
        let set = if traverses {
            &mut self.traversing
        } else {
            &mut self.inside
        };
        if set.contains(&file.0) {
            return true;
        }
        if self.inside.len() + self.traversing.len() >= MAX_DECLARED_CATALOGS {
            self.truncated = true;
            return false;
        }
        if traverses {
            self.traversing.insert(file.0);
        } else {
            self.inside.insert(file.0);
        }
        true
    }

    /// Records the accessor name of a declared catalog.
    pub(crate) fn insert_name(&mut self, name: &str) {
        if !name.is_empty() && self.names.len() < MAX_DECLARED_CATALOGS {
            self.names.insert(name.to_owned());
        }
    }

    /// Records the accessor name given to the default catalog.
    pub(crate) fn set_default_name(&mut self, name: &str) {
        self.default_name = Some(name.to_owned());
    }

    /// The accessor names of the declared catalogs.
    pub(crate) const fn names(&self) -> &BTreeSet<String> {
        &self.names
    }

    /// The name of the default catalog, when the settings file renames it.
    pub(crate) fn default_name(&self) -> Option<&str> {
        self.default_name.as_deref()
    }

    /// Whether `candidate` (absolute lexical form) is declared by the settings file in
    /// `settings_dir`.
    pub(crate) fn declares_file(&self, settings_dir: &Path, candidate: &Path) -> bool {
        candidate
            .strip_prefix(settings_dir)
            .is_ok_and(|relative| self.inside.contains(relative))
            || self
                .traversing
                .iter()
                .any(|relative| resolve(settings_dir, relative).as_deref() == Some(candidate))
    }

    /// The declared catalogs as absolute lexical paths.
    pub(crate) fn resolved<'a>(
        &'a self,
        settings_dir: &'a Path,
    ) -> impl Iterator<Item = PathBuf> + 'a {
        self.inside
            .iter()
            .chain(&self.traversing)
            .filter_map(move |relative| resolve(settings_dir, relative))
    }

    /// Whether declarations beyond [`MAX_DECLARED_CATALOGS`] were dropped.
    pub(crate) const fn is_truncated(&self) -> bool {
        self.truncated
    }

    #[cfg(test)]
    pub(crate) fn contains(&self, relative: &Path) -> bool {
        self.inside.contains(relative) || self.traversing.contains(relative)
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.inside.len() + self.traversing.len()
    }
}

/// `None` only when `settings_dir` is relative.
fn resolve(settings_dir: &Path, relative: &Path) -> Option<PathBuf> {
    fs_probe::lexically_normalize(&settings_dir.join(relative))
}

/// The settings files directly inside `dir`.
fn settings_files(dir: &Path) -> impl Iterator<Item = PathBuf> + '_ {
    GradleSettingsFile::ALL
        .iter()
        .map(|settings| dir.join(settings.file_name()))
        .filter(|path| fs_probe::is_file(path))
}

/// The settings files directly inside `dir`; a directory whose files cannot be probed (other
/// than because they are missing) may hide one and is recorded in `gaps` (#2533).
fn probed_settings_files(dir: &Path, gaps: &mut Gaps) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for settings in GradleSettingsFile::ALL {
        let path = dir.join(settings.file_name());
        match fs_probe::metadata(&path) {
            Ok(metadata) if metadata.is_file() => found.push(path),
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_)
                if dir
                    .file_name()
                    .is_some_and(fs_probe::is_pruned_directory_name) => {}
            Err(_) => gaps.hide(dir, Unseen::Unreadable),
        }
    }
    found
}

/// Whether a directory whose listing is denied may hold the settings file declaring a catalog
/// (#2543).
///
/// An unreadable directory does only when it belongs to the process user or cannot be
/// inspected: another user's, such as `/tmp/systemd-private-*`, is not part of this user's
/// build, and failing closed on it would withhold every lookup beside such a directory.
/// Residual: a declaring checkout owned by another user stays a silent public lookup. A
/// symlinked directory is a gap whoever owns its target, except where the platform has no
/// owner ids (Windows): there nothing denied is a gap, as before #2543, because legacy
/// profile junctions such as `Application Data` deny every listing and are not part of a build.
const fn denied_listing_hides_settings(why: Unseen, owner: fs_probe::Ownership) -> bool {
    match (why, owner) {
        (_, fs_probe::Ownership::Unsupported) => false,
        (Unseen::Symlink, _) => true,
        (Unseen::Unreadable, owner) => {
            matches!(
                owner,
                fs_probe::Ownership::Process | fs_probe::Ownership::Unknown
            )
        }
    }
}

/// What a listing could not see.
#[derive(Debug, Default, Clone)]
struct Gaps {
    /// A listing cap was hit, a settings file could not be read or the parse budget ran out.
    truncated: bool,
    /// The directories that may hide settings files, at most [`MAX_UNSEEN`].
    unseen: Vec<(PathBuf, Unseen)>,
}

/// Why a directory may hide settings files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unseen {
    /// Its listing, or one of its entries, could not be read.
    Unreadable,
    /// A symlinked directory, which is not followed.
    Symlink,
}

impl Gaps {
    fn hide(&mut self, path: &Path, why: Unseen) {
        if self.unseen.iter().any(|(seen, _)| seen == path) {
            return;
        }
        if self.unseen.len() < MAX_UNSEEN {
            self.unseen.push((path.to_path_buf(), why));
        } else {
            self.truncated = true;
        }
    }

    /// Records what a walk missed: an unreadable directory or a symlink hides settings files,
    /// a cap makes the listing truncated.
    fn absorb(&mut self, walked: fs_probe::WalkGaps) {
        self.truncated |= walked.overflowed();
        for gap in walked.into_gaps() {
            match gap {
                fs_probe::WalkGap::Unreadable { dir, .. } => self.hide(&dir, Unseen::Unreadable),
                fs_probe::WalkGap::Symlink { path } => self.hide(&path, Unseen::Symlink),
                fs_probe::WalkGap::Truncated { .. } | fs_probe::WalkGap::Budget { .. } => {
                    self.truncated = true;
                }
            }
        }
    }
}

/// Directories up to [`MAX_GOVERNANCE_DEPTH`] levels below `ancestor`, at most
/// [`MAX_GOVERNANCE_DIRS`]; build outputs and dependency trees are not descended into (#2433).
fn governance_directories(ancestor: &Path, gaps: &mut Gaps) -> Vec<PathBuf> {
    let limits = fs_probe::WalkLimits {
        max_directories: MAX_GOVERNANCE_DIRS + 1,
        max_entries_per_directory: MAX_GOVERNANCE_ENTRIES,
    };
    let mut walk = fs_probe::BoundedWalk::new(
        ancestor.to_path_buf(),
        0usize,
        limits,
        fs_probe::SymlinkPolicy::ReportDirectories,
    );
    let mut dirs = Vec::new();
    while let Some(visit) = walk.next_directory() {
        if visit.state >= MAX_GOVERNANCE_DEPTH {
            continue;
        }
        for entry in visit.entries {
            if entry.kind != EntryKind::Directory || fs_probe::is_hidden_name(&entry.name) {
                continue;
            }
            dirs.push(entry.path.clone());
            if dirs.len() > MAX_GOVERNANCE_DIRS {
                gaps.truncated = true;
                dirs.truncate(MAX_GOVERNANCE_DIRS);
                gaps.absorb(walk.finish());
                return dirs;
            }
            if visit.state + 1 < MAX_GOVERNANCE_DEPTH
                && !entry
                    .path
                    .file_name()
                    .is_some_and(fs_probe::is_pruned_directory_name)
            {
                walk.descend(entry.path, visit.state + 1);
            }
        }
    }
    gaps.absorb(walk.finish());
    dirs
}

/// The child directories of `dir`, hidden and symlinked ones skipped; what was missed is
/// recorded in `gaps`.
fn child_directories(dir: &Path, max_entries: usize, gaps: &mut Gaps) -> Vec<PathBuf> {
    let limits = fs_probe::WalkLimits {
        max_directories: 1,
        max_entries_per_directory: max_entries,
    };
    let mut walk = fs_probe::BoundedWalk::new(
        dir.to_path_buf(),
        (),
        limits,
        fs_probe::SymlinkPolicy::ReportDirectories,
    );
    let children = walk
        .next_directory()
        .into_iter()
        .flat_map(|visit| visit.entries)
        .filter(|entry| {
            entry.kind == EntryKind::Directory && !fs_probe::is_hidden_name(&entry.name)
        })
        .map(|entry| entry.path)
        .collect();
    gaps.absorb(walk.finish());
    children
}

/// The system temporary directory, resolved once per walk rather than once per ancestor.
struct TempRoot {
    path: PathBuf,
    /// The canonical form, kept only when it has the same file name as `path`.
    canonical: Option<PathBuf>,
}

impl TempRoot {
    fn resolve() -> Self {
        Self::of(std::env::temp_dir())
    }

    fn of(raw: PathBuf) -> Self {
        let path = fs_probe::lexically_normalize(&raw).unwrap_or_else(|| raw.clone());
        let canonical = std::fs::canonicalize(&raw)
            .ok()
            .filter(|canonical| canonical.file_name() == path.file_name());
        Self { path, canonical }
    }

    fn is(&self, dir: &Path) -> bool {
        dir == self.path || self.canonical.as_deref() == Some(dir)
    }
}

/// The ancestors of `parent` searched forward: those under `limit`, or without one those below
/// a root, the home directory and the temporary directory.
fn forward_ancestors<'a>(parent: &'a Path, limit: Option<&Path>) -> Vec<&'a Path> {
    let ancestors = fs_probe::config_ancestors(parent);
    match limit {
        Some(limit) => ancestors
            .take_while(|ancestor| ancestor.starts_with(limit))
            .take(MAX_SETTINGS_ANCESTORS)
            .collect(),
        None => {
            let temp_root = TempRoot::resolve();
            ancestors
                .take_while(|ancestor| {
                    ClaimBound::new(ancestor).is_some() && !temp_root.is(ancestor)
                })
                .take(MAX_SETTINGS_ANCESTORS)
                .collect()
        }
    }
}

pub(crate) fn modified(path: &Path) -> Option<SystemTime> {
    fs_probe::metadata(path).ok()?.modified().ok()
}

/// Whether a lookup saw every settings file it should have.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Lookup {
    Complete,
    /// A settings file may exist unseen: unparsed past [`MAX_GOVERNANCE_PARSES`], unreadable,
    /// behind a symlinked directory, or beyond a listing cap.
    Incomplete,
}

/// The roots a property chain may use to name a version catalog entry (#2526).
#[derive(Debug, Clone)]
pub(crate) enum CatalogAccessors {
    /// The project is not known: `libs` and `*Libs` are assumed to be catalogs.
    Conventional,
    /// The catalogs the project declares.
    Declared(BTreeSet<String>),
}

impl CatalogAccessors {
    pub(crate) fn contains(&self, root: &str) -> bool {
        match self {
            Self::Conventional => root == "libs" || root.ends_with("Libs"),
            Self::Declared(names) => names.contains(root),
        }
    }
}

/// The directories of the settings files declaring one catalog.
#[derive(Debug)]
pub(crate) struct DeclaringSettings {
    pub(crate) dirs: Vec<PathBuf>,
    pub(crate) lookup: Lookup,
}

/// What the child directories of one ancestor declare.
#[derive(Debug)]
struct ForwardDeclarations {
    dir_mtime: Option<SystemTime>,
    settings: Vec<(PathBuf, Option<FileStamp>)>,
    /// Catalog to the directories declaring it.
    declared: HashMap<PathBuf, Vec<PathBuf>>,
    gaps: Gaps,
}

impl ForwardDeclarations {
    fn is_current(&self, ancestor: &Path) -> bool {
        self.dir_mtime.is_some()
            && modified(ancestor) == self.dir_mtime
            && self
                .settings
                .iter()
                .all(|(path, stamp)| FileStamp::of_path(path) == *stamp)
    }
}

#[derive(Debug, Default)]
struct ForwardState {
    listings: HashMap<(PathBuf, ForwardScope), Arc<ForwardDeclarations>>,
    git_dirs: HashMap<PathBuf, Option<PathBuf>>,
}

/// mtime-gated cache of the catalogs each settings file declares, plus the memo and budget of
/// the forward lookup.
#[derive(Debug)]
pub(crate) struct SettingsCatalogCache {
    files: MtimeFileCache<DeclaredCatalogs>,
    forward: Mutex<ForwardState>,
    parses_used: AtomicUsize,
    /// [`MAX_GOVERNANCE_PARSES`], lowered only by tests.
    governance_parse_budget: AtomicUsize,
    budget_reported: AtomicBool,
}

impl SettingsCatalogCache {
    pub(crate) fn new() -> Self {
        Self {
            files: MtimeFileCache::new(DEFAULT_MAX_CACHED_FILES, "gradle settings catalogs"),
            forward: Mutex::default(),
            parses_used: AtomicUsize::new(0),
            governance_parse_budget: AtomicUsize::new(MAX_GOVERNANCE_PARSES),
            budget_reported: AtomicBool::new(false),
        }
    }

    /// Drops the forward memo and refills the routing parse budget, after a settings file changed.
    pub(crate) fn reset_forward(&self) {
        *self.state() = ForwardState::default();
        self.parses_used.store(0, Ordering::Relaxed);
        self.budget_reported.store(false, Ordering::Relaxed);
    }

    /// Whether a settings file declares `candidate` as a version catalog, looking backward over
    /// its ancestors and then forward into sibling directories (see the module docs).
    ///
    /// Makes no filesystem call unless `candidate` is an absolute `.toml` path; may block.
    pub(crate) fn declares(&self, candidate: &Path, bound: Option<&ClaimBound>) -> bool {
        if !is_version_catalog_file(candidate) {
            return false;
        }
        let Some(candidate) = fs_probe::lexically_normalize(candidate) else {
            return false;
        };
        let Some(parent) = candidate.parent() else {
            return false;
        };
        self.declared_by_ancestor(parent, &candidate)
            || self.declared_by_sibling(parent, &candidate, bound)
    }

    /// The settings directories declaring `candidate`, backward and forward. Without a `.git`
    /// ancestor or `bound`, the forward lookup stops below a root or the home directory.
    pub(crate) fn declaring_settings(
        &self,
        candidate: &Path,
        bound: Option<&ClaimBound>,
    ) -> DeclaringSettings {
        let mut found = DeclaringSettings {
            dirs: Vec::new(),
            lookup: Lookup::Complete,
        };
        if !is_version_catalog_file(candidate) {
            return found;
        }
        let Some(candidate) = fs_probe::lexically_normalize(candidate) else {
            return found;
        };
        let Some(parent) = candidate.parent() else {
            return found;
        };
        found.dirs = self
            .settings_ancestors(parent)
            .filter(|(dir, settings)| self.any_declares(dir, settings, &candidate))
            .map(|(dir, _)| dir.to_path_buf())
            .collect();
        let limit = self.forward_limit(parent, bound);
        // Where any unseen directory counts: under a limit, or in the catalog's own project
        // (above a `gradle/` directory).
        let project = limit.as_deref().unwrap_or_else(|| {
            parent
                .parent()
                .filter(|_| parent.file_name().is_some_and(|name| name == "gradle"))
                .unwrap_or(parent)
        });
        let ancestors = forward_ancestors(parent, limit.as_deref());
        for ancestor in &ancestors {
            let (listing, lookup) = self.forward_declarations(ancestor, ForwardScope::Governance);
            // Without a limit, `.git` or other, the search also walks unrelated neighbors.
            let hidden = ancestor.starts_with(project) && !listing.gaps.unseen.is_empty();
            if lookup == Lookup::Incomplete || listing.gaps.truncated || hidden {
                found.lookup = Lookup::Incomplete;
            }
            for dir in listing.declared.get(&candidate).into_iter().flatten() {
                if !found.dirs.contains(dir) {
                    found.dirs.push(dir.clone());
                }
            }
        }
        if limit.is_none() {
            self.consult_unseen_directories(&ancestors, project, &candidate, &mut found);
        }
        found
    }

    /// Without a limit, every unseen directory of the searched ancestors that can declare the
    /// catalog still counts (#2508, #2533): a symlinked one is read through the link, and one
    /// whose settings cannot be read makes the lookup incomplete. An unreadable directory
    /// counts only when `may_hold_settings` says so (#2543). Directories inside the project
    /// are already covered by the ancestor loop.
    fn consult_unseen_directories(
        &self,
        ancestors: &[&Path],
        project: &Path,
        candidate: &Path,
        found: &mut DeclaringSettings,
    ) {
        let mut consulted = HashSet::new();
        for ancestor in ancestors {
            let (listing, _) = self.forward_declarations(ancestor, ForwardScope::Governance);
            for (dir, why) in &listing.gaps.unseen {
                if dir.starts_with(project) || !consulted.insert(dir.clone()) {
                    continue;
                }
                let owner = fs_probe::owner_of(dir);
                if *why == Unseen::Unreadable && !denied_listing_hides_settings(*why, owner) {
                    continue;
                }
                let denied = fs_probe::read_dir_bounded(dir, 0)
                    .split(dir)
                    .1
                    .any_unreadable();
                let settings: Vec<PathBuf> = settings_files(dir).collect();
                let declared: Vec<_> = settings.iter().map(|path| self.parsed(path)).collect();
                if (denied && denied_listing_hides_settings(*why, owner))
                    || declared.iter().any(Option::is_none)
                {
                    found.lookup = Lookup::Incomplete;
                }
                if declared
                    .iter()
                    .flatten()
                    .any(|declared| declared.declares_file(dir, candidate))
                    && !found.dirs.contains(dir)
                {
                    found.dirs.push(dir.clone());
                }
            }
        }
    }

    /// The nearest [`MAX_SETTINGS_ANCESTORS`] settings-bearing ancestors with their files.
    fn settings_ancestors<'a>(
        &self,
        parent: &'a Path,
    ) -> impl Iterator<Item = (&'a Path, Vec<PathBuf>)> {
        self.settings_ancestors_capped(parent, MAX_SETTINGS_ANCESTORS)
    }

    fn settings_ancestors_capped<'a>(
        &self,
        parent: &'a Path,
        max_ancestors: usize,
    ) -> impl Iterator<Item = (&'a Path, Vec<PathBuf>)> {
        fs_probe::config_ancestors(parent)
            .filter_map(|dir| {
                let settings: Vec<PathBuf> = settings_files(dir).collect();
                (!settings.is_empty()).then_some((dir, settings))
            })
            .take(max_ancestors)
    }

    #[cfg(test)]
    fn declares_with_ancestor_cap(
        &self,
        candidate: &Path,
        bound: Option<&ClaimBound>,
        max_ancestors: usize,
    ) -> bool {
        if !is_version_catalog_file(candidate) {
            return false;
        }
        let Some(candidate) = fs_probe::lexically_normalize(candidate) else {
            return false;
        };
        let Some(parent) = candidate.parent() else {
            return false;
        };
        self.settings_ancestors_capped(parent, max_ancestors)
            .any(|(dir, settings)| self.any_declares(dir, &settings, &candidate))
            || self.declared_by_sibling(parent, &candidate, bound)
    }

    fn any_declares(&self, dir: &Path, settings: &[PathBuf], candidate: &Path) -> bool {
        settings.iter().any(|path| {
            self.parsed(path)
                .is_some_and(|declared| declared.declares_file(dir, candidate))
        })
    }

    /// The version catalog accessors a build script in `project_dir` can use: those of the
    /// nearest settings-bearing directory. Without a readable settings file there, only the
    /// conventional names are assumed.
    pub(crate) fn accessors(&self, project_dir: &Path) -> CatalogAccessors {
        let Some((root, settings)) = self.settings_ancestors(project_dir).next() else {
            return CatalogAccessors::Conventional;
        };
        let mut names = BTreeSet::new();
        let mut default_name = None;
        for path in settings {
            let Some(declared) = self.parsed(&path) else {
                return CatalogAccessors::Conventional;
            };
            names.extend(declared.names().iter().cloned());
            default_name = default_name.or_else(|| declared.default_name().map(str::to_owned));
        }
        if fs_probe::is_file(&root.join("gradle/libs.versions.toml")) {
            names.insert(default_name.unwrap_or_else(|| "libs".to_owned()));
        }
        CatalogAccessors::Declared(names)
    }

    /// Whether a catalog alias a build script in `project_dir` applies names `plugin_id`, in the
    /// catalogs of the nearest settings directory; each is read once. The default catalog serves
    /// its own name; any other declared name is looked up in every catalog the settings declare.
    pub(crate) fn alias_applies(
        &self,
        project_dir: &Path,
        aliases: &[PluginAlias<'_>],
        plugin_id: &str,
    ) -> bool {
        let Some((root, settings)) = self.settings_ancestors(project_dir).next() else {
            return false;
        };
        let declared: Vec<_> = settings
            .iter()
            .filter_map(|path| self.parsed(path))
            .collect();
        let default_name = declared
            .iter()
            .find_map(|catalogs| catalogs.default_name())
            .unwrap_or("libs");
        let conventional = root.join("gradle/libs.versions.toml");
        let has_conventional = fs_probe::is_file(&conventional);
        let (default_aliases, other_aliases): (Vec<&PluginAlias<'_>>, Vec<_>) = aliases
            .iter()
            .partition(|alias| has_conventional && alias.catalog == default_name);
        let others: HashSet<&str> = other_aliases
            .into_iter()
            .filter(|alias| {
                declared
                    .iter()
                    .any(|catalogs| catalogs.names().contains(alias.catalog))
            })
            .map(|alias| alias.alias)
            .collect();
        let defaults: HashSet<&str> = default_aliases
            .into_iter()
            .map(|alias| alias.alias)
            .collect();
        let applies = |file: &Path, wanted: &HashSet<&str>| {
            !wanted.is_empty()
                && fs_probe::read_to_string_capped(file, deps_core::MAX_CACHED_FILE_BYTES)
                    .ok()
                    .flatten()
                    .is_some_and(|content| declares_plugin(&content, wanted, plugin_id))
        };
        applies(&conventional, &defaults)
            || !others.is_empty()
                && declared
                    .iter()
                    .flat_map(|catalogs| catalogs.resolved(root))
                    .any(|file| applies(&file, &others))
    }

    /// The catalogs the settings file at `manifest` declares, as absolute lexical paths (at most
    /// [`MAX_DECLARED_CATALOGS`]); empty for any other file. Existence is not checked.
    pub(crate) fn declared_by(&self, manifest: &Path) -> Vec<PathBuf> {
        if GradleSettingsFile::of(manifest).is_none() {
            return Vec::new();
        }
        let Some(manifest) = fs_probe::lexically_normalize(manifest) else {
            return Vec::new();
        };
        let (Some(dir), Some(declared)) = (manifest.parent(), self.parsed(&manifest)) else {
            return Vec::new();
        };
        let mut resolved: Vec<PathBuf> = declared.resolved(dir).collect();
        resolved.sort_unstable();
        resolved
    }

    fn parsed(&self, settings: &Path) -> Option<Arc<DeclaredCatalogs>> {
        let dsl = Dsl::of_script(settings);
        self.files.get_or_parse(settings, |content| {
            crate::parser::settings::declared_catalog_files(content, dsl)
        })
    }

    fn state(&self) -> MutexGuard<'_, ForwardState> {
        self.forward.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn declared_by_ancestor(&self, parent: &Path, candidate: &Path) -> bool {
        self.settings_ancestors(parent)
            .any(|(dir, settings)| self.any_declares(dir, &settings, candidate))
    }

    fn declared_by_sibling(
        &self,
        parent: &Path,
        candidate: &Path,
        bound: Option<&ClaimBound>,
    ) -> bool {
        let Some(limit) = self.forward_limit(parent, bound) else {
            return false;
        };
        fs_probe::config_ancestors(parent)
            .take_while(|ancestor| ancestor.starts_with(&limit))
            .take(MAX_FORWARD_ANCESTORS)
            .any(|ancestor| {
                self.forward_declarations(ancestor, ForwardScope::Routing)
                    .0
                    .declared
                    .contains_key(candidate)
            })
    }

    /// The outermost of the nearest `.git` ancestor of `parent` and `bound`, among those that
    /// contain `parent`.
    fn forward_limit(&self, parent: &Path, bound: Option<&ClaimBound>) -> Option<PathBuf> {
        let git = self.git_dir(parent);
        let bound = bound
            .map(ClaimBound::dir)
            .filter(|dir| parent.starts_with(dir))
            .map(Path::to_path_buf);
        [git, bound]
            .into_iter()
            .flatten()
            .min_by_key(|dir| dir.components().count())
    }

    /// The nearest ancestor of `parent` holding a `.git` directory or worktree file; `None` when
    /// that is a root or the home directory.
    fn git_dir(&self, parent: &Path) -> Option<PathBuf> {
        if let Some(known) = self.state().git_dirs.get(parent) {
            return known.clone();
        }
        let found = fs_probe::config_ancestors(parent)
            .find(|dir| fs_probe::exists(&dir.join(".git")))
            .and_then(ClaimBound::new)
            .map(|bound| bound.dir().to_path_buf());
        let mut state = self.state();
        evict_arbitrary_from_hash_map_if_full(&mut state.git_dirs, MAX_FORWARD_MEMO);
        state.git_dirs.insert(parent.to_path_buf(), found.clone());
        found
    }

    /// [`Lookup::Incomplete`] when the parse budget skipped a settings file.
    fn forward_declarations(
        &self,
        ancestor: &Path,
        scope: ForwardScope,
    ) -> (Arc<ForwardDeclarations>, Lookup) {
        let key = (ancestor.to_path_buf(), scope);
        let known = self.state().listings.get(&key).map(Arc::clone);
        if let Some(known) = known
            && known.is_current(ancestor)
        {
            let lookup = if known.gaps.truncated && scope == ForwardScope::Governance {
                Lookup::Incomplete
            } else {
                Lookup::Complete
            };
            return (known, lookup);
        }
        let (mut listing, lookup) = self.list_children(ancestor, scope);
        // A governance search is kept even when incomplete, so that it is not repeated on every
        // parse until `reset_forward`.
        let keep = lookup == Lookup::Complete || scope == ForwardScope::Governance;
        listing.gaps.truncated |= lookup == Lookup::Incomplete;
        let listing = Arc::new(listing);
        if keep {
            let mut state = self.state();
            evict_arbitrary_from_hash_map_if_full(&mut state.listings, MAX_FORWARD_MEMO);
            state.listings.insert(key, Arc::clone(&listing));
        }
        (listing, lookup)
    }

    /// Reads the settings files below `ancestor` as far as `scope` says;
    /// [`Lookup::Incomplete`] when the parse budget skipped a file, so the result must not be
    /// memoized.
    fn list_children(&self, ancestor: &Path, scope: ForwardScope) -> (ForwardDeclarations, Lookup) {
        let mut listing = ForwardDeclarations {
            dir_mtime: modified(ancestor),
            settings: Vec::new(),
            declared: HashMap::new(),
            gaps: Gaps::default(),
        };
        let dirs = match scope {
            ForwardScope::Routing => {
                let mut children =
                    child_directories(ancestor, MAX_FORWARD_ENTRIES, &mut listing.gaps);
                listing.gaps.truncated |= children.len() > MAX_FORWARD_CHILDREN;
                children.truncate(MAX_FORWARD_CHILDREN);
                children
            }
            ForwardScope::Governance => governance_directories(ancestor, &mut listing.gaps),
        };
        let listing_parses = AtomicUsize::new(0);
        let (used, budget) = match scope {
            ForwardScope::Routing => (&self.parses_used, MAX_RUN_PARSES),
            ForwardScope::Governance => (
                &listing_parses,
                self.governance_parse_budget.load(Ordering::Relaxed),
            ),
        };
        let mut lookup = Lookup::Complete;
        for dir in &dirs {
            if self.read_settings_of(dir, (used, budget), &mut listing) == Lookup::Incomplete {
                lookup = Lookup::Incomplete;
            }
        }
        (listing, lookup)
    }

    /// Adds the declarations of the settings files in `dir`; [`Lookup::Incomplete`] when the
    /// parse budget skipped one.
    fn read_settings_of(
        &self,
        dir: &Path,
        (used, budget): (&AtomicUsize, usize),
        listing: &mut ForwardDeclarations,
    ) -> Lookup {
        let mut lookup = Lookup::Complete;
        for settings in probed_settings_files(dir, &mut listing.gaps) {
            let stamp = FileStamp::of_path(&settings);
            let declared = match self.files.get_if_fresh(&settings) {
                Some(declared) => Some(declared),
                None if used.load(Ordering::Relaxed) >= budget => {
                    self.report_exhausted_budget(budget);
                    lookup = Lookup::Incomplete;
                    continue;
                }
                None => self.files.get_or_parse(&settings, |content| {
                    used.fetch_add(1, Ordering::Relaxed);
                    crate::parser::settings::declared_catalog_files(
                        content,
                        Dsl::of_script(&settings),
                    )
                }),
            };
            listing.settings.push((settings, stamp));
            let Some(declared) = declared else {
                listing.gaps.truncated = true;
                continue;
            };
            for catalog in declared.resolved(dir) {
                let dirs = listing.declared.entry(catalog).or_default();
                if !dirs.iter().any(|known| known == dir) {
                    dirs.push(dir.to_path_buf());
                }
            }
        }
        lookup
    }

    #[cfg(test)]
    pub(crate) fn exhaust_budget(&self) {
        self.governance_parse_budget.store(0, Ordering::Relaxed);
    }

    fn report_exhausted_budget(&self, budget: usize) {
        if !self.budget_reported.swap(true, Ordering::Relaxed) {
            tracing::warn!(
                budget,
                "settings.gradle parse budget exhausted; some sibling version catalogs may not \
                 be recognized"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn denied_listing_classification_follows_kind_and_owner() {
        use fs_probe::Ownership::{Other, Process, Unknown, Unsupported};
        for owner in [Process, Unknown] {
            assert!(denied_listing_hides_settings(Unseen::Unreadable, owner));
        }
        assert!(!denied_listing_hides_settings(Unseen::Unreadable, Other));
        assert!(denied_listing_hides_settings(Unseen::Symlink, Other));
        assert!(denied_listing_hides_settings(Unseen::Symlink, Process));
        for why in [Unseen::Unreadable, Unseen::Symlink] {
            assert!(!denied_listing_hides_settings(why, Unsupported));
        }
    }

    #[cfg(unix)]
    #[test]
    fn temp_root_spelled_with_parent_segments_is_recognised_through_a_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::create_dir_all(root.join("real/tmp/sub")).unwrap();
        std::os::unix::fs::symlink(root.join("real"), root.join("link")).unwrap();

        let temp_root = TempRoot::of(root.join("link/tmp/sub/.."));

        assert!(temp_root.is(&root.join("link/tmp")));
        assert!(temp_root.is(&root.join("real/tmp")));
    }

    fn declaration(index: usize) -> DeclaredCatalogFile {
        DeclaredCatalogFile::parse(&format!("gradle/c{index}.toml")).unwrap()
    }

    /// Builds `levels` nested directories, each holding a settings file; only the outermost
    /// declares the catalog at the innermost directory. Returns that catalog's path.
    fn nested_project(root: &Path, levels: usize) -> PathBuf {
        let mut dir = root.to_path_buf();
        let mut relative = PathBuf::new();
        for level in 0..levels {
            std::fs::create_dir_all(&dir).unwrap();
            let settings = if level == 0 {
                let target = PathBuf::from_iter((1..levels).map(|n| format!("n{n}")));
                format!(
                    "versionCatalogs {{ create(\"d\") {{ from(files(\"{}\")) }} }}",
                    target.join("x.toml").display()
                )
            } else {
                "rootProject.name = \"nested\"\n".to_owned()
            };
            std::fs::write(dir.join("settings.gradle.kts"), settings).unwrap();
            relative.push(format!("n{}", level + 1));
            dir = root.join(&relative);
        }
        let leaf = root.join(PathBuf::from_iter((1..levels).map(|n| format!("n{n}"))));
        leaf.join("x.toml")
    }

    /// #2296: a rewrite within one timestamp tick keeps the mtime but changes the length.
    #[test]
    fn a_settings_rewrite_under_a_pinned_mtime_invalidates_the_forward_listing() {
        let dir = tempfile::tempdir().unwrap();
        let ancestor = dir.path().canonicalize().unwrap();
        let child = ancestor.join("child");
        std::fs::create_dir_all(&child).unwrap();
        let settings = child.join("settings.gradle.kts");
        std::fs::write(&settings, "rootProject.name = \"a\"\n").unwrap();
        let pinned = std::fs::metadata(&settings).unwrap().modified().unwrap();
        let cache = SettingsCatalogCache::new();
        let (listing, _) = cache.forward_declarations(&ancestor, ForwardScope::Routing);
        assert!(listing.is_current(&ancestor));

        std::fs::write(
            &settings,
            "versionCatalogs { create(\"d\") { from(files(\"x.toml\")) } }\n",
        )
        .unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&settings)
            .unwrap()
            .set_modified(pinned)
            .unwrap();

        assert!(!listing.is_current(&ancestor));
    }

    #[test]
    fn only_the_nearest_settings_bearing_ancestors_are_consulted() {
        // Explicit bounded cap (4 vs 5 levels) keeps paths well below Windows MAX_PATH
        // while verifying the ancestor-cap enforcement itself (#2433).
        const TEST_CAP: usize = 4;
        let within = tempfile::tempdir().unwrap();
        let beyond = tempfile::tempdir().unwrap();
        let within_catalog = nested_project(&within.path().canonicalize().unwrap(), TEST_CAP);
        let beyond_catalog = nested_project(&beyond.path().canonicalize().unwrap(), TEST_CAP + 1);
        let cache = SettingsCatalogCache::new();

        assert!(cache.declares_with_ancestor_cap(&within_catalog, None, TEST_CAP));
        assert!(
            !cache.declares_with_ancestor_cap(&beyond_catalog, None, TEST_CAP),
            "the outermost settings file is past the ancestor cap"
        );
        assert!(
            cache.declares(&beyond_catalog, None),
            "default MAX_SETTINGS_ANCESTORS ({MAX_SETTINGS_ANCESTORS}) covers depth 5"
        );
    }

    #[test]
    fn insert_stops_at_the_cap_and_marks_the_set_truncated() {
        let mut declared = DeclaredCatalogs::default();

        for index in 0..MAX_DECLARED_CATALOGS {
            assert!(declared.insert(declaration(index)));
        }
        assert!(!declared.is_truncated());
        assert!(
            declared.insert(declaration(0)),
            "a repeat of a kept entry is not an overflow"
        );
        assert!(!declared.insert(declaration(MAX_DECLARED_CATALOGS)));

        assert!(declared.is_truncated());
        assert_eq!(declared.len(), MAX_DECLARED_CATALOGS);
        assert!(declared.contains(Path::new("gradle/c255.toml")));
        assert!(!declared.contains(Path::new("gradle/c256.toml")));
    }

    #[test]
    fn a_settings_file_with_more_declarations_than_the_cap_keeps_only_the_first_ones() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let mut settings = String::from("versionCatalogs {\n");
        for index in 0..=MAX_DECLARED_CATALOGS * 2 {
            settings.push_str(&format!("  from(files(\"gradle/c{index}.toml\"))\n"));
        }
        settings.push_str("}\n");
        let declared = crate::parser::settings::declared_catalog_files(&settings, Dsl::Kotlin);
        std::fs::write(root.join("settings.gradle.kts"), settings).unwrap();
        let cache = SettingsCatalogCache::new();

        assert_eq!(declared.len(), MAX_DECLARED_CATALOGS);
        assert!(declared.is_truncated());
        assert!(cache.declares(&root.join("gradle/c0.toml"), None));
        assert!(cache.declares(
            &root.join(format!("gradle/c{}.toml", MAX_DECLARED_CATALOGS - 1)),
            None
        ));
        assert!(!cache.declares(
            &root.join(format!("gradle/c{MAX_DECLARED_CATALOGS}.toml")),
            None
        ));
        assert!(!cache.declares(&root.join("other/u.toml"), None));
    }

    fn write(path: &Path, content: &str) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }

    fn declaring(relative: &str) -> String {
        format!("versionCatalogs {{ create(\"d\") {{ from(files(\"{relative}\")) }} }}\n")
    }

    fn bound(dir: &Path) -> ClaimBound {
        ClaimBound::new(dir).unwrap()
    }

    #[test]
    fn a_sibling_declaration_is_found_only_under_a_limit_that_contains_it() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        write(
            &root.join("project/settings.gradle.kts"),
            &declaring("../shared/deps.toml"),
        );
        let catalog = root.join("shared/deps.toml");
        write(&catalog, "");

        let cache = SettingsCatalogCache::new();
        assert!(!cache.declares(&catalog, None), "no git root and no bound");
        assert!(!cache.declares(&catalog, Some(&bound(&root.join("shared")))));
        assert!(cache.declares(&catalog, Some(&bound(&root))));

        std::fs::create_dir(root.join(".git")).unwrap();
        assert!(SettingsCatalogCache::new().declares(&catalog, None));
    }

    #[test]
    fn a_new_settings_file_in_a_listed_child_is_seen_after_a_reset() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let catalog = root.join("shared/deps.toml");
        write(&catalog, "");
        std::fs::create_dir(root.join("project")).unwrap();
        let cache = SettingsCatalogCache::new();
        let limit = bound(&root);
        assert!(!cache.declares(&catalog, Some(&limit)));

        write(
            &root.join("project/settings.gradle.kts"),
            &declaring("../shared/deps.toml"),
        );
        assert!(!cache.declares(&catalog, Some(&limit)), "memoized listing");
        cache.reset_forward();
        assert!(cache.declares(&catalog, Some(&limit)));
    }

    #[test]
    fn one_probe_finds_the_declaring_sibling_listed_last_among_many() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let catalog = root.join("shared/deps.toml");
        write(&catalog, "");
        for index in 0..20 {
            write(
                &root.join(format!("p{index}/settings.gradle")),
                &declaring("other.toml"),
            );
        }
        // The declaring project is the one the listing reaches last, whatever the order is.
        let last = std::fs::read_dir(&root)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.join("settings.gradle").is_file())
            .last()
            .unwrap();
        write(
            &last.join("settings.gradle"),
            &declaring("../shared/deps.toml"),
        );

        assert!(SettingsCatalogCache::new().declares(&catalog, Some(&bound(&root))));
    }

    #[test]
    fn an_exhausted_budget_still_serves_cached_settings_and_skips_only_misses() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let catalog = root.join("shared/deps.toml");
        write(&catalog, "");
        let settings = root.join("project/settings.gradle");
        write(&settings, &declaring("../shared/deps.toml"));
        let cache = SettingsCatalogCache::new();
        let limit = bound(&root);
        assert!(cache.declares(&catalog, Some(&limit)));

        cache.parses_used.store(MAX_RUN_PARSES, Ordering::Relaxed);
        cache.state().listings.clear();
        assert!(cache.declares(&catalog, Some(&limit)), "cached parse");

        // A file never parsed costs budget there is none of.
        let other = root.join("other/deps.toml");
        write(&other, "");
        write(
            &root.join("unparsed/settings.gradle"),
            &declaring("../other/deps.toml"),
        );
        cache.state().listings.clear();
        assert!(!cache.declares(&other, Some(&limit)));
        assert!(cache.declares(&catalog, Some(&limit)));
    }

    #[test]
    fn an_unreadable_or_truncated_listing_is_incomplete() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::create_dir(root.join(".git")).unwrap();
        let catalog = root.join("shared/deps.toml");
        write(&catalog, "");
        let lookup = || {
            SettingsCatalogCache::new()
                .declaring_settings(&catalog, None)
                .lookup
        };
        assert_eq!(lookup(), Lookup::Complete);

        let settings = root.join("app/settings.gradle");
        let oversized = " ".repeat(usize::try_from(deps_core::MAX_CACHED_FILE_BYTES).unwrap() + 1);
        write(&settings, &oversized);
        assert_eq!(lookup(), Lookup::Incomplete, "unreadable settings");

        std::fs::remove_file(&settings).unwrap();
        for index in 0..=MAX_GOVERNANCE_ENTRIES {
            std::fs::write(root.join(format!("f{index}")), "").unwrap();
        }
        assert_eq!(lookup(), Lookup::Incomplete, "truncated listing");
    }

    #[test]
    fn only_governance_sees_a_declaration_two_levels_down() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::create_dir(root.join(".git")).unwrap();
        let catalog = root.join("shared/deps.toml");
        write(&catalog, "");
        write(
            &root.join("projects/app/settings.gradle"),
            &declaring("../../shared/deps.toml"),
        );
        let cache = SettingsCatalogCache::new();

        assert_eq!(
            cache.declaring_settings(&catalog, None).dirs,
            [root.join("projects/app")]
        );
        assert!(!cache.declares(&catalog, None));
    }

    /// #2435: more settings files than the routing budget leave governance complete.
    #[test]
    fn many_settings_files_do_not_exhaust_governance() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::create_dir(root.join(".git")).unwrap();
        let catalog = root.join("loose/libs.versions.toml");
        write(&catalog, "");
        for index in 0..300 {
            write(&root.join(format!("samples/s{index}/settings.gradle")), "");
        }

        let found = SettingsCatalogCache::new().declaring_settings(&catalog, None);

        assert_eq!(found.lookup, Lookup::Complete);
        assert!(found.dirs.is_empty());
    }

    #[test]
    fn governance_memoizes_a_skipped_listing() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::create_dir(root.join(".git")).unwrap();
        let catalog = root.join("shared/deps.toml");
        write(&catalog, "");
        write(
            &root.join("sibling/settings.gradle"),
            &declaring("../shared/deps.toml"),
        );
        let cache = SettingsCatalogCache::new();
        cache.exhaust_budget();

        assert_eq!(
            cache.declaring_settings(&catalog, None).lookup,
            Lookup::Incomplete
        );
        assert!(cache.declares(&catalog, None), "routing keeps its budget");
        let key = (root, ForwardScope::Governance);
        assert!(cache.state().listings.contains_key(&key));
    }

    /// Without `.git`, a symlink beside the project does not make the lookup incomplete,
    /// while one inside it does.
    #[cfg(unix)]
    #[test]
    fn unbounded_search_ignores_hidden_directories_outside_the_project() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let catalog = root.join("project/gradle/libs.versions.toml");
        write(&catalog, "");
        let lookup = || {
            SettingsCatalogCache::new()
                .declaring_settings(&catalog, None)
                .lookup
        };

        std::os::unix::fs::symlink(&root, root.join("neighbor")).unwrap();
        assert_eq!(lookup(), Lookup::Complete);

        std::os::unix::fs::symlink(&root, root.join("project/sub")).unwrap();
        assert_eq!(lookup(), Lookup::Incomplete);
    }

    /// #2508: without `.git`, a symlinked sibling that can declare the catalog is consulted;
    /// an unreadable unrelated sibling does not block the lookup (#2463).
    #[cfg(unix)]
    #[test]
    fn unbounded_search_consults_unseen_siblings() {
        let dir = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let catalog = root.join("project/gradle/libs.versions.toml");
        write(&catalog, "");
        write(
            &elsewhere.path().join("settings.gradle"),
            &declaring("../project/gradle/libs.versions.toml"),
        );
        let sibling = root.join("sibling");
        std::os::unix::fs::symlink(elsewhere.path(), &sibling).unwrap();

        let found = SettingsCatalogCache::new().declaring_settings(&catalog, None);
        assert_eq!(found.dirs, std::slice::from_ref(&sibling));
        assert_eq!(found.lookup, Lookup::Complete);

        std::fs::remove_file(&sibling).unwrap();
        std::fs::create_dir(&sibling).unwrap();
        let Some(_denied) = deps_core::fs_probe::deny_read(&sibling) else {
            return;
        };
        let found = SettingsCatalogCache::new().declaring_settings(&catalog, None);
        assert_eq!(found.lookup, Lookup::Incomplete, "own unreadable sibling");
        assert!(found.dirs.is_empty());
    }

    /// An unreadable pruned directory (`node_modules`) cannot hold the build's settings.
    #[cfg(unix)]
    #[test]
    fn an_unreadable_pruned_directory_does_not_block_the_lookup() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let catalog = root.join("project/gradle/libs.versions.toml");
        write(&catalog, "");
        let pruned = root.join("node_modules");
        std::fs::create_dir(&pruned).unwrap();
        let Some(_denied) = deps_core::fs_probe::deny_read(&pruned) else {
            return;
        };
        let found = SettingsCatalogCache::new().declaring_settings(&catalog, None);
        assert_eq!(found.lookup, Lookup::Complete);
    }

    /// #2533: an unreadable directory below a sibling may hide the declaring settings file too.
    #[cfg(unix)]
    #[test]
    fn an_unreadable_directory_below_a_sibling_makes_the_lookup_incomplete() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let catalog = root.join("project/gradle/libs.versions.toml");
        write(&catalog, "");
        let locked = root.join("group/locked");
        write(&locked.join("settings.gradle"), "");
        let Some(_denied) = deps_core::fs_probe::deny_read(&locked) else {
            return;
        };

        let found = SettingsCatalogCache::new().declaring_settings(&catalog, None);

        assert_eq!(found.lookup, Lookup::Incomplete);
    }

    /// #2533: an unseen directory below a sibling, or beside a higher ancestor, is consulted too.
    #[cfg(unix)]
    #[test]
    fn unbounded_search_consults_unseen_directories_beyond_direct_siblings() {
        let elsewhere = tempfile::tempdir().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let catalog = root.join("project/gradle/libs.versions.toml");
        write(&catalog, "");
        std::fs::create_dir(root.join("group")).unwrap();
        let nested = root.join("group/link");
        std::os::unix::fs::symlink(elsewhere.path(), &nested).unwrap();
        write(
            &elsewhere.path().join("settings.gradle"),
            &declaring("../../project/gradle/libs.versions.toml"),
        );
        let found = SettingsCatalogCache::new().declaring_settings(&catalog, None);
        assert_eq!(found.dirs, std::slice::from_ref(&nested), "below a sibling");
        assert_eq!(found.lookup, Lookup::Complete);

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let catalog = root.join("a/project/gradle/libs.versions.toml");
        write(&catalog, "");
        let uncle = root.join("link");
        std::os::unix::fs::symlink(elsewhere.path(), &uncle).unwrap();
        write(
            &elsewhere.path().join("settings.gradle"),
            &declaring("../a/project/gradle/libs.versions.toml"),
        );
        let found = SettingsCatalogCache::new().declaring_settings(&catalog, None);
        assert_eq!(
            found.dirs,
            std::slice::from_ref(&uncle),
            "beside an ancestor"
        );
    }

    /// A symlinked sibling whose settings cannot be read still fails closed.
    #[cfg(unix)]
    #[test]
    fn a_symlinked_sibling_with_unreadable_settings_is_incomplete() {
        let dir = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let catalog = root.join("project/gradle/libs.versions.toml");
        write(&catalog, "");
        let oversized = " ".repeat(usize::try_from(deps_core::MAX_CACHED_FILE_BYTES).unwrap() + 1);
        write(&elsewhere.path().join("settings.gradle"), &oversized);
        std::os::unix::fs::symlink(elsewhere.path(), root.join("sibling")).unwrap();

        let found = SettingsCatalogCache::new().declaring_settings(&catalog, None);

        assert_eq!(found.lookup, Lookup::Incomplete);
    }

    /// #2543: an unreadable sibling of the project's own user may hold the declaring settings
    /// file, so the lookup is incomplete (another user's directory, as under `/tmp`, is skipped).
    #[cfg(unix)]
    #[test]
    fn an_unreadable_sibling_of_the_same_user_makes_the_lookup_incomplete() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let catalog = root.join("project/gradle/libs.versions.toml");
        write(&catalog, "");
        let other = root.join("other");
        std::fs::create_dir(&other).unwrap();
        let Some(_denied) = deps_core::fs_probe::deny_read(&other) else {
            return;
        };
        let found = SettingsCatalogCache::new().declaring_settings(&catalog, None);
        assert_eq!(found.lookup, Lookup::Incomplete);
    }

    /// #2463: a directory the listing cannot see into makes the lookup incomplete.
    #[cfg(unix)]
    #[test]
    fn a_symlinked_or_unreadable_directory_is_incomplete() {
        let dir = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::create_dir(root.join(".git")).unwrap();
        let catalog = root.join("gradle/libs.versions.toml");
        write(&catalog, "");
        let lookup = || {
            SettingsCatalogCache::new()
                .declaring_settings(&catalog, None)
                .lookup
        };

        let link = root.join("sub");
        std::os::unix::fs::symlink(elsewhere.path(), &link).unwrap();
        assert_eq!(lookup(), Lookup::Incomplete, "symlinked directory");
        std::fs::remove_file(&link).unwrap();

        std::fs::create_dir(&link).unwrap();
        let Some(_denied) = deps_core::fs_probe::deny_read(&link) else {
            return;
        };
        assert_eq!(lookup(), Lookup::Incomplete, "unreadable directory");
    }

    #[test]
    fn a_declared_path_that_is_not_toml_is_dropped() {
        for raw in [".env", "gradle/x.gradle", "../shared", "gradle"] {
            assert!(DeclaredCatalogFile::parse(raw).is_none(), "{raw}");
        }
        assert!(DeclaredCatalogFile::parse("../shared/Deps.TOML").is_some());
    }

    /// #2413: each settings file is scanned in its own DSL; only Kotlin comments nest.
    #[test]
    fn the_settings_extension_selects_the_comment_syntax() {
        let content = format!("/* /* */\n{}*/\n", declaring("ghost.toml"));
        for (name, declared) in [("settings.gradle.kts", false), ("settings.gradle", true)] {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().canonicalize().unwrap();
            write(&root.join(name), &content);
            write(&root.join("child").join(name), &content);
            let cache = SettingsCatalogCache::new();

            assert_eq!(
                !cache.declared_by(&root.join(name)).is_empty(),
                declared,
                "{name}"
            );
            assert_eq!(
                !cache
                    .list_children(&root, ForwardScope::Routing)
                    .0
                    .declared
                    .is_empty(),
                declared,
                "{name} forward"
            );
        }
    }

    #[test]
    fn declared_by_resolves_the_declarations_of_a_settings_file_only() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let settings = root.join("project/settings.gradle.kts");
        write(&settings, &declaring("../shared/.deps.toml"));
        let cache = SettingsCatalogCache::new();

        assert_eq!(
            cache.declared_by(&settings),
            [root.join("shared/.deps.toml")]
        );
        assert!(
            cache
                .declared_by(&root.join("project/build.gradle"))
                .is_empty()
        );
    }
}
