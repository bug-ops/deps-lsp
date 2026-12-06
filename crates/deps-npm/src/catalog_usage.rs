//! "Used by N packages" index for pnpm catalog entries (#1878).
//!
//! [`CatalogUsageIndex::build`] walks the workspace members selected by the
//! `pnpm-workspace.yaml` `packages:` globs and counts, per catalog entry, how many distinct
//! member `package.json` files reference it through a `catalog:` specifier. The walk is bounded
//! (literal-prefix roots, a depth cap, an entry cap and a member cap) because the globs and the
//! tree are attacker-controlled; hitting a cap yields [`Completeness::Truncated`] so the hover
//! says "at least N" instead of under-reporting silently.
//!
//! Like pnpm, `.gitignore` is never applied. [`deps_core::fs_probe::PRUNED_WALK_DIRECTORIES`]
//! and dot directories are pruned even under `**`.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use dashmap::DashMap;
use deps_core::PackageName;
use deps_core::fs_probe::{PRUNED_WALK_DIRECTORIES, read_to_string_capped_no_follow};
use globset::{GlobSet, GlobSetBuilder};
use ignore::WalkBuilder;
use tokio::sync::watch;

use crate::catalog::CatalogSpecifier;
use crate::ecosystem::DEPENDENCY_KEYS;
use crate::types::{CatalogId, CatalogSource};
use crate::workspace_members::{PackageGlob, WorkspaceMembers};

/// Deepest directory level a recursive (`**`) member pattern is followed.
pub const MAX_MEMBER_WALK_DEPTH: usize = 8;
/// Directory entries visited across all walk roots before the index is marked truncated.
pub const MAX_WALK_ENTRIES: usize = 20_000;
/// Member `package.json` files read before the index is marked truncated.
pub const MAX_MEMBERS: usize = 1000;
/// Size cap for one member `package.json`.
const MAX_MEMBER_MANIFEST_BYTES: u64 = 1024 * 1024;
/// Wall-clock budget of one walk before the index is marked truncated.
pub const MAX_WALK_DURATION: Duration = Duration::from_secs(2);
/// How long a computed index is served before the workspace is walked again.
const INDEX_TTL: Duration = Duration::from_secs(30);
/// Distinct workspace roots kept in [`CatalogUsageCache`].
const MAX_CACHED_ROOTS: usize = 64;

/// Whether an index saw every workspace member.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Completeness {
    /// The whole member set was read; counts are exact.
    Complete,
    /// A walk cap was hit; counts are lower bounds.
    Truncated,
}

/// Caps applied by one [`CatalogUsageIndex::build_with_limits`] walk.
#[derive(Debug, Clone, Copy)]
struct WalkLimits {
    recursive_depth: usize,
    entries: usize,
    members: usize,
    duration: Duration,
}

impl WalkLimits {
    const DEFAULT: Self = Self {
        recursive_depth: MAX_MEMBER_WALK_DEPTH,
        entries: MAX_WALK_ENTRIES,
        members: MAX_MEMBERS,
        duration: MAX_WALK_DURATION,
    };
}

/// Per-catalog-entry count of workspace packages referencing it.
#[derive(Debug, Clone)]
pub struct CatalogUsageIndex {
    counts: HashMap<(CatalogId, PackageName), usize>,
    completeness: Completeness,
}

impl CatalogUsageIndex {
    /// Walks the workspace `members` selects and counts `catalog:` references.
    ///
    /// Blocking filesystem work: call from a blocking context.
    #[must_use]
    pub fn build(members: &WorkspaceMembers) -> Self {
        Self::build_with_limits(members, WalkLimits::DEFAULT)
    }

    fn build_with_limits(members: &WorkspaceMembers, limits: WalkLimits) -> Self {
        let Some(matcher) = MemberMatcher::new(members.globs()) else {
            return Self {
                counts: HashMap::new(),
                completeness: Completeness::Complete,
            };
        };
        let Ok(workspace_root) = std::fs::canonicalize(members.root()) else {
            return Self {
                counts: HashMap::new(),
                completeness: Completeness::Complete,
            };
        };
        let mut tally = Tally::default();
        if members.globs_truncated() {
            tally.completeness = Completeness::Truncated;
        }
        let mut visited = 0usize;
        let began = Instant::now();

        tally.add_manifest(&workspace_root.join("package.json"));

        'roots: for root in walk_roots(members.globs(), limits.recursive_depth) {
            // A symlinked prefix component must not lead the walk outside the workspace.
            let Ok(start) = std::fs::canonicalize(workspace_root.join(&root.prefix)) else {
                continue;
            };
            if !start.starts_with(&workspace_root) {
                continue;
            }
            let walker = WalkBuilder::new(&start)
                .standard_filters(false)
                .follow_links(false)
                .max_depth(Some(root.max_depth))
                .filter_entry(is_walkable)
                .build();
            for entry in walker.flatten() {
                visited += 1;
                if visited > limits.entries || began.elapsed() > limits.duration {
                    tally.completeness = Completeness::Truncated;
                    break 'roots;
                }
                if !entry.file_type().is_some_and(|t| t.is_file())
                    || entry.file_name() != "package.json"
                {
                    continue;
                }
                let Ok(relative) = entry.path().strip_prefix(&workspace_root) else {
                    continue;
                };
                if relative == Path::new("package.json") || !matcher.is_member(relative) {
                    continue;
                }
                if tally.manifests_read >= limits.members {
                    tally.completeness = Completeness::Truncated;
                    break 'roots;
                }
                tally.manifests_read += 1;
                tally.add_manifest(entry.path());
            }
        }
        Self {
            counts: tally.counts,
            completeness: tally.completeness,
        }
    }

    /// Number of distinct workspace packages referencing the `name` entry of catalog `id`.
    #[must_use]
    pub fn count(&self, id: &CatalogId, name: &PackageName) -> usize {
        self.counts
            .get(&(id.clone(), name.clone()))
            .copied()
            .unwrap_or(0)
    }

    /// Whether [`Self::count`] values are exact or lower bounds.
    #[must_use]
    pub const fn completeness(&self) -> Completeness {
        self.completeness
    }
}

/// Include/exclude matchers over a member's root-relative `package.json` path.
struct MemberMatcher {
    includes: GlobSet,
    excludes: GlobSet,
}

impl MemberMatcher {
    fn new(globs: &[PackageGlob]) -> Option<Self> {
        let mut includes = GlobSetBuilder::new();
        let mut excludes = GlobSetBuilder::new();
        for glob in globs {
            match glob {
                PackageGlob::Include(g) => includes.add(g.package_json_glob().clone()),
                PackageGlob::Exclude(g) => excludes.add(g.package_json_glob().clone()),
            };
        }
        Some(Self {
            includes: includes.build().ok()?,
            excludes: excludes.build().ok()?,
        })
    }

    fn is_member(&self, relative: &Path) -> bool {
        let text = relative.to_string_lossy().replace('\\', "/");
        self.includes.is_match(&text) && !self.excludes.is_match(&text)
    }
}

#[derive(Debug, PartialEq, Eq)]
struct WalkRoot {
    prefix: PathBuf,
    max_depth: usize,
}

/// One walk root per distinct literal prefix, nested prefixes folded into their ancestor, with
/// the depth needed to reach every include glob under it.
fn walk_roots(globs: &[PackageGlob], recursive_depth: usize) -> Vec<WalkRoot> {
    use std::collections::BTreeMap;

    let mut entries = Vec::new();
    let mut prefix_set = HashSet::new();
    for glob in globs {
        let PackageGlob::Include(g) = glob else {
            continue;
        };
        let prefix = g.literal_prefix();
        prefix_set.insert(prefix.clone());
        entries.push((prefix, g.is_recursive(), g.levels_below_prefix()));
    }

    let mut top_depths: BTreeMap<PathBuf, usize> = BTreeMap::new();
    for (prefix, is_recursive, levels_below) in &entries {
        // Walk ancestors from root-most downward; the first ancestor present in `prefix_set`
        // is the unique top-level prefix covering `prefix`.
        let top = prefix
            .ancestors()
            .filter(|ancestor| prefix_set.contains(*ancestor))
            .last()
            .unwrap_or(prefix.as_path());
        let contrib = if *is_recursive {
            recursive_depth
        } else {
            let offset = prefix.components().count() - top.components().count();
            offset + levels_below
        };
        if let Some(depth) = top_depths.get_mut(top) {
            *depth = (*depth).max(contrib);
        } else {
            top_depths.insert(top.to_path_buf(), contrib);
        }
    }

    let cap = recursive_depth.max(1);
    top_depths
        .into_iter()
        .map(|(prefix, depth)| WalkRoot {
            prefix,
            max_depth: depth.min(cap),
        })
        .collect()
}

/// Prunes dependency/build/VCS trees and dot directories; never prunes the walk root.
fn is_walkable(entry: &ignore::DirEntry) -> bool {
    if entry.depth() == 0 || !entry.file_type().is_some_and(|t| t.is_dir()) {
        return true;
    }
    entry
        .file_name()
        .to_str()
        .is_some_and(|name| !name.starts_with('.') && !PRUNED_WALK_DIRECTORIES.contains(&name))
}

#[derive(Debug)]
struct Tally {
    counts: HashMap<(CatalogId, PackageName), usize>,
    manifests_read: usize,
    completeness: Completeness,
}

impl Default for Tally {
    fn default() -> Self {
        Self {
            counts: HashMap::new(),
            manifests_read: 0,
            completeness: Completeness::Complete,
        }
    }
}

impl Tally {
    /// Counts each catalog entry `path`'s manifest references once, however many dependency
    /// sections name it. An unreadable or malformed manifest contributes nothing.
    fn add_manifest(&mut self, path: &Path) {
        let Some(root) = read_package_json_value(path) else {
            return;
        };
        let mut referenced: HashSet<(CatalogId, PackageName)> = HashSet::new();
        for section in DEPENDENCY_KEYS {
            let Some(entries) = root.get(section).and_then(|v| v.as_object()) else {
                continue;
            };
            for (name, spec) in deps_core::json_helpers::string_valued_entries(entries) {
                if let Some(specifier) = CatalogSpecifier::parse(spec) {
                    referenced.insert((specifier.id(), PackageName::from(name)));
                }
            }
        }
        for key in referenced {
            *self.counts.entry(key).or_default() += 1;
        }
    }
}

type SharedIndex = Option<Arc<CatalogUsageIndex>>;

/// How workspace member globs are obtained for a catalog definition file.
#[derive(Debug, Clone)]
pub(crate) enum WorkspaceUsageSpec {
    /// Member globs were already parsed from the catalog definition itself
    /// (`pnpm-workspace.yaml` or a catalog-declaring `package.json`).
    Direct {
        source: CatalogSource,
        members: WorkspaceMembers,
    },
    /// `.yarnrc.yml` does not declare workspace members; they live in the sibling
    /// `package.json` under `root`, stamped and parsed on the blocking pool.
    SiblingPackageJson { root: PathBuf },
}

impl WorkspaceUsageSpec {
    fn cache_key(&self) -> (PathBuf, CatalogSource) {
        match self {
            Self::Direct { source, members } => (members.root().to_path_buf(), *source),
            Self::SiblingPackageJson { root } => (root.clone(), CatalogSource::YarnRc),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum UsageFingerprint {
    Direct(WorkspaceMembers),
    SiblingPackageJson {
        package_json_stamp: Option<deps_core::FileStamp>,
    },
}

struct Slot {
    started: Instant,
    fingerprint: UsageFingerprint,
    index: watch::Receiver<SharedIndex>,
}

/// Short-lived per-(root, source) cache of [`CatalogUsageIndex`] that never blocks a handler on
/// the walk: the walk runs on the blocking pool and callers wait only up to a budget.
#[derive(Default)]
pub(crate) struct CatalogUsageCache {
    slots: DashMap<(PathBuf, CatalogSource), Slot>,
}

impl CatalogUsageCache {
    /// The index for `spec`, waiting at most `budget` for any stat or walk in flight; `None`
    /// when work has not finished in time (the walk keeps running and warms the cache).
    pub(crate) async fn usage(
        &self,
        spec: &WorkspaceUsageSpec,
        budget: Duration,
    ) -> Option<Arc<CatalogUsageIndex>> {
        let started = Instant::now();
        let (fingerprint, remaining_budget) = match spec {
            WorkspaceUsageSpec::Direct { members, .. } => {
                (UsageFingerprint::Direct(members.clone()), budget)
            }
            WorkspaceUsageSpec::SiblingPackageJson { root } => {
                let pkg_path = root.join("package.json");
                let stamp = tokio::time::timeout(
                    budget,
                    tokio::task::spawn_blocking(move || deps_core::FileStamp::of_path(&pkg_path)),
                )
                .await
                .ok()?
                .ok()?;
                (
                    UsageFingerprint::SiblingPackageJson {
                        package_json_stamp: stamp,
                    },
                    budget.saturating_sub(started.elapsed()),
                )
            }
        };
        let mut receiver = self.claim(spec, fingerprint);
        let ready = tokio::time::timeout(remaining_budget, receiver.wait_for(Option::is_some))
            .await
            .ok()?
            .ok()?;
        (*ready).clone()
    }

    fn claim(
        &self,
        spec: &WorkspaceUsageSpec,
        fingerprint: UsageFingerprint,
    ) -> watch::Receiver<SharedIndex> {
        if self.slots.len() >= MAX_CACHED_ROOTS {
            deps_core::cache_policy::evict_expired_then_clear_all(
                &self.slots,
                MAX_CACHED_ROOTS,
                |slot| slot.started,
                INDEX_TTL,
            );
        }
        let mut spawn_for = None;
        let receiver = {
            let mut slot = self.slots.entry(spec.cache_key()).or_insert_with(|| {
                let (sender, index) = watch::channel(None);
                spawn_for = Some(sender);
                Slot {
                    started: Instant::now(),
                    fingerprint: fingerprint.clone(),
                    index,
                }
            });
            if spawn_for.is_none()
                && (slot.started.elapsed() >= INDEX_TTL || slot.fingerprint != fingerprint)
            {
                // Unchanged shape/stamp: keep serving the previous index while the refresh runs.
                let stale = if slot.fingerprint == fingerprint {
                    slot.index.borrow().clone()
                } else {
                    None
                };
                let (sender, index) = watch::channel(stale);
                spawn_for = Some(sender);
                *slot = Slot {
                    started: Instant::now(),
                    fingerprint,
                    index,
                };
            }
            slot.index.clone()
        };
        if let Some(sender) = spawn_for {
            let spec = spec.clone();
            tokio::task::spawn_blocking(move || {
                sender.send_replace(Some(Arc::new(build_for_spec(spec))));
            });
        }
        receiver
    }
}

fn build_for_spec(spec: WorkspaceUsageSpec) -> CatalogUsageIndex {
    match spec {
        WorkspaceUsageSpec::Direct { members, .. } => CatalogUsageIndex::build(&members),
        WorkspaceUsageSpec::SiblingPackageJson { root } => {
            let members = read_sibling_package_json(&root);
            CatalogUsageIndex::build(&members)
        }
    }
}

fn read_package_json_value(path: &Path) -> Option<serde_json::Value> {
    // `symlink_metadata` first: opening a FIFO would block the walk.
    if !std::fs::symlink_metadata(path).is_ok_and(|meta| meta.is_file()) {
        return None;
    }
    let text = read_to_string_capped_no_follow(path, MAX_MEMBER_MANIFEST_BYTES).ok()??;
    deps_core::parse_json_checked::<serde_json::Value>(text.as_bytes()).ok()
}

fn read_sibling_package_json(root: &Path) -> WorkspaceMembers {
    let Some(parsed) = read_package_json_value(&root.join("package.json")) else {
        return WorkspaceMembers::new(root.to_path_buf(), Vec::new());
    };
    WorkspaceMembers::from_package_json(root.to_path_buf(), &parsed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn write(root: &Path, relative: &str, content: &str) {
        let path = root.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }

    fn pkg(deps: &str) -> String {
        format!(r#"{{"dependencies": {{{deps}}}}}"#)
    }

    fn members(root: &Path, globs: &[&str]) -> WorkspaceMembers {
        WorkspaceMembers::new(
            root.to_path_buf(),
            globs.iter().filter_map(|g| PackageGlob::parse(g)).collect(),
        )
    }

    fn count(index: &CatalogUsageIndex, id: &CatalogId, name: &str) -> usize {
        index.count(id, &PackageName::from(name))
    }

    const REACT: &str = r#""react": "catalog:""#;

    #[test]
    fn test_single_star_counts_direct_children_only() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "packages/a/package.json", &pkg(REACT));
        write(dir.path(), "packages/a/b/package.json", &pkg(REACT));
        let index = CatalogUsageIndex::build(&members(dir.path(), &["packages/*"]));
        assert_eq!(count(&index, &CatalogId::Default, "react"), 1);
        assert_eq!(index.completeness(), Completeness::Complete);
    }

    #[test]
    fn test_double_star_counts_nested_levels() {
        let _guard = deps_core::fs_probe::snapshot_guard();
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "apps/a/package.json", &pkg(REACT));
        write(dir.path(), "apps/a/b/package.json", &pkg(REACT));
        write(dir.path(), "other/c/package.json", &pkg(REACT));
        let index = CatalogUsageIndex::build(&members(dir.path(), &["apps/**"]));
        assert_eq!(count(&index, &CatalogId::Default, "react"), 2);
    }

    #[test]
    fn test_exclude_glob_removes_matching_members() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "packages/x/package.json", &pkg(REACT));
        write(dir.path(), "packages/test/package.json", &pkg(REACT));
        write(dir.path(), "packages/y/test/z/package.json", &pkg(REACT));
        let index = CatalogUsageIndex::build(&members(dir.path(), &["packages/**", "!**/test/**"]));
        assert_eq!(count(&index, &CatalogId::Default, "react"), 1);
    }

    #[test]
    fn test_root_package_always_counts() {
        let _guard = deps_core::fs_probe::snapshot_guard();
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "package.json", &pkg(REACT));
        write(dir.path(), "packages/a/package.json", &pkg(REACT));
        let index = CatalogUsageIndex::build(&members(dir.path(), &["packages/*"]));
        assert_eq!(count(&index, &CatalogId::Default, "react"), 2);
        let defaults = CatalogUsageIndex::build(&WorkspaceMembers::new(
            dir.path().to_path_buf(),
            PackageGlob::defaults(),
        ));
        assert_eq!(count(&defaults, &CatalogId::Default, "react"), 2);
    }

    #[test]
    fn test_named_and_default_catalog_specifiers_are_distinguished() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "packages/a/package.json",
            r#"{
                "dependencies": {"react": "catalog:default", "vue": "catalog:v2"},
                "devDependencies": {"react": "catalog:", "lodash": "^4"}
            }"#,
        );
        let index = CatalogUsageIndex::build(&members(dir.path(), &["packages/*"]));
        assert_eq!(count(&index, &CatalogId::Default, "react"), 1);
        assert_eq!(count(&index, &CatalogId::from_name("v2"), "vue"), 1);
        assert_eq!(count(&index, &CatalogId::Default, "vue"), 0);
        assert_eq!(count(&index, &CatalogId::Default, "lodash"), 0);
    }

    #[test]
    fn test_pruned_and_dot_directories_are_skipped_under_double_star() {
        let dir = tempfile::tempdir().unwrap();
        for pruned in ["node_modules", "target", "dist", ".hidden", "vendor"] {
            write(dir.path(), &format!("{pruned}/p/package.json"), &pkg(REACT));
        }
        write(dir.path(), "real/package.json", &pkg(REACT));
        let index = CatalogUsageIndex::build(&members(dir.path(), &["**"]));
        assert_eq!(count(&index, &CatalogId::Default, "react"), 1);
    }

    #[test]
    fn test_escaping_globs_are_dropped_and_walk_stays_inside_root() {
        let outer = tempfile::tempdir().unwrap();
        let root = outer.path().join("ws");
        write(&root, "packages/a/package.json", &pkg(REACT));
        write(outer.path(), "sibling/package.json", &pkg(REACT));
        let index = CatalogUsageIndex::build(&members(
            &root,
            &["../sibling", "../*", "/etc", "../../**", "packages/*"],
        ));
        assert_eq!(count(&index, &CatalogId::Default, "react"), 1);
    }

    #[test]
    fn test_entry_cap_marks_index_truncated() {
        let _guard = deps_core::fs_probe::snapshot_guard();
        let dir = tempfile::tempdir().unwrap();
        for i in 0..20 {
            write(
                dir.path(),
                &format!("packages/p{i}/package.json"),
                &pkg(REACT),
            );
        }
        let limits = WalkLimits {
            entries: 6,
            ..WalkLimits::DEFAULT
        };
        let index =
            CatalogUsageIndex::build_with_limits(&members(dir.path(), &["packages/*"]), limits);
        assert_eq!(index.completeness(), Completeness::Truncated);
        let counted = count(&index, &CatalogId::Default, "react");
        assert!((1..20).contains(&counted));
    }

    #[test]
    fn test_member_cap_marks_index_truncated() {
        let _guard = deps_core::fs_probe::snapshot_guard();
        let dir = tempfile::tempdir().unwrap();
        for i in 0..10 {
            write(
                dir.path(),
                &format!("packages/p{i}/package.json"),
                &pkg(REACT),
            );
        }
        let limits = WalkLimits {
            members: 4,
            ..WalkLimits::DEFAULT
        };
        let index =
            CatalogUsageIndex::build_with_limits(&members(dir.path(), &["packages/*"]), limits);
        assert_eq!(index.completeness(), Completeness::Truncated);
        assert_eq!(count(&index, &CatalogId::Default, "react"), 4);
    }

    #[test]
    fn test_recursive_depth_is_capped() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "a/b/c/d/package.json", &pkg(REACT));
        let limits = WalkLimits {
            recursive_depth: 3,
            ..WalkLimits::DEFAULT
        };
        let index = CatalogUsageIndex::build_with_limits(&members(dir.path(), &["**"]), limits);
        assert_eq!(count(&index, &CatalogId::Default, "react"), 0);
    }

    #[test]
    fn test_walk_roots_fold_nested_prefixes_and_bound_depth() {
        let parse = |globs: &[&str]| -> Vec<PackageGlob> {
            globs.iter().filter_map(|g| PackageGlob::parse(g)).collect()
        };
        let roots = walk_roots(&parse(&["packages/*", "packages/ui/*", "apps/web"]), 8);
        assert_eq!(
            roots,
            vec![
                WalkRoot {
                    prefix: PathBuf::from("apps/web"),
                    max_depth: 1
                },
                WalkRoot {
                    prefix: PathBuf::from("packages"),
                    max_depth: 3
                },
            ]
        );
        let recursive = walk_roots(&parse(&["**"]), 8);
        assert_eq!(recursive[0].prefix, PathBuf::new());
        assert_eq!(recursive[0].max_depth, 8);
    }

    #[test]
    fn test_malformed_member_manifest_is_ignored() {
        let _guard = deps_core::fs_probe::snapshot_guard();
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "packages/a/package.json", "{ not json");
        write(dir.path(), "packages/b/package.json", &pkg(REACT));
        let index = CatalogUsageIndex::build(&members(dir.path(), &["packages/*"]));
        assert_eq!(count(&index, &CatalogId::Default, "react"), 1);
    }

    fn direct_spec(root: &Path, globs: &[&str]) -> WorkspaceUsageSpec {
        WorkspaceUsageSpec::Direct {
            source: CatalogSource::PnpmWorkspace,
            members: members(root, globs),
        }
    }

    #[tokio::test]
    async fn test_cache_serves_index_and_recomputes_on_changed_globs() {
        let _guard = deps_core::fs_probe::snapshot_guard_async().await;
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "packages/a/package.json", &pkg(REACT));
        write(dir.path(), "apps/b/package.json", &pkg(REACT));
        let cache = CatalogUsageCache::default();
        let budget = Duration::from_secs(10);

        let first = cache
            .usage(&direct_spec(dir.path(), &["packages/*"]), budget)
            .await
            .unwrap();
        assert_eq!(count(&first, &CatalogId::Default, "react"), 1);

        let second = cache
            .usage(&direct_spec(dir.path(), &["packages/*", "apps/*"]), budget)
            .await
            .unwrap();
        assert_eq!(count(&second, &CatalogId::Default, "react"), 2);
    }

    #[tokio::test]
    async fn test_cache_reuses_fresh_index_without_rewalking() {
        let _guard = deps_core::fs_probe::snapshot_guard_async().await;
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "packages/a/package.json", &pkg(REACT));
        let cache = CatalogUsageCache::default();
        let selected = direct_spec(dir.path(), &["packages/*"]);
        let first = cache
            .usage(&selected, Duration::from_secs(10))
            .await
            .unwrap();
        write(dir.path(), "packages/b/package.json", &pkg(REACT));
        let again = cache
            .usage(&selected, Duration::from_secs(10))
            .await
            .unwrap();
        assert!(Arc::ptr_eq(&first, &again));
    }

    #[cfg(unix)]
    #[test]
    fn test_symlinked_root_manifest_is_not_read() {
        let outer = tempfile::tempdir().unwrap();
        let root = outer.path().join("ws");
        fs::create_dir_all(&root).unwrap();
        write(outer.path(), "elsewhere.json", &pkg(REACT));
        std::os::unix::fs::symlink(
            outer.path().join("elsewhere.json"),
            root.join("package.json"),
        )
        .unwrap();
        let index = CatalogUsageIndex::build(&members(&root, &["packages/*"]));
        assert_eq!(count(&index, &CatalogId::Default, "react"), 0);
    }

    #[cfg(unix)]
    #[test]
    fn test_fifo_manifests_do_not_hang_the_walk() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = |path: &Path| {
            std::process::Command::new("mkfifo")
                .arg(path)
                .status()
                .unwrap()
                .success()
        };
        assert!(fifo(&dir.path().join("package.json")));
        fs::create_dir_all(dir.path().join("packages/a")).unwrap();
        assert!(fifo(&dir.path().join("packages/a/package.json")));
        write(dir.path(), "packages/b/package.json", &pkg(REACT));
        let index = CatalogUsageIndex::build(&members(dir.path(), &["packages/*"]));
        assert_eq!(count(&index, &CatalogId::Default, "react"), 1);
    }

    #[cfg(unix)]
    #[test]
    fn test_symlinked_prefix_component_cannot_escape_the_root() {
        let outer = tempfile::tempdir().unwrap();
        let root = outer.path().join("ws");
        fs::create_dir_all(&root).unwrap();
        write(outer.path(), "outside/a/package.json", &pkg(REACT));
        std::os::unix::fs::symlink(outer.path().join("outside"), root.join("packages")).unwrap();
        let index = CatalogUsageIndex::build(&members(&root, &["packages/*"]));
        assert_eq!(count(&index, &CatalogId::Default, "react"), 0);
    }

    #[test]
    fn test_oversized_member_manifest_is_ignored() {
        let _guard = deps_core::fs_probe::snapshot_guard();
        let dir = tempfile::tempdir().unwrap();
        let padding = " ".repeat(usize::try_from(MAX_MEMBER_MANIFEST_BYTES).unwrap());
        write(
            dir.path(),
            "packages/big/package.json",
            &format!("{}{padding}", pkg(REACT)),
        );
        write(dir.path(), "packages/ok/package.json", &pkg(REACT));
        let index = CatalogUsageIndex::build(&members(dir.path(), &["packages/*"]));
        assert_eq!(count(&index, &CatalogId::Default, "react"), 1);
    }

    #[test]
    fn test_expired_wall_clock_budget_marks_index_truncated() {
        let dir = tempfile::tempdir().unwrap();
        for i in 0..5 {
            write(
                dir.path(),
                &format!("packages/p{i}/package.json"),
                &pkg(REACT),
            );
        }
        let limits = WalkLimits {
            duration: Duration::ZERO,
            ..WalkLimits::DEFAULT
        };
        let index =
            CatalogUsageIndex::build_with_limits(&members(dir.path(), &["packages/*"]), limits);
        assert_eq!(index.completeness(), Completeness::Truncated);
    }

    #[test]
    fn test_expired_slot_serves_the_stale_index_while_refreshing() {
        let _guard = deps_core::fs_probe::snapshot_guard();
        // The blocking thread is held by the test: the rebuild cannot start until the stale
        // read has been asserted, whatever the scheduler does (#2276).
        deps_core::test_util::run_with_one_blocking_thread(
            expired_slot_serves_stale_while_refreshing(),
        );
    }

    async fn expired_slot_serves_stale_while_refreshing() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "packages/a/package.json", &pkg(REACT));
        let cache = CatalogUsageCache::default();
        let selected = direct_spec(dir.path(), &["packages/*"]);
        let first = cache
            .usage(&selected, Duration::from_secs(10))
            .await
            .unwrap();

        write(dir.path(), "packages/b/package.json", &pkg(REACT));
        cache
            .slots
            .get_mut(&(dir.path().to_path_buf(), CatalogSource::PnpmWorkspace))
            .unwrap()
            .started = Instant::now().checked_sub(INDEX_TTL * 2).unwrap();

        let pool_held = deps_core::test_util::hold_blocking_pool();

        let stale = cache.usage(&selected, Duration::ZERO).await.unwrap();
        assert!(Arc::ptr_eq(&first, &stale));
        drop(pool_held);

        let refreshed = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let current = cache
                    .usage(&selected, Duration::from_secs(10))
                    .await
                    .unwrap();
                if !Arc::ptr_eq(&first, &current) {
                    break current;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(count(&refreshed, &CatalogId::Default, "react"), 2);
    }

    #[tokio::test]
    async fn test_sibling_package_json_invalidates_immediately_on_edit_and_delete() {
        let _guard = deps_core::fs_probe::snapshot_guard_async().await;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        write(&root, "packages/a/package.json", &pkg(REACT));
        write(&root, "apps/b/package.json", &pkg(REACT));
        write(&root, "package.json", r#"{"workspaces":["packages/*"]}"#);

        let cache = CatalogUsageCache::default();
        let spec = WorkspaceUsageSpec::SiblingPackageJson { root: root.clone() };
        let budget = Duration::from_secs(10);

        let first = cache.usage(&spec, budget).await.unwrap();
        assert_eq!(count(&first, &CatalogId::Default, "react"), 1);

        // Edit sibling package.json (length changes so FileStamp invalidates even within same tick).
        write(
            &root,
            "package.json",
            r#"{"workspaces":["packages/*","apps/*"]}"#,
        );
        let second = cache.usage(&spec, budget).await.unwrap();
        assert_eq!(count(&second, &CatalogId::Default, "react"), 2);

        // Delete sibling package.json -> FileStamp becomes None -> immediate invalidation to 0.
        fs::remove_file(root.join("package.json")).unwrap();
        let third = cache.usage(&spec, budget).await.unwrap();
        assert_eq!(count(&third, &CatalogId::Default, "react"), 0);
    }

    #[tokio::test]
    async fn test_cache_isolates_different_catalog_sources_at_same_root() {
        let _guard = deps_core::fs_probe::snapshot_guard_async().await;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        write(&root, "packages/a/package.json", &pkg(REACT));
        write(&root, "apps/b/package.json", &pkg(REACT));
        write(&root, "package.json", r#"{"workspaces":["packages/*"]}"#);

        let cache = CatalogUsageCache::default();
        let budget = Duration::from_secs(10);

        let pnpm = cache
            .usage(
                &WorkspaceUsageSpec::Direct {
                    source: CatalogSource::PnpmWorkspace,
                    members: members(&root, &["packages/*", "apps/*"]),
                },
                budget,
            )
            .await
            .unwrap();
        let yarn = cache
            .usage(
                &WorkspaceUsageSpec::SiblingPackageJson { root: root.clone() },
                budget,
            )
            .await
            .unwrap();
        let bun = cache
            .usage(
                &WorkspaceUsageSpec::Direct {
                    source: CatalogSource::PackageJson,
                    members: members(&root, &["apps/*"]),
                },
                budget,
            )
            .await
            .unwrap();

        assert_eq!(count(&pnpm, &CatalogId::Default, "react"), 2);
        assert_eq!(count(&yarn, &CatalogId::Default, "react"), 1);
        assert_eq!(count(&bun, &CatalogId::Default, "react"), 1);
    }

    #[tokio::test]
    async fn test_sibling_package_json_malformed_degrades_to_empty_globs() {
        let _guard = deps_core::fs_probe::snapshot_guard_async().await;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        write(&root, "packages/a/package.json", &pkg(REACT));
        write(&root, "package.json", "{ not valid json");

        let cache = CatalogUsageCache::default();
        let index = cache
            .usage(
                &WorkspaceUsageSpec::SiblingPackageJson { root },
                Duration::from_secs(10),
            )
            .await
            .unwrap();
        assert_eq!(count(&index, &CatalogId::Default, "react"), 0);
        assert_eq!(index.completeness(), Completeness::Complete);
    }

    #[cfg(unix)]
    #[test]
    fn test_symlinked_members_and_directories_are_skipped() {
        let outer = tempfile::tempdir().unwrap();
        let root = outer.path().join("ws");
        write(&root, "packages/real/package.json", &pkg(REACT));
        write(outer.path(), "target-dir/package.json", &pkg(REACT));
        write(outer.path(), "target-file.json", &pkg(REACT));
        std::os::unix::fs::symlink(
            outer.path().join("target-dir"),
            root.join("packages/linked-dir"),
        )
        .unwrap();
        fs::create_dir_all(root.join("packages/linked-file")).unwrap();
        std::os::unix::fs::symlink(
            outer.path().join("target-file.json"),
            root.join("packages/linked-file/package.json"),
        )
        .unwrap();
        let index = CatalogUsageIndex::build(&members(&root, &["packages/*", "packages/**"]));
        assert_eq!(count(&index, &CatalogId::Default, "react"), 1);
    }
}
