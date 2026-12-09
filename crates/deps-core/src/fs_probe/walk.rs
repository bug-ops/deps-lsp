//! The bounded directory walk every ecosystem crate's traversal goes through (#2530).
//!
//! [`read_dir_bounded`](super::read_dir_bounded) lists one directory; this module adds the
//! traversal around it: a breadth-first queue with a directory budget, an explicit
//! [`SymlinkPolicy`] (symlinks are never followed) and the shared prune denylist. Everything the
//! walk could not see ends up in a [`WalkGaps`] value that is `#[must_use]` and warns when it is
//! dropped with gaps nobody looked at, so an unreadable or truncated listing is not lost silently.

use std::collections::VecDeque;
use std::ffi::OsStr;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use super::{DirListing, EntryKind, ListedEntry, PRUNED_WALK_DIRECTORIES, metadata};

/// Gaps kept per walk; further ones only raise [`WalkGaps::overflowed`].
const MAX_RECORDED_GAPS: usize = 256;

/// Whether `name` is one of [`PRUNED_WALK_DIRECTORIES`].
///
/// # Examples
///
/// ```
/// use deps_core::fs_probe::is_pruned_directory_name;
/// use std::ffi::OsStr;
///
/// assert!(is_pruned_directory_name(OsStr::new("node_modules")));
/// assert!(!is_pruned_directory_name(OsStr::new("src")));
/// ```
#[must_use]
pub fn is_pruned_directory_name(name: &OsStr) -> bool {
    PRUNED_WALK_DIRECTORIES
        .iter()
        .any(|pruned| name == OsStr::new(pruned))
}

/// Whether `name` is a hidden (dot-prefixed) entry name.
#[must_use]
pub fn is_hidden_name(name: &OsStr) -> bool {
    name.as_encoded_bytes().first() == Some(&b'.')
}

/// What a walk does with a symlink entry. A symlink is never followed under either policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SymlinkPolicy {
    /// Drop symlinks silently.
    Ignore,
    /// Leave symlinks in the listing for the caller, which must skip or report each one through
    /// [`BoundedWalk::record_symlink`] and never [`BoundedWalk::descend`] into it.
    PassThrough,
    /// Record a [`WalkGap::Symlink`] for every visible (not hidden, not pruned) symlink that
    /// resolves to a directory, since sources may sit behind it.
    ReportDirectories,
}

/// The bounds of one [`BoundedWalk`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WalkLimits {
    /// Directories listed before the walk stops with a [`WalkGap::Budget`].
    pub max_directories: usize,
    /// Entries read per directory before its listing is truncated.
    pub max_entries_per_directory: usize,
}

/// Something a walk could not see.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WalkGap {
    /// `dir`, or one of its entries, could not be read. A directory that does not exist is no
    /// gap.
    Unreadable {
        /// The directory.
        dir: PathBuf,
        /// The last error kind seen.
        kind: ErrorKind,
    },
    /// `dir` holds more entries than the per-directory cap.
    Truncated {
        /// The directory.
        dir: PathBuf,
    },
    /// A symlink that was not followed.
    Symlink {
        /// The symlink.
        path: PathBuf,
    },
    /// A bound ran out while `dir` was still to be walked or listed.
    Budget {
        /// The directory the walk stopped at.
        dir: PathBuf,
    },
}

/// Everything a walk or listing could not see.
///
/// Empty means the walk was complete. The value is `#[must_use]`: consume it with
/// [`Self::require_complete`], [`Self::warn`], [`Self::into_gaps`] or inspect it with
/// [`Self::is_empty`]. A value that holds gaps and is dropped without any of these logs a
/// warning, so binding it to `_` does not hide them.
///
/// # Examples
///
/// ```
/// use deps_core::fs_probe::{BoundedWalk, SymlinkPolicy, WalkLimits};
///
/// let limits = WalkLimits { max_directories: 4, max_entries_per_directory: 16 };
/// let mut walk = BoundedWalk::new("/no/such/dir".into(), (), limits, SymlinkPolicy::Ignore);
/// while walk.next_directory().is_some() {}
/// assert!(walk.finish().is_empty());
/// ```
#[derive(Debug, Default, Clone, PartialEq, Eq)]
#[must_use = "a walk's gaps must be handled; dropping them hides unreadable or truncated directories"]
pub struct WalkGaps {
    gaps: Vec<WalkGap>,
    overflowed: bool,
    inspected: Inspected,
}

/// Whether anyone looked at a [`WalkGaps`]; ignored by equality and copied by `clone`.
#[derive(Debug, Default)]
struct Inspected(AtomicBool);

impl Inspected {
    fn mark(&self) {
        self.0.store(true, Ordering::Relaxed);
    }

    fn is_marked(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }
}

impl Clone for Inspected {
    fn clone(&self) -> Self {
        Self(AtomicBool::new(self.is_marked()))
    }
}

impl PartialEq for Inspected {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for Inspected {}

impl Drop for WalkGaps {
    fn drop(&mut self) {
        if !self.inspected.is_marked() && (!self.gaps.is_empty() || self.overflowed) {
            tracing::warn!(
                gaps = self.gaps.len(),
                overflowed = self.overflowed,
                "directory walk gaps dropped without being handled"
            );
        }
    }
}

impl WalkGaps {
    fn push(&mut self, gap: WalkGap) {
        if self.gaps.len() < MAX_RECORDED_GAPS {
            self.gaps.push(gap);
        } else {
            self.overflowed = true;
        }
    }

    /// Whether nothing was missed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inspected.mark();
        self.gaps.is_empty() && !self.overflowed
    }

    /// More gaps than were recorded occurred.
    #[must_use]
    pub fn overflowed(&self) -> bool {
        self.inspected.mark();
        self.overflowed
    }

    /// The recorded gaps, in the order they were found.
    #[must_use]
    pub fn as_slice(&self) -> &[WalkGap] {
        self.inspected.mark();
        &self.gaps
    }

    /// Whether a directory, or an entry of one, could not be read.
    #[must_use]
    pub fn any_unreadable(&self) -> bool {
        self.inspected.mark();
        self.gaps
            .iter()
            .any(|gap| matches!(gap, WalkGap::Unreadable { .. }))
    }

    /// The recorded gaps, consuming the value.
    #[must_use]
    pub fn into_gaps(mut self) -> Vec<WalkGap> {
        self.inspected.mark();
        std::mem::take(&mut self.gaps)
    }

    /// Adds the gaps of `other`.
    pub fn merge(&mut self, mut other: Self) {
        other.inspected.mark();
        self.overflowed |= other.overflowed;
        for gap in std::mem::take(&mut other.gaps) {
            self.push(gap);
        }
    }

    /// `Ok` for a complete walk, otherwise the gaps.
    ///
    /// # Errors
    ///
    /// Returns the gaps when the walk missed anything.
    pub fn require_complete(self) -> Result<(), Self> {
        if self.is_empty() { Ok(()) } else { Err(self) }
    }

    /// Logs every gap at `warn` level, naming `context`, for callers that can only degrade.
    pub fn warn(self, context: &str) {
        self.inspected.mark();
        for gap in &self.gaps {
            tracing::warn!(?gap, context, "directory walk incomplete");
        }
        if self.overflowed {
            tracing::warn!(
                context,
                "directory walk incomplete: further gaps not recorded"
            );
        }
    }
}

impl DirListing {
    /// Splits the listing into the entries read and what was missed.
    ///
    /// A directory that does not exist is no gap. `dir` names the listed directory in the gaps.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::fs_probe::read_dir_bounded;
    /// use std::path::Path;
    ///
    /// let dir = Path::new("/no/such/dir");
    /// let (entries, gaps) = read_dir_bounded(dir, 8).split(dir);
    /// assert!(entries.is_empty() && gaps.is_empty());
    /// ```
    pub fn split(self, dir: &Path) -> (Vec<ListedEntry>, WalkGaps) {
        let mut gaps = WalkGaps::default();
        if let Some(kind) = self.unreadable.filter(|kind| *kind != ErrorKind::NotFound) {
            gaps.push(WalkGap::Unreadable {
                dir: dir.to_path_buf(),
                kind,
            });
        }
        if self.truncated {
            gaps.push(WalkGap::Truncated {
                dir: dir.to_path_buf(),
            });
        }
        (self.entries, gaps)
    }
}

/// One directory handed out by [`BoundedWalk::next_directory`].
#[derive(Debug)]
pub struct WalkedDirectory<S> {
    /// The directory.
    pub dir: PathBuf,
    /// The state it was queued with.
    pub state: S,
    /// Its entries, symlinks removed (see [`SymlinkPolicy`]).
    pub entries: Vec<ListedEntry>,
}

/// A breadth-first walk bounded by [`WalkLimits`] that never follows a symlink.
///
/// The walk lists directories; the caller decides which child to descend into with
/// [`Self::descend`], carrying its own per-directory state `S`.
///
/// # Examples
///
/// ```
/// use deps_core::fs_probe::{BoundedWalk, EntryKind, SymlinkPolicy, WalkLimits};
///
/// let dir = tempfile::tempdir()?;
/// std::fs::create_dir_all(dir.path().join("a/b"))?;
/// let limits = WalkLimits { max_directories: 8, max_entries_per_directory: 8 };
/// let mut walk = BoundedWalk::new(dir.path().to_path_buf(), (), limits, SymlinkPolicy::Ignore);
/// let mut listed = 0;
/// while let Some(visit) = walk.next_directory() {
///     listed += 1;
///     for entry in visit.entries.into_iter().filter(|e| e.kind == EntryKind::Directory) {
///         walk.descend(entry.path, ());
///     }
/// }
/// assert_eq!(listed, 3);
/// assert!(walk.finish().is_empty());
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Debug)]
pub struct BoundedWalk<S> {
    pending: VecDeque<(PathBuf, S)>,
    limits: WalkLimits,
    symlinks: SymlinkPolicy,
    listed: usize,
    gaps: WalkGaps,
}

impl<S> BoundedWalk<S> {
    /// Starts a walk at `root`.
    pub fn new(root: PathBuf, state: S, limits: WalkLimits, symlinks: SymlinkPolicy) -> Self {
        Self {
            pending: VecDeque::from([(root, state)]),
            limits,
            symlinks,
            listed: 0,
            gaps: WalkGaps::default(),
        }
    }

    /// Lists the next queued directory, or `None` when the queue is empty or the directory
    /// budget ran out (recorded as [`WalkGap::Budget`]; the queue is then dropped).
    pub fn next_directory(&mut self) -> Option<WalkedDirectory<S>> {
        let (dir, state) = self.pending.pop_front()?;
        if self.listed >= self.limits.max_directories {
            self.gaps.push(WalkGap::Budget { dir });
            self.pending.clear();
            return None;
        }
        self.listed += 1;
        let (entries, gaps) =
            super::read_dir_bounded(&dir, self.limits.max_entries_per_directory).split(&dir);
        self.gaps.merge(gaps);
        let entries = entries
            .into_iter()
            .filter(|entry| self.keeps(entry))
            .collect();
        Some(WalkedDirectory {
            dir,
            state,
            entries,
        })
    }

    /// Whether `entry` stays in the listing; a symlink never does, but may be recorded.
    fn keeps(&mut self, entry: &ListedEntry) -> bool {
        if entry.kind != EntryKind::Symlink || self.symlinks == SymlinkPolicy::PassThrough {
            return true;
        }
        if self.symlinks == SymlinkPolicy::ReportDirectories
            && !is_hidden_name(&entry.name)
            && !is_pruned_directory_name(&entry.name)
            && metadata(&entry.path).is_ok_and(|target| target.is_dir())
        {
            self.record_symlink(&entry.path);
        }
        false
    }

    /// Queues `dir` to be listed after the directories queued before it.
    pub fn descend(&mut self, dir: PathBuf, state: S) {
        self.pending.push_back((dir, state));
    }

    /// Records a symlink the caller decided it cannot skip.
    pub fn record_symlink(&mut self, path: &Path) {
        self.gaps.push(WalkGap::Symlink {
            path: path.to_path_buf(),
        });
    }

    /// Records that a bound the caller enforces itself ran out at `dir`.
    pub fn record_budget(&mut self, dir: &Path) {
        self.gaps.push(WalkGap::Budget {
            dir: dir.to_path_buf(),
        });
    }

    /// Ends the walk and returns what it missed.
    pub fn finish(self) -> WalkGaps {
        self.gaps
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::assert_matches;

    const LIMITS: WalkLimits = WalkLimits {
        max_directories: 16,
        max_entries_per_directory: 16,
    };

    fn walker(root: &Path, limits: WalkLimits, symlinks: SymlinkPolicy) -> BoundedWalk<()> {
        BoundedWalk::new(root.to_path_buf(), (), limits, symlinks)
    }

    fn drain(walk: &mut BoundedWalk<()>) -> Vec<PathBuf> {
        let mut seen = Vec::new();
        while let Some(visit) = walk.next_directory() {
            for entry in &visit.entries {
                if entry.kind == EntryKind::Directory {
                    walk.descend(entry.path.clone(), ());
                }
            }
            seen.push(visit.dir);
        }
        seen
    }

    #[test]
    fn a_missing_root_is_no_gap() {
        let mut walk = walker(Path::new("/no/such/dir"), LIMITS, SymlinkPolicy::Ignore);
        assert_eq!(drain(&mut walk).len(), 1);
        assert!(walk.finish().is_empty());
    }

    #[test]
    fn the_directory_budget_is_a_gap_and_stops_the_walk() {
        let dir = tempfile::tempdir().unwrap();
        for name in ["a", "b", "c"] {
            std::fs::create_dir(dir.path().join(name)).unwrap();
        }
        let limits = WalkLimits {
            max_directories: 2,
            ..LIMITS
        };
        let mut walk = walker(dir.path(), limits, SymlinkPolicy::Ignore);
        assert_eq!(drain(&mut walk).len(), 2);
        let gaps = walk.finish().into_gaps();
        assert_matches!(gaps.as_slice(), [WalkGap::Budget { .. }]);
    }

    #[test]
    fn a_truncated_listing_is_a_gap() {
        let dir = tempfile::tempdir().unwrap();
        for name in ["a", "b", "c"] {
            std::fs::write(dir.path().join(name), "").unwrap();
        }
        let limits = WalkLimits {
            max_entries_per_directory: 2,
            ..LIMITS
        };
        let mut walk = walker(dir.path(), limits, SymlinkPolicy::Ignore);
        drain(&mut walk);
        let gaps = walk.finish();
        assert_matches!(
            gaps.as_slice(),
            [WalkGap::Truncated { dir: truncated }] if truncated == dir.path()
        );
        assert!(!gaps.any_unreadable());
        assert!(gaps.require_complete().is_err());
    }

    #[test]
    fn a_complete_walk_requires_nothing_more() {
        let dir = tempfile::tempdir().unwrap();
        let mut walk = walker(dir.path(), LIMITS, SymlinkPolicy::Ignore);
        drain(&mut walk);
        assert_eq!(walk.finish().require_complete(), Ok(()));
    }

    #[test]
    fn gaps_count_as_handled_only_once_looked_at() {
        let with_gap = || {
            let mut gaps = WalkGaps::default();
            gaps.push(WalkGap::Budget {
                dir: PathBuf::from("d"),
            });
            gaps
        };
        let untouched = with_gap();
        assert!(!untouched.inspected.is_marked());

        let looked_at: [fn(&WalkGaps) -> bool; 4] = [
            WalkGaps::is_empty,
            WalkGaps::overflowed,
            WalkGaps::any_unreadable,
            |gaps| gaps.as_slice().is_empty(),
        ];
        for look in looked_at {
            let gaps = with_gap();
            look(&gaps);
            assert!(gaps.inspected.is_marked());
        }

        let mut merged = WalkGaps::default();
        merged.merge(with_gap());
        assert!(!merged.inspected.is_marked(), "the target stays unlooked");
        assert_eq!(merged.clone().into_gaps().len(), 1);
    }

    #[test]
    fn gaps_merge_and_overflow_past_the_recorded_cap() {
        let mut gaps = WalkGaps::default();
        for index in 0..=MAX_RECORDED_GAPS {
            gaps.push(WalkGap::Budget {
                dir: PathBuf::from(index.to_string()),
            });
        }
        assert!(gaps.overflowed());
        assert_eq!(gaps.as_slice().len(), MAX_RECORDED_GAPS);

        let mut merged = WalkGaps::default();
        merged.merge(gaps);
        assert!(merged.overflowed() && !merged.is_empty());
        // Logging an overflowed set must not panic or recurse.
        merged.warn("test");
    }

    #[cfg(unix)]
    fn symlink_fixture() -> (tempfile::TempDir, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("real")).unwrap();
        std::os::unix::fs::symlink(elsewhere.path(), dir.path().join("link")).unwrap();
        std::os::unix::fs::symlink(elsewhere.path(), dir.path().join("node_modules")).unwrap();
        std::os::unix::fs::symlink(elsewhere.path(), dir.path().join(".hidden")).unwrap();
        std::fs::write(dir.path().join("file"), "").unwrap();
        std::os::unix::fs::symlink(dir.path().join("file"), dir.path().join("file_link")).unwrap();
        (dir, elsewhere)
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_directories_are_reported_under_the_policy_and_never_followed() {
        let (dir, _elsewhere) = symlink_fixture();
        for (policy, reported) in [
            (SymlinkPolicy::Ignore, 0),
            (SymlinkPolicy::ReportDirectories, 1),
        ] {
            let mut walk = walker(dir.path(), LIMITS, policy);
            let seen = drain(&mut walk);
            assert_eq!(
                seen.len(),
                2,
                "{policy:?}: only the real directory is entered"
            );
            let gaps = walk.finish().into_gaps();
            assert_eq!(gaps.len(), reported, "{policy:?}");
            if reported == 1 {
                assert_eq!(
                    gaps[0],
                    WalkGap::Symlink {
                        path: dir.path().join("link")
                    }
                );
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn pass_through_leaves_symlinks_to_the_caller() {
        let (dir, _elsewhere) = symlink_fixture();
        let mut walk = walker(dir.path(), LIMITS, SymlinkPolicy::PassThrough);
        let visit = walk.next_directory().unwrap();
        let mut links: Vec<_> = visit
            .entries
            .iter()
            .filter(|entry| entry.kind == EntryKind::Symlink)
            .map(|entry| entry.name.to_string_lossy().into_owned())
            .collect();
        links.sort();
        assert_eq!(links, [".hidden", "file_link", "link", "node_modules"]);
        assert!(
            walk.finish().is_empty(),
            "the caller decides what to report"
        );
    }

    #[cfg(unix)]
    #[test]
    fn an_unreadable_directory_is_a_gap() {
        let dir = tempfile::tempdir().unwrap();
        let locked = dir.path().join("locked");
        std::fs::create_dir(&locked).unwrap();
        let Some(_denied) = crate::fs_probe::deny_read(&locked) else {
            return;
        };
        let mut walk = walker(dir.path(), LIMITS, SymlinkPolicy::Ignore);
        drain(&mut walk);
        let gaps = walk.finish();
        assert!(gaps.any_unreadable());
        assert_matches!(
            gaps.as_slice(),
            [WalkGap::Unreadable { dir: unreadable, .. }] if *unreadable == locked
        );
    }
}
