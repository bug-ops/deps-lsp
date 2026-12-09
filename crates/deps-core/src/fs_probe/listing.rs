//! The bounded directory listing every directory walk goes through (#2469).
//!
//! Walks differ in what they descend into and in what a gap means to them (fail closed, warn),
//! so this module only lists one directory. What it could not see is part of the result, so a
//! caller cannot drop it unnoticed.

use std::ffi::OsString;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

/// What a directory entry is, without following symlinks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    /// A directory.
    Directory,
    /// A regular file.
    File,
    /// A symlink, whatever it points to.
    Symlink,
    /// A FIFO, socket or device.
    Other,
}

/// One entry of a [`DirListing`].
#[derive(Debug, Clone)]
pub struct ListedEntry {
    /// The directory joined with [`Self::name`].
    pub path: PathBuf,
    /// The entry's file name.
    pub name: OsString,
    /// What the entry is.
    pub kind: EntryKind,
}

/// The entries of one directory and what the listing missed; read it with [`Self::split`].
#[derive(Debug, Default)]
pub struct DirListing {
    /// The entries read, in the filesystem's order.
    pub(super) entries: Vec<ListedEntry>,
    /// Set when the directory, or one of its entries, could not be read; the last such error.
    pub(super) unreadable: Option<ErrorKind>,
    /// More entries exist past the cap.
    pub(super) truncated: bool,
}

/// Lists at most `max_entries` entries of `dir`.
///
/// # Examples
///
/// ```
/// use deps_core::fs_probe::read_dir_bounded;
///
/// let dir = std::path::Path::new("/no/such/dir");
/// let (entries, gaps) = read_dir_bounded(dir, 10).split(dir);
/// assert!(entries.is_empty() && gaps.is_empty(), "a missing directory is no gap");
/// ```
#[must_use]
pub fn read_dir_bounded(dir: &Path, max_entries: usize) -> DirListing {
    #[cfg(any(test, feature = "test-util"))]
    super::counting::record_listing();
    let mut listing = DirListing::default();
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) => {
            listing.unreadable = Some(error.kind());
            return listing;
        }
    };
    for (index, entry) in entries.enumerate() {
        if index >= max_entries {
            listing.truncated = true;
            break;
        }
        match entry.and_then(|entry| entry.file_type().map(|kind| (entry, kind))) {
            Ok((entry, kind)) => {
                let kind = if kind.is_symlink() {
                    EntryKind::Symlink
                } else if kind.is_dir() {
                    EntryKind::Directory
                } else if kind.is_file() {
                    EntryKind::File
                } else {
                    EntryKind::Other
                };
                listing.entries.push(ListedEntry {
                    path: entry.path(),
                    name: entry.file_name(),
                    kind,
                });
            }
            Err(error) => listing.unreadable = Some(error.kind()),
        }
    }
    listing
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_listing_reports_kinds_and_truncation() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("d")).unwrap();
        std::fs::write(dir.path().join("f"), "").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(dir.path(), dir.path().join("l")).unwrap();

        let (listing, probes) = crate::fs_probe::measure(|| read_dir_bounded(dir.path(), 10));

        assert_eq!(probes.listings, 1);
        assert!(!listing.truncated && listing.unreadable.is_none());
        let kind_of = |name: &str| {
            listing
                .entries
                .iter()
                .find(|entry| entry.name == name)
                .map(|entry| entry.kind)
        };
        assert_eq!(kind_of("d"), Some(EntryKind::Directory));
        assert_eq!(kind_of("f"), Some(EntryKind::File));
        #[cfg(unix)]
        assert_eq!(kind_of("l"), Some(EntryKind::Symlink));
        let capped = read_dir_bounded(dir.path(), 1);
        assert!(capped.truncated);
        assert_eq!(capped.entries.len(), 1);
    }
}
