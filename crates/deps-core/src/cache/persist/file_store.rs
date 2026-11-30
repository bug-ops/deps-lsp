//! The single disk boundary of the persisted registry cache (spec 051).
//!
//! Every read and write of an entry file goes through [`FileStore`], which owns the rules that
//! need the file itself: the same-handle owner check, newest-validation-wins and restamping.
//! All methods block and belong on a blocking thread.

use super::dir::{CacheDir, DiskTierError, PruneReport, StoreDir, entry_file_trusted};
use super::format::{EntryFingerprint, MAX_ENTRY_FILE_BYTES, PersistedEntry};
use super::freshness::ValidatedAt;
use super::key::PersistKey;
use crate::fs_probe::{
    AtomicWrite, FileMode, open_for_restamp, read_capped_no_follow_with_metadata,
    write_atomic_bytes_with,
};
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

#[cfg(test)]
use std::sync::Mutex;
#[cfg(test)]
use std::sync::atomic::{AtomicUsize, Ordering};
#[cfg(test)]
use std::time::Duration;

/// What a write operation did to the entry file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WriteResult {
    /// The full entry was written.
    Written,
    /// Only the modification time was advanced.
    Restamped,
    /// The file on disk is newer or not trusted, so it was left alone.
    Skipped,
}

enum Existing {
    Missing,
    Replaceable(File),
    /// Validated after the pending operation.
    Newer,
    /// Not a regular file private to this user, so never read.
    Untrusted,
}

/// Test seams for slow reads, failing writes and counting disk accesses.
#[cfg(test)]
#[derive(Debug, Default)]
pub(in crate::cache) struct StoreSeams {
    pub(in crate::cache) accesses: AtomicUsize,
    pub(in crate::cache) open_delay: Mutex<Option<Duration>>,
    pub(in crate::cache) read_delay: Mutex<Option<Duration>>,
    pub(in crate::cache) write_error: Mutex<Option<io::ErrorKind>>,
}

/// Entry files of one verified store directory.
#[derive(Debug)]
pub(super) struct FileStore {
    dir: StoreDir,
    #[cfg(test)]
    pub(super) seams: std::sync::Arc<StoreSeams>,
}

impl FileStore {
    /// Establishes the store directory below `root`.
    ///
    /// # Errors
    ///
    /// Whatever [`CacheDir`] reports when the directory cannot be used.
    pub(super) fn open(
        root: &CacheDir,
        #[cfg(test)] seams: std::sync::Arc<StoreSeams>,
    ) -> Result<Self, DiskTierError> {
        #[cfg(test)]
        {
            let delay = *seams.open_delay.lock().expect("seam lock");
            if let Some(delay) = delay {
                std::thread::sleep(delay);
            }
        }
        Ok(Self {
            dir: root.open_resolved()?,
            #[cfg(test)]
            seams,
        })
    }

    /// Re-checks the directory chain, which a writable cache root would let others swap.
    ///
    /// # Errors
    ///
    /// [`DiskTierError::InsecureDirectory`] or [`DiskTierError::Io`].
    pub(super) fn verify(&self) -> Result<(), DiskTierError> {
        self.dir.verify()
    }

    /// Reads the trusted entry stored for `key` with its last-validation time.
    ///
    /// A corrupt file is deleted; every failure is a miss.
    pub(super) fn get(&self, key: &PersistKey) -> Option<(PersistedEntry, ValidatedAt)> {
        self.note_access();
        #[cfg(test)]
        {
            let delay = *self.seams.read_delay.lock().expect("seam lock");
            if let Some(delay) = delay {
                std::thread::sleep(delay);
            }
        }
        let path = self.path_of(key);
        let (bytes, meta) =
            match read_capped_no_follow_with_metadata(&path, MAX_ENTRY_FILE_BYTES as u64) {
                Ok(Some(read)) => read,
                Ok(None) => return None,
                Err(error) => {
                    if error.kind() != io::ErrorKind::NotFound {
                        tracing::debug!(kind = ?error.kind(), "disk cache entry unreadable");
                    }
                    return None;
                }
            };
        if !entry_file_trusted(&meta, self.dir.trust()) {
            tracing::debug!("disk cache entry is not private to the current user");
            return None;
        }
        let validated_at = ValidatedAt::new(meta.modified().ok()?);
        match PersistedEntry::decode(&bytes, key) {
            Ok(entry) => Some((entry, validated_at)),
            Err(error) => {
                // Never `%error`: a header error quotes the file content (#2142).
                tracing::debug!(reason = error.variant_name(), "disk cache entry rejected");
                if error.is_corruption()
                    && let Err(error) = remove_if_present(&path)
                {
                    tracing::debug!(kind = ?error.kind(), "cannot delete a corrupt entry");
                }
                None
            }
        }
    }

    /// Writes `entry` stamped `validated_at`, unless the file on disk is newer. A file that is
    /// not trusted is never read, so it is replaced like a missing one.
    ///
    /// # Errors
    ///
    /// Any I/O failure of the check or the atomic write.
    pub(super) fn put_if_newer(
        &self,
        key: &PersistKey,
        entry: &PersistedEntry,
        validated_at: ValidatedAt,
    ) -> io::Result<WriteResult> {
        self.note_access();
        let path = self.path_of(key);
        match self.existing(&path, validated_at.time())? {
            Existing::Newer => return Ok(WriteResult::Skipped),
            Existing::Missing => {}
            Existing::Replaceable(handle) => drop(handle),
            // The atomic write refuses a symlinked target, so the name is freed first.
            Existing::Untrusted => remove_if_present(&path)?,
        }
        self.write(&path, entry, validated_at)
    }

    /// Advances the stamp of the file holding exactly `entry`, header and body, else writes
    /// `entry`.
    ///
    /// # Errors
    ///
    /// Any I/O failure of the check, the restamp or the atomic write.
    pub(super) fn restamp_if_matches(
        &self,
        key: &PersistKey,
        entry: &PersistedEntry,
        validated_at: ValidatedAt,
    ) -> io::Result<WriteResult> {
        self.note_access();
        let path = self.path_of(key);
        match self.existing(&path, validated_at.time())? {
            Existing::Newer | Existing::Untrusted => return Ok(WriteResult::Skipped),
            Existing::Missing => {}
            Existing::Replaceable(mut handle) => {
                if holds(&mut handle, entry)? {
                    #[cfg(test)]
                    self.injected_write_error()?;
                    handle.set_modified(validated_at.time())?;
                    return Ok(WriteResult::Restamped);
                }
            }
        }
        self.write(&path, entry, validated_at)
    }

    /// Deletes the entry for `key` unless it was validated after `validated_at`.
    ///
    /// # Errors
    ///
    /// Any I/O failure other than the file being absent.
    pub(super) fn remove_if_not_newer(
        &self,
        key: &PersistKey,
        validated_at: ValidatedAt,
    ) -> io::Result<()> {
        self.note_access();
        let path = self.path_of(key);
        match self.existing(&path, validated_at.time())? {
            Existing::Newer | Existing::Untrusted | Existing::Missing => Ok(()),
            Existing::Replaceable(handle) => {
                drop(handle);
                remove_if_present(&path)
            }
        }
    }

    /// Bounds the store by age, file count and size.
    ///
    /// # Errors
    ///
    /// See [`StoreDir::prune`].
    pub(super) fn prune(&self, now: SystemTime) -> Result<PruneReport, DiskTierError> {
        self.note_access();
        self.dir.prune(now)
    }

    fn path_of(&self, key: &PersistKey) -> PathBuf {
        self.dir.path().join(key.file_name())
    }

    fn existing(&self, path: &Path, validated_at: SystemTime) -> io::Result<Existing> {
        match open_for_restamp(path) {
            Ok(handle) => {
                let meta = handle.metadata()?;
                Ok(if !entry_file_trusted(&meta, self.dir.trust()) {
                    Existing::Untrusted
                } else if meta.modified()? > validated_at {
                    Existing::Newer
                } else {
                    Existing::Replaceable(handle)
                })
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Existing::Missing),
            Err(error) if error.kind() == io::ErrorKind::InvalidInput => Ok(Existing::Untrusted),
            Err(error) => Err(error),
        }
    }

    fn write(
        &self,
        path: &Path,
        entry: &PersistedEntry,
        validated_at: ValidatedAt,
    ) -> io::Result<WriteResult> {
        #[cfg(test)]
        self.injected_write_error()?;
        let options = AtomicWrite {
            mode: FileMode::OwnerOnly,
            modified: Some(validated_at.time()),
        };
        write_atomic_bytes_with(path, &entry.encode(), options)?;
        Ok(WriteResult::Written)
    }

    #[cfg(test)]
    fn injected_write_error(&self) -> io::Result<()> {
        let injected = *self.seams.write_error.lock().expect("seam lock");
        match injected {
            Some(kind) => Err(kind.into()),
            None => Ok(()),
        }
    }

    #[cfg_attr(
        not(test),
        expect(clippy::unused_self, reason = "counts only in tests")
    )]
    fn note_access(&self) {
        #[cfg(test)]
        self.seams.accesses.fetch_add(1, Ordering::SeqCst);
    }
}

/// Whether `file` stores exactly the header and body of `entry`. The header's length and
/// checksum only describe the body, so the body itself is compared too.
fn holds(file: &mut File, entry: &PersistedEntry) -> io::Result<bool> {
    if EntryFingerprint::from_reader(&mut *file).ok() != Some(entry.fingerprint()) {
        return Ok(false);
    }
    let body = entry.body();
    let mut stored = Vec::with_capacity(body.len() + 1);
    // One byte past the expected length, so a longer file does not compare equal.
    file.take(body.len() as u64 + 1).read_to_end(&mut stored)?;
    Ok(stored == body)
}

fn remove_if_present(path: &Path) -> io::Result<()> {
    match std::fs::remove_file(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}
