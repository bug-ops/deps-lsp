//! Test-only helper that makes a directory unreadable, or says why it cannot.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// A directory whose permissions were cleared and are restored on drop.
#[derive(Debug)]
pub struct DeniedDirectory {
    dir: PathBuf,
}

impl Drop for DeniedDirectory {
    fn drop(&mut self) {
        // Best effort: a failed restore only leaves a temporary directory behind.
        if let Err(error) =
            std::fs::set_permissions(&self.dir, std::fs::Permissions::from_mode(0o755))
        {
            eprintln!("could not restore {}: {error}", self.dir.display());
        }
    }
}

/// Clears the permissions of `dir` and returns a guard that restores them.
///
/// Returns `None` after printing why the test cannot run: the permissions cannot be changed, or
/// the process still reads the directory (running as root, or on a filesystem that ignores
/// modes), so any assertion about an unreadable directory would be vacuous.
///
/// # Examples
///
/// ```
/// use deps_core::fs_probe::deny_read;
///
/// let dir = tempfile::tempdir()?;
/// let denied = deny_read(dir.path());
/// assert_eq!(denied.is_some(), std::fs::read_dir(dir.path()).is_err());
/// # Ok::<(), std::io::Error>(())
/// ```
#[must_use]
pub fn deny_read(dir: &Path) -> Option<DeniedDirectory> {
    if let Err(error) = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o000)) {
        eprintln!(
            "skipping: cannot clear permissions of {}: {error}",
            dir.display()
        );
        return None;
    }
    let denied = DeniedDirectory {
        dir: dir.to_path_buf(),
    };
    if std::fs::read_dir(dir).is_ok() {
        eprintln!(
            "skipping: {} is still readable with mode 000 (running as root?)",
            dir.display()
        );
        return None;
    }
    Some(denied)
}
