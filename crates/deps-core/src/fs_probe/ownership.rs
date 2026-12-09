//! Who owns a path, relative to the user running the process.

use std::path::Path;

/// The owner of a path compared with the effective user of this process.
///
/// # Examples
///
/// ```
/// use deps_core::fs_probe::{Ownership, owner_of};
///
/// let owner = owner_of(&std::env::temp_dir());
/// assert_ne!(owner, Ownership::Unknown, "the temporary directory exists");
/// let missing = owner_of(std::path::Path::new("/no/such/path"));
/// assert!(missing == Ownership::Unknown || missing == Ownership::Unsupported);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ownership {
    /// The effective user of this process owns the path.
    Process,
    /// Another user owns the path.
    Other,
    /// The path could not be inspected (Unix only).
    Unknown,
    /// The platform has no owner id to compare, as on Windows.
    Unsupported,
}

impl Ownership {
    /// Compares the owner id of a path with the effective user id of the process.
    #[cfg(unix)]
    const fn of_ids(owner: u32, process: u32) -> Self {
        if owner == process {
            Self::Process
        } else {
            Self::Other
        }
    }
}

/// The [`Ownership`] of `path`; symlinks are followed.
///
/// Unlike [`std::fs::metadata`] alone this never answers "same user" on an error: an
/// uninspectable path is [`Ownership::Unknown`] and a platform without owner ids is
/// [`Ownership::Unsupported`], so the caller picks the safe side explicitly.
#[must_use]
#[cfg_attr(
    not(unix),
    expect(
        unused_variables,
        reason = "owner ids are compared on Unix only; elsewhere the answer is fixed"
    )
)]
pub fn owner_of(path: &Path) -> Ownership {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;

        match super::metadata(path) {
            Ok(metadata) => Ownership::of_ids(metadata.uid(), rustix::process::geteuid().as_raw()),
            Err(_) => Ownership::Unknown,
        }
    }
    #[cfg(not(unix))]
    Ownership::Unsupported
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn ids_decide_between_process_and_other() {
        assert_eq!(Ownership::of_ids(501, 501), Ownership::Process);
        assert_eq!(Ownership::of_ids(0, 501), Ownership::Other);
    }

    #[test]
    fn a_directory_created_by_the_process_belongs_to_it() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(owner_of(dir.path()), Ownership::Process);
        assert_eq!(owner_of(&dir.path().join("missing")), Ownership::Unknown);
    }

    #[test]
    fn the_root_directory_belongs_to_another_user_unless_run_as_root() {
        let owner = owner_of(Path::new("/"));
        if rustix::process::geteuid().is_root() {
            assert_eq!(owner, Ownership::Process);
        } else {
            assert_eq!(owner, Ownership::Other);
        }
    }
}
