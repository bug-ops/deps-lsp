//! Which trust tier a config file reachable at two levels belongs to (#2475).
//!
//! Project policy, shared by every ecosystem that has both an ancestor walk and a user-level
//! config file: **a file named by an operator location is operator-owned, and is read once, at
//! the operator tier.** The ancestor walk drops its own copy.
//!
//! Provenance is decided by how the operator locates the file ([`OperatorPath`]), not by how a
//! workspace walk happens to reach it. A repository cannot redirect an operator location, and a
//! repository symlink that points at the operator's file only yields the operator's own content,
//! so it gains no trust. The opposite choice would silently drop the operator's own credentials
//! and trusted registries for every project below the file.

use std::path::{Path, PathBuf};

use crate::config_trust::OperatorPath;
use crate::fs_probe;

/// The identities of the operator-owned files, resolved once per config resolution.
///
/// # Examples
///
/// ```
/// use deps_core::config_dedupe::OperatorFiles;
///
/// // No operator file: the walk keeps everything it finds.
/// let operator = OperatorFiles::new([]);
/// assert!(!operator.claims(std::path::Path::new(".")));
/// ```
#[derive(Debug, Default)]
pub struct OperatorFiles(Vec<PathBuf>);

impl OperatorFiles {
    /// Resolves `paths`; one that does not exist claims nothing.
    #[must_use]
    pub fn new<'a>(paths: impl IntoIterator<Item = &'a OperatorPath>) -> Self {
        Self(
            paths
                .into_iter()
                .filter_map(|path| fs_probe::canonicalize(path.as_path()).ok())
                .collect(),
        )
    }

    /// Whether `candidate` is one of the operator's files (symlinks resolved), so an ancestor
    /// walk must not read it as project configuration.
    #[must_use]
    pub fn claims(&self, candidate: &Path) -> bool {
        !self.0.is_empty()
            && fs_probe::canonicalize(candidate).is_ok_and(|real| self.0.contains(&real))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claims_the_operator_file_and_links_to_it_only() {
        let dir = tempfile::tempdir().unwrap();
        let user = dir.path().join("user");
        let other = dir.path().join("other");
        std::fs::write(&user, "").unwrap();
        std::fs::write(&other, "").unwrap();
        let operator = OperatorFiles::new([&OperatorPath::for_test(&user)]);

        assert!(operator.claims(&user));
        assert!(operator.claims(&dir.path().join("./user")));
        assert!(!operator.claims(&other));
        assert!(!operator.claims(&dir.path().join("missing")));
        #[cfg(unix)]
        {
            let link = dir.path().join("link");
            std::os::unix::fs::symlink(&user, &link).unwrap();
            assert!(operator.claims(&link));
        }
    }
}
