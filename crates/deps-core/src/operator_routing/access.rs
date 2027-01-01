//! What an operator route needs to look for logins: the workspace it must keep out of that
//! search, and what is shared between lookups (#2666).

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use super::credentials::NetrcFile;
use super::keyring::KeyringCache;
use crate::config_trust::OperatorPath;
use crate::lsp_helpers::exemption::WorkspaceRoots;
use crate::mtime_cache::MtimeFileCache;

/// Whether a password prompt of the `keyring` program can be answered.
///
/// # Examples
///
/// ```
/// use deps_core::operator_routing::LoginPrompts;
///
/// assert_ne!(LoginPrompts::Answerable, LoginPrompts::Unanswerable);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginPrompts {
    /// An editor session a person attends: a tool's default use of the keyring is honored.
    Answerable,
    /// A command line or a pipeline: only a keyring the operator turned on is asked.
    Unanswerable,
}

/// The folders the checked projects are opened in, from which no credential may be read and no
/// program run. Clones share them.
///
/// Until [`set`](Self::set) is called, no `keyring` program starts.
///
/// # Examples
///
/// ```
/// use deps_core::operator_routing::WorkspaceFolders;
///
/// let folders = WorkspaceFolders::default();
/// let clone = folders.clone();
/// assert!(folders.set(Vec::new()));
/// assert!(!clone.set(Vec::new()));
/// ```
#[derive(Debug, Clone, Default)]
pub struct WorkspaceFolders(Arc<Folders>);

#[derive(Debug, Default)]
struct Folders {
    opened: OnceLock<Vec<PathBuf>>,
    judged: Mutex<BTreeSet<PathBuf>>,
}

impl WorkspaceFolders {
    /// Stores the opened folders, an empty list when there is none; `false` when they are
    /// already stored, which keeps the first ones.
    pub fn set(&self, folders: Vec<PathBuf>) -> bool {
        self.0.opened.set(folders).is_ok()
    }

    /// Records the directory of a project whose route was judged.
    pub(super) fn note_project(&self, dir: &Path) {
        self.0
            .judged
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(dir.to_path_buf());
    }

    /// The directories no credential may come from: the opened folders, every judged project and
    /// the working directory. `None` while nothing says where the projects are.
    pub(super) fn workspace(&self, home: Option<&OperatorPath>) -> Option<Workspace> {
        let opened = self.0.opened.get()?;
        let mut dirs = opened.clone();
        dirs.extend(
            self.0
                .judged
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .iter()
                .cloned(),
        );
        if dirs.is_empty() {
            return None;
        }
        let own = std::env::current_dir().ok();
        let roots = WorkspaceRoots::new(dirs.iter().chain(own.as_ref()).cloned(), home);
        Some(Workspace {
            roots,
            dirs: dirs.into_iter().chain(own).collect(),
            home: home.cloned(),
        })
    }
}

/// A snapshot of [`WorkspaceFolders`].
#[derive(Debug, Clone)]
pub(super) struct Workspace {
    roots: WorkspaceRoots,
    dirs: Vec<PathBuf>,
    home: Option<OperatorPath>,
}

impl Workspace {
    pub(super) fn home(&self) -> Option<&Path> {
        self.home.as_ref().map(OperatorPath::as_path)
    }

    /// Whether `path` lies in the workspace, by its own spelling or by what it resolves to.
    pub(super) fn contains(&self, path: &Path) -> bool {
        path.components()
            .any(|component| matches!(component, Component::ParentDir))
            || self.roots.contains(path)
    }

    /// Whether nothing may be run or searched in the `PATH` entry `dir`: it lies in the
    /// workspace, or in a virtual environment kept beside one of its projects.
    pub(super) fn excludes(&self, dir: &Path) -> bool {
        self.contains(dir) || self.in_project_environment(dir)
    }

    fn in_project_environment(&self, dir: &Path) -> bool {
        let Some(environment) = dir.parent() else {
            return false;
        };
        if !environment.join("pyvenv.cfg").is_file() {
            return false;
        }
        let Some(holder) = environment.parent() else {
            return false;
        };
        // A filesystem root, the home directory and what lies above it hold every project, so
        // `WorkspaceRoots` keeps none of them.
        let beside = WorkspaceRoots::new([holder.to_path_buf()], self.home.as_ref());
        self.dirs.iter().any(|project| beside.contains(project))
    }
}

/// The netrc files read so far, keyed by path and modification time.
pub(super) type NetrcCache = MtimeFileCache<NetrcFile>;

const MAX_NETRC_FILES: usize = 8;

/// What lets a route look for logins, shared by every index of one process.
#[derive(Debug, Clone)]
pub(super) struct LoginAccess {
    pub(super) prompts: LoginPrompts,
    pub(super) folders: WorkspaceFolders,
    pub(super) keyring: Arc<KeyringCache>,
    pub(super) netrc: Arc<NetrcCache>,
}

impl LoginAccess {
    pub(super) fn new(prompts: LoginPrompts, folders: WorkspaceFolders) -> Self {
        Self {
            prompts,
            folders,
            keyring: Arc::default(),
            netrc: Arc::new(MtimeFileCache::new(MAX_NETRC_FILES, "netrc")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_is_a_workspace_until_folders_or_projects_say_where_it_is() {
        let folders = WorkspaceFolders::default();
        folders.note_project(Path::new("/x"));
        assert!(folders.workspace(None).is_none(), "folders are not set yet");

        let empty = WorkspaceFolders::default();
        assert!(empty.set(Vec::new()));
        assert!(empty.workspace(None).is_none());
    }

    #[test]
    fn an_opened_folder_and_a_judged_project_are_both_kept_out() {
        let opened = tempfile::tempdir().unwrap();
        let judged = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        let folders = WorkspaceFolders::default();
        folders.set(vec![opened.path().to_path_buf()]);
        folders.note_project(judged.path());

        let workspace = folders.workspace(None).unwrap();

        assert!(workspace.excludes(&opened.path().join("tools")));
        assert!(workspace.excludes(&judged.path().join("tools")));
        assert!(!workspace.excludes(&elsewhere.path().join("bin")));
        assert!(workspace.contains(&elsewhere.path().join("../x")));
    }

    #[test]
    fn a_virtual_environment_beside_a_project_is_kept_out() {
        let root = tempfile::tempdir().unwrap();
        let project = root.path().join("work/app");
        let venv = root.path().join("work/.venv");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::create_dir_all(venv.join("bin")).unwrap();
        std::fs::write(venv.join("pyvenv.cfg"), "home = /usr").unwrap();
        let folders = WorkspaceFolders::default();
        folders.set(Vec::new());
        folders.note_project(&project);

        let workspace = folders.workspace(None).unwrap();

        assert!(workspace.excludes(&venv.join("bin")));
    }
}
