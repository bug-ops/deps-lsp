//! What an operator route needs to look for logins: the workspace it must keep out of that
//! search, and what is shared between lookups (#2666).

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};

use super::credentials::NetrcFile;
use super::keyring::KeyringCache;
use super::verdicts::LoginVerdicts;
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
    noted: Mutex<Noted>,
}

#[derive(Debug, Default)]
struct Noted {
    /// Folders opened later and the directories of judged projects.
    dirs: BTreeSet<PathBuf>,
    /// The workspace as first asked for, grown by each folder added since: building it anew
    /// would resolve every folder on each question.
    built: Option<Arc<Workspace>>,
}

impl WorkspaceFolders {
    /// Stores the opened folders, an empty list when there is none; `false` when they are
    /// already stored, which keeps the first ones.
    pub fn set(&self, folders: Vec<PathBuf>) -> bool {
        self.0.opened.set(folders).is_ok()
    }

    /// Adds folders opened after [`set`](Self::set) stored the first ones.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::operator_routing::WorkspaceFolders;
    ///
    /// let later = tempfile::tempdir().unwrap();
    /// let folders = WorkspaceFolders::default();
    /// folders.set(Vec::new());
    /// folders.add([later.path().to_path_buf()]);
    /// assert!(folders.encloses(&later.path().join("pip.conf"), None));
    /// ```
    pub fn add(&self, folders: impl IntoIterator<Item = PathBuf>) {
        let mut noted = self.noted();
        let Noted { dirs, built } = &mut *noted;
        for folder in folders {
            // A folder that does not exist yet cannot be resolved, so a later call adds it.
            if folder.exists()
                && dirs.insert(folder.clone())
                && let Some(built) = built
            {
                Arc::make_mut(built).add(folder);
            }
        }
    }

    fn noted(&self) -> MutexGuard<'_, Noted> {
        self.0.noted.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether `path` lies in the workspace no credential is read from, so that a file there
    /// is the project's and not the operator's. `false` while nothing says where the
    /// projects are.
    #[must_use]
    pub fn encloses(&self, path: &Path, home: Option<&OperatorPath>) -> bool {
        self.workspace(home)
            .is_some_and(|workspace| workspace.roots.contains(path))
    }

    /// Whether `path` lies under the outermost folder that holds a checked project, `project`
    /// included, and not `home`, so that nothing shows it to be outside that project.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::operator_routing::WorkspaceFolders;
    ///
    /// let root = tempfile::tempdir().unwrap();
    /// let project = root.path().join("work/app");
    /// std::fs::create_dir_all(&project).unwrap();
    /// let folders = WorkspaceFolders::default();
    /// let beside = root.path().join("work/pip.conf");
    /// assert!(folders.shares_a_folder(&beside, Some(&project), None));
    /// ```
    #[must_use]
    pub fn shares_a_folder(
        &self,
        path: &Path,
        project: Option<&Path>,
        home: Option<&OperatorPath>,
    ) -> bool {
        let own = WorkspaceRoots::new(project.map(Path::to_path_buf), home);
        self.workspace(home)
            .is_some_and(|workspace| workspace.roots.top_folders(home).contains(path))
            || own.top_folders(home).contains(path)
    }

    /// Records the directory of a project whose route was judged.
    pub(super) fn note_project(&self, dir: &Path) {
        self.add([dir.to_path_buf()]);
    }

    /// The directories no credential may come from: the opened folders, every judged project and
    /// the working directory. `None` while nothing says where the projects are.
    pub(super) fn workspace(&self, home: Option<&OperatorPath>) -> Option<Arc<Workspace>> {
        let opened = self.0.opened.get()?;
        let mut noted = self.noted();
        if let Some(built) = &noted.built
            && built.home.as_ref() == home
        {
            return Some(Arc::clone(built));
        }
        if opened.is_empty() && noted.dirs.is_empty() {
            return None;
        }
        let own = std::env::current_dir().ok();
        let dirs: Vec<PathBuf> = opened
            .iter()
            .chain(&noted.dirs)
            .chain(own.as_ref())
            .cloned()
            .collect();
        let built = Arc::new(Workspace {
            roots: WorkspaceRoots::new(dirs.iter().cloned(), home),
            dirs,
            home: home.cloned(),
        });
        noted.built = Some(Arc::clone(&built));
        Some(built)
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
    fn add(&mut self, dir: PathBuf) {
        self.roots
            .merge(WorkspaceRoots::new([dir.clone()], self.home.as_ref()));
        self.dirs.push(dir);
    }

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
    /// workspace, or in a virtual environment or `node_modules` of one of its projects. A link is judged by what it resolves to as well.
    pub(super) fn excludes(&self, dir: &Path) -> bool {
        let resolved = std::fs::canonicalize(dir).ok();
        self.contains(dir)
            || std::iter::once(dir)
                .chain(resolved.as_deref())
                .any(|dir| self.in_project_environment(dir) || self.in_project_modules(dir))
    }

    fn in_project_environment(&self, dir: &Path) -> bool {
        dir.parent().is_some_and(|environment| {
            environment.join("pyvenv.cfg").is_file()
                && self.any_project_under(environment_holders(environment))
        })
    }

    /// Node.js takes the tools of a project from the `node_modules` of any folder above it.
    fn in_project_modules(&self, dir: &Path) -> bool {
        let holders = dir
            .ancestors()
            .filter(|ancestor| ancestor.file_name() == Some("node_modules".as_ref()))
            .filter_map(Path::parent);
        self.any_project_under(holders)
    }

    /// A filesystem root, the home directory and what lies above it hold every project, so
    /// `WorkspaceRoots` keeps none of them.
    fn any_project_under<'a>(&self, folders: impl Iterator<Item = &'a Path>) -> bool {
        let folders = WorkspaceRoots::new(folders.map(Path::to_path_buf), self.home.as_ref());
        !folders.is_empty() && self.dirs.iter().any(|project| folders.contains(project))
    }
}

/// The folders whose projects the environment at `environment` may belong to: the one it lies
/// in, and the one keeping it in a hidden tool folder such as `.tox` or `.pixi`. Folders further
/// up hold unrelated projects too.
fn environment_holders(environment: &Path) -> impl Iterator<Item = &Path> {
    let tool_folder = environment.ancestors().find(|ancestor| {
        ancestor
            .file_name()
            .is_some_and(|name| name.as_encoded_bytes().starts_with(b"."))
    });
    environment
        .parent()
        .into_iter()
        .chain(tool_folder.and_then(Path::parent))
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
    pub(super) verdicts: Arc<LoginVerdicts>,
}

impl LoginAccess {
    pub(super) fn new(prompts: LoginPrompts, folders: WorkspaceFolders) -> Self {
        Self {
            prompts,
            folders,
            keyring: Arc::default(),
            netrc: Arc::new(MtimeFileCache::new(MAX_NETRC_FILES, "netrc")),
            verdicts: Arc::default(),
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

    #[test]
    fn a_tool_folder_of_a_parent_of_a_project_is_kept_out() {
        let root = tempfile::tempdir().unwrap();
        let project = root.path().join("work/app");
        let nested = root.path().join("work/.tox/py312");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::create_dir_all(nested.join("bin")).unwrap();
        std::fs::write(nested.join("pyvenv.cfg"), "home = /usr").unwrap();
        let folders = WorkspaceFolders::default();
        folders.set(vec![project]);

        let workspace = folders.workspace(None).unwrap();

        for inside in ["work/node_modules/.bin", "work/.tox/py312/bin"] {
            assert!(workspace.excludes(&root.path().join(inside)), "{inside}");
        }
        for outside in ["bin", "lib/node_modules/.bin"] {
            assert!(!workspace.excludes(&root.path().join(outside)), "{outside}");
        }
    }

    /// Not a hidden folder itself, as the default of `tempfile` is.
    fn plain_dir() -> tempfile::TempDir {
        tempfile::Builder::new().prefix("tree").tempdir().unwrap()
    }

    fn environment(path: &Path) {
        std::fs::create_dir_all(path.join("bin")).unwrap();
        std::fs::write(path.join("pyvenv.cfg"), "home = /usr").unwrap();
    }

    #[test]
    fn an_environment_sharing_only_a_distant_folder_with_a_project_is_used() {
        let root = plain_dir();
        let project = root.path().join("sys/src/app");
        std::fs::create_dir_all(&project).unwrap();
        environment(&root.path().join("sys/local/tool"));
        environment(&project.parent().unwrap().join(".pixi/envs/default"));
        let folders = WorkspaceFolders::default();
        folders.set(vec![project]);

        let workspace = folders.workspace(None).unwrap();

        assert!(!workspace.excludes(&root.path().join("sys/local/tool/bin")));
        assert!(workspace.excludes(&root.path().join("sys/src/.pixi/envs/default/bin")));
    }

    #[test]
    fn a_folder_added_after_the_workspace_was_built_is_kept_out_too() {
        let opened = plain_dir();
        let later = plain_dir();
        let folders = WorkspaceFolders::default();
        folders.set(vec![opened.path().to_path_buf()]);
        let before = folders.workspace(None).unwrap();
        assert!(
            Arc::ptr_eq(&before, &folders.workspace(None).unwrap()),
            "built once"
        );

        folders.note_project(later.path());
        let grown = folders.workspace(None).unwrap();

        assert!(!before.excludes(&later.path().join("bin")));
        assert!(grown.excludes(&later.path().join("bin")));
        assert!(grown.excludes(&opened.path().join("bin")));
        folders.note_project(later.path());
        assert!(
            Arc::ptr_eq(&grown, &folders.workspace(None).unwrap()),
            "a known folder changes nothing"
        );
    }

    #[test]
    fn a_folder_added_before_it_exists_is_kept_out_once_added_again() {
        let root = plain_dir();
        let later = root.path().join("later");
        let folders = WorkspaceFolders::default();
        folders.set(vec![root.path().join("opened")]);
        folders.add([later.clone()]);
        assert!(!folders.encloses(&later.join("pip.conf"), None));

        std::fs::create_dir(&later).unwrap();
        folders.add([later.clone()]);

        assert!(folders.encloses(&later.join("pip.conf"), None));
    }

    #[cfg(unix)]
    #[test]
    fn a_link_into_a_project_environment_is_judged_by_its_target() {
        let root = tempfile::tempdir().unwrap();
        let project = root.path().join("work/deep/app");
        let venv = root.path().join("work/.venv");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::create_dir_all(venv.join("bin")).unwrap();
        std::fs::create_dir_all(root.path().join("outside")).unwrap();
        std::fs::write(venv.join("pyvenv.cfg"), "home = /usr").unwrap();
        let link = root.path().join("outside/link");
        std::os::unix::fs::symlink(venv.join("bin"), &link).unwrap();
        let folders = WorkspaceFolders::default();
        folders.set(vec![project]);

        let workspace = folders.workspace(None).unwrap();

        assert!(workspace.excludes(&link));
    }
}
