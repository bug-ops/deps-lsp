//! Containment: which files and which unsaved texts a tool may see.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use deps_cli::MAX_MANIFEST_FILE_SIZE;
use deps_cli::walk::{GitignorePolicy, SymlinkPolicy, walk_from};
use deps_core::ecosystem::ClaimBound;
use deps_core::fs_probe::WalkGap;
use deps_core::{Ecosystem, EcosystemId, EcosystemRegistry};

use crate::failure::{Failure, FailureKind};

/// Longest path or virtual path accepted, in bytes.
const MAX_PATH_BYTES: usize = 4096;

/// The canonical directory every path tool is confined to.
#[derive(Debug, Clone)]
pub(crate) struct WorkspaceRoot {
    path: PathBuf,
    bound: ClaimBound,
}

#[derive(Debug, thiserror::Error)]
#[error(
    "cannot serve this directory as the workspace root (it must be an existing directory other \
     than the filesystem root or the home directory); pass --workspace-root <project directory>"
)]
pub(crate) struct UnusableRoot;

impl WorkspaceRoot {
    pub(crate) fn new(raw: &Path) -> Result<Self, UnusableRoot> {
        let path = std::fs::canonicalize(raw).map_err(|_| UnusableRoot)?;
        if !path.is_dir() {
            return Err(UnusableRoot);
        }
        let bound = ClaimBound::new(&path).ok_or(UnusableRoot)?;
        Ok(Self { path, bound })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) const fn bound(&self) -> &ClaimBound {
        &self.bound
    }

    /// `text` with the root's absolute path replaced, for messages that name files.
    pub(crate) fn relativize(&self, text: &str) -> String {
        text.replace(&*self.path.to_string_lossy(), ".")
    }

    /// `gap` with its path relative to the root, or unnamed when it lies outside.
    pub(crate) fn contain(&self, gap: &WalkGap) -> WalkGap {
        let contain = |path: &Path| {
            path.strip_prefix(&self.path).map_or_else(
                |_| PathBuf::from("<outside workspace>"),
                |relative| Path::new(".").join(relative),
            )
        };
        match gap {
            WalkGap::Unreadable { dir, kind } => WalkGap::Unreadable {
                dir: contain(dir),
                kind: *kind,
            },
            WalkGap::Truncated { dir } => WalkGap::Truncated { dir: contain(dir) },
            WalkGap::Symlink { path } => WalkGap::Symlink {
                path: contain(path),
            },
            WalkGap::Budget { dir } => WalkGap::Budget { dir: contain(dir) },
        }
    }
}

/// A regular file proven to be inside the workspace root.
#[derive(Debug)]
pub(crate) struct WorkspacePath {
    file: PathBuf,
    display: PathBuf,
}

impl WorkspacePath {
    /// Resolves `raw` against `root`. A concurrent change of the tree can still race the later
    /// read, which refuses a symlink in the final component.
    pub(crate) fn resolve(root: &WorkspaceRoot, raw: &str) -> Result<Self, Failure> {
        if raw.is_empty() || raw.len() > MAX_PATH_BYTES || raw.contains('\0') {
            return Err(Failure::invalid_input(
                "path must be non-empty, at most 4096 bytes and free of NUL",
            ));
        }
        let outside = || Failure::new(FailureKind::OutsideWorkspace, "path leaves the workspace");
        let not_found = || Failure::new(FailureKind::NotFound, "no file at this path");
        let not_a_file = || Failure::new(FailureKind::NotAFile, "path is not a regular file");
        let unreadable = |error: std::io::Error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                not_found()
            } else {
                Failure::new(FailureKind::ReadFailed, "could not inspect the path")
            }
        };

        let lexical =
            deps_core::fs_probe::lexically_normalize(&root.path.join(raw)).ok_or_else(outside)?;
        if lexical == root.path {
            return Err(not_a_file());
        }
        // A path spelled through a symlinked root does not start with the canonical one, so
        // the canonical parent below is the proof. Nothing is said about other paths.
        let under_root = lexical.starts_with(&root.path);
        let (Some(parent), Some(name)) = (lexical.parent(), lexical.file_name()) else {
            return Err(not_a_file());
        };
        // Answered before anything is said about existence behind the link.
        if under_root && crosses_escaping_symlink(root, parent) {
            return Err(outside());
        }
        let parent = std::fs::canonicalize(parent).map_err(|error| {
            if under_root {
                unreadable(error)
            } else {
                outside()
            }
        })?;
        if !parent.starts_with(&root.path) {
            return Err(outside());
        }
        let file = parent.join(name);
        let metadata = std::fs::symlink_metadata(&file).map_err(unreadable)?;
        if metadata.is_symlink() {
            return Err(Failure::new(
                FailureKind::SymlinkRefused,
                "the path is a symlink",
            ));
        }
        if !metadata.is_file() {
            return Err(not_a_file());
        }
        let relative = file.strip_prefix(&root.path).map_err(|_| outside())?;
        let display = PathBuf::from(
            deps_core::redact::sanitize_invisible(&relative.to_string_lossy()).into_owned(),
        );
        Ok(Self { file, display })
    }

    pub(crate) fn display(&self) -> &Path {
        &self.display
    }
}

/// Whether a symlink on the way from `root` to `dir` does not resolve to inside `root`.
fn crosses_escaping_symlink(root: &WorkspaceRoot, dir: &Path) -> bool {
    dir.ancestors()
        .take_while(|prefix| *prefix != root.path)
        .any(|prefix| {
            std::fs::symlink_metadata(prefix).is_ok_and(|metadata| metadata.is_symlink())
                && !std::fs::canonicalize(prefix).is_ok_and(|real| real.starts_with(&root.path))
        })
}

/// A manifest inside the workspace with its content.
pub(crate) struct LoadedManifest {
    pub(crate) ecosystem: Arc<dyn Ecosystem>,
    /// The path lock files and configuration are resolved from.
    pub(crate) uri_path: PathBuf,
    pub(crate) display: PathBuf,
    pub(crate) content: String,
}

/// Resolves, routes and reads `raw`. Blocking filesystem work.
pub(crate) fn load_manifest(
    root: &WorkspaceRoot,
    registry: &EcosystemRegistry,
    raw: &str,
) -> Result<LoadedManifest, Failure> {
    let path = WorkspacePath::resolve(root, raw)?;
    let outcome = walk_from(
        std::slice::from_ref(&path.file),
        registry,
        GitignorePolicy::Ignore,
        SymlinkPolicy::Skip,
        Some(root.bound()),
    );
    let clean = outcome.unrecognized_explicit_paths().is_empty()
        && outcome.broken_manifest_symlinks().is_empty()
        && outcome.ignored_manifests().is_empty()
        && outcome.walk_errors().is_empty();
    let [manifest] = outcome.manifests() else {
        return Err(not_a_manifest());
    };
    if !clean {
        return Err(not_a_manifest());
    }
    let content = match deps_core::fs_probe::read_to_string_capped_regular_no_follow(
        &manifest.path,
        MAX_MANIFEST_FILE_SIZE,
    ) {
        Ok(Some(content)) => content,
        Ok(None) => return Err(too_large()),
        Err(error) => {
            return Err(Failure::new(
                FailureKind::ReadFailed,
                format!("could not read the file: {}", error.kind()),
            ));
        }
    };
    Ok(LoadedManifest {
        ecosystem: Arc::clone(&manifest.ecosystem),
        uri_path: manifest.uri_path.clone(),
        display: path.display().to_path_buf(),
        content,
    })
}

fn not_a_manifest() -> Failure {
    Failure::new(
        FailureKind::NotAManifest,
        "no supported manifest format matches this file",
    )
}

pub(crate) fn too_large() -> Failure {
    Failure::new(
        FailureKind::TooLarge,
        format!("manifests are limited to {MAX_MANIFEST_FILE_SIZE} bytes"),
    )
}

/// A checked relative name for unsaved text: it routes to an ecosystem and names no file.
#[derive(Debug)]
pub(crate) struct VirtualPath {
    uri: url::Url,
    raw: String,
}

impl VirtualPath {
    pub(crate) fn parse(raw: &str) -> Result<Self, Failure> {
        let invalid = || {
            Failure::invalid_input(
                "virtual_path must be a relative path of printable ASCII without `?`, `#`, `%`, \
                 `\\`, a drive prefix, or `.`/`..` segments",
            )
        };
        let printable = !raw.is_empty()
            && raw.len() <= MAX_PATH_BYTES
            && raw
                .bytes()
                .all(|byte| byte.is_ascii_graphic() && !matches!(byte, b'?' | b'#' | b'%' | b'\\'));
        let drive = raw.as_bytes().get(1) == Some(&b':');
        let segments = raw
            .split('/')
            .all(|segment| !matches!(segment, "" | "." | ".."));
        if !printable || drive || !segments {
            return Err(invalid());
        }
        let uri = url::Url::parse(&format!("untitled:{raw}")).map_err(|_| invalid())?;
        if uri.path() != raw {
            return Err(invalid());
        }
        Ok(Self {
            uri,
            raw: raw.to_string(),
        })
    }

    pub(crate) fn route(
        &self,
        registry: &EcosystemRegistry,
    ) -> Result<Arc<dyn Ecosystem>, Failure> {
        registry.for_uri(&self.uri).ok_or_else(not_a_manifest)
    }

    pub(crate) const fn uri(&self) -> &url::Url {
        &self.uri
    }

    pub(crate) fn raw(&self) -> &str {
        &self.raw
    }
}

/// The `virtual_path` an ecosystem's primary manifest form has.
const fn primary_virtual_path(ecosystem: EcosystemId) -> &'static str {
    match ecosystem {
        EcosystemId::Cargo => "Cargo.toml",
        EcosystemId::Npm => "package.json",
        EcosystemId::Deno => "deno.json",
        EcosystemId::Pypi => "pyproject.toml or requirements.txt",
        EcosystemId::Go => "go.mod",
        EcosystemId::Bundler => "Gemfile",
        EcosystemId::Dart => "pubspec.yaml",
        EcosystemId::Maven => "pom.xml",
        EcosystemId::Gradle => "build.gradle.kts",
        EcosystemId::Swift => "Package.swift",
        EcosystemId::Composer => "composer.json",
        EcosystemId::NuGet => "project.csproj",
        EcosystemId::GithubActions => ".github/workflows/ci.yml",
        EcosystemId::GitlabCi => ".gitlab-ci.yml",
        EcosystemId::PreCommit => ".pre-commit-config.yaml",
    }
}

/// The virtual path a bare ecosystem hint stands for, when its routing surface is exactly one
/// file name.
pub(crate) fn hint_path(ecosystem: &dyn Ecosystem) -> Result<VirtualPath, Failure> {
    match ecosystem.manifest_filenames() {
        [name]
            if ecosystem.manifest_patterns().is_empty()
                && ecosystem.manifest_extensions().is_empty()
                && ecosystem.manifest_directory_patterns().is_empty() =>
        {
            VirtualPath::parse(name)
        }
        _ => Err(Failure::invalid_input(format!(
            "this ecosystem has several manifest forms; also pass virtual_path, e.g. {}",
            primary_virtual_path(ecosystem.ecosystem_id())
        ))),
    }
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    #[test]
    fn a_path_spelled_through_a_symlinked_root_is_inside_it() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        let link = dir.path().join("link");
        std::fs::create_dir(&real).unwrap();
        std::fs::write(real.join("Cargo.toml"), "").unwrap();
        std::fs::write(dir.path().join("secret"), "").unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let root = WorkspaceRoot::new(&link).unwrap();
        let kind = |path: &Path| {
            WorkspacePath::resolve(&root, path.to_str().unwrap()).map_err(|failure| failure.kind)
        };

        assert!(kind(&link.join("Cargo.toml")).is_ok());
        // Existence behind an escaping link is never reported.
        std::os::unix::fs::symlink(dir.path(), real.join("escape")).unwrap();
        std::os::unix::fs::symlink(dir.path().join("gone"), real.join("dangling")).unwrap();
        for path in [
            "escape/secret",
            "escape/missing",
            "escape/no/x",
            "dangling/x",
        ] {
            assert_eq!(
                kind(Path::new(path)).err(),
                Some(FailureKind::OutsideWorkspace),
                "{path}"
            );
        }
        for outside in [dir.path().join("secret"), dir.path().join("missing/x")] {
            assert_eq!(
                kind(&outside).err(),
                Some(FailureKind::OutsideWorkspace),
                "{outside:?}"
            );
        }
    }

    use deps_core::net_policy::MapEnv;
    use deps_core::osv::OsvEndpoint;
    use deps_core::policy_config::{CachePersistence, PolicyConfig};

    use super::*;

    #[test]
    fn virtual_paths_reject_anything_that_names_more_than_a_relative_file() {
        for raw in [
            "",
            "/etc/passwd",
            "a/../Cargo.toml",
            "./Cargo.toml",
            "a//b",
            "a\\b",
            "C:/x",
            "a?b",
            "a#b",
            "a%2e",
            "a b",
            "caf\u{e9}",
        ] {
            assert!(VirtualPath::parse(raw).is_err(), "{raw:?}");
        }
        let path = VirtualPath::parse(".github/workflows/ci.yml").unwrap();
        assert_eq!(path.uri().path(), path.raw());
    }

    #[test]
    fn workspace_paths_stay_inside_the_root() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("Cargo.toml"), "").unwrap();
        let root = WorkspaceRoot::new(dir.path()).unwrap();

        let found = WorkspacePath::resolve(&root, "Cargo.toml").unwrap();
        assert_eq!(found.display(), Path::new("Cargo.toml"));
        for raw in ["../Cargo.toml", "/etc/hosts", ".", "missing", "", "a\0b"] {
            assert!(WorkspacePath::resolve(&root, raw).is_err(), "{raw:?}");
        }
    }

    #[test]
    fn filesystem_root_is_not_a_workspace() {
        assert!(WorkspaceRoot::new(Path::new("/")).is_err());
    }

    #[test]
    fn a_bare_hint_is_accepted_only_where_it_routes_back_to_its_ecosystem() {
        let mut policy = PolicyConfig::default();
        policy.cache.persistence = CachePersistence::Memory;
        let (handles, _) = deps_cli::runtime::build_runtime_handles(
            &policy,
            &MapEnv::new(),
            deps_core::operator_routing::OperatorRoutes::default(),
            &OsvEndpoint::Public,
        );
        let registry = handles.ecosystem_registry();

        for &id in EcosystemId::ALL {
            let Some(ecosystem) = registry.get(id) else {
                continue;
            };
            if let Ok(path) = hint_path(ecosystem.as_ref()) {
                assert_eq!(path.route(registry).unwrap().ecosystem_id(), id);
            }
        }
    }
}
