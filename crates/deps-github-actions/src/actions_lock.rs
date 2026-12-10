//! Read-only view of `.github/workflows/actions.lock`, the machine-generated lock file
//! (`gh actions-lock`) that names the commit each `uses:` ref of an onboarded workflow runs.
//!
//! deps-lsp never writes it. The parsed result only annotates dependencies with a
//! [`LockCoverage`], which drives diagnostics, in-use commits and post-write notices.

use std::collections::{HashMap, HashSet};
use std::path::{Component, Path, PathBuf};

use deps_core::PackageName;
use deps_core::fs_probe::{self, MAX_CONFIG_ANCESTOR_DEPTH};
use deps_core::github::RepoPath;
use deps_core::lsp_helpers::CommitSha;
use deps_core::mtime_cache::{DEFAULT_MAX_CACHED_FILES, MtimeFileCache};
use deps_core::parser::DependencySource;
use deps_core::position::Range;
use yaml_rust2::{Yaml, YamlLoader};

use crate::types::{GithubActionsDependency, LockCoverage, PinStyle, UsesTarget};

/// Repository-relative path of the lock file.
pub(crate) const ACTIONS_LOCK_PATH: &str = ".github/workflows/actions.lock";

const WORKFLOWS_DIR: &str = ".github/workflows";

/// `owner/repo@ref`, with `owner/repo` lowercased (git refs are case-sensitive).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct PinKey(String);

impl PinKey {
    fn new(name: &str, git_ref: &str) -> Self {
        Self(format!("{}@{git_ref}", name.to_ascii_lowercase()))
    }

    /// Reads a lock entry; the `:sha1-…` suffix of schema v0.0.1 is dropped.
    fn parse(entry: &str) -> Option<Self> {
        let (raw_name, git_ref) = split_pin(entry)?;
        let name = parse_action_name(raw_name)
            .map_or_else(|| raw_name.to_owned(), |repo| repo.as_str().to_owned());
        Some(Self::new(&name, git_ref))
    }
}

/// Parses an action coordinate (`owner/repo` or `owner/repo/subpath`, excluding reusable
/// workflows under `.github/workflows/`), returning the repository-scoped `owner/repo` name.
fn parse_action_name(raw_name: &str) -> Option<PackageName> {
    let mut segments = raw_name.splitn(3, '/');
    let (Some(owner), Some(repo)) = (segments.next(), segments.next()) else {
        return None;
    };
    let repo_name = format!("{owner}/{repo}");
    if !crate::is_valid_github_identity(&repo_name) {
        return None;
    }
    if let Some(subpath) = segments.next()
        && (subpath.starts_with(".github/workflows/") || RepoPath::parse(subpath).is_none())
    {
        return None;
    }
    Some(PackageName::new(repo_name))
}

fn split_pin(entry: &str) -> Option<(&str, &str)> {
    let entry = entry.split_once(':').map_or(entry, |(pin, _)| pin);
    let (name, git_ref) = entry.split_once('@')?;
    (!name.is_empty() && !git_ref.is_empty()).then_some((name, git_ref))
}

#[derive(Debug, Clone)]
struct LockedDependency {
    pin: PinKey,
    name: PackageName,
    git_ref: String,
    commit: Option<CommitSha>,
}

#[derive(Debug, Default)]
pub(crate) struct ActionsLock {
    workflows: HashMap<String, HashSet<PinKey>>,
    commits: HashMap<PinKey, CommitSha>,
    dependencies: Vec<LockedDependency>,
}

impl ActionsLock {
    /// `None` for content that is not a lock file this build can read.
    fn parse(content: &str) -> Option<Self> {
        deps_core::parser::check_yaml_bounds(content, "actions.lock").ok()?;
        let documents = YamlLoader::load_from_str(content).ok()?;
        let root = documents.first()?;
        if !matches!(
            root["version"].as_str(),
            Some("v0.0.1" | "v0.0.2" | "v0.0.3")
        ) {
            return None;
        }
        let mut lock = Self::default();
        if let Yaml::Hash(workflows) = &root["workflows"] {
            for (path, pins) in workflows {
                let Some(path) = path.as_str() else {
                    continue;
                };
                let pins = pins
                    .as_vec()
                    .into_iter()
                    .flatten()
                    .filter_map(|pin| PinKey::parse(pin.as_str()?))
                    .collect();
                lock.workflows.insert(path.to_owned(), pins);
            }
        }
        if let Yaml::Hash(dependencies) = &root["dependencies"] {
            for (raw_pin, entry) in dependencies {
                let Some(raw_pin_str) = raw_pin.as_str() else {
                    continue;
                };
                let Some((raw_name, raw_ref)) = split_pin(raw_pin_str) else {
                    continue;
                };
                let git_ref = entry["ref"]
                    .as_str()
                    .filter(|r| !r.is_empty() && !r.contains("${"))
                    .unwrap_or(raw_ref);
                let commit = entry["commit"]
                    .as_str()
                    .and_then(|digest| digest.strip_prefix("sha1-"))
                    .and_then(CommitSha::parse);
                let Some(name) = parse_action_name(raw_name) else {
                    continue;
                };
                let pin = PinKey::new(name.as_str(), git_ref);
                if let Some(commit) = &commit {
                    lock.commits.insert(pin.clone(), commit.clone());
                }
                if !git_ref.contains("${")
                    && lock.dependencies.len() < deps_core::MAX_DEPENDENCIES_PER_DOCUMENT
                {
                    lock.dependencies.push(LockedDependency {
                        pin,
                        name,
                        git_ref: git_ref.to_owned(),
                        commit,
                    });
                }
            }
        }
        lock.dependencies.sort_by(|a, b| a.pin.0.cmp(&b.pin.0));
        lock.dependencies.dedup_by(|a, b| a.pin == b.pin);
        Some(lock)
    }

    fn records(&self, pin: &PinKey) -> bool {
        self.workflows.values().any(|pins| pins.contains(pin))
    }
}

/// Which part of a repository a manifest is, as far as the lock file is concerned.
enum LockSubject {
    /// A file directly under `.github/workflows/`, with its repository-relative path.
    Workflow(String),
    /// An `action.yml` manifest, whose dependencies are recorded under the calling workflows.
    ActionManifest,
}

/// Parsed lock files, re-read when their mtime changes.
pub(crate) struct ActionsLocks(MtimeFileCache<Option<ActionsLock>>);

impl Default for ActionsLocks {
    fn default() -> Self {
        Self(MtimeFileCache::new(
            DEFAULT_MAX_CACHED_FILES,
            "actions.lock",
        ))
    }
}

impl ActionsLocks {
    /// Records on every dependency of the manifest at `manifest` how the repository's lock
    /// file covers it, and appends lock-only transitive pins for onboarded workflows (#2512).
    pub(crate) fn annotate(
        &self,
        manifest: &Path,
        dependencies: &mut Vec<GithubActionsDependency>,
    ) {
        let Some((lock_path, subject)) = locate(manifest) else {
            return;
        };
        let Some(parsed) = self.0.get_or_parse(&lock_path, ActionsLock::parse) else {
            return;
        };
        let Some(lock) = parsed.as_ref() else {
            return;
        };
        for dependency in dependencies.iter_mut() {
            dependency.lock = coverage(lock, &subject, dependency);
        }
        let LockSubject::Workflow(workflow_path) = &subject else {
            return;
        };
        let Some(workflow_pins) = lock.workflows.get(workflow_path) else {
            return;
        };
        let direct_pins: HashSet<PinKey> =
            dependencies.iter().filter_map(dependency_pin_key).collect();
        let anchor = dependencies
            .first()
            .map_or_else(Range::default, |dep| dep.name_range);
        for entry in &lock.dependencies {
            if dependencies.len() >= deps_core::MAX_DEPENDENCIES_PER_DOCUMENT {
                break;
            }
            if workflow_pins.contains(&entry.pin) || direct_pins.contains(&entry.pin) {
                continue;
            }
            dependencies.push(GithubActionsDependency {
                name: entry.name.clone(),
                name_range: anchor,
                version_req: Some(deps_core::VersionReq::new(&entry.git_ref)),
                version_range: None,
                pin: Some(crate::parser::classify_pin(&entry.git_ref)),
                source: DependencySource::Registry,
                is_plain_scalar: true,
                is_last_on_line: true,
                target: UsesTarget::Action,
                called_path: None,
                lock: LockCoverage::Transitive {
                    commit: entry.commit.clone(),
                },
            });
        }
    }
}

/// File URI of the `actions.lock` governing `manifest_uri`, when present on disk or derivable
/// from the workflow URI.
pub(crate) fn lock_file_uri(manifest_uri: &url::Url) -> Option<url::Url> {
    if let Some(path) = deps_core::lockfile::resolve_manifest_file_path(manifest_uri)
        && let Some((lock_path, _)) = locate(&path)
    {
        return url::Url::from_file_path(lock_path).ok();
    }
    manifest_uri.join("actions.lock").ok()
}

fn dependency_pin_key(dependency: &GithubActionsDependency) -> Option<PinKey> {
    if dependency.source != DependencySource::Registry || dependency.target != UsesTarget::Action {
        return None;
    }
    let git_ref = match &dependency.pin {
        Some(PinStyle::Sha { sha, .. }) => Some(sha.as_str()),
        Some(PinStyle::Tag | PinStyle::Branch) => dependency
            .version_req
            .as_ref()
            .map(deps_core::VersionReq::as_str),
        None => None,
    };
    let git_ref = git_ref.filter(|git_ref| !git_ref.contains("${"))?;
    Some(PinKey::new(dependency.name.as_str(), git_ref))
}

fn coverage(
    lock: &ActionsLock,
    subject: &LockSubject,
    dependency: &GithubActionsDependency,
) -> LockCoverage {
    let Some(pin) = dependency_pin_key(dependency) else {
        return LockCoverage::Unmanaged;
    };
    match subject {
        LockSubject::Workflow(path) => match lock.workflows.get(path) {
            None => LockCoverage::Unmanaged,
            Some(pins) if pins.contains(&pin) => LockCoverage::Locked {
                commit: lock.commits.get(&pin).cloned(),
            },
            Some(_) => LockCoverage::Missing,
        },
        // ASSUMPTION: which workflows reach an action manifest is not traced, so a recorded
        // pin only marks it as lock-managed for writes and never vouches for what runs.
        LockSubject::ActionManifest if lock.records(&pin) => LockCoverage::SharedWithLock,
        LockSubject::ActionManifest => LockCoverage::Unmanaged,
    }
}

/// The lock file governing `manifest`, searched no higher than the repository root.
fn locate(manifest: &Path) -> Option<(PathBuf, LockSubject)> {
    let parent = manifest.parent()?;
    let file_name = manifest.file_name()?.to_str()?;
    if parent.ends_with(WORKFLOWS_DIR) {
        let root = parent.parent()?.parent()?;
        let lock = root.join(ACTIONS_LOCK_PATH);
        let key = format!("{WORKFLOWS_DIR}/{file_name}");
        return fs_probe::is_file(&lock).then_some((lock, LockSubject::Workflow(key)));
    }
    if !matches!(file_name, "action.yml" | "action.yaml")
        || manifest
            .components()
            .any(|part| part == Component::ParentDir)
    {
        return None;
    }
    for dir in parent.ancestors().take(MAX_CONFIG_ANCESTOR_DEPTH) {
        let lock = dir.join(ACTIONS_LOCK_PATH);
        if fs_probe::is_file(&lock) {
            return Some((lock, LockSubject::ActionManifest));
        }
        if fs_probe::metadata(&dir.join(".git")).is_ok() {
            break;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA: &str = "8ade135a41bc03ea155e62e844d188df1ea18608";

    fn fixture(version: &str, pin: &str) -> String {
        format!(
            "version: {version}\nworkflows:\n  .github/workflows/release.yml:\n    - {pin}\n\
             dependencies:\n  {pin}:\n    commit: sha1-{SHA}\n"
        )
    }

    #[test]
    fn every_schema_version_resolves_the_commit() {
        let suffixed = format!("actions/checkout@v4.1.0:sha1-{SHA}");
        for (version, pin) in [
            ("v0.0.1", suffixed.as_str()),
            ("'v0.0.2'", "actions/checkout@v4.1.0"),
            ("v0.0.3", "actions/checkout@v4.1.0"),
        ] {
            let lock = ActionsLock::parse(&fixture(version, pin)).unwrap();
            let key = PinKey::new("Actions/Checkout", "v4.1.0");
            assert!(lock.records(&key), "{version}");
            assert_eq!(
                lock.commits.get(&key).map(CommitSha::as_str),
                Some(SHA),
                "{version}"
            );
        }
    }

    #[test]
    fn unknown_version_and_garbage_are_not_read() {
        assert!(ActionsLock::parse(&fixture("v9", "a/b@v1")).is_none());
        assert!(ActionsLock::parse(": [").is_none());
        assert!(ActionsLock::parse("").is_none());
    }

    #[test]
    fn direct_commit_after_transitive_cap_and_subpath_transitive_actions_are_preserved() {
        use std::fmt::Write as _;

        let mut content =
            "version: v0.0.3\nworkflows:\n  .github/workflows/release.yml:\n    - org/direct@v1.0.0\n\
             dependencies:\n"
                .to_string();
        for i in 0..deps_core::MAX_DEPENDENCIES_PER_DOCUMENT {
            writeln!(
                content,
                "  org/filler-{i:04}@v1:\n    ref: v1\n    commit: sha1-{SHA}"
            )
            .unwrap();
        }
        writeln!(
            content,
            "  org/sub-action/sub/dir@v2.0.0:\n    ref: v2.0.0\n    commit: sha1-{SHA}\n  \
             org/reusable/.github/workflows/ci.yml@v1:\n    ref: v1\n    commit: sha1-{SHA}\n  \
             org/direct@v1.0.0:\n    ref: v1.0.0\n    commit: sha1-{SHA}"
        )
        .unwrap();

        let lock = ActionsLock::parse(&content).unwrap();
        assert_eq!(
            lock.dependencies.len(),
            deps_core::MAX_DEPENDENCIES_PER_DOCUMENT
        );
        let direct_key = PinKey::new("org/direct", "v1.0.0");
        assert_eq!(
            lock.commits.get(&direct_key).map(CommitSha::as_str),
            Some(SHA),
            "direct workflow pin appearing after MAX_DEPENDENCIES_PER_DOCUMENT must keep its commit"
        );

        let subpath_lock = ActionsLock::parse(&format!(
            "version: v0.0.3\nworkflows:\n  .github/workflows/release.yml:\n    - org/direct@v1.0.0\n\
             dependencies:\n  org/direct@v1.0.0:\n    ref: v1.0.0\n    commit: sha1-{SHA}\n  \
             org/sub-action/sub/dir@v2.0.0:\n    ref: v2.0.0\n    commit: sha1-{SHA}\n  \
             org/reusable/.github/workflows/ci.yml@v1:\n    ref: v1\n    commit: sha1-{SHA}\n"
        ))
        .unwrap();
        assert!(
            subpath_lock
                .dependencies
                .iter()
                .any(|d| d.name.as_str() == "org/sub-action" && d.git_ref == "v2.0.0"),
            "subpath action must be recorded as transitive dependency: {:?}",
            subpath_lock.dependencies
        );
        assert!(
            !subpath_lock
                .dependencies
                .iter()
                .any(|d| d.name.as_str() == "org/reusable"),
            "reusable workflow must not be recorded as an action dependency"
        );
    }
}
