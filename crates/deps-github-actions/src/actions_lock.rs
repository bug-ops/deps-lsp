//! Read-only view of `.github/workflows/actions.lock`, the machine-generated lock file
//! (`gh actions-lock`) that names the commit each `uses:` ref of an onboarded workflow runs.
//!
//! deps-lsp never writes it. The parsed result only annotates dependencies with a
//! [`LockCoverage`], which drives diagnostics, in-use commits and post-write notices.

use std::collections::{HashMap, HashSet};
use std::path::{Component, Path, PathBuf};

use deps_core::fs_probe::{self, MAX_CONFIG_ANCESTOR_DEPTH};
use deps_core::lsp_helpers::CommitSha;
use deps_core::mtime_cache::{DEFAULT_MAX_CACHED_FILES, MtimeFileCache};
use deps_core::parser::DependencySource;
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
        let entry = entry.split_once(':').map_or(entry, |(pin, _)| pin);
        let (name, git_ref) = entry.split_once('@')?;
        Some(Self::new(name, git_ref))
    }
}

#[derive(Debug, Default)]
pub(crate) struct ActionsLock {
    workflows: HashMap<String, HashSet<PinKey>>,
    commits: HashMap<PinKey, CommitSha>,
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
            for (pin, entry) in dependencies {
                let commit = entry["commit"]
                    .as_str()
                    .and_then(|digest| digest.strip_prefix("sha1-"))
                    .and_then(CommitSha::parse);
                if let (Some(pin), Some(commit)) = (pin.as_str().and_then(PinKey::parse), commit) {
                    lock.commits.insert(pin, commit);
                }
            }
        }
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
    /// file covers it.
    pub(crate) fn annotate(&self, manifest: &Path, dependencies: &mut [GithubActionsDependency]) {
        let Some((lock_path, subject)) = locate(manifest) else {
            return;
        };
        let Some(parsed) = self.0.get_or_parse(&lock_path, ActionsLock::parse) else {
            return;
        };
        let Some(lock) = parsed.as_ref() else {
            return;
        };
        for dependency in dependencies {
            dependency.lock = coverage(lock, &subject, dependency);
        }
    }
}

fn coverage(
    lock: &ActionsLock,
    subject: &LockSubject,
    dependency: &GithubActionsDependency,
) -> LockCoverage {
    // Lock files do not cover reusable-workflow calls.
    if dependency.source != DependencySource::Registry || dependency.target != UsesTarget::Action {
        return LockCoverage::Unmanaged;
    }
    let git_ref = match &dependency.pin {
        Some(PinStyle::Sha { sha, .. }) => Some(sha.as_str()),
        Some(PinStyle::Tag | PinStyle::Branch) => dependency
            .version_req
            .as_ref()
            .map(deps_core::VersionReq::as_str),
        None => None,
    };
    let Some(git_ref) = git_ref.filter(|git_ref| !git_ref.contains("${")) else {
        return LockCoverage::Unmanaged;
    };
    let pin = PinKey::new(dependency.name.as_str(), git_ref);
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
}
