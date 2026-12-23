//! Build files that pull in other files. Each one inside the workspace is read and judged as
//! the file naming it is; anything else cannot be judged.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use deps_core::config_trust::may_exist;
use deps_core::fs_probe::lexically_normalize;

#[cfg(feature = "nuget")]
use super::check_file;
use super::{ConfigFile, Evidence, RoutingOracle, read_config};

/// Deepest chain of files followed.
const MAX_DEPTH: usize = 16;

/// Most files followed from one build file.
pub(super) const MAX_FILES: usize = 256;

/// What one build file says.
pub(super) struct Findings {
    /// The evidence of the file itself.
    pub(super) own: Evidence,
    pub(super) pulls: Vec<Pull>,
}

/// A file a build file pulls in.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Pull {
    /// Every place a written-out path can mean; each one that exists is judged.
    Local(Vec<PathBuf>),
    /// A file of a restored package, which is judged when it is there.
    #[cfg(feature = "nuget")]
    Restored(PathBuf),
    /// Computed or remote, so not read.
    Unread,
}

/// Judges the build file at `path` holding `content`, and every file it pulls in. `judge` reads
/// one file.
pub(super) fn text(
    oracle: &RoutingOracle,
    path: &Path,
    content: &str,
    judge: impl Fn(&Path, &str) -> Findings,
) -> Evidence {
    let workspace = std::fs::canonicalize(&oracle.root).unwrap_or_else(|_| oracle.root.clone());
    Walk {
        workspace,
        judge,
        seen: HashSet::new(),
    }
    .judge(path, content, 0)
}

/// [`text`] for the file at `path`; a missing one is no evidence.
#[cfg(feature = "nuget")]
pub(super) fn file(
    oracle: &RoutingOracle,
    path: &Path,
    judge: impl Fn(&Path, &str) -> Findings,
) -> Evidence {
    check_file(path, |content| text(oracle, path, content, judge))
}

struct Walk<J> {
    workspace: PathBuf,
    judge: J,
    /// The files already judged, which ends a cycle.
    seen: HashSet<PathBuf>,
}

impl<J: Fn(&Path, &str) -> Findings> Walk<J> {
    fn judge(&mut self, path: &Path, content: &str, depth: usize) -> Evidence {
        let Findings { own, pulls } = (self.judge)(path, content);
        Evidence::first(
            std::iter::once(own).chain(pulls.into_iter().map(|pull| self.pull(pull, depth))),
        )
    }

    fn pull(&mut self, pull: Pull, depth: usize) -> Evidence {
        match pull {
            // A file that is not there may be generated, or be somewhere else than written.
            Pull::Local(candidates) => self
                .existing(candidates, depth)
                .unwrap_or(Evidence::Unknown),
            #[cfg(feature = "nuget")]
            Pull::Restored(path) => self
                .existing(vec![path], depth)
                .unwrap_or(Evidence::Default),
            Pull::Unread => Evidence::Unknown,
        }
    }

    /// The evidence of the `candidates` that exist, `None` when none does.
    fn existing(&mut self, candidates: Vec<PathBuf>, depth: usize) -> Option<Evidence> {
        let mut found = None;
        for candidate in candidates {
            let Some(candidate) = lexically_normalize(&candidate) else {
                return Some(Evidence::Unknown);
            };
            if !may_exist(&candidate) {
                continue;
            }
            found = Some(Evidence::Default);
            let Ok(target) = std::fs::canonicalize(&candidate) else {
                return Some(Evidence::Unknown);
            };
            if !target.starts_with(&self.workspace) {
                return Some(Evidence::Unknown);
            }
            if !self.seen.insert(target.clone()) {
                continue;
            }
            if depth >= MAX_DEPTH || self.seen.len() > MAX_FILES {
                return Some(Evidence::Unknown);
            }
            let evidence = match read_config(&target) {
                ConfigFile::Text(content) => self.judge(&candidate, &content, depth + 1),
                ConfigFile::Missing | ConfigFile::Unreadable => Evidence::Unknown,
            };
            if evidence != Evidence::Default {
                return Some(evidence);
            }
        }
        found
    }
}
