//! Whether a file a CI pin calls still exists at the ref an update would write (#2410, #2485).
//!
//! GitHub Actions (a called workflow or action directory) and GitLab CI (an `include:` file or
//! component template) share this evidence: an update is withheld only on an authoritative
//! `404`, so a rate limit or an offline run never blocks one.

use std::cmp::Ordering;
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use crate::ecosystem::BoxFuture;
use crate::github::RepoPath;
use crate::rate_limit::ProbeAllowance;
use crate::{ConcreteVersion, DepsError, NormalizedName, RefreshSender, Result};

use super::{
    EVIDENCE_STORE_CAPACITY, EvidenceStore, GitTagVersion, MAX_COMPLETION_VERSIONS, ProbeEffect,
    ProbeRef, ProbeReport, compare_tags, run_bounded,
};

const PATH_EVIDENCE_TTL: Duration = Duration::from_mins(15);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PathPresence {
    Present,
    Absent,
}

type PathKey = (NormalizedName, RepoPath, ProbeRef);

/// One "does `path` exist at `target`" question.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PathQuestion<L> {
    /// The normalized name the evidence is filed under and refreshes are announced for.
    pub repository: NormalizedName,
    /// What the [`PathSource`] needs to address the repository.
    pub locator: L,
    /// The repository-relative path.
    pub path: RepoPath,
    /// The ref the update would write.
    pub target: ProbeRef,
}

impl<L> PathQuestion<L> {
    fn key(&self) -> PathKey {
        (
            self.repository.clone(),
            self.path.clone(),
            self.target.clone(),
        )
    }
}

/// A forge that can be asked for one file or directory at a ref.
///
/// Implementors must return [`DepsError::HttpStatus`] with status 404 only when the forge
/// answered that nothing is there; every other failure proves nothing.
pub trait PathSource<L>: Sync {
    /// Asks for `path` of the repository `locator` names, at `target`; the body is not read.
    fn fetch_path<'a>(
        &'a self,
        locator: &'a L,
        path: &'a RepoPath,
        target: &'a ProbeRef,
    ) -> BoxFuture<'a, Result<()>>;
}

/// One request; `None` when the answer proves nothing.
// A named function, not a closure: see the probe pass on higher-ranked inference.
async fn ask<'a, L: Sync>(
    source: &'a dyn PathSource<L>,
    question: &'a PathQuestion<L>,
) -> (&'a PathQuestion<L>, Option<PathPresence>) {
    let result = source
        .fetch_path(&question.locator, &question.path, &question.target)
        .await;
    let presence = match result {
        Ok(()) | Err(DepsError::ResponseTooLarge { .. }) => Some(PathPresence::Present),
        Err(DepsError::HttpStatus { status: 404, .. }) => Some(PathPresence::Absent),
        Err(error) => {
            tracing::debug!(%error, "path probe inconclusive");
            None
        }
    };
    (question, presence)
}

/// The stored answers, filled by a registry's probe pass and read synchronously by its
/// formatter.
pub struct PathEvidence {
    answers: EvidenceStore<PathKey, PathPresence>,
}

impl Default for PathEvidence {
    fn default() -> Self {
        Self {
            answers: EvidenceStore::new(EVIDENCE_STORE_CAPACITY, Some(PATH_EVIDENCE_TTL)),
        }
    }
}

impl std::fmt::Debug for PathEvidence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PathEvidence")
            .field("entries", &self.answers.len())
            .finish()
    }
}

impl PathEvidence {
    /// Whether the forge answered that `path` does not exist at `target`.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::PackageName;
    /// use deps_core::github::RepoPath;
    /// use deps_core::lsp_helpers::{LowercaseNaming, NormalizeName, PathEvidence, ProbeRef};
    ///
    /// let repository = LowercaseNaming.normalize_package_name(&PackageName::new("o/r"));
    /// let path = RepoPath::parse("ci.yml").unwrap();
    /// // Unasked is not absent.
    /// let target = ProbeRef::parse("v1.0.0").unwrap();
    /// assert!(!PathEvidence::default().is_absent(&repository, &path, &target));
    /// ```
    #[must_use]
    pub fn is_absent(
        &self,
        repository: &NormalizedName,
        path: &RepoPath,
        target: &ProbeRef,
    ) -> bool {
        self.answers
            .get(&(repository.clone(), path.clone(), target.clone()))
            == Some(PathPresence::Absent)
    }

    /// Asks every question without a fresh answer, one permit each, and announces once every
    /// repository that gained an absent path.
    pub async fn probe<L: Sync>(
        &self,
        questions: &[PathQuestion<L>],
        source: &dyn PathSource<L>,
        allowance: &ProbeAllowance,
        announce: &RefreshSender,
    ) -> ProbeReport {
        let mut report = ProbeReport::default();
        let mut changed = HashSet::new();
        let mut requests = Vec::new();
        for question in questions {
            if self.answers.get_fresh(&question.key()).is_some() {
                continue;
            }
            if allowance.try_acquire().is_none() {
                report.skipped_over_budget += 1;
                continue;
            }
            requests.push(ask(source, question));
        }
        for (question, presence) in run_bounded(requests).await {
            report.issued += 1;
            let Some(presence) = presence else {
                report.inconclusive += 1;
                continue;
            };
            if self.answers.insert(question.key(), presence) && presence == PathPresence::Absent {
                changed.insert(&question.repository);
            }
        }
        if !changed.is_empty() {
            report.effect = ProbeEffect::Republish;
        }
        for repository in changed {
            announce.send_probe_evidence(repository.clone());
        }
        report
    }
}

/// One published release, as the older-target window needs it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Release {
    version: ConcreteVersion,
    prerelease: bool,
}

/// The path answers and the newest releases of every fetched repository, which the older-target
/// questions of an absent latest release are built from (#2422, #2537).
#[derive(Debug)]
pub struct PathHistory {
    /// The stored answers to "does the path exist at the ref".
    pub paths: PathEvidence,
    releases: EvidenceStore<NormalizedName, Arc<[Release]>>,
}

impl Default for PathHistory {
    fn default() -> Self {
        Self {
            paths: PathEvidence::default(),
            releases: EvidenceStore::new(EVIDENCE_STORE_CAPACITY, None),
        }
    }
}

impl PathHistory {
    /// Keeps the newest stable releases and the newest prereleases of `newest_first`.
    pub fn record_releases<V: GitTagVersion>(
        &self,
        repository: NormalizedName,
        newest_first: &[V],
    ) {
        let (mut stable, mut prereleases) = (0_usize, 0_usize);
        let releases = newest_first
            .iter()
            .filter(|release| {
                let count = if release.is_prerelease() {
                    &mut prereleases
                } else {
                    &mut stable
                };
                *count += 1;
                *count <= MAX_COMPLETION_VERSIONS
            })
            .map(|release| Release {
                version: ConcreteVersion::new(release.tag()),
                prerelease: release.is_prerelease(),
            })
            .collect();
        self.releases.insert(repository, releases);
    }

    /// The newest releases above the version a pin stands on: the tag a SHA pin resolves to
    /// (`resolved_tag`), else the written requirement, else every kept release.
    #[must_use]
    pub fn releases_above_pin(
        &self,
        repository: &NormalizedName,
        resolved_tag: Option<&str>,
        written: Option<&str>,
    ) -> Vec<ConcreteVersion> {
        self.releases_above(repository, resolved_tag.or(written).unwrap_or_default())
    }

    /// The newest releases above `current`, prereleases only when `current` is one.
    #[must_use]
    pub fn releases_above(
        &self,
        repository: &NormalizedName,
        current: &str,
    ) -> Vec<ConcreteVersion> {
        let with_prereleases = semver::Version::parse(current.trim_start_matches('v'))
            .is_ok_and(|version| !version.pre.is_empty());
        self.releases
            .get(repository)
            .iter()
            .flat_map(|releases| releases.iter())
            .filter(|release| with_prereleases || !release.prerelease)
            .filter(|release| {
                !matches!(
                    compare_tags(release.version.as_str(), current),
                    Some(Ordering::Less | Ordering::Equal)
                )
            })
            .take(MAX_COMPLETION_VERSIONS)
            .map(|release| release.version.clone())
            .collect()
    }
}
