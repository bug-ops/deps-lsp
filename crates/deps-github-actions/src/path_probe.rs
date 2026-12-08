//! Whether the path a `uses:` value calls still exists at the ref an update would write (#2410).
//!
//! A reusable workflow or subdirectory action may be gone from the host repository's newer
//! releases. The probe pass asks the contents API; the formatter withholds the edit only on an
//! authoritative `404`, so a rate limit or an offline run never blocks an update.

use std::collections::HashSet;
use std::time::Duration;

use deps_core::github::{GithubTagsClient, RepoPath};
use deps_core::lsp_helpers::{
    EVIDENCE_STORE_CAPACITY, EvidenceStore, ProbeEffect, ProbeRef, ProbeReport, run_bounded,
};
use deps_core::rate_limit::ProbeAllowance;
use deps_core::{DepsError, NormalizedName, PackageName, RefreshSender};

const PATH_EVIDENCE_TTL: Duration = Duration::from_mins(15);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PathPresence {
    Present,
    Absent,
}

/// One "does `path` exist at `target`" question.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct PathQuestion {
    pub(crate) repository: NormalizedName,
    pub(crate) package: PackageName,
    pub(crate) path: RepoPath,
    pub(crate) target: ProbeRef,
}

type PathKey = (NormalizedName, RepoPath, ProbeRef);

impl PathQuestion {
    fn key(&self) -> PathKey {
        (
            self.repository.clone(),
            self.path.clone(),
            self.target.clone(),
        )
    }
}

/// One contents request; `None` when the answer proves nothing.
// A named function, not a closure: see `deps-core`'s probe pass on higher-ranked inference.
async fn ask<'a>(
    client: &GithubTagsClient,
    question: &'a PathQuestion,
) -> (&'a PathQuestion, Option<PathPresence>) {
    let result = client
        .fetch_path_at_ref(question.package.as_str(), &question.path, &question.target)
        .await;
    let presence = match result {
        Ok(_) | Err(DepsError::ResponseTooLarge { .. }) => Some(PathPresence::Present),
        Err(DepsError::HttpStatus { status: 404, .. }) => Some(PathPresence::Absent),
        Err(error) => {
            tracing::debug!(%error, "path probe inconclusive");
            None
        }
    };
    (question, presence)
}

/// The stored answers, filled by the registry's probe pass and read by the formatter.
pub(crate) struct PathEvidence(EvidenceStore<PathKey, PathPresence>);

impl Default for PathEvidence {
    fn default() -> Self {
        Self(EvidenceStore::new(
            EVIDENCE_STORE_CAPACITY,
            Some(PATH_EVIDENCE_TTL),
        ))
    }
}

impl std::fmt::Debug for PathEvidence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PathEvidence")
            .field("entries", &self.0.len())
            .finish()
    }
}

impl PathEvidence {
    /// Whether the forge answered that `path` does not exist at `target`.
    pub(crate) fn is_absent(
        &self,
        repository: &NormalizedName,
        path: &RepoPath,
        target: &str,
    ) -> bool {
        ProbeRef::parse(target).is_some_and(|target| {
            self.0.get(&(repository.clone(), path.clone(), target)) == Some(PathPresence::Absent)
        })
    }

    /// Asks every question without a fresh answer, one permit each, and announces once every
    /// repository that gained an absent path.
    pub(crate) async fn probe(
        &self,
        questions: &[PathQuestion],
        client: &GithubTagsClient,
        allowance: &ProbeAllowance,
        announce: &RefreshSender,
    ) -> ProbeReport {
        let mut report = ProbeReport::default();
        let mut changed = HashSet::new();
        let mut requests = Vec::new();
        for question in questions {
            if self.0.get_fresh(&question.key()).is_some() {
                continue;
            }
            if allowance.try_acquire().is_none() {
                report.skipped_over_budget += 1;
                continue;
            }
            requests.push(ask(client, question));
        }
        for (question, presence) in run_bounded(requests).await {
            report.issued += 1;
            let Some(presence) = presence else {
                report.inconclusive += 1;
                continue;
            };
            if self.0.insert(question.key(), presence) && presence == PathPresence::Absent {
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
