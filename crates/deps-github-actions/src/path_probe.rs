//! The GitHub side of the called-path check (#2410): the contents-API source for
//! [`deps_core::lsp_helpers::PathEvidence`], and the releases older-target questions are built
//! from (#2422).

use std::cmp::Ordering;
use std::sync::Arc;

use deps_core::ecosystem::BoxFuture;
use deps_core::github::{GithubTagsClient, RepoPath};
use deps_core::lsp_helpers::{
    EVIDENCE_STORE_CAPACITY, EvidenceStore, MAX_COMPLETION_VERSIONS, PathSource, ProbeRef,
    compare_tags,
};
use deps_core::{ConcreteVersion, NormalizedName, PackageName, Result};

use crate::types::GithubActionsVersion;

/// A question about a path in an `owner/repo`.
pub(crate) type PathQuestion = deps_core::lsp_helpers::PathQuestion<PackageName>;

/// The GitHub contents API as a [`PathSource`].
pub(crate) struct ContentsApi<'a>(pub(crate) &'a GithubTagsClient);

impl PathSource<PackageName> for ContentsApi<'_> {
    fn fetch_path<'a>(
        &'a self,
        package: &'a PackageName,
        path: &'a RepoPath,
        target: &'a ProbeRef,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            self.0
                .fetch_path_at_ref(package.as_str(), path, target)
                .await
                .map(drop)
        })
    }
}

/// One published release, as the older-target window needs it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Release {
    version: ConcreteVersion,
    prerelease: bool,
}

/// The path answers and the newest releases of every fetched repository.
#[derive(Debug)]
pub(crate) struct PathHistory {
    pub(crate) paths: deps_core::lsp_helpers::PathEvidence,
    releases: EvidenceStore<NormalizedName, Arc<[Release]>>,
}

impl Default for PathHistory {
    fn default() -> Self {
        Self {
            paths: deps_core::lsp_helpers::PathEvidence::default(),
            releases: EvidenceStore::new(EVIDENCE_STORE_CAPACITY, None),
        }
    }
}

impl PathHistory {
    /// Keeps the newest stable releases and the newest prereleases of `newest_first`.
    pub(crate) fn record_releases(
        &self,
        repository: NormalizedName,
        newest_first: &[GithubActionsVersion],
    ) {
        let (mut stable, mut prereleases) = (0_usize, 0_usize);
        let releases = newest_first
            .iter()
            .filter(|release| {
                let count = if release.prerelease {
                    &mut prereleases
                } else {
                    &mut stable
                };
                *count += 1;
                *count <= MAX_COMPLETION_VERSIONS
            })
            .map(|release| Release {
                version: release.version.clone(),
                prerelease: release.prerelease,
            })
            .collect();
        self.releases.insert(repository, releases);
    }

    /// The newest releases above `current`, prereleases only when `current` is one.
    pub(crate) fn releases_above(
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
