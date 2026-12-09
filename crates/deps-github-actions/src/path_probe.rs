//! The GitHub side of the called-path check (#2410): the contents-API source for
//! [`deps_core::lsp_helpers::PathEvidence`], and the releases older-target questions are built
//! from (#2422).

use deps_core::ecosystem::BoxFuture;
use deps_core::github::{GithubTagsClient, RepoPath};
use deps_core::lsp_helpers::{PathSource, ProbeRef};
use deps_core::{PackageName, Result};

pub(crate) use deps_core::lsp_helpers::PathHistory;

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
