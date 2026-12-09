//! Staleness guards for background results computed from a snapshot of a document (#2480).

use std::hash::{BuildHasher, RandomState};
use std::sync::LazyLock;

use super::state::{DocumentState, ResolvedGeneration};

/// Keyed per process, so a manifest cannot be crafted to collide with an earlier text.
static CONTENT_HASHER: LazyLock<RandomState> = LazyLock::new(RandomState::new);

/// Identity of a document's text, without keeping a copy of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ContentStamp {
    len: usize,
    hash: u64,
}

impl ContentStamp {
    /// The stamp of `doc`'s current text.
    fn capture(doc: &DocumentState) -> Self {
        Self {
            len: doc.content.len(),
            hash: CONTENT_HASHER.hash_one(&doc.content),
        }
    }

    /// Whether `doc` still holds the captured text.
    fn matches(self, doc: &DocumentState) -> bool {
        self == Self::capture(doc)
    }
}

/// Why a background result no longer applies to its document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Staleness {
    /// The text was edited.
    Content,
    /// The resolved versions moved without a text edit (a lock-file reload).
    ResolvedVersions,
}

/// What a version-dependent result was computed from: the text and the resolved versions.
///
/// Both halves are needed: a lock-file reload leaves the text alone, so the content alone
/// cannot order two scans that saw different resolved versions (#1395, #1407).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct AnalysisStamp {
    content: ContentStamp,
    resolved: ResolvedGeneration,
}

impl AnalysisStamp {
    /// The stamp of `doc` as it is now.
    pub(super) fn capture(doc: &DocumentState) -> Self {
        Self {
            content: ContentStamp::capture(doc),
            resolved: doc.signals.resolved_versions_generation,
        }
    }

    /// Whether a result computed under this stamp may still be committed to `doc`.
    pub(super) fn check(self, doc: &DocumentState) -> Result<(), Staleness> {
        if !self.content.matches(doc) {
            Err(Staleness::Content)
        } else if self.resolved != doc.signals.resolved_versions_generation {
            Err(Staleness::ResolvedVersions)
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use deps_core::EcosystemId;

    use super::*;
    use crate::document::ServerState;

    fn document(content: &str) -> DocumentState {
        DocumentState::new_without_parse_result(EcosystemId::Cargo, content.to_string())
    }

    #[test]
    fn a_stamp_rejects_each_kind_of_change() {
        let state = ServerState::new();
        let mut doc = document("a = 1");
        let stamp = AnalysisStamp::capture(&doc);
        assert_eq!(stamp.check(&doc), Ok(()));
        assert_eq!(stamp.check(&document("a = 1")), Ok(()));
        assert_eq!(stamp.check(&document("a = 2")), Err(Staleness::Content));

        doc.bump_resolved_generation(state.next_resolved_versions_generation());
        assert_eq!(stamp.check(&doc), Err(Staleness::ResolvedVersions));
    }
}
