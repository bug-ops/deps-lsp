//! The module path each published version declares in its own `go.mod`, which `go` requires to
//! be the path the module is required under (#2595).

use std::sync::Arc;
use std::time::Duration;

use deps_core::lsp_helpers::{EVIDENCE_STORE_CAPACITY, EvidenceStore};
use deps_core::{ConcreteVersion, PackageName};

/// How long a question counts as asked, answered or not.
const ASKED_TTL: Duration = Duration::from_secs(30);

/// Declared paths per `(module, version)`, filled by the target probes and read synchronously by
/// the formatter. A published version's `go.mod` never changes, so entries do not expire.
#[derive(Debug, Clone)]
pub(crate) struct ModulePathEvidence {
    declared: Arc<EvidenceStore<(PackageName, ConcreteVersion), PackageName>>,
    asked: Arc<EvidenceStore<(PackageName, ConcreteVersion), ()>>,
}

impl Default for ModulePathEvidence {
    fn default() -> Self {
        Self {
            declared: Arc::new(EvidenceStore::new(EVIDENCE_STORE_CAPACITY, None)),
            asked: Arc::new(EvidenceStore::new(EVIDENCE_STORE_CAPACITY, Some(ASKED_TTL))),
        }
    }
}

/// Handles are equal when they share one store.
impl PartialEq for ModulePathEvidence {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.declared, &other.declared)
    }
}

impl Eq for ModulePathEvidence {}

impl ModulePathEvidence {
    pub(crate) fn is_known(&self, module: &PackageName, version: &ConcreteVersion) -> bool {
        self.declared
            .get(&(module.clone(), version.clone()))
            .is_some()
    }

    pub(crate) fn mark_asked(&self, module: &PackageName, version: &ConcreteVersion) {
        self.asked.insert((module.clone(), version.clone()), ());
    }

    pub(crate) fn asked_recently(&self, module: &PackageName, version: &ConcreteVersion) -> bool {
        self.asked
            .get_fresh(&(module.clone(), version.clone()))
            .is_some()
    }

    pub(crate) fn record(
        &self,
        module: PackageName,
        version: ConcreteVersion,
        declared: PackageName,
    ) {
        self.declared.insert((module, version), declared);
    }

    /// The path `version` of `module` declares, only when it is known and not `module` itself.
    pub(crate) fn other_path(
        &self,
        module: &PackageName,
        version: &ConcreteVersion,
    ) -> Option<PackageName> {
        self.declared
            .get(&(module.clone(), version.clone()))
            .filter(|declared| declared != module)
    }
}
