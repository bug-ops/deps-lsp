//! The module path each published version declares in its own `go.mod`, which `go` requires to
//! be the path the module is required under (#2595).

use std::sync::Arc;

use deps_core::lsp_helpers::{EVIDENCE_STORE_CAPACITY, EvidenceStore};
use deps_core::{ConcreteVersion, PackageName};

/// Declared paths per `(module, version)`, filled by the target probes and read synchronously by
/// the formatter. A published version's `go.mod` never changes, so entries do not expire.
#[derive(Debug, Clone)]
pub(crate) struct ModulePathEvidence(
    Arc<EvidenceStore<(PackageName, ConcreteVersion), PackageName>>,
);

impl Default for ModulePathEvidence {
    fn default() -> Self {
        Self(Arc::new(EvidenceStore::new(EVIDENCE_STORE_CAPACITY, None)))
    }
}

/// Handles are equal when they share one store.
impl PartialEq for ModulePathEvidence {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for ModulePathEvidence {}

impl ModulePathEvidence {
    pub(crate) fn is_known(&self, module: &PackageName, version: &ConcreteVersion) -> bool {
        self.0.get(&(module.clone(), version.clone())).is_some()
    }

    pub(crate) fn record(
        &self,
        module: PackageName,
        version: ConcreteVersion,
        declared: PackageName,
    ) {
        self.0.insert((module, version), declared);
    }

    /// The path `version` of `module` declares, only when it is known and not `module` itself.
    pub(crate) fn other_path(
        &self,
        module: &PackageName,
        version: &ConcreteVersion,
    ) -> Option<PackageName> {
        self.0
            .get(&(module.clone(), version.clone()))
            .filter(|declared| declared != module)
    }
}
