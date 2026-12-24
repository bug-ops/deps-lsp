//! Which dependency sources the Maven registry client can resolve.

use deps_core::lsp_helpers::SourcePolicy;

use crate::formatter::MavenFormatter;

impl SourcePolicy for MavenFormatter {
    fn resolves_alternate_registry(&self) -> bool {
        true
    }
}
