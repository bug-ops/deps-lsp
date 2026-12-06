//! Document link handler using ecosystem trait delegation.
//!
//! Purely local (no registry access, no `versions`/`freshness` inputs) — see
//! `Ecosystem::generate_document_links`, whose default is an empty `Vec` for
//! every ecosystem that has no intra-manifest file references. PyPI is
//! currently the only implementor, surfacing pip's `-r`/`-c` targets.

use crate::config::DepsConfig;
use crate::document::{ServerState, load_document};
use std::sync::Arc;
use tokio::sync::RwLock;
use tower_lsp_server::Client;
use tower_lsp_server::ls_types::{DocumentLink, DocumentLinkParams};

/// Handles `textDocument/documentLink` requests using trait-based delegation.
#[tracing::instrument(
    skip(state, params, client, config),
    fields(uri = ?params.text_document.uri, ecosystem = tracing::field::Empty)
)]
pub async fn handle_document_link(
    state: Arc<ServerState>,
    params: DocumentLinkParams,
    client: Client,
    config: Arc<RwLock<DepsConfig>>,
) -> Vec<DocumentLink> {
    let uri = &params.text_document.uri;

    if let Err(reason) = load_document(uri, Arc::clone(&state), client, config).await {
        state.log_document_unavailable(uri, "document link", reason);
        return vec![];
    }

    // Release the DashMap shard `Ref` first (#333) — keeps the own-then-release shape used
    // by other handlers even though `generate_document_links` is sync today.
    let Some((ecosystem, manifest)) = state
        .with_document(uri, |doc| {
            let ecosystem = state.ecosystem_registry.get(doc.ecosystem)?;
            let manifest = doc.manifest_arc()?;
            Some((ecosystem, manifest))
        })
        .flatten()
    else {
        return vec![];
    };

    tracing::Span::current().record("ecosystem", ecosystem.id());

    // Unreachable in practice (the URI already converted in `ensure_document_loaded`);
    // handled defensively rather than unwrapped.
    let Some(domain_uri) = crate::lsp_types_interop::from_lsp_uri(uri) else {
        tracing::warn!("URI is not representable as a url::Url: {:?}", uri);
        return vec![];
    };
    manifest.generate_document_links(&domain_uri)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::document::ServerState;
    use crate::test_utils::test_helpers::create_test_client_and_config;
    use tower_lsp_server::ls_types::TextDocumentIdentifier;

    #[test]
    fn test_handle_document_link_missing_document() {
        deps_core::test_util::block_on_guarded(async {
            let state = Arc::new(ServerState::new());
            let uri = crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri(
                "/test/requirements.txt",
            ));
            let (client, config) = create_test_client_and_config();

            let params = DocumentLinkParams {
                text_document: TextDocumentIdentifier { uri },
                work_done_progress_params: Default::default(),
                partial_result_params: Default::default(),
            };

            let result = handle_document_link(state, params, client, config).await;
            assert!(result.is_empty());
        });
    }

    #[cfg(feature = "pypi")]
    mod pypi_tests {
        use super::*;
        use crate::document::DocumentState;
        use deps_core::EcosystemId;

        #[test]
        fn test_handle_document_link_requirements_reference() {
            deps_core::test_util::block_on_guarded(async {
                let state = Arc::new(ServerState::new());
                let url = deps_core::test_util::test_uri("/test/requirements.txt");
                let uri = crate::lsp_types_interop::to_lsp_uri(&url);

                let ecosystem = state
                    .ecosystem_registry
                    .get(deps_core::EcosystemId::Pypi)
                    .unwrap();
                let content = "-r other-requirements.txt\nrequests==2.31.0\n".to_string();

                let parse_result = Arc::clone(&ecosystem)
                    .parse_manifest(&content, &url)
                    .await
                    .expect("Failed to parse manifest");

                let doc_state =
                    DocumentState::new_from_parse_result(EcosystemId::Pypi, content, parse_result);
                state.update_document(uri.clone(), doc_state);

                let params = DocumentLinkParams {
                    text_document: TextDocumentIdentifier { uri },
                    work_done_progress_params: Default::default(),
                    partial_result_params: Default::default(),
                };

                let (client, config) = create_test_client_and_config();
                let links = handle_document_link(state, params, client, config).await;

                assert_eq!(links.len(), 1);
                let target = links[0].target.as_ref().expect("link must have a target");
                assert!(
                    target
                        .path()
                        .as_str()
                        .ends_with("/test/other-requirements.txt")
                );
            });
        }
    }
}
