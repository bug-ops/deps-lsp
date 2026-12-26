//! Hover handler using ecosystem trait delegation.

use crate::config::DepsConfig;
use crate::document::{PrefetchVisibility, ServerState, load_document};
use std::sync::Arc;
use tokio::sync::RwLock;
use tower_lsp_server::Client;
use tower_lsp_server::ls_types::{Hover, HoverParams};

/// Handles hover requests using trait-based delegation.
#[tracing::instrument(
    skip(state, params, client, config),
    fields(uri = ?params.text_document_position_params.text_document.uri, ecosystem = tracing::field::Empty)
)]
pub async fn handle_hover(
    state: Arc<ServerState>,
    params: HoverParams,
    client: Client,
    config: Arc<RwLock<DepsConfig>>,
) -> Option<Hover> {
    let uri = &params.text_document_position_params.text_document.uri;
    let position = params.text_document_position_params.position;

    if let Err(reason) = load_document(uri, Arc::clone(&state), client, Arc::clone(&config)).await {
        state.log_document_unavailable(uri, "hover", reason);
        return None;
    }

    // Acquires the config RwLock before the DashMap shard guard, never the reverse (matches diagnostics.rs).
    let (
        freshness,
        network,
        supply_chain_enabled,
        gossip_checks,
        osv_checks,
        vulnerability_visibility,
        suppression,
    ) = {
        let config = config.read().await;
        (
            config.policy.freshness.to_freshness(),
            config.policy.network.mode(),
            config.policy.supply_chain.enabled,
            config.policy.gossip_checks(),
            config.policy.osv_checks(),
            PrefetchVisibility::from_enabled(config.policy.diagnostics.vulnerabilities_enabled),
            config.policy.diagnostics.effective_suppression(),
        )
    };

    // Release the DashMap shard `Ref` before awaiting `generate_hover`'s registry fetch —
    // holding it across the await would block a concurrent `documents.get_mut` on the same
    // shard (#319); `with_document` makes this structural rather than a convention (#333).
    // Issue #1456, spec 072: `gossip_visibility` is resolved to `Suppress` (rather than
    // simply omitting the dimension) so a disabled or offline transition stops rendering a
    // previously-populated `gossip_findings` map immediately, not merely stops refreshing it.
    let gossip_visibility = if gossip_checks.is_active() {
        PrefetchVisibility::Render
    } else {
        PrefetchVisibility::Suppress
    };
    let (ecosystem, ecosystem_id, manifest, snapshot) = state
        .with_document(uri, |doc| {
            let ecosystem = state.ecosystem_registry.get(doc.ecosystem)?;
            let manifest = doc.manifest_arc()?;
            let snapshot = doc
                .signals
                .snapshot()
                .with_resolved_version_candidates()
                .with_vulnerabilities(vulnerability_visibility)
                .with_latest_status(osv_checks)
                .with_candidate_status(osv_checks)
                .with_outcomes()
                .with_license_prefetch()
                .with_gossip_prefetch(gossip_visibility)
                .finish();
            Some((ecosystem, doc.ecosystem, manifest, snapshot))
        })
        .flatten()?;

    tracing::Span::current().record("ecosystem", ecosystem_id.id());

    let advisory_exemptions = state.advisory_exemptions();
    let mut versions = snapshot
        .version_data()
        .with_ecosystem(ecosystem_id)
        .with_network(network)
        .with_interactive_fetch_gate(&state.interactive_fetch)
        .with_license_source(ecosystem.license_source())
        .with_suppression(&suppression)
        .with_advisory_exemptions(&advisory_exemptions);
    // The only call site that sets `VersionData::trust` (see lsp_helpers::hover docs) —
    // makes the supply-chain trust signal hover-only by construction (FR-010).
    if supply_chain_enabled {
        versions = versions.with_trust(&state.deps_dev);
    }
    // Issue #1456, spec 072 FR-009: a separate gate from `supply_chain_enabled` above —
    // see `VersionData::gossip_client`'s doc for why the two must not be conflated.
    if gossip_checks.is_active() {
        versions = versions.with_gossip_client(&state.deps_dev);
    }

    manifest
        .generate_hover(position, versions, freshness)
        .await
        .map(crate::lsp_types_interop::to_lsp_hover)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::document::ServerState;
    use crate::test_utils::test_helpers::create_test_client_and_config;
    #[cfg(any(feature = "cargo", feature = "npm"))]
    use deps_core::EcosystemId;
    use tower_lsp_server::ls_types::{
        Position, TextDocumentIdentifier, TextDocumentPositionParams,
    };

    #[tokio::test]
    async fn test_handle_hover_missing_document() {
        let state = Arc::new(ServerState::new());
        let uri = crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri(
            "/test/Cargo.toml",
        ));
        let (client, config) = create_test_client_and_config();

        let params = HoverParams {
            text_document_position_params: TextDocumentPositionParams {
                text_document: TextDocumentIdentifier { uri },
                position: Position::new(0, 0),
            },
            work_done_progress_params: Default::default(),
        };

        let result = handle_hover(state, params, client, config).await;
        assert!(result.is_none());
    }

    /// Issue #1819: the advisory section follows `vulnerabilities_enabled` at runtime, and
    /// offline keeps rendering cached advisories.
    #[cfg(feature = "cargo")]
    mod advisory_toggle {
        use super::*;
        use crate::test_utils::test_helpers::{ADVISORY_ID, advisory_state, set_advisory_gates};

        async fn advisory_shown(
            state: &Arc<ServerState>,
            uri: &tower_lsp_server::ls_types::Uri,
            client: &tower_lsp_server::Client,
            config: &Arc<RwLock<DepsConfig>>,
        ) -> bool {
            let params = HoverParams {
                text_document_position_params: TextDocumentPositionParams {
                    text_document: TextDocumentIdentifier { uri: uri.clone() },
                    position: Position::new(1, 2),
                },
                work_done_progress_params: Default::default(),
            };
            let hover = handle_hover(
                Arc::clone(state),
                params,
                client.clone(),
                Arc::clone(config),
            )
            .await;
            hover.is_some_and(|hover| format!("{:?}", hover.contents).contains(ADVISORY_ID))
        }

        #[tokio::test]
        async fn hover_follows_the_vulnerability_toggle() {
            let (state, uri) = advisory_state().await;
            let (client, config) = create_test_client_and_config();
            for (enabled, offline, shown) in [
                (true, false, true),
                (false, false, false),
                (true, false, true),
                (true, true, true),
                (false, true, false),
            ] {
                set_advisory_gates(&config, enabled, offline).await;
                assert_eq!(
                    advisory_shown(&state, &uri, &client, &config).await,
                    shown,
                    "vulnerabilities_enabled={enabled}, offline={offline}"
                );
            }
        }
    }

    /// Offline, so the answer comes from the cached entries alone.
    #[cfg(feature = "gradle")]
    #[tokio::test]
    async fn hover_names_the_latest_of_the_declared_build() {
        use crate::test_utils::test_helpers::two_build_document;

        let state = Arc::new(ServerState::new());
        let (uri, document) = two_build_document(&state).await;
        let uri = crate::lsp_types_interop::to_lsp_uri(&uri);
        state.update_document(uri.clone(), document);
        let (client, config) = create_test_client_and_config();
        config.write().await.policy.network.offline = true;
        state.cache.set_offline(deps_core::NetworkMode::Offline);

        for (line, own, other) in [
            (1, "33.4.0-jre", "33.4.0-android"),
            (2, "33.4.0-android", "33.4.0-jre"),
        ] {
            let params = HoverParams {
                text_document_position_params: TextDocumentPositionParams {
                    text_document: TextDocumentIdentifier { uri: uri.clone() },
                    position: Position::new(line, 30),
                },
                work_done_progress_params: Default::default(),
            };
            let hover = handle_hover(
                Arc::clone(&state),
                params,
                client.clone(),
                Arc::clone(&config),
            )
            .await
            .expect("hover over a dependency");
            let text = format!("{:?}", hover.contents);
            assert!(text.contains(own) && !text.contains(other), "{text}");
        }
    }

    #[cfg(feature = "cargo")]
    mod cargo_tests {
        use super::*;
        use crate::document::DocumentState;

        #[tokio::test]
        async fn test_handle_hover() {
            let state = Arc::new(ServerState::new());
            let url = deps_core::test_util::test_uri("/test/Cargo.toml");
            let uri = crate::lsp_types_interop::to_lsp_uri(&url);

            let ecosystem = state
                .ecosystem_registry
                .get(deps_core::EcosystemId::Cargo)
                .unwrap();
            let content = r#"[dependencies]
serde = "1.0.0"
"#
            .to_string();

            let parse_result = Arc::clone(&ecosystem)
                .parse_manifest(&content, &url)
                .await
                .expect("Failed to parse manifest");

            let doc_state =
                DocumentState::new_from_parse_result(EcosystemId::Cargo, content, parse_result);
            state.update_document(uri.clone(), doc_state);

            let params = HoverParams {
                text_document_position_params: TextDocumentPositionParams {
                    text_document: TextDocumentIdentifier { uri },
                    position: Position::new(1, 0),
                },
                work_done_progress_params: Default::default(),
            };

            let (client, config) = create_test_client_and_config();
            let _result = handle_hover(state, params, client, config).await;
        }

        #[tokio::test]
        async fn test_handle_hover_no_parse_result() {
            let state = Arc::new(ServerState::new());
            let uri = crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri(
                "/test/Cargo.toml",
            ));

            let doc_state =
                DocumentState::new_without_parse_result(EcosystemId::Cargo, String::new());
            state.update_document(uri.clone(), doc_state);

            let params = HoverParams {
                text_document_position_params: TextDocumentPositionParams {
                    text_document: TextDocumentIdentifier { uri },
                    position: Position::new(0, 0),
                },
                work_done_progress_params: Default::default(),
            };

            let (client, config) = create_test_client_and_config();
            let result = handle_hover(state, params, client, config).await;
            assert!(result.is_none());
        }
    }

    #[cfg(feature = "npm")]
    mod npm_tests {
        use super::*;
        use crate::document::DocumentState;

        #[tokio::test]
        async fn test_handle_hover() {
            let state = Arc::new(ServerState::new());
            let url = deps_core::test_util::test_uri("/test/package.json");
            let uri = crate::lsp_types_interop::to_lsp_uri(&url);

            let ecosystem = state
                .ecosystem_registry
                .get(deps_core::EcosystemId::Npm)
                .unwrap();
            let content = r#"{"dependencies": {"express": "4.0.0"}}"#.to_string();

            let parse_result = Arc::clone(&ecosystem)
                .parse_manifest(&content, &url)
                .await
                .expect("Failed to parse manifest");

            let doc_state =
                DocumentState::new_from_parse_result(EcosystemId::Npm, content, parse_result);
            state.update_document(uri.clone(), doc_state);

            let params = HoverParams {
                text_document_position_params: TextDocumentPositionParams {
                    text_document: TextDocumentIdentifier { uri },
                    position: Position::new(0, 20),
                },
                work_done_progress_params: Default::default(),
            };

            let (client, config) = create_test_client_and_config();
            let _result = handle_hover(state, params, client, config).await;
        }
    }
}
