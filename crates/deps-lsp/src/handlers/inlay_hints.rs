//! Inlay hints handler using ecosystem trait delegation.
//!
//! This handler uses the ecosystem registry to delegate inlay hint generation
//! to the appropriate ecosystem implementation.

use crate::config::{DepsConfig, InlayHintsConfig};
use crate::document::{PrefetchVisibility, ServerState, load_document};
use deps_core::EcosystemConfig;
use std::sync::Arc;
use tokio::sync::RwLock;
use tower_lsp_server::Client;
use tower_lsp_server::ls_types::{InlayHint, InlayHintParams};

/// Handles inlay hint requests using trait-based delegation.
///
/// Returns version status hints for all registry dependencies in the document.
/// Gracefully degrades by returning empty vec on any errors.
#[tracing::instrument(
    skip(state, params, config, client, full_config),
    fields(uri = ?params.text_document.uri, ecosystem = tracing::field::Empty)
)]
pub async fn handle_inlay_hints(
    state: Arc<ServerState>,
    params: InlayHintParams,
    config: &InlayHintsConfig,
    client: Client,
    full_config: Arc<RwLock<DepsConfig>>,
) -> Vec<InlayHint> {
    if !config.enabled {
        return vec![];
    }

    let uri = &params.text_document.uri;

    if let Err(reason) =
        load_document(uri, Arc::clone(&state), client, Arc::clone(&full_config)).await
    {
        state.log_document_unavailable(uri, "inlay hints", reason);
        return vec![];
    }

    // Snapshot config before the document lookup (Copy value, no lock held across the call)
    let (
        loading_config,
        network,
        osv_checks,
        vulnerability_visibility,
        suppression,
        freshness,
        gossip_visibility,
    ) = {
        let full_config = full_config.read().await;
        (
            full_config.loading_indicator.clone(),
            full_config.policy.network.mode(),
            full_config.policy.osv_checks(),
            PrefetchVisibility::from_enabled(
                full_config.policy.diagnostics.vulnerabilities_enabled,
            ),
            full_config.policy.diagnostics.effective_suppression(),
            full_config.policy.freshness.to_freshness(),
            PrefetchVisibility::from_enabled(full_config.policy.gossip_checks().is_active()),
        )
    };

    // Release the DashMap shard `Ref` before awaiting (#333): `with_document` only hands
    // `extract` a borrowed `&DocumentState` synchronously, so it can't leak across the await below.
    let Some(extracted) = state.with_document(uri, |doc| {
        let Some(ecosystem) = state.ecosystem_registry.get(doc.ecosystem) else {
            tracing::warn!("Ecosystem not found: {}", doc.ecosystem);
            return None;
        };
        let manifest = doc.manifest_arc()?;
        let snapshot = doc
            .signals
            .snapshot()
            .with_resolved_version_candidates()
            .with_vulnerabilities(vulnerability_visibility)
            .with_latest_status(osv_checks)
            .with_outcomes()
            .with_gossip_prefetch(gossip_visibility)
            .finish();
        Some((
            ecosystem,
            doc.ecosystem,
            manifest,
            snapshot,
            doc.loading_state(),
        ))
    }) else {
        tracing::warn!("Document not found: {:?}", uri);
        return vec![];
    };

    let Some((ecosystem, ecosystem_id, manifest, snapshot, loading_state)) = extracted else {
        return vec![];
    };

    tracing::Span::current().record("ecosystem", ecosystem.id());

    let ecosystem_config = EcosystemConfig::default()
        .with_up_to_date_text(config.up_to_date_text.clone())
        .with_needs_update_text(config.needs_update_text.clone())
        .with_loading_text(loading_config.loading_text)
        .with_show_loading_hints(loading_config.enabled && loading_config.fallback_to_hints)
        .with_network(network);

    // Issue #1517: `with_ecosystem` is needed for `generate_inlay_hints`'s own OSV
    // latest-verdict lookup to disambiguate duplicate dependency names, mirroring every
    // other renderer's identical `vuln_keys` derivation.
    let advisory_exemptions = state.advisory_exemptions();
    manifest
        .generate_inlay_hints(
            snapshot
                .version_data()
                .with_ecosystem(ecosystem_id)
                .with_network(network)
                .with_suppression(&suppression)
                .with_advisory_exemptions(&advisory_exemptions),
            freshness,
            loading_state,
            &ecosystem_config,
        )
        .await
}

#[cfg(test)]
#[path = "inlay_hints_ignore_tests.rs"]
mod ignore_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::document::ServerState;
    use crate::test_utils::test_helpers::create_test_client_and_config;
    use deps_core::EcosystemId;
    use tower_lsp_server::ls_types::TextDocumentIdentifier;

    #[test]
    fn test_handle_inlay_hints_disabled() {
        let config = InlayHintsConfig {
            enabled: false,
            up_to_date_text: "✅".to_string(),
            needs_update_text: "❌ {}".to_string(),
        };

        assert!(!config.enabled);
    }

    #[test]
    fn test_handle_inlay_hints_disabled_returns_empty() {
        deps_core::test_util::block_on_guarded(async {
            let state = Arc::new(ServerState::new());
            let uri = crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri(
                "/test/Cargo.toml",
            ));
            let config = InlayHintsConfig {
                enabled: false,
                up_to_date_text: "✅".to_string(),
                needs_update_text: "❌ {}".to_string(),
            };

            let params = InlayHintParams {
                text_document: TextDocumentIdentifier { uri },
                work_done_progress_params: Default::default(),
                range: tower_lsp_server::ls_types::Range::new(
                    tower_lsp_server::ls_types::Position::new(0, 0),
                    tower_lsp_server::ls_types::Position::new(100, 0),
                ),
            };

            let (client, full_config) = create_test_client_and_config();
            let result = handle_inlay_hints(state, params, &config, client, full_config).await;
            assert!(result.is_empty());
        });
    }

    #[test]
    fn test_handle_inlay_hints_missing_document() {
        deps_core::test_util::block_on_guarded(async {
            let state = Arc::new(ServerState::new());
            let uri = crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri(
                "/test/Cargo.toml",
            ));
            let config = InlayHintsConfig {
                enabled: true,
                up_to_date_text: "✅".to_string(),
                needs_update_text: "❌ {}".to_string(),
            };

            let params = InlayHintParams {
                text_document: TextDocumentIdentifier { uri },
                work_done_progress_params: Default::default(),
                range: tower_lsp_server::ls_types::Range::new(
                    tower_lsp_server::ls_types::Position::new(0, 0),
                    tower_lsp_server::ls_types::Position::new(100, 0),
                ),
            };

            let (client, full_config) = create_test_client_and_config();
            let result = handle_inlay_hints(state, params, &config, client, full_config).await;
            assert!(result.is_empty());
        });
    }

    /// #333 liveness regression: `handle_inlay_hints` must release the DashMap shard
    /// `Ref` on the document *before* awaiting `Ecosystem::generate_inlay_hints`, so a
    /// concurrent `documents.get_mut` on the same URI (e.g. a `didChange`) is never
    /// blocked behind an in-flight (or stuck) hint generation.
    ///
    /// `BlockingEcosystem::generate_inlay_hints` waits on a `Barrier` before blocking
    /// forever (`std::future::pending`), standing in for an override that performs real
    /// I/O — the worst case for a shard `Ref` held across the call. The test only
    /// proceeds to race the writer once that future has demonstrably started executing
    /// (via the barrier); a concurrent write racing here must complete almost
    /// immediately, proving the `Ref` was already dropped before the call was awaited.
    #[test]
    fn test_concurrent_document_write_not_blocked_by_in_flight_inlay_hints() {
        deps_core::test_util::block_on_guarded_with(
            tokio::runtime::Builder::new_multi_thread().worker_threads(4),
            async {
                use crate::test_utils::blocking_ecosystem::{BlockingEcosystem, BlockingHook};

                use tokio::sync::Barrier;

                let state = Arc::new(ServerState::new());
                let started = Arc::new(Barrier::new(2));
                let blocking = Arc::new(BlockingEcosystem {
                    started: Arc::clone(&started),
                    hook: BlockingHook::InlayHints,
                });
                state.ecosystem_registry.register(blocking.clone());

                let url = deps_core::test_util::test_uri("/test/Cargo.toml");
                let uri = crate::lsp_types_interop::to_lsp_uri(&url);
                let content = "[dependencies]\nserde = \"1.0\"\n".to_string();
                let manifest = blocking.manifest(&url);
                let doc = crate::document::DocumentState::new_from_parse_result(
                    EcosystemId::Cargo,
                    content,
                    manifest,
                );
                state.update_document(uri.clone(), doc);

                let config = InlayHintsConfig {
                    enabled: true,
                    up_to_date_text: "up to date".to_string(),
                    needs_update_text: "outdated: {}".to_string(),
                };
                let (client, full_config) = create_test_client_and_config();

                let handler_task = tokio::spawn({
                    let state = Arc::clone(&state);
                    let uri = uri.clone();
                    async move {
                        let params = InlayHintParams {
                            text_document: TextDocumentIdentifier { uri },
                            work_done_progress_params: Default::default(),
                            range: tower_lsp_server::ls_types::Range::new(
                                tower_lsp_server::ls_types::Position::new(0, 0),
                                tower_lsp_server::ls_types::Position::new(100, 0),
                            ),
                        };
                        handle_inlay_hints(state, params, &config, client, full_config).await
                    }
                });

                // Block until `generate_inlay_hints` has actually started (barrier) before racing
                // the writer; timeout so a regression that never reaches the await hangs loudly instead of forever.
                tokio::time::timeout(std::time::Duration::from_secs(5), started.wait())
                    .await
                    .expect("handle_inlay_hints did not reach generate_inlay_hints within 5s");

                // Spawned as its own task deliberately — see completion.rs's #319 test for why
                // `DashMap::get_mut` needs a real async yield point to race the timeout.
                let write_task = tokio::spawn({
                    let state = Arc::clone(&state);
                    let uri = uri.clone();
                    async move {
                        state.documents.get_mut(&uri).unwrap().set_loading();
                    }
                });
                let write_result =
                    tokio::time::timeout(std::time::Duration::from_millis(500), write_task).await;

                handler_task.abort();

                assert!(
                    write_result.is_ok(),
                    "#333 regression: a concurrent documents.get_mut on the same URI must not \
             block on an in-flight generate_inlay_hints call — the DashMap shard Ref \
             must be dropped before the call is awaited, not after it"
                );
            },
        );
    }

    #[cfg(feature = "cargo")]
    mod cargo_tests {
        use super::*;
        use crate::document::DocumentState;

        #[test]
        fn test_handle_inlay_hints() {
            deps_core::test_util::block_on_guarded(async {
                let state = Arc::new(ServerState::new());
                let url = deps_core::test_util::test_uri("/test/Cargo.toml");
                let uri = crate::lsp_types_interop::to_lsp_uri(&url);
                let config = InlayHintsConfig {
                    enabled: true,
                    up_to_date_text: "✅".to_string(),
                    needs_update_text: "❌ {}".to_string(),
                };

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

                let params = InlayHintParams {
                    text_document: TextDocumentIdentifier { uri },
                    work_done_progress_params: Default::default(),
                    range: tower_lsp_server::ls_types::Range::new(
                        tower_lsp_server::ls_types::Position::new(0, 0),
                        tower_lsp_server::ls_types::Position::new(100, 0),
                    ),
                };

                let (client, full_config) = create_test_client_and_config();
                let _result = handle_inlay_hints(state, params, &config, client, full_config).await;
            });
        }

        fn hint_label(hint: &InlayHint) -> &str {
            match &hint.label {
                tower_lsp_server::ls_types::InlayHintLabel::String(label) => label,
                tower_lsp_server::ls_types::InlayHintLabel::LabelParts(_) => "",
            }
        }

        /// FR-010: the handler must hand the recorded outcomes to the renderer, so a lookup
        /// failure, a 404 and a local bypass never read as "up to date" (#1932, #1935).
        #[test]
        fn test_handle_inlay_hints_renders_recorded_outcomes() {
            use deps_core::{ConcreteVersion, FetchFailure, LookupMiss, NormalizedName};

            deps_core::test_util::block_on_guarded(async {
                let state = Arc::new(ServerState::new());
                let url = deps_core::test_util::test_uri("/test/Cargo.toml");
                let uri = crate::lsp_types_interop::to_lsp_uri(&url);
                let config = InlayHintsConfig {
                    enabled: true,
                    up_to_date_text: "UPTODATE".to_string(),
                    needs_update_text: "UPDATE: {}".to_string(),
                };

                let ecosystem = state
                    .ecosystem_registry
                    .get(deps_core::EcosystemId::Cargo)
                    .unwrap();
                let content =
                "[dependencies]\nbypassed = \"1.0.0\"\nfailing = \"1.0.0\"\nmissing = \"1.0.0\"\n"
                    .to_string();
                let parse_result = Arc::clone(&ecosystem)
                    .parse_manifest(&content, &url)
                    .await
                    .expect("Failed to parse manifest");

                let mut doc_state =
                    DocumentState::new_from_parse_result(EcosystemId::Cargo, content, parse_result);
                for name in ["failing", "missing", "bypassed"] {
                    doc_state.signals.resolved_versions.insert(
                        NormalizedName::for_test(name),
                        ConcreteVersion::from("1.0.0"),
                    );
                }
                doc_state.signals.outcomes.set_fetch_failure(
                    NormalizedName::for_test("failing"),
                    FetchFailure::Transient,
                );
                doc_state
                    .signals
                    .outcomes
                    .set_lookup_miss(NormalizedName::for_test("missing"), LookupMiss::NotFound);
                doc_state.signals.outcomes.set_lookup_miss(
                    NormalizedName::for_test("bypassed"),
                    LookupMiss::NotLookedUp,
                );
                state.update_document(uri.clone(), doc_state);

                let params = InlayHintParams {
                    text_document: TextDocumentIdentifier { uri },
                    work_done_progress_params: Default::default(),
                    range: tower_lsp_server::ls_types::Range::new(
                        tower_lsp_server::ls_types::Position::new(0, 0),
                        tower_lsp_server::ls_types::Position::new(100, 0),
                    ),
                };

                let (client, full_config) = create_test_client_and_config();
                let hints = handle_inlay_hints(state, params, &config, client, full_config).await;

                let labels: Vec<&str> = hints.iter().map(hint_label).collect();
                assert_eq!(labels, ["ℹ 1.0.0", "⚠ 1.0.0", "⚠ 1.0.0"], "{labels:?}");
            });
        }

        /// The hint of `serde = "1.0.0"` (locked at 1.0.0) whose `latest` 3.0.0 is inside the
        /// freshness cooldown, with `older` standing in for the candidates collected below it.
        async fn hint_for_held_latest(older: Option<&str>) -> Vec<String> {
            use deps_core::lsp_helpers::{
                CandidatesEnd, CooldownCandidates, CooldownFallback, PackageVersions,
            };
            use deps_core::osv::UpgradeStatus;
            use deps_core::{ConcreteVersion, NormalizedName, PublishTime};

            let state = Arc::new(ServerState::new());
            let url = deps_core::test_util::test_uri("/test/Cargo.toml");
            let uri = crate::lsp_types_interop::to_lsp_uri(&url);
            let content = "[dependencies]\nserde = \"=1.0.0\"\n".to_string();
            let parse_result = state
                .ecosystem_registry
                .get(deps_core::EcosystemId::Cargo)
                .unwrap()
                .parse_manifest(&content, &url)
                .await
                .expect("Failed to parse manifest");
            let mut doc_state =
                DocumentState::new_from_parse_result(EcosystemId::Cargo, content, parse_result);

            let name = NormalizedName::for_test("serde");
            let available: Vec<ConcreteVersion> = std::iter::once("3.0.0")
                .chain(older)
                .chain(["1.0.0"])
                .map(ConcreteVersion::from)
                .collect();
            let candidates = older
                .map(|v| CooldownFallback::new(v.into(), PublishTime::from_unix_secs(1_000)))
                .into_iter()
                .collect();
            let versions = PackageVersions::new("3.0.0".into(), available.into())
                .with_published_at(PublishTime::now())
                .with_cooldown_candidates(CooldownCandidates::new(
                    candidates,
                    CandidatesEnd::Exhausted,
                ));
            doc_state
                .signals
                .resolved_versions
                .insert(name.clone(), "1.0.0".into());
            doc_state.update_cached_versions(std::iter::once((name, versions)).collect());
            let clean = |version: &str| {
                std::iter::once((
                    deps_core::test_util::vuln_key("serde"),
                    UpgradeStatus::CandidateClean {
                        version: version.into(),
                    },
                ))
                .collect()
            };
            doc_state.update_latest_status(clean("3.0.0"));
            doc_state.update_fallback_status(clean(older.unwrap_or("1.0.0")));
            doc_state.set_loaded();
            state.update_document(uri.clone(), doc_state);

            let params = InlayHintParams {
                text_document: TextDocumentIdentifier { uri },
                work_done_progress_params: Default::default(),
                range: tower_lsp_server::ls_types::Range::new(
                    tower_lsp_server::ls_types::Position::new(0, 0),
                    tower_lsp_server::ls_types::Position::new(100, 0),
                ),
            };
            let config = InlayHintsConfig {
                enabled: true,
                up_to_date_text: "UPTODATE".to_string(),
                needs_update_text: "UPDATE: {}".to_string(),
            };
            let (client, full_config) = create_test_client_and_config();
            handle_inlay_hints(state, params, &config, client, full_config)
                .await
                .iter()
                .map(|hint| hint_label(hint).to_string())
                .collect()
        }

        #[test]
        fn inlay_hint_names_the_eligible_version_instead_of_the_held_latest() {
            deps_core::test_util::block_on_guarded(async {
                assert_eq!(hint_for_held_latest(Some("2.0.0")).await, ["UPDATE: 2.0.0"]);
            });
        }

        #[test]
        fn inlay_hint_reads_up_to_date_when_nothing_newer_is_eligible() {
            deps_core::test_util::block_on_guarded(async {
                assert_eq!(hint_for_held_latest(None).await, ["UPTODATE 1.0.0"]);
            });
        }

        #[test]
        fn test_handle_inlay_hints_no_parse_result() {
            deps_core::test_util::block_on_guarded(async {
                let state = Arc::new(ServerState::new());
                let uri = crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri(
                    "/test/Cargo.toml",
                ));
                let config = InlayHintsConfig {
                    enabled: true,
                    up_to_date_text: "✅".to_string(),
                    needs_update_text: "❌ {}".to_string(),
                };

                let doc_state =
                    DocumentState::new_without_parse_result(EcosystemId::Cargo, String::new());
                state.update_document(uri.clone(), doc_state);

                let params = InlayHintParams {
                    text_document: TextDocumentIdentifier { uri },
                    work_done_progress_params: Default::default(),
                    range: tower_lsp_server::ls_types::Range::new(
                        tower_lsp_server::ls_types::Position::new(0, 0),
                        tower_lsp_server::ls_types::Position::new(100, 0),
                    ),
                };

                let (client, full_config) = create_test_client_and_config();
                let result = handle_inlay_hints(state, params, &config, client, full_config).await;
                assert!(result.is_empty());
            });
        }

        #[test]
        fn test_handle_inlay_hints_custom_config() {
            deps_core::test_util::block_on_guarded(async {
                let state = Arc::new(ServerState::new());
                let url = deps_core::test_util::test_uri("/test/Cargo.toml");
                let uri = crate::lsp_types_interop::to_lsp_uri(&url);
                let config = InlayHintsConfig {
                    enabled: true,
                    up_to_date_text: "OK".to_string(),
                    needs_update_text: "UPDATE: {}".to_string(),
                };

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

                let params = InlayHintParams {
                    text_document: TextDocumentIdentifier { uri },
                    work_done_progress_params: Default::default(),
                    range: tower_lsp_server::ls_types::Range::new(
                        tower_lsp_server::ls_types::Position::new(0, 0),
                        tower_lsp_server::ls_types::Position::new(100, 0),
                    ),
                };

                let (client, full_config) = create_test_client_and_config();
                let _result = handle_inlay_hints(state, params, &config, client, full_config).await;
            });
        }
    }

    #[cfg(feature = "npm")]
    mod npm_tests {
        use super::*;
        use crate::document::DocumentState;

        #[test]
        fn test_handle_inlay_hints() {
            deps_core::test_util::block_on_guarded(async {
                let state = Arc::new(ServerState::new());
                let url = deps_core::test_util::test_uri("/test/package.json");
                let uri = crate::lsp_types_interop::to_lsp_uri(&url);
                let config = InlayHintsConfig {
                    enabled: true,
                    up_to_date_text: "✅".to_string(),
                    needs_update_text: "❌ {}".to_string(),
                };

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

                let params = InlayHintParams {
                    text_document: TextDocumentIdentifier { uri },
                    work_done_progress_params: Default::default(),
                    range: tower_lsp_server::ls_types::Range::new(
                        tower_lsp_server::ls_types::Position::new(0, 0),
                        tower_lsp_server::ls_types::Position::new(100, 0),
                    ),
                };

                let (client, full_config) = create_test_client_and_config();
                let _result = handle_inlay_hints(state, params, &config, client, full_config).await;
            });
        }
    }

    #[cfg(feature = "pypi")]
    mod pypi_tests {
        use super::*;
        use crate::document::DocumentState;

        #[test]
        fn test_handle_inlay_hints() {
            deps_core::test_util::block_on_guarded(async {
                let state = Arc::new(ServerState::new());
                let url = deps_core::test_util::test_uri("/test/pyproject.toml");
                let uri = crate::lsp_types_interop::to_lsp_uri(&url);
                let config = InlayHintsConfig {
                    enabled: true,
                    up_to_date_text: "✅".to_string(),
                    needs_update_text: "❌ {}".to_string(),
                };

                let ecosystem = state
                    .ecosystem_registry
                    .get(deps_core::EcosystemId::Pypi)
                    .unwrap();
                let content = r#"[project]
dependencies = ["requests>=2.0.0"]
"#
                .to_string();

                let parse_result = Arc::clone(&ecosystem)
                    .parse_manifest(&content, &url)
                    .await
                    .expect("Failed to parse manifest");

                let doc_state =
                    DocumentState::new_from_parse_result(EcosystemId::Pypi, content, parse_result);
                state.update_document(uri.clone(), doc_state);

                let params = InlayHintParams {
                    text_document: TextDocumentIdentifier { uri },
                    work_done_progress_params: Default::default(),
                    range: tower_lsp_server::ls_types::Range::new(
                        tower_lsp_server::ls_types::Position::new(0, 0),
                        tower_lsp_server::ls_types::Position::new(100, 0),
                    ),
                };

                let (client, full_config) = create_test_client_and_config();
                let _result = handle_inlay_hints(state, params, &config, client, full_config).await;
            });
        }
    }
}
