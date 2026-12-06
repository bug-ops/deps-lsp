//! Code lens handler: "Update N outdated dependencies".
//!
//! Mirrors `handlers::code_actions`' delegation pattern, but produces a single
//! document-scoped lens (or none) bound to [`COMMAND_ID`] rather than a per-position
//! action. The command handler that applies the edit lives in `server::execute_command`,
//! not here — it needs the raw `Vec<TextEdit>`, not the wrapped `CodeLens`.

use crate::config::DepsConfig;
use crate::document::{
    PlannedRevision, PrefetchVisibility, ServerState, SignalsSnapshot, load_document,
};
use deps_core::edit::{ScopeCounter, UpdateScope};
use deps_core::lsp_helpers::SuppressionSet;
use deps_core::policy_config::OsvChecks;
use deps_core::{EcosystemId, FreshnessSettings, NetworkMode, ParsedManifest, VersionData};
use std::sync::Arc;
use tokio::sync::RwLock;
use tower_lsp_server::Client;
use tower_lsp_server::ls_types::{CodeLens, CodeLensParams, TextEdit, Uri};

/// The `workspace/executeCommand` id bound to the lens produced here.
pub const COMMAND_ID: &str = "deps-lsp.updateAllOutdated";

/// The scopes of the extra lenses `code_lens.scoped_updates` adds, in display order.
const SCOPED_LENS_SCOPES: [UpdateScope; 3] = [
    UpdateScope::Patch,
    UpdateScope::MinorAndPatch,
    UpdateScope::Major,
];

/// The configuration both the "Update N outdated" lens and its command plan with, so the
/// command applies exactly the edits the lens counted.
pub(crate) struct UpdateAllPolicy {
    freshness: FreshnessSettings,
    suppression: SuppressionSet,
    network: NetworkMode,
    osv_checks: OsvChecks,
    vulnerabilities: PrefetchVisibility,
    gossip: PrefetchVisibility,
}

impl UpdateAllPolicy {
    pub(crate) fn from_config(config: &DepsConfig) -> Self {
        let network = config.policy.network.mode();
        Self {
            freshness: config.policy.freshness.to_freshness(),
            suppression: config.policy.diagnostics.effective_suppression(),
            network,
            osv_checks: config.policy.osv_checks(),
            vulnerabilities: PrefetchVisibility::from_enabled(
                config.policy.diagnostics.vulnerabilities_enabled,
            ),
            gossip: PrefetchVisibility::from_enabled(config.policy.gossip_checks().is_active()),
        }
    }

    /// Completes the planner's inputs; `ecosystem` lets the OSV latest-verdict gate tell
    /// duplicate dependency names apart (issue #1517).
    fn versions<'a>(&'a self, base: VersionData<'a>, ecosystem: EcosystemId) -> VersionData<'a> {
        base.with_network(self.network)
            .with_ecosystem(ecosystem)
            .with_suppression(&self.suppression)
    }
}

/// Everything one update-all plan reads from a document, taken in a single pass so that the
/// edits, the version they apply to and the data they were planned from agree.
pub(crate) struct UpdateAllInput {
    policy: UpdateAllPolicy,
    ecosystem: EcosystemId,
    manifest: Arc<dyn ParsedManifest>,
    content: String,
    snapshot: SignalsSnapshot,
    version: PlannedRevision,
}

impl UpdateAllInput {
    /// `None` when the document is unknown, not [ready for a batch
    /// update](crate::document::DocumentState::is_ready_for_batch_update) or has no parse result.
    pub(crate) fn read(state: &ServerState, uri: &Uri, policy: UpdateAllPolicy) -> Option<Self> {
        state
            .with_document(uri, |doc| {
                if !doc.is_ready_for_batch_update() {
                    return None;
                }
                let manifest = doc.manifest_arc()?;
                let snapshot = doc
                    .signals
                    .snapshot()
                    .with_update_inputs(policy.vulnerabilities, policy.osv_checks, policy.gossip)
                    .finish();
                Some(Self {
                    ecosystem: doc.ecosystem,
                    manifest,
                    content: doc.content.clone(),
                    snapshot,
                    version: doc.revision().planned()?,
                    policy,
                })
            })
            .flatten()
    }

    /// The document version the planned edits apply to.
    pub(crate) const fn version(&self) -> PlannedRevision {
        self.version
    }

    fn versions(&self) -> VersionData<'_> {
        self.policy
            .versions(self.snapshot.version_data(), self.ecosystem)
    }
}

/// The edits the "Update N outdated" lens counts and its command applies, planned off the
/// async workers because re-parsing a candidate edit is CPU work.
///
/// `None` when planning failed.
pub(crate) async fn update_all_edits(
    input: Arc<UpdateAllInput>,
    scope: UpdateScope,
) -> Option<Vec<TextEdit>> {
    tokio::task::spawn_blocking(move || {
        input.manifest.collect_update_all_edits(
            &input.content,
            input.versions(),
            input.policy.freshness,
            scope,
        )
    })
    .await
    .inspect_err(|error| tracing::error!(%error, "update-all planning failed"))
    .ok()
}

/// The per-scope edit counts of one planning pass off the async workers.
///
/// `None` when planning failed.
async fn update_all_counts(input: Arc<UpdateAllInput>) -> Option<ScopeCounter> {
    tokio::task::spawn_blocking(move || {
        input.manifest.count_update_all_scopes(
            &input.content,
            input.versions(),
            input.policy.freshness,
        )
    })
    .await
    .inspect_err(|error| tracing::error!(%error, "update-all planning failed"))
    .ok()
}

/// Handles `textDocument/codeLens` requests using trait-based delegation.
///
/// Returns zero or one lens for the document. Zero when: the code lens feature is
/// disabled (`enabled` is `false`); the document cannot be loaded; it has no parse
/// result; it is not [ready for a batch
/// update](crate::document::DocumentState::is_ready_for_batch_update) (version data is
/// still loading, or the document has no known LSP version — the same two conditions
/// `execute_update_all_outdated` requires, so the lens never renders a click target the
/// command would then refuse); or every dependency is up to date / not safely editable
/// (see `deps_core::lsp_helpers::collect_update_all_edits`).
#[tracing::instrument(
    skip(state, params, client, config),
    fields(uri = ?params.text_document.uri, ecosystem = tracing::field::Empty)
)]
pub async fn handle_code_lens(
    state: Arc<ServerState>,
    params: CodeLensParams,
    enabled: bool,
    client: Client,
    config: Arc<RwLock<DepsConfig>>,
) -> Vec<CodeLens> {
    if !enabled {
        return vec![];
    }

    let uri = &params.text_document.uri;

    if let Err(reason) = load_document(uri, Arc::clone(&state), client, Arc::clone(&config)).await {
        state.log_document_unavailable(uri, "code lens", reason);
        return vec![];
    }

    let (severities, policy, scoped_updates) = {
        let config = config.read().await;
        (
            config.policy.diagnostics.to_severities(),
            UpdateAllPolicy::from_config(&config),
            config.code_lens.scoped_updates,
        )
    };

    let Some(input) = UpdateAllInput::read(&state, uri, policy).map(Arc::new) else {
        return vec![];
    };
    let Some(ecosystem) = state.ecosystem_registry.get(input.ecosystem) else {
        return vec![];
    };

    tracing::Span::current().record("ecosystem", ecosystem.id());

    // Unreachable in practice (the URI already converted in `ensure_document_loaded`);
    // handled defensively rather than unwrapped.
    let Some(domain_uri) = crate::lsp_types_interop::from_lsp_uri(uri) else {
        tracing::warn!("URI is not representable as a url::Url: {:?}", uri);
        return vec![];
    };
    let counts = update_all_counts(Arc::clone(&input)).await;
    let outdated = counts.as_ref().map(|counts| counts.count(UpdateScope::All));
    let scoped: Vec<(UpdateScope, usize)> = match &counts {
        Some(counts) if scoped_updates => SCOPED_LENS_SCOPES
            .into_iter()
            .map(|scope| (scope, counts.count(scope)))
            .collect(),
        Some(_) | None => Vec::new(),
    };
    // M4 (#640): the bulk pin-to-SHA lens lives here, not in an ecosystem override, so no
    // override can silently drop it. Same on/off toggle as the pin diagnostic (#633): a
    // lens is permanently rendered, so disabling the flag must suppress it too.
    let pin_all = severities.mutable_ref_pin_enabled.then(|| {
        (
            input
                .manifest
                .collect_pin_all_to_sha_edits(input.versions())
                .len(),
            ecosystem.pin_all_to_sha_noun(),
        )
    });

    assemble_lenses(outdated, &scoped, pin_all, &domain_uri)
}

/// The lenses of one document. A failed update plan (`outdated` is `None`) drops only the
/// update-all lens, never the independent pin-to-SHA one.
fn assemble_lenses(
    outdated: Option<usize>,
    scoped: &[(UpdateScope, usize)],
    pin_all: Option<(usize, deps_core::lsp_helpers::PinNoun)>,
    uri: &url::Url,
) -> Vec<CodeLens> {
    let update_all =
        outdated.and_then(|count| deps_core::lsp_helpers::update_all_lens(count, uri, COMMAND_ID));
    let pin_all = pin_all.and_then(|(count, noun)| {
        deps_core::lsp_helpers::build_pin_all_to_sha_lens(count, noun, uri)
    });
    let scoped = scoped.iter().filter_map(|&(scope, count)| {
        deps_core::lsp_helpers::update_scope_lens(scope, count, uri, COMMAND_ID)
    });
    update_all
        .into_iter()
        .chain(scoped)
        .chain(pin_all)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::document::ServerState;
    use crate::test_utils::test_helpers::create_test_client_and_config;
    #[cfg(any(feature = "cargo", feature = "github-actions"))]
    use deps_core::ConcreteVersion;
    // Only `cargo_tests` and `cross_ecosystem_tests`' per-ecosystem cases consume this.
    #[cfg(any(
        feature = "cargo",
        feature = "npm",
        feature = "pypi",
        feature = "go",
        feature = "dart",
        feature = "nuget",
        feature = "composer",
        feature = "bundler",
        feature = "maven",
        feature = "gradle",
        feature = "swift",
        feature = "github-actions"
    ))]
    use deps_core::{NormalizedName, PackageVersions};
    use tower_lsp_server::ls_types::TextDocumentIdentifier;

    fn params(uri: tower_lsp_server::ls_types::Uri) -> CodeLensParams {
        CodeLensParams {
            text_document: TextDocumentIdentifier { uri },
            work_done_progress_params: Default::default(),
            partial_result_params: Default::default(),
        }
    }

    #[test]
    fn test_handle_code_lens_disabled_returns_empty() {
        deps_core::test_util::block_on_guarded(async {
            let state = Arc::new(ServerState::new());
            let uri = crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri(
                "/test/Cargo.toml",
            ));
            let (client, config) = create_test_client_and_config();

            let result = handle_code_lens(state, params(uri), false, client, config).await;
            assert!(result.is_empty());
        });
    }

    #[test]
    fn test_handle_code_lens_missing_document_returns_empty() {
        deps_core::test_util::block_on_guarded(async {
            let state = Arc::new(ServerState::new());
            let uri = crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri(
                "/test/unknown.txt",
            ));
            let (client, config) = create_test_client_and_config();

            let result = handle_code_lens(state, params(uri), true, client, config).await;
            assert!(result.is_empty());
        });
    }

    #[test]
    fn a_failed_update_plan_keeps_the_pin_to_sha_lens() {
        let uri = deps_core::test_util::test_uri("/test/ci.yml");
        let noun = deps_core::lsp_helpers::PinNoun {
            singular: "action",
            plural: "actions",
        };
        let titles = |outdated, pin_all| {
            assemble_lenses(outdated, &[], pin_all, &uri)
                .into_iter()
                .filter_map(|lens| lens.command.map(|command| command.title))
                .collect::<Vec<_>>()
        };

        assert_eq!(
            titles(None, Some((2, noun))),
            ["Pin 2 actions to commit SHA"]
        );
        assert_eq!(
            titles(Some(1), Some((2, noun))),
            [
                "Update 1 outdated dependency",
                "Pin 2 actions to commit SHA"
            ]
        );
        assert!(titles(None, None).is_empty());
    }

    #[test]
    fn scoped_lenses_follow_the_update_all_lens_and_skip_empty_scopes() {
        let uri = deps_core::test_util::test_uri("/test/Cargo.toml");
        let scoped = [
            (UpdateScope::Patch, 2),
            (UpdateScope::MinorAndPatch, 0),
            (UpdateScope::Major, 1),
        ];
        let titles: Vec<_> = assemble_lenses(Some(3), &scoped, None, &uri)
            .into_iter()
            .filter_map(|lens| lens.command.map(|command| command.title))
            .collect();
        assert_eq!(
            titles,
            [
                "Update 3 outdated dependencies",
                "Update 2 outdated dependencies (patch only)",
                "Update 1 outdated dependency (major only)",
            ]
        );
    }

    #[cfg(feature = "cargo")]
    mod cargo_tests {
        use super::*;
        use crate::document::DocumentState;

        async fn seed(
            state: &Arc<ServerState>,
            uri: &tower_lsp_server::ls_types::Uri,
            content: &str,
            cached: std::collections::HashMap<
                deps_core::NormalizedName,
                deps_core::PackageVersions,
            >,
        ) {
            let ecosystem = state
                .ecosystem_registry
                .get(deps_core::EcosystemId::Cargo)
                .unwrap();
            let parse_result = Arc::clone(&ecosystem)
                .parse_manifest(
                    content,
                    &crate::lsp_types_interop::from_lsp_uri(uri).unwrap(),
                )
                .await
                .expect("failed to parse manifest");
            let mut doc_state = DocumentState::new_from_parse_result(
                EcosystemId::Cargo,
                content.to_string(),
                parse_result,
            );
            // Issue #1517: these fixtures are about the outdated/pin-to-sha lens logic, not
            // OSV verification — mark every cached package's latest as already
            // OSV-verified-clean so the new `latest_verdict` gate in
            // `collect_update_candidates` doesn't turn every one of them into an
            // `Unplannable{LatestUnverified}` (the correct fail-closed default when phase B
            // never actually ran, which is exactly what this synthetic fixture never does).
            let latest_status: deps_core::osv::LatestStatusMap = cached
                .iter()
                .map(|(name, versions)| {
                    (
                        deps_core::test_util::vuln_key(name.as_str()),
                        deps_core::osv::UpgradeStatus::CandidateClean {
                            version: versions.latest.clone(),
                        },
                    )
                })
                .collect();
            doc_state.update_cached_versions(cached);
            doc_state.update_latest_status(latest_status);
            doc_state.set_loaded();
            doc_state.set_version(Some(1));
            state.update_document(uri.clone(), doc_state);
        }

        /// The command once wrote an OSV-flagged `latest` the lens had excluded from its count.
        #[test]
        fn update_all_command_edits_match_the_lens_count_when_one_latest_is_flagged() {
            deps_core::test_util::block_on_guarded(async {
                let state = Arc::new(ServerState::new());
                let uri = crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri(
                    "/test/Cargo.toml",
                ));
                let content = "[dependencies]\nserde = \"1.0.0\"\ntokio = \"1.0.0\"\n";
                let cached = ["serde", "tokio"]
                    .into_iter()
                    .map(|name| {
                        (
                            NormalizedName::for_test(name),
                            PackageVersions::latest_only("2.0.0"),
                        )
                    })
                    .collect();
                seed(&state, &uri, content, cached).await;
                {
                    let mut doc = state.documents.get_mut(&uri).unwrap();
                    let mut latest_status = doc.signals.latest_status.clone();
                    latest_status.insert(
                        deps_core::test_util::vuln_key("tokio"),
                        deps_core::osv::UpgradeStatus::CandidateVulnerable {
                            version: ConcreteVersion::from("2.0.0"),
                            advisory_ids: deps_core::osv::Capped::new(
                                vec![deps_core::test_util::osv_id("MAL-2026-00001")],
                                1,
                            ),
                            worst_severity: Some(deps_core::osv::VulnSeverity::Malicious),
                            via_sibling_tags: None,
                        },
                    );
                    doc.update_latest_status(latest_status);
                }

                let (client, config) = create_test_client_and_config();
                let policy = UpdateAllPolicy::from_config(&*config.read().await);
                let input = UpdateAllInput::read(&state, &uri, policy).expect("ready document");
                let edits = update_all_edits(Arc::new(input), UpdateScope::All)
                    .await
                    .expect("planning succeeds");
                let lenses = handle_code_lens(state, params(uri), true, client, config).await;

                let titles: Vec<_> = lenses
                    .iter()
                    .filter_map(|lens| lens.command.as_ref())
                    .map(|command| command.title.as_str())
                    .collect();
                assert_eq!(titles, ["Update 1 outdated dependency"]);
                assert_eq!(edits.len(), 1, "only the unflagged dependency: {edits:?}");
                assert_eq!(edits[0].range.start.line, 1, "serde, not the flagged tokio");
            });
        }

        #[test]
        fn test_handle_code_lens_no_parse_result_returns_empty() {
            deps_core::test_util::block_on_guarded(async {
                let state = Arc::new(ServerState::new());
                let uri = crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri(
                    "/test/Cargo.toml",
                ));
                let doc_state =
                    DocumentState::new_without_parse_result(EcosystemId::Cargo, String::new());
                state.update_document(uri.clone(), doc_state);

                let (client, config) = create_test_client_and_config();
                let result = handle_code_lens(state, params(uri), true, client, config).await;
                assert!(result.is_empty());
            });
        }

        #[test]
        fn test_handle_code_lens_loading_returns_empty() {
            deps_core::test_util::block_on_guarded(async {
                let state = Arc::new(ServerState::new());
                let uri = crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri(
                    "/test/Cargo.toml",
                ));
                let content = "[dependencies]\nserde = \"1.0.0\"\n";
                let mut cached = std::collections::HashMap::new();
                cached.insert(
                    NormalizedName::for_test("serde"),
                    PackageVersions::latest_only("1.2.0"),
                );
                seed(&state, &uri, content, cached).await;
                state.documents.get_mut(&uri).unwrap().set_loading();

                let (client, config) = create_test_client_and_config();
                let result = handle_code_lens(state, params(uri), true, client, config).await;
                assert!(result.is_empty());
            });
        }

        #[test]
        fn test_handle_code_lens_no_version_returns_empty() {
            deps_core::test_util::block_on_guarded(async {
                // Regression guard (S1): a document with `version: None` (loaded from disk after
                // a missed didOpen) must not render a lens `execute_update_all_outdated` would refuse.
                let state = Arc::new(ServerState::new());
                let uri = crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri(
                    "/test/Cargo.toml",
                ));
                let content = "[dependencies]\nserde = \"1.0.0\"\n";
                let mut cached = std::collections::HashMap::new();
                cached.insert(
                    NormalizedName::for_test("serde"),
                    PackageVersions::latest_only("1.2.0"),
                );
                seed(&state, &uri, content, cached).await;
                state.documents.get_mut(&uri).unwrap().set_version(None);

                let (client, config) = create_test_client_and_config();
                let result = handle_code_lens(state, params(uri), true, client, config).await;
                assert!(result.is_empty());
            });
        }

        #[test]
        fn test_handle_code_lens_up_to_date_fixture_returns_no_lens() {
            deps_core::test_util::block_on_guarded(async {
                let state = Arc::new(ServerState::new());
                let uri = crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri(
                    "/test/Cargo.toml",
                ));
                let content = "[dependencies]\nserde = \"1.0.0\"\n";
                let mut cached = std::collections::HashMap::new();
                cached.insert(
                    NormalizedName::for_test("serde"),
                    PackageVersions::latest_only("1.0.0"),
                );
                seed(&state, &uri, content, cached).await;

                let (client, config) = create_test_client_and_config();
                let result = handle_code_lens(state, params(uri), true, client, config).await;
                assert!(result.is_empty());
            });
        }

        #[test]
        fn test_handle_code_lens_outdated_fixture_returns_one_lens() {
            deps_core::test_util::block_on_guarded(async {
                let state = Arc::new(ServerState::new());
                let uri = crate::lsp_types_interop::to_lsp_uri(&deps_core::test_util::test_uri(
                    "/test/Cargo.toml",
                ));
                let content = "[dependencies]\nserde = \"1.0.0\"\n";
                let mut cached = std::collections::HashMap::new();
                cached.insert(
                    NormalizedName::for_test("serde"),
                    PackageVersions::latest_only("1.2.0"),
                );
                seed(&state, &uri, content, cached).await;

                let (client, config) = create_test_client_and_config();
                let result =
                    handle_code_lens(state, params(uri.clone()), true, client, config).await;

                assert_eq!(result.len(), 1);
                let command = result[0].command.as_ref().expect("lens has a command");
                assert_eq!(command.title, "Update 1 outdated dependency");
                assert_eq!(command.command, COMMAND_ID);
                let args = command
                    .arguments
                    .as_ref()
                    .expect("command has arguments")
                    .first()
                    .expect("command has one argument");
                assert_eq!(args["uri"], uri.as_str());
            });
        }

        /// Canonical-in/canonical-out regression (issue #1086, replaces #1071's
        /// `test_handle_code_lens_command_argument_uses_original_non_canonical_uri`):
        /// the "Update N outdated dependencies" lens's `executeCommand` argument must
        /// carry the canonical `Uri` the document is keyed by, so a later
        /// `workspace/executeCommand` echoing it back still resolves the same
        /// `ServerState::documents` entry via `canonicalize_uri`. Uses a raw
        /// client-style string (not `ls_types::Uri::from_file_path`, which is always
        /// already canonical) canonicalized exactly as `server.rs`'s `code_lens` trait
        /// method would before calling this handler, to actually exercise the
        /// divergence.
        ///
        /// Unix-only: the fixture path is drive-letter-less, so `url::Url::to_file_path`
        /// (which `parse_manifest`'s workspace-root discovery calls internally, via
        /// `seed`) always fails on Windows regardless of the URI's spelling — a
        /// fixture-portability limit, not a difference in the canonicalization
        /// mechanism under test, which the cross-platform `lsp_types_interop`
        /// round-trip tests already cover on Windows.
        #[test]
        #[cfg(not(windows))]
        fn test_handle_code_lens_command_argument_uses_canonical_uri() {
            deps_core::test_util::block_on_guarded(async {
                let state = Arc::new(ServerState::new());
                let raw_uri: tower_lsp_server::ls_types::Uri =
                    "file://localhost/test/Cargo.toml".parse().unwrap();
                let uri = crate::lsp_types_interop::canonicalize_uri(&raw_uri);
                assert_ne!(
                    uri.as_str(),
                    raw_uri.as_str(),
                    "expected this URI shape to be normalized by canonicalize_uri"
                );
                let content = "[dependencies]\nserde = \"1.0.0\"\n";
                let mut cached = std::collections::HashMap::new();
                cached.insert(
                    NormalizedName::for_test("serde"),
                    PackageVersions::latest_only("1.2.0"),
                );
                seed(&state, &uri, content, cached).await;

                let (client, config) = create_test_client_and_config();
                let result =
                    handle_code_lens(state, params(uri.clone()), true, client, config).await;

                assert_eq!(result.len(), 1);
                let command = result[0].command.as_ref().expect("lens has a command");
                let args = command
                    .arguments
                    .as_ref()
                    .expect("command has arguments")
                    .first()
                    .expect("command has one argument");
                assert_eq!(
                    args["uri"],
                    uri.as_str(),
                    "command argument must carry the canonical Uri the document is keyed by"
                );
            });
        }
    }

    /// Cross-ecosystem consistency matrix for `collect_update_all_edits` (required by
    /// `.claude/rules/continuous-improvement.md`'s cross-ecosystem rule and §6 of the
    /// design plan). Exercises the real per-ecosystem parser/formatter, including the
    /// fragile ecosystems the §4.4 literal-span guard must skip: every "passes" fixture
    /// asserts the *resulting document text is a valid, re-parseable declaration* (not
    /// merely "an edit exists"); every "skipped" fixture asserts no edit is produced at
    /// all, proving the guard — not the absence of a fixture — is what stops it.
    // `clippy::string_slice` has no `allow-*-in-tests` clippy.toml knob (unlike
    // indexing_slicing/unwrap_used/expect_used), so it needs an explicit allow here.
    #[allow(clippy::string_slice)]
    // Every test below is gated on one specific ecosystem feature; with none of them
    // enabled the shared helpers (`apply_single_edit` and friends) have no caller left.
    #[cfg(any(
        feature = "cargo",
        feature = "npm",
        feature = "pypi",
        feature = "go",
        feature = "dart",
        feature = "nuget",
        feature = "composer",
        feature = "bundler",
        feature = "maven",
        feature = "gradle",
        feature = "swift",
        feature = "github-actions"
    ))]
    mod cross_ecosystem_tests {
        use super::*;
        #[cfg(feature = "github-actions")]
        use crate::test_utils::test_helpers::seed_gha_tag_index;
        use std::collections::HashMap;
        // Only `apply_single_edit` (below) names `TextEdit` directly; gradle-only skips it.
        #[cfg(any(
            feature = "cargo",
            feature = "npm",
            feature = "pypi",
            feature = "go",
            feature = "dart",
            feature = "nuget",
            feature = "composer",
            feature = "bundler",
            feature = "maven",
            feature = "swift",
            feature = "github-actions"
        ))]
        use tower_lsp_server::ls_types::TextEdit;

        /// Applies a single `TextEdit` to `content`, using the exact inverse of the
        /// `Position`-to-byte-offset conversion `collect_update_all_edits` used to build
        /// the edit's range in the first place.
        // Every ecosystem here except gradle-only exercises the single-edit path below.
        #[cfg(any(
            feature = "cargo",
            feature = "npm",
            feature = "pypi",
            feature = "go",
            feature = "dart",
            feature = "nuget",
            feature = "composer",
            feature = "bundler",
            feature = "maven",
            feature = "swift",
            feature = "github-actions"
        ))]
        fn apply_single_edit(content: &str, edit: &TextEdit) -> String {
            let table = deps_core::LineOffsetTable::new(content);
            let start = table.position_to_byte_offset(content, edit.range.start.into());
            let end = table.position_to_byte_offset(content, edit.range.end.into());
            format!("{}{}{}", &content[..start], edit.new_text, &content[end..])
        }

        /// Asserts the ecosystem produces exactly one edit for `content`, and that
        /// applying it yields text which both contains `expected_fragment` and still
        /// parses successfully under the same ecosystem parser.
        #[cfg(any(
            feature = "cargo",
            feature = "npm",
            feature = "pypi",
            feature = "go",
            feature = "dart",
            feature = "nuget",
            feature = "composer",
            feature = "bundler",
            feature = "maven",
            feature = "swift",
            feature = "github-actions"
        ))]
        async fn assert_single_edit_produces_valid_declaration(
            ecosystem: &Arc<dyn deps_core::Ecosystem>,
            uri: &url::Url,
            content: &str,
            cached: HashMap<deps_core::NormalizedName, deps_core::PackageVersions>,
            expected_fragment: &str,
        ) {
            let parse_result = Arc::clone(ecosystem)
                .parse_manifest(content, uri)
                .await
                .expect("fixture must parse");
            let resolved = HashMap::new();
            let edits = parse_result.collect_update_all_edits(
                content,
                deps_core::VersionData::new(&cached, &resolved),
                deps_core::FreshnessSettings::Disabled,
                deps_core::edit::UpdateScope::All,
            );
            assert_eq!(edits.len(), 1, "expected exactly one edit for this fixture");

            let new_content = apply_single_edit(content, &edits[0]);
            assert!(
                new_content.contains(expected_fragment),
                "resulting text should contain {expected_fragment:?}, got: {new_content}"
            );
            Arc::clone(ecosystem)
                .parse_manifest(&new_content, uri)
                .await
                .unwrap_or_else(|e| panic!("resulting text failed to re-parse: {e}"));
        }

        /// Asserts the ecosystem produces no edit at all — the literal-span guard case.
        #[cfg(any(
            feature = "maven",
            feature = "gradle",
            feature = "swift",
            feature = "github-actions"
        ))]
        async fn assert_guard_skips(
            ecosystem: &Arc<dyn deps_core::Ecosystem>,
            uri: &url::Url,
            content: &str,
            cached: HashMap<deps_core::NormalizedName, deps_core::PackageVersions>,
        ) {
            let parse_result = Arc::clone(ecosystem)
                .parse_manifest(content, uri)
                .await
                .expect("fixture must parse");
            let resolved = HashMap::new();
            let edits = parse_result.collect_update_all_edits(
                content,
                deps_core::VersionData::new(&cached, &resolved),
                deps_core::FreshnessSettings::Disabled,
                deps_core::edit::UpdateScope::All,
            );
            assert!(
                edits.is_empty(),
                "expected the literal-span guard to skip this dependency"
            );
        }

        #[cfg(feature = "cargo")]
        #[test]
        fn test_cargo_literal_version_is_edited() {
            deps_core::test_util::block_on_guarded(async {
                let state = ServerState::new();
                let ecosystem = state
                    .ecosystem_registry
                    .get(deps_core::EcosystemId::Cargo)
                    .unwrap();
                let uri = deps_core::test_util::test_uri("/test/Cargo.toml");
                let content = "[dependencies]\nserde = \"1.0.0\"\n";
                let mut cached = HashMap::new();
                cached.insert(
                    NormalizedName::for_test("serde"),
                    PackageVersions::latest_only("1.2.0"),
                );

                assert_single_edit_produces_valid_declaration(
                    &ecosystem,
                    &uri,
                    content,
                    cached,
                    "serde = \"1.2.0\"",
                )
                .await;
            });
        }

        #[cfg(feature = "npm")]
        #[test]
        fn test_npm_literal_version_is_edited() {
            deps_core::test_util::block_on_guarded(async {
                let state = ServerState::new();
                let ecosystem = state
                    .ecosystem_registry
                    .get(deps_core::EcosystemId::Npm)
                    .unwrap();
                let uri = deps_core::test_util::test_uri("/test/package.json");
                let content = r#"{"dependencies": {"express": "^4.0.0"}}"#;
                let mut cached = HashMap::new();
                cached.insert(
                    NormalizedName::for_test("express"),
                    PackageVersions::latest_only("5.0.0"),
                );

                assert_single_edit_produces_valid_declaration(
                    &ecosystem,
                    &uri,
                    content,
                    cached,
                    "\"express\": \"^5.0.0\"",
                )
                .await;
            });
        }

        #[cfg(feature = "pypi")]
        #[test]
        fn test_pypi_literal_version_is_edited() {
            deps_core::test_util::block_on_guarded(async {
                let state = ServerState::new();
                let ecosystem = state
                    .ecosystem_registry
                    .get(deps_core::EcosystemId::Pypi)
                    .unwrap();
                let uri = deps_core::test_util::test_uri("/test/pyproject.toml");
                // An exact pin, not a lower bound: "==2.0.0" doesn't accept "2.5.0" like ">=2.0.0"
                // would. `format_version_replacing` preserves the `==` style (§6.1), not a range.
                let content = "[project]\ndependencies = [\"requests==2.0.0\"]\n";
                let mut cached = HashMap::new();
                cached.insert(
                    NormalizedName::for_test("requests"),
                    PackageVersions::latest_only("2.5.0"),
                );

                assert_single_edit_produces_valid_declaration(
                    &ecosystem,
                    &uri,
                    content,
                    cached,
                    "requests==2.5.0",
                )
                .await;
            });
        }

        #[cfg(feature = "go")]
        #[test]
        fn test_go_literal_version_is_edited() {
            deps_core::test_util::block_on_guarded(async {
                let state = ServerState::new();
                let ecosystem = state
                    .ecosystem_registry
                    .get(deps_core::EcosystemId::Go)
                    .unwrap();
                let uri = deps_core::test_util::test_uri("/test/go.mod");
                let content = "module example.com/myapp\n\ngo 1.21\n\nrequire github.com/gin-gonic/gin v1.9.1\n";
                let mut cached = HashMap::new();
                cached.insert(
                    NormalizedName::for_test("github.com/gin-gonic/gin"),
                    PackageVersions::latest_only("v1.10.0"),
                );

                assert_single_edit_produces_valid_declaration(
                    &ecosystem,
                    &uri,
                    content,
                    cached,
                    "require github.com/gin-gonic/gin v1.10.0",
                )
                .await;
            });
        }

        #[cfg(feature = "dart")]
        #[test]
        fn test_dart_literal_version_is_edited() {
            deps_core::test_util::block_on_guarded(async {
                let state = ServerState::new();
                let ecosystem = state
                    .ecosystem_registry
                    .get(deps_core::EcosystemId::Dart)
                    .unwrap();
                let uri = deps_core::test_util::test_uri("/test/pubspec.yaml");
                // A major-version bump: "^1.0.0" does not accept "2.0.0".
                let content = "dependencies:\n  http: ^1.0.0\n";
                let mut cached = HashMap::new();
                cached.insert(
                    NormalizedName::for_test("http"),
                    PackageVersions::latest_only("2.0.0"),
                );

                assert_single_edit_produces_valid_declaration(
                    &ecosystem,
                    &uri,
                    content,
                    cached,
                    "http: ^2.0.0",
                )
                .await;
            });
        }

        #[cfg(feature = "nuget")]
        #[test]
        fn test_nuget_literal_version_is_edited() {
            deps_core::test_util::block_on_guarded(async {
                let state = ServerState::new();
                let ecosystem = state
                    .ecosystem_registry
                    .get(deps_core::EcosystemId::NuGet)
                    .unwrap();
                let uri = deps_core::test_util::test_uri("/test/project.csproj");
                let content = r#"<Project><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="12.0.3" /></ItemGroup></Project>"#;
                let mut cached = HashMap::new();
                cached.insert(
                    NormalizedName::for_test("newtonsoft.json"),
                    PackageVersions::latest_only("13.0.3"),
                );

                assert_single_edit_produces_valid_declaration(
                    &ecosystem,
                    &uri,
                    content,
                    cached,
                    r#"Version="13.0.3""#,
                )
                .await;
            });
        }

        #[cfg(feature = "composer")]
        #[test]
        fn test_composer_literal_version_is_edited() {
            deps_core::test_util::block_on_guarded(async {
                let state = ServerState::new();
                let ecosystem = state
                    .ecosystem_registry
                    .get(deps_core::EcosystemId::Composer)
                    .unwrap();
                let uri = deps_core::test_util::test_uri("/test/composer.json");
                let content = "{\n  \"require\": {\n    \"symfony/console\": \"^6.0\"\n  }\n}";
                let mut cached = HashMap::new();
                cached.insert(
                    NormalizedName::for_test("symfony/console"),
                    PackageVersions::latest_only("7.0.0"),
                );

                assert_single_edit_produces_valid_declaration(
                    &ecosystem,
                    &uri,
                    content,
                    cached,
                    "\"symfony/console\": \"^7.0\"",
                )
                .await;
            });
        }

        #[cfg(feature = "bundler")]
        #[test]
        fn test_bundler_literal_version_is_edited() {
            deps_core::test_util::block_on_guarded(async {
                let state = ServerState::new();
                let ecosystem = state
                    .ecosystem_registry
                    .get(deps_core::EcosystemId::Bundler)
                    .unwrap();
                let uri = deps_core::test_util::test_uri("/test/Gemfile");
                let content = "source 'https://rubygems.org'\ngem 'rails', '~> 7.0'";
                let mut cached = HashMap::new();
                cached.insert(
                    NormalizedName::for_test("rails"),
                    PackageVersions::latest_only("8.0.0"),
                );

                assert_single_edit_produces_valid_declaration(
                    &ecosystem,
                    &uri,
                    content,
                    cached,
                    "gem 'rails', '~> 8.0'",
                )
                .await;
            });
        }

        #[cfg(feature = "maven")]
        #[test]
        fn test_maven_literal_version_is_edited() {
            deps_core::test_util::block_on_guarded(async {
                let state = ServerState::new();
                let ecosystem = state
                    .ecosystem_registry
                    .get(deps_core::EcosystemId::Maven)
                    .unwrap();
                let uri = deps_core::test_util::test_uri("/test/pom.xml");
                let content = r"<project>
  <dependencies>
    <dependency>
      <groupId>org.apache.commons</groupId>
      <artifactId>commons-lang3</artifactId>
      <version>3.12.0</version>
    </dependency>
  </dependencies>
</project>
";
                let mut cached = HashMap::new();
                cached.insert(
                    NormalizedName::for_test("org.apache.commons:commons-lang3"),
                    PackageVersions::latest_only("3.14.0"),
                );

                assert_single_edit_produces_valid_declaration(
                    &ecosystem,
                    &uri,
                    content,
                    cached,
                    "<version>3.14.0</version>",
                )
                .await;
            });
        }

        #[cfg(feature = "maven")]
        #[test]
        fn test_maven_property_version_is_skipped() {
            deps_core::test_util::block_on_guarded(async {
                let state = ServerState::new();
                let ecosystem = state
                    .ecosystem_registry
                    .get(deps_core::EcosystemId::Maven)
                    .unwrap();
                let uri = deps_core::test_util::test_uri("/test/pom.xml");
                let content = r"<project>
  <properties>
    <slf4j.version>2.0.16</slf4j.version>
  </properties>
  <dependencies>
    <dependency>
      <groupId>org.slf4j</groupId>
      <artifactId>slf4j-api</artifactId>
      <version>${slf4j.version}</version>
    </dependency>
  </dependencies>
</project>
";
                let mut cached = HashMap::new();
                cached.insert(
                    NormalizedName::for_test("org.slf4j:slf4j-api"),
                    PackageVersions::latest_only("2.1.0"),
                );

                assert_guard_skips(&ecosystem, &uri, content, cached).await;
            });
        }

        #[cfg(feature = "gradle")]
        #[test]
        fn test_gradle_dsl_variable_is_skipped() {
            deps_core::test_util::block_on_guarded(async {
                // Gradle resolves `$var`/`${var}` only from a real gradle.properties file next
                // to the build script, so this fixture needs a real temp directory.
                let temp_dir = tempfile::TempDir::new().unwrap();
                let build_gradle_path = temp_dir.path().join("build.gradle");
                let content = "dependencies {\n    implementation \"org.jetbrains.kotlin:kotlin-stdlib:$kotlinVersion\"\n}\n";
                std::fs::write(&build_gradle_path, content).unwrap();
                std::fs::write(
                    temp_dir.path().join("gradle.properties"),
                    "kotlinVersion=2.1.10\n",
                )
                .unwrap();

                let uri = url::Url::from_file_path(&build_gradle_path).unwrap();
                let state = ServerState::new();
                let ecosystem = state
                    .ecosystem_registry
                    .get(deps_core::EcosystemId::Gradle)
                    .unwrap();

                let mut cached = HashMap::new();
                cached.insert(
                    NormalizedName::for_test("org.jetbrains.kotlin:kotlin-stdlib"),
                    PackageVersions::latest_only("2.2.0"),
                );

                assert_guard_skips(&ecosystem, &uri, content, cached).await;
            });
        }

        #[cfg(feature = "gradle")]
        #[test]
        fn test_gradle_version_catalog_alias_is_skipped() {
            deps_core::test_util::block_on_guarded(async {
                let state = ServerState::new();
                let ecosystem = state
                    .ecosystem_registry
                    .get(deps_core::EcosystemId::Gradle)
                    .unwrap();
                let uri = deps_core::test_util::test_uri("/test/gradle/libs.versions.toml");
                let content = "[versions]\nspring = \"3.2.0\"\n\n[libraries]\nspring-boot = { module = \"org.springframework.boot:spring-boot-starter\", version.ref = \"spring\" }\n";
                let mut cached = HashMap::new();
                cached.insert(
                    NormalizedName::for_test("org.springframework.boot:spring-boot-starter"),
                    PackageVersions::latest_only("3.3.0"),
                );

                assert_guard_skips(&ecosystem, &uri, content, cached).await;
            });
        }

        #[cfg(feature = "swift")]
        #[test]
        fn test_swift_from_form_is_edited() {
            deps_core::test_util::block_on_guarded(async {
                // Regression for #367: `version_literal` now matches Swift's synthesized
                // comparator requirement against the bare `version_range` span, so this
                // previously-always-skipped case now produces an edit.
                let state = ServerState::new();
                let ecosystem = state
                    .ecosystem_registry
                    .get(deps_core::EcosystemId::Swift)
                    .unwrap();
                let uri = deps_core::test_util::test_uri("/test/Package.swift");
                let content = r#"
let package = Package(
    dependencies: [
        .package(url: "https://github.com/apple/swift-nio.git", from: "2.40.0"),
    ]
)
"#;
                let mut cached = HashMap::new();
                cached.insert(
                    NormalizedName::for_test("apple/swift-nio"),
                    PackageVersions::latest_only("3.0.0"),
                );

                assert_single_edit_produces_valid_declaration(
                    &ecosystem, &uri, content, cached, "3.0.0",
                )
                .await;
            });
        }

        #[cfg(feature = "swift")]
        #[test]
        fn test_swift_range_forms_are_still_skipped() {
            deps_core::test_util::block_on_guarded(async {
                // Regression for #367 critic C1: `version_range` for `..<`/`...` spans only the
                // lower bound. If the guard mistook that for `version_literal`, the edit would
                // rewrite just the lower bound and invert the range (SwiftPM traps on
                // `lowerBound > upperBound`). Must keep producing zero edits, as for other
                // unsupported-literal cases (Maven `${property}`, Gradle DSL var).
                let state = ServerState::new();
                let ecosystem = state
                    .ecosystem_registry
                    .get(deps_core::EcosystemId::Swift)
                    .unwrap();
                let uri = deps_core::test_util::test_uri("/test/Package.swift");

                for content in [
                    r#".package(url: "https://github.com/foo/bar", "1.0.0"..<"2.0.0")"#,
                    r#".package(url: "https://github.com/baz/qux", "1.0.0"..."1.9.9")"#,
                ] {
                    let mut cached = HashMap::new();
                    cached.insert(
                        NormalizedName::for_test("foo/bar"),
                        PackageVersions::latest_only("3.5.0"),
                    );
                    cached.insert(
                        NormalizedName::for_test("baz/qux"),
                        PackageVersions::latest_only("3.5.0"),
                    );

                    assert_guard_skips(&ecosystem, &uri, content, cached).await;
                }
            });
        }

        #[cfg(feature = "github-actions")]
        #[test]
        fn test_github_actions_tag_pin_is_edited() {
            deps_core::test_util::block_on_guarded(async {
                let state = ServerState::new();
                let ecosystem = state
                    .ecosystem_registry
                    .get(deps_core::EcosystemId::GithubActions)
                    .unwrap();
                let uri = deps_core::test_util::test_uri("/repo/.github/workflows/ci.yml");
                let content = "steps:\n  - uses: actions/checkout@v4.2.0\n";
                let mut cached = HashMap::new();
                cached.insert(
                    NormalizedName::for_test("actions/checkout"),
                    PackageVersions::latest_only("v4.3.0"),
                );

                assert_single_edit_produces_valid_declaration(
                    &ecosystem, &uri, content, cached, "v4.3.0",
                )
                .await;
            });
        }

        #[cfg(feature = "github-actions")]
        #[test]
        fn test_github_actions_sha_with_comment_pin_is_edited_to_new_sha_and_tag() {
            deps_core::test_util::block_on_guarded(async {
                let state = ServerState::new();
                let ecosystem = state
                    .ecosystem_registry
                    .get(deps_core::EcosystemId::GithubActions)
                    .unwrap();
                let uri = deps_core::test_util::test_uri("/repo/.github/workflows/ci.yml");
                let old_sha = "a".repeat(40);
                let new_sha = "b".repeat(40);
                seed_gha_tag_index(ecosystem.as_ref(), "actions/checkout", "v4.3.0", &new_sha);

                let content = format!("steps:\n  - uses: actions/checkout@{old_sha} # v4.2.0\n");
                let mut cached = HashMap::new();
                cached.insert(
                    NormalizedName::for_test("actions/checkout"),
                    PackageVersions::latest_only("v4.3.0"),
                );

                assert_single_edit_produces_valid_declaration(
                    &ecosystem,
                    &uri,
                    &content,
                    cached,
                    &format!("{new_sha} # v4.3.0"),
                )
                .await;
            });
        }

        #[cfg(feature = "github-actions")]
        #[test]
        fn test_github_actions_subdirectory_action_sha_pin_is_edited_preserving_subpath() {
            deps_core::test_util::block_on_guarded(async {
                // Critic S1 regression gate: a subdirectory action's `version_range` must start
                // after the full `owner/repo/sub@` prefix, not the truncated `owner/repo@` —
                // otherwise the edit corrupts the `/init@` segment and silently drops the pin.
                let state = ServerState::new();
                let ecosystem = state
                    .ecosystem_registry
                    .get(deps_core::EcosystemId::GithubActions)
                    .unwrap();
                let uri = deps_core::test_util::test_uri("/repo/.github/workflows/ci.yml");
                let old_sha = "a".repeat(40);
                let new_sha = "b".repeat(40);
                seed_gha_tag_index(
                    ecosystem.as_ref(),
                    "github/codeql-action",
                    "v3.1.0",
                    &new_sha,
                );

                let content =
                    format!("steps:\n  - uses: github/codeql-action/init@{old_sha} # v3.0.0\n");
                let mut cached = HashMap::new();
                cached.insert(
                    NormalizedName::for_test("github/codeql-action"),
                    PackageVersions::latest_only("v3.1.0"),
                );

                assert_single_edit_produces_valid_declaration(
                    &ecosystem,
                    &uri,
                    &content,
                    cached,
                    &format!("codeql-action/init@{new_sha} # v3.1.0"),
                )
                .await;
            });
        }

        #[cfg(feature = "github-actions")]
        #[test]
        fn test_github_actions_sha_pin_tag_index_miss_is_skipped() {
            deps_core::test_util::block_on_guarded(async {
                // B1's regression gate: on a `TagIndex` miss, the formatted replacement must
                // equal the raw span byte-for-byte, so the no-op guard suppresses the edit
                // instead of silently downgrading the SHA pin to a bare tag.
                let state = ServerState::new();
                let ecosystem = state
                    .ecosystem_registry
                    .get(deps_core::EcosystemId::GithubActions)
                    .unwrap();
                let uri = deps_core::test_util::test_uri("/repo/.github/workflows/ci.yml");
                let old_sha = "a".repeat(40);
                // No seed_gha_tag_index call: the index has no entry for "v4.3.0", so the lookup misses.

                let content = format!("steps:\n  - uses: actions/checkout@{old_sha} # v4.2.0\n");
                let mut cached = HashMap::new();
                cached.insert(
                    NormalizedName::for_test("actions/checkout"),
                    PackageVersions::latest_only("v4.3.0"),
                );

                assert_guard_skips(&ecosystem, &uri, &content, cached).await;
            });
        }

        /// (C′) test split, issue #640: migrated from
        /// `deps_github_actions::ecosystem`'s deleted `generate_code_lenses` override —
        /// the suppression gate now lives in `handle_code_lens` itself (M4), so its test
        /// belongs here too. Paired with the enabled-flag test below so the absence
        /// assertion is non-vacuous (proves the lens genuinely renders when enabled,
        /// not that this fixture can never produce one at all).
        #[cfg(feature = "github-actions")]
        #[test]
        fn test_pin_all_to_sha_lens_present_when_mutable_ref_pin_enabled() {
            deps_core::test_util::block_on_guarded(async {
                let state = Arc::new(ServerState::new());
                let url = deps_core::test_util::test_uri("/repo/.github/workflows/ci.yml");
                let uri = crate::lsp_types_interop::to_lsp_uri(&url);
                let content = "steps:\n  - uses: actions/checkout@v4\n".to_string();

                let ecosystem = state
                    .ecosystem_registry
                    .get(deps_core::EcosystemId::GithubActions)
                    .unwrap();
                seed_gha_tag_index(
                    ecosystem.as_ref(),
                    "actions/checkout",
                    "v4",
                    &"a".repeat(40),
                );
                let parse_result = Arc::clone(&ecosystem)
                    .parse_manifest(&content, &url)
                    .await
                    .unwrap();
                let mut doc_state = crate::document::DocumentState::new_from_parse_result(
                    deps_core::EcosystemId::GithubActions,
                    content.clone(),
                    parse_result,
                );
                doc_state.set_loaded();
                doc_state.set_version(Some(1));
                state.update_document(uri.clone(), doc_state);

                let (client, config) = create_test_client_and_config();
                let result = handle_code_lens(state, params(uri), true, client, config).await;

                assert!(
                    result.iter().any(|l| l.command.as_ref().is_some_and(
                        |c| c.command == deps_core::lsp_helpers::PIN_ALL_TO_SHA_COMMAND_ID
                    )),
                    "expected the Pin-all-to-SHA lens when mutable_ref_pin_enabled is true \
                 (the default): {result:?}"
                );
            });
        }

        /// S3 (impl-critic re-review): pairs the suppression assertion with proof the
        /// sibling `updateAllOutdated` lens is unaffected — the gate this test exercises
        /// must be scoped to the pin-all lens only, mirroring the GHA
        /// `test_generate_code_lenses_update_all_outdated_lens_unaffected_by_mutable_ref_pin_flag`
        /// test that was deleted with the override and not migrated. `actions/checkout` is
        /// seeded both as outdated (`v3` declared, `v4` cached) and as a resolvable Tag pin
        /// for `v3` so both lenses have a genuine reason to render absent that assertion.
        #[cfg(feature = "github-actions")]
        #[test]
        fn test_pin_all_to_sha_lens_absent_when_mutable_ref_pin_disabled() {
            deps_core::test_util::block_on_guarded(async {
                let state = Arc::new(ServerState::new());
                let url = deps_core::test_util::test_uri("/repo/.github/workflows/ci.yml");
                let uri = crate::lsp_types_interop::to_lsp_uri(&url);
                let content = "steps:\n  - uses: actions/checkout@v3\n".to_string();

                let ecosystem = state
                    .ecosystem_registry
                    .get(deps_core::EcosystemId::GithubActions)
                    .unwrap();
                seed_gha_tag_index(
                    ecosystem.as_ref(),
                    "actions/checkout",
                    "v3",
                    &"a".repeat(40),
                );
                let parse_result = Arc::clone(&ecosystem)
                    .parse_manifest(&content, &url)
                    .await
                    .unwrap();
                let mut doc_state = crate::document::DocumentState::new_from_parse_result(
                    deps_core::EcosystemId::GithubActions,
                    content.clone(),
                    parse_result,
                );
                let mut cached = std::collections::HashMap::new();
                cached.insert(
                    NormalizedName::for_test("actions/checkout"),
                    deps_core::PackageVersions::latest_only("v4"),
                );
                doc_state.update_cached_versions(cached);
                // Issue #1517: this test is about the mutable-ref-pin gate, not OSV
                // verification — mark the outdated dependency's latest as already
                // OSV-verified-clean so the sibling `updateAllOutdated` lens assertion below
                // isn't affected by the new fail-closed-when-unverified gate.
                let mut latest_status = deps_core::osv::LatestStatusMap::new();
                latest_status.insert(
                    deps_core::test_util::vuln_key("actions/checkout"),
                    deps_core::osv::UpgradeStatus::CandidateClean {
                        version: ConcreteVersion::new("v4"),
                    },
                );
                doc_state.update_latest_status(latest_status);
                doc_state.set_loaded();
                doc_state.set_version(Some(1));
                state.update_document(uri.clone(), doc_state);

                let (client, config) = create_test_client_and_config();
                // `handle_code_lens` derives severities from the config, not a hand-built
                // `DiagnosticSeverities`, so the flag must be driven through it.
                config
                    .write()
                    .await
                    .policy
                    .diagnostics
                    .mutable_ref_pin_enabled = false;
                let result = handle_code_lens(state, params(uri), true, client, config).await;

                assert!(
                    !result.iter().any(|l| l.command.as_ref().is_some_and(
                        |c| c.command == deps_core::lsp_helpers::PIN_ALL_TO_SHA_COMMAND_ID
                    )),
                    "mutable_ref_pin_enabled: false must suppress the Pin-all-to-SHA lens, \
                 mirroring the diagnostic's own suppression: {result:?}"
                );
                assert!(
                    result
                        .iter()
                        .any(|l| l.command.as_ref().is_some_and(|c| c.command == COMMAND_ID)),
                    "the sibling updateAllOutdated lens must be unaffected by \
                 mutable_ref_pin_enabled: {result:?}"
                );
            });
        }
    }
}
