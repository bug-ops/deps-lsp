//! Background pre-fetch of deps.dev GOSSIP cooldown/low-usage findings per declared
//! dependency (issue #1456, spec 072) — mirrors `document::typosquat::run_typosquat_prefetch`'s
//! shape closely, but issues one `GetFindingsBatch` POST for the whole document (via
//! [`deps_core::lsp_helpers::fetch_gossip_findings_batch`]) rather than one call per
//! dependency.

use super::prefetch_support::PrefetchOutcome;
use super::state::{ServerState, spawn_supervised};
use crate::config::DepsConfig;
use crate::handlers::diagnostics;
use deps_core::lsp_helpers::EcosystemFormatter;
use deps_core::policy_config::FetchTimeout;
use deps_core::{Dependency, Ecosystem, GossipFindings, NormalizedName, PackageKey, ParseResult};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use tokio::sync::RwLock;
use tower_lsp_server::Client;
use tower_lsp_server::ls_types::Uri;
use tracing::Instrument;

/// The dependencies that may receive deps.dev findings: only those whose *current* declared
/// source is public registry content (#2502).
fn public_registry_keys(
    parse_result: &dyn ParseResult,
    formatter: &dyn EcosystemFormatter,
) -> Vec<PackageKey> {
    parse_result
        .dependencies()
        .into_iter()
        .filter(|dep| formatter.source_is_public_registry_content(&dep.source()))
        .map(|dep| PackageKey::new(dep.name(), formatter))
        .collect()
}

/// The names `parse_result` declares from a public registry and from nowhere else (#2515).
///
/// Findings are keyed and read by name alone, so a name that any declaration sources privately
/// holds none at all.
pub(super) fn publicly_sourced_names(
    parse_result: &dyn ParseResult,
    formatter: &dyn EcosystemFormatter,
) -> HashSet<NormalizedName> {
    // ASSUMPTION: a name declared both publicly and privately loses its public findings too.
    let (public, private): (Vec<_>, Vec<_>) = parse_result
        .dependencies()
        .into_iter()
        .partition(|dep| formatter.source_is_public_registry_content(&dep.source()));
    let normalized =
        |dep: &dyn Dependency| PackageKey::new(dep.name(), formatter).normalized().clone();
    let private: HashSet<NormalizedName> = private.into_iter().map(normalized).collect();
    public
        .into_iter()
        .map(normalized)
        .filter(|name| !private.contains(name))
        .collect()
}

/// Restricts `findings` to [`publicly_sourced_names`].
fn findings_for_document(
    findings: &HashMap<NormalizedName, GossipFindings>,
    parse_result: Option<&dyn ParseResult>,
    formatter: &dyn EcosystemFormatter,
) -> HashMap<NormalizedName, GossipFindings> {
    parse_result.map_or_default(|parse_result| {
        let public = publicly_sourced_names(parse_result, formatter);
        findings
            .iter()
            .filter(|(name, _)| public.contains(*name))
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect()
    })
}

/// Background pre-fetch of GOSSIP cooldown/low-usage findings for a document's declared
/// dependencies (issue #1456, spec 072), gated on [`ServerState::gossip_checks`]
/// (enabled and online) — checked here, before the document guard is even taken, so a
/// disabled/offline server does zero work per document lifecycle event.
///
/// The network dispatch goes through
/// [`deps_core::lsp_helpers::fetch_gossip_findings_batch`], which resolves ecosystem
/// coverage and the public-registry-source gate internally (mirrors
/// `run_typosquat_prefetch`'s identical division of responsibility with
/// `fetch_typosquat_signals`) — this function only owns the document guard, staleness
/// check, and merge.
///
/// No staleness stamp: a finding depends only on declared package *names*, so the merge
/// filters by what the document declares when the result lands.
///
/// **Not** joined before the main diagnostics publish (mirrors `run_typosquat_prefetch`'s
/// NFR-001-driven design): the caller (`spawn_gossip_prefetch_and_republish`) lets the main
/// publish proceed on its existing schedule and issues a second, later publish only if this
/// returns [`PrefetchOutcome::Merged`].
///
/// Returns [`PrefetchOutcome::Merged`] only if the merge actually *changed* [`super::state::PackageSignals::gossip_findings`]
/// (security/impl-critic review M3) — [`PrefetchOutcome::Unchanged`] covers every early-out (disabled, offline, no
/// document, no parse result, timeout, every fetched name filtered out by a mid-fetch
/// content change) *and* the case where the fetch found only data the document already had,
/// so a caller can skip a pointless republish.
pub(crate) async fn run_gossip_prefetch(
    uri: Uri,
    state: Arc<ServerState>,
    ecosystem: Arc<dyn Ecosystem>,
    fetch_timeout: FetchTimeout,
) -> PrefetchOutcome {
    if !state.gossip_checks().is_active() {
        return PrefetchOutcome::Unchanged;
    }

    let Some(((), parse_result)) =
        super::prefetch_support::document_prefetch_snapshot(&state, &uri, |_, _| ())
    else {
        return PrefetchOutcome::Unchanged;
    };

    let Some(findings) = super::prefetch_support::bounded_prefetch_fetch(
        fetch_timeout,
        "GOSSIP",
        deps_core::lsp_helpers::fetch_gossip_findings_batch(
            ecosystem.ecosystem_id(),
            parse_result.as_ref(),
            ecosystem.formatter(),
            deps_core::NetworkMode::Online, // the active gate already folds the network state.
            Some(&state.deps_dev),
        ),
    )
    .await
    else {
        return PrefetchOutcome::Unchanged;
    };

    if findings.is_empty() {
        return PrefetchOutcome::Unchanged;
    }

    if let Some(mut doc) = state.documents.get_mut(&uri) {
        // A result overtaken by an edit is not dropped whole: findings are package-scoped and
        // every read re-validates the version (FR-008), so the names still declared keep
        // theirs. Dropping it could leave a document without GOSSIP data indefinitely, since a
        // racing prefetch skips the names this one had claimed (security/impl-critic S1).
        let findings = findings_for_document(&findings, doc.parse_result(), ecosystem.formatter());
        if findings.is_empty() {
            tracing::debug!("no GOSSIP finding applies to the document");
            return PrefetchOutcome::Unchanged;
        }

        // Security/impl-critic review M3: only report a change (triggering the caller's
        // diagnostics republish) when the merge actually adds new or different data — a
        // memo hit for a package this document already has byte-identical data for must
        // not cause a wasted republish on every debounced edit.
        let changed = findings
            .iter()
            .any(|(name, value)| doc.signals.gossip_findings.get(name) != Some(value));
        doc.merge_gossip_findings(findings);
        return PrefetchOutcome::merged_if(changed);
    }
    PrefetchOutcome::Unchanged
}

/// Detects a GOSSIP version-equality mismatch (spec 072 FR-008) for `uri`'s document
/// immediately after a registry-version fetch has landed, and — if any dependency's already-
/// cached `gossip_findings` no longer matches the freshly-fetched registry latest — spawns a
/// detached, throttled force-refetch that republishes diagnostics for **every** open
/// document declaring the affected package(s), not just `uri` (issue #1456, spec 072
/// FR-011/M21).
///
/// Called from `document::lifecycle`'s registry-fetch-completion path (both the document-open
/// and document-change flows), never from `deps-core`'s synchronous hover/diagnostics render
/// functions (M21b) — those have no ability to spawn background work. The detection itself
/// (this function's synchronous prefix, before the `tokio::spawn`) is a plain in-memory
/// comparison, no network call: a document with no `gossip_findings` yet (the common case —
/// most documents never had a chance to be stale before this check even runs) short-circuits
/// immediately.
///
/// The actual refetch goes through
/// [`deps_core::lsp_helpers::force_refresh_gossip_findings`] (M21a — bypasses the memo,
/// unlike the normal prefetch path, and internally resolves `ecosystem`'s deps.dev
/// `system` the same way [`deps_core::lsp_helpers::fetch_gossip_findings_batch`] does) and
/// is itself throttled per-package to at most once every 15 minutes, so calling this on
/// every registry fetch (rather than only occasionally) is safe and does not need its own
/// additional rate-limiting here.
pub(crate) fn spawn_gossip_mismatch_refetch_if_needed(
    uri: &Uri,
    state: &Arc<ServerState>,
    client: &Client,
    ecosystem: &Arc<dyn Ecosystem>,
    config: &Arc<RwLock<DepsConfig>>,
) {
    if !state.gossip_checks().is_active() {
        return;
    }

    let formatter = ecosystem.formatter();
    let mismatched: Vec<PackageKey> = state
        .with_document(uri, |doc| {
            let Some(parse_result) = doc.parse_result() else {
                return Vec::new();
            };
            let mut seen = HashSet::new();
            // A name's *current* declared source, not the one it had when `gossip_findings`
            // was last populated.
            public_registry_keys(parse_result, formatter)
                .into_iter()
                .filter(|key| {
                    let Some(findings) = doc.signals.gossip_findings.get(key.normalized()) else {
                        return false;
                    };
                    doc.signals
                        .cached_versions
                        .get(key.normalized())
                        .is_some_and(|cached| cached.latest.as_str() != findings.version)
                })
                .filter(|key| seen.insert(key.normalized().clone()))
                .collect()
        })
        .unwrap_or_default();

    if mismatched.is_empty() {
        return;
    }

    spawn_supervised(
        run_gossip_mismatch_refetch(
            Arc::clone(state),
            client.clone(),
            Arc::clone(ecosystem),
            Arc::clone(config),
            mismatched,
        )
        .instrument(tracing::Span::current()),
        |error| tracing::error!(%error, "GOSSIP mismatch refetch task panicked"),
    );
}

/// The awaitable body [`spawn_gossip_mismatch_refetch_if_needed`] detaches via `tokio::spawn`
/// — split out so a test can await it directly with a pre-computed `mismatched` list, rather
/// than needing to race a detached background task (issue #1456, spec 072 M21 regression
/// coverage).
async fn run_gossip_mismatch_refetch(
    state: Arc<ServerState>,
    client: Client,
    ecosystem: Arc<dyn Ecosystem>,
    config: Arc<RwLock<DepsConfig>>,
    mismatched: Vec<PackageKey>,
) {
    // Code-review finding #5: the caller's own enabled/offline gate was checked once,
    // synchronously, before this body was ever spawned — a config reload disabling GOSSIP
    // (or a network-mode flip to offline) while this detached task is still in flight (it
    // can outlive the fetch that triggered it by up to the batch call's own timeout) must
    // not still force-refresh and republish.
    if !state.gossip_checks().is_active() {
        return;
    }

    let ecosystem_id = ecosystem.ecosystem_id();
    let keyed: HashMap<NormalizedName, GossipFindings> =
        deps_core::lsp_helpers::force_refresh_gossip_findings(
            ecosystem_id,
            &mismatched,
            &state.deps_dev,
        )
        .await;
    if keyed.is_empty() {
        return;
    }

    // M21c: every open document declaring any refreshed package gets the merge and a
    // republish — not just the document that happened to detect the mismatch.
    let uris: Vec<Uri> = state
        .documents
        .iter()
        .map(|entry| entry.key().clone())
        .collect();
    for doc_uri in uris {
        // Package names are unique neither across ecosystems (npm vs Cargo "vite") nor across
        // sources (a private "vite"), so each document takes only its own public names.
        let merged = state.documents.get_mut(&doc_uri).is_some_and(|mut doc| {
            if doc.ecosystem != ecosystem_id {
                return false;
            }
            let filtered = findings_for_document(&keyed, doc.parse_result(), ecosystem.formatter());
            let any = !filtered.is_empty();
            doc.merge_gossip_findings(filtered);
            any
        });
        if !merged {
            continue;
        }

        diagnostics::publish_document_diagnostics(
            &state,
            &client,
            &doc_uri,
            &config,
            diagnostics::CeilingBasis::WholeDocument,
        )
        .await;
    }
}

/// Issue #1456: `run_gossip_prefetch`'s own gates, mirroring
/// `typosquat::tests::typosquat_prefetch_tests`'s "never touches `DocumentState` at all" style for
/// the disabled/offline/missing-document no-op cases.
#[cfg(all(test, feature = "npm"))]
mod tests {
    use super::*;
    use crate::document::DocumentState;
    use deps_core::EcosystemId;
    use deps_core::policy_config::FetchTimeout;
    use deps_core::test_util::{package_key, test_uri};

    #[expect(clippy::expect_used, reason = "test fixture")]
    fn npm_ecosystem(state: &ServerState) -> Arc<dyn Ecosystem> {
        state
            .ecosystem_registry
            .get(EcosystemId::Npm)
            .expect("npm ecosystem not found")
    }

    /// A parsed document of `ecosystem_id` with a cached version for `name`.
    #[expect(clippy::expect_used, reason = "test fixture")]
    async fn declaring_document(
        state: &ServerState,
        ecosystem_id: EcosystemId,
        uri: &Uri,
        content: &str,
        name: &str,
    ) -> DocumentState {
        let ecosystem = state
            .ecosystem_registry
            .get(ecosystem_id)
            .expect("ecosystem not found");
        let domain_uri = crate::lsp_types_interop::from_lsp_uri(uri).expect("valid uri");
        let parse_result = ecosystem
            .parse_manifest(content, &domain_uri)
            .await
            .expect("manifest must parse");
        let mut doc =
            DocumentState::new_from_parse_result(ecosystem_id, content.to_string(), parse_result);
        doc.update_cached_versions(HashMap::from([(
            NormalizedName::for_test(name),
            deps_core::PackageVersions::latest_only("8.4.0"),
        )]));
        doc
    }

    /// Default `ServerState` starts with `policy.gossip.enabled == false` — no document
    /// inserted for `uri` at all, so if the enabled-gate didn't short-circuit first,
    /// `state.get_document(&uri)` would return `None` and the function would still just
    /// return early; this also doubles as a "never panics on a missing document" check.
    #[tokio::test]
    async fn run_gossip_prefetch_no_op_when_disabled() {
        let state = Arc::new(ServerState::new());
        let uri = crate::lsp_types_interop::to_lsp_uri(&test_uri("/test/package.json"));
        let ecosystem = state
            .ecosystem_registry
            .get(EcosystemId::Npm)
            .expect("npm ecosystem not found");

        let changed = run_gossip_prefetch(
            uri,
            Arc::clone(&state),
            ecosystem,
            FetchTimeout::constant::<5>(),
        )
        .await;

        assert_eq!(changed, PrefetchOutcome::Unchanged);
        assert_eq!(state.document_count(), 0);
    }

    /// Same shape as the disabled case, for the offline gate.
    #[tokio::test]
    async fn run_gossip_prefetch_no_op_when_offline() {
        let state = Arc::new(ServerState::new());
        state.set_gossip_enabled(true);
        state.cache.set_offline(deps_core::NetworkMode::Offline);
        let uri = crate::lsp_types_interop::to_lsp_uri(&test_uri("/test/package.json"));
        let ecosystem = state
            .ecosystem_registry
            .get(EcosystemId::Npm)
            .expect("npm ecosystem not found");

        let changed = run_gossip_prefetch(
            uri,
            Arc::clone(&state),
            ecosystem,
            FetchTimeout::constant::<5>(),
        )
        .await;

        assert_eq!(changed, PrefetchOutcome::Unchanged);
        assert_eq!(state.document_count(), 0);
    }

    /// Issue #1456, spec 072 FR-011/M21c regression: a force-refetch triggered by one
    /// document's mismatch must merge into and be visible from **every** open document
    /// declaring the same package, not only the one whose `run_gossip_mismatch_refetch`
    /// call happened to detect the staleness.
    #[tokio::test]
    async fn run_gossip_mismatch_refetch_updates_every_document_declaring_the_package() {
        let mut server = mockito::Server::new_async().await;
        let _batch = server
            .mock("POST", "/v3alpha/findingsbatch")
            .with_status(200)
            .with_body(
                r#"{"responses":[{"request":{"packageKey":{"system":"NPM","name":"vite"}},
                    "findings":{"packageKey":{"system":"NPM","name":"vite"},
                        "recommendedVersions":[],
                        "defaultVersion":{"versionKey":{"system":"NPM","name":"vite","version":"8.4.0"},
                            "isDefault":true,
                            "findings":[{"type":"COOLDOWN","risk":"RISK_HIGH",
                                "cooldownContext":{"end":"2026-10-09T12:26:19Z"}}]},
                        "packageFindings":[]}}],
                    "nextPageToken":""}"#,
            )
            .create_async()
            .await;

        let mocked_deps_dev = Arc::new(deps_core::DepsDevClient::for_test(
            Arc::new(deps_core::HttpCache::new()),
            server.url(),
        ));
        let mut state = ServerState::new();
        state.deps_dev = mocked_deps_dev;
        state.set_gossip_enabled(true);
        let state = Arc::new(state);

        let uri_a = crate::lsp_types_interop::to_lsp_uri(&test_uri("/test/a/package.json"));
        let uri_b = crate::lsp_types_interop::to_lsp_uri(&test_uri("/test/b/package.json"));
        for uri in [&uri_a, &uri_b] {
            let content = r#"{"dependencies":{"vite":"^8.0.0"}}"#;
            let doc = declaring_document(&state, EcosystemId::Npm, uri, content, "vite").await;
            state.documents.insert(uri.clone(), doc);
        }

        let (client, config) = crate::test_utils::test_helpers::create_test_client_and_config();

        run_gossip_mismatch_refetch(
            Arc::clone(&state),
            client,
            npm_ecosystem(&state),
            config,
            vec![package_key("vite")],
        )
        .await;

        for uri in [&uri_a, &uri_b] {
            let has_entry = state
                .with_document(uri, |doc| {
                    doc.signals
                        .gossip_findings
                        .contains_key(&NormalizedName::for_test("vite"))
                })
                .unwrap_or(false);
            assert!(
                has_entry,
                "document {uri:?} must have the refreshed gossip finding"
            );
        }
    }

    /// Code-review finding #1 regression: the fan-out loop must merge only into documents
    /// that actually declare the refreshed package, and must skip a document on a different
    /// ecosystem outright — package names are not globally unique across ecosystems, so a
    /// Cargo document that happens to cache a same-named "vite" package must not receive
    /// npm's GOSSIP data, and an npm document that never declared "vite" at all must not
    /// either.
    #[cfg(feature = "cargo")]
    #[tokio::test]
    async fn run_gossip_mismatch_refetch_filters_per_document_and_skips_other_ecosystems() {
        let mut server = mockito::Server::new_async().await;
        let _batch = server
            .mock("POST", "/v3alpha/findingsbatch")
            .with_status(200)
            .with_body(
                r#"{"responses":[{"request":{"packageKey":{"system":"NPM","name":"vite"}},
                    "findings":{"packageKey":{"system":"NPM","name":"vite"},
                        "recommendedVersions":[],
                        "defaultVersion":{"versionKey":{"system":"NPM","name":"vite","version":"8.4.0"},
                            "isDefault":true,
                            "findings":[{"type":"COOLDOWN","risk":"RISK_HIGH",
                                "cooldownContext":{"end":"2026-10-09T12:26:19Z"}}]},
                        "packageFindings":[]}}],
                    "nextPageToken":""}"#,
            )
            .create_async()
            .await;

        let mocked_deps_dev = Arc::new(deps_core::DepsDevClient::for_test(
            Arc::new(deps_core::HttpCache::new()),
            server.url(),
        ));
        let mut state = ServerState::new();
        state.deps_dev = mocked_deps_dev;
        state.set_gossip_enabled(true);
        let state = Arc::new(state);

        let uri_declares_vite =
            crate::lsp_types_interop::to_lsp_uri(&test_uri("/test/a/package.json"));
        let doc_declares_vite = declaring_document(
            &state,
            EcosystemId::Npm,
            &uri_declares_vite,
            r#"{"dependencies":{"vite":"^8.0.0"}}"#,
            "vite",
        )
        .await;
        state
            .documents
            .insert(uri_declares_vite.clone(), doc_declares_vite);

        let uri_other_npm_package =
            crate::lsp_types_interop::to_lsp_uri(&test_uri("/test/b/package.json"));
        let doc_other_npm_package = declaring_document(
            &state,
            EcosystemId::Npm,
            &uri_other_npm_package,
            r#"{"dependencies":{"left-pad":"^1.0.0"}}"#,
            "left-pad",
        )
        .await;
        state
            .documents
            .insert(uri_other_npm_package.clone(), doc_other_npm_package);

        let uri_cargo_same_name =
            crate::lsp_types_interop::to_lsp_uri(&test_uri("/test/c/Cargo.toml"));
        let doc_cargo_same_name = declaring_document(
            &state,
            EcosystemId::Cargo,
            &uri_cargo_same_name,
            "[dependencies]\nvite = \"1.0\"\n",
            "vite",
        )
        .await;
        state
            .documents
            .insert(uri_cargo_same_name.clone(), doc_cargo_same_name);

        let (client, config) = crate::test_utils::test_helpers::create_test_client_and_config();

        run_gossip_mismatch_refetch(
            Arc::clone(&state),
            client,
            npm_ecosystem(&state),
            config,
            vec![package_key("vite")],
        )
        .await;

        let declares_vite_has_entry = state
            .with_document(&uri_declares_vite, |doc| {
                doc.signals
                    .gossip_findings
                    .contains_key(&NormalizedName::for_test("vite"))
            })
            .unwrap_or(false);
        assert!(
            declares_vite_has_entry,
            "the document that actually declares \"vite\" must receive the refreshed finding"
        );

        let other_npm_untouched = state
            .with_document(&uri_other_npm_package, |doc| {
                doc.signals.gossip_findings.is_empty()
            })
            .unwrap_or(false);
        assert!(
            other_npm_untouched,
            "an npm document that never declared \"vite\" must not receive its finding"
        );

        let cargo_untouched = state
            .with_document(&uri_cargo_same_name, |doc| {
                doc.signals.gossip_findings.is_empty()
            })
            .unwrap_or(false);
        assert!(
            cargo_untouched,
            "a Cargo document caching a same-named \"vite\" package must not receive npm's \
             GOSSIP finding"
        );
    }

    /// #2502: the fan-out must not attribute a public package's findings to a same-named
    /// dependency that another document takes from somewhere else.
    #[tokio::test]
    async fn run_gossip_mismatch_refetch_skips_a_document_with_a_non_public_source() {
        let mut server = mockito::Server::new_async().await;
        let _batch = server
            .mock("POST", "/v3alpha/findingsbatch")
            .with_status(200)
            .with_body(
                r#"{"responses":[{"request":{"packageKey":{"system":"NPM","name":"vite"}},
                    "findings":{"packageKey":{"system":"NPM","name":"vite"},
                        "recommendedVersions":[],
                        "defaultVersion":{"versionKey":{"system":"NPM","name":"vite","version":"8.4.0"},
                            "isDefault":true,
                            "findings":[{"type":"COOLDOWN","risk":"RISK_HIGH",
                                "cooldownContext":{"end":"2026-10-09T12:26:19Z"}}]},
                        "packageFindings":[]}}],
                    "nextPageToken":""}"#,
            )
            .create_async()
            .await;

        let mut state = ServerState::new();
        state.deps_dev = Arc::new(deps_core::DepsDevClient::for_test(
            Arc::new(deps_core::HttpCache::new()),
            server.url(),
        ));
        state.set_gossip_enabled(true);
        let state = Arc::new(state);

        let dir = tempfile::tempdir().expect("tempdir");
        for sub in ["public", "private"] {
            std::fs::create_dir(dir.path().join(sub)).expect("create dir");
        }
        std::fs::write(
            dir.path().join("private/.npmrc"),
            "registry=https://npm.internal.example/\n",
        )
        .expect("write .npmrc");
        let uri_in = |sub: &str| {
            Uri::from_file_path(dir.path().join(sub).join("package.json")).expect("file uri")
        };
        let (uri_public, uri_private) = (uri_in("public"), uri_in("private"));
        for uri in [&uri_public, &uri_private] {
            let content = r#"{"dependencies":{"vite":"^8.0.0"}}"#;
            let doc = declaring_document(&state, EcosystemId::Npm, uri, content, "vite").await;
            state.documents.insert(uri.clone(), doc);
        }

        let (client, config) = crate::test_utils::test_helpers::create_test_client_and_config();
        run_gossip_mismatch_refetch(
            Arc::clone(&state),
            client,
            npm_ecosystem(&state),
            config,
            vec![package_key("vite")],
        )
        .await;

        let has_findings =
            |uri: &Uri| state.with_document(uri, |doc| !doc.signals.gossip_findings.is_empty());
        assert_eq!(has_findings(&uri_public), Some(true));
        assert_eq!(has_findings(&uri_private), Some(false));
    }

    /// Code-review finding #5 regression: the spawned body must re-check
    /// `gossip_checks` for itself — a config reload disabling GOSSIP while this task is
    /// still in flight (or, as tested here, simply called with the gate already off) must
    /// not perform the refetch at all.
    #[tokio::test]
    async fn run_gossip_mismatch_refetch_no_op_when_disabled() {
        let mut server = mockito::Server::new_async().await;
        let batch = server
            .mock("POST", "/v3alpha/findingsbatch")
            .expect(0)
            .with_status(200)
            .with_body(
                r#"{"responses":[{"request":{"packageKey":{"system":"NPM","name":"vite"}},
                    "findings":{"packageKey":{"system":"NPM","name":"vite"},
                        "recommendedVersions":[],
                        "defaultVersion":{"versionKey":{"system":"NPM","name":"vite","version":"8.4.0"},
                            "isDefault":true,
                            "findings":[{"type":"COOLDOWN","risk":"RISK_HIGH",
                                "cooldownContext":{"end":"2026-10-09T12:26:19Z"}}]},
                        "packageFindings":[]}}],
                    "nextPageToken":""}"#,
            )
            .create_async()
            .await;

        let mocked_deps_dev = Arc::new(deps_core::DepsDevClient::for_test(
            Arc::new(deps_core::HttpCache::new()),
            server.url(),
        ));
        let mut state = ServerState::new();
        state.deps_dev = mocked_deps_dev;
        // Deliberately left disabled (default).
        let state = Arc::new(state);

        let uri = crate::lsp_types_interop::to_lsp_uri(&test_uri("/test/package.json"));
        let mut doc = DocumentState::new_without_parse_result(EcosystemId::Npm, String::new());
        doc.update_cached_versions(HashMap::from([(
            NormalizedName::for_test("vite"),
            deps_core::PackageVersions::latest_only("8.4.0"),
        )]));
        state.documents.insert(uri.clone(), doc);

        let (client, config) = crate::test_utils::test_helpers::create_test_client_and_config();

        run_gossip_mismatch_refetch(
            Arc::clone(&state),
            client,
            npm_ecosystem(&state),
            config,
            vec![package_key("vite")],
        )
        .await;

        batch.assert_async().await;
        let untouched = state
            .with_document(&uri, |doc| doc.signals.gossip_findings.is_empty())
            .unwrap_or(false);
        assert!(
            untouched,
            "the disabled gate must short-circuit before any network call or merge"
        );
    }

    /// Security/impl-critic review S1 regression: a document edited mid-fetch (removing
    /// "left-pad" from its dependencies while the fetch is still in flight) must NOT drop
    /// the whole result — the still-declared "vite" finding must survive, filtered against
    /// the document's current (already re-parsed) content, and the removed "left-pad"
    /// finding must not.
    #[tokio::test]
    async fn run_gossip_prefetch_content_changed_mid_fetch_filters_to_still_declared_names() {
        let mut server = mockito::Server::new_async().await;
        let _batch = server
            .mock("POST", "/v3alpha/findingsbatch")
            .with_status(200)
            .with_body_from_request(|_req| {
                // Long enough for the test to mutate the document's content after this
                // request starts but before it returns.
                std::thread::sleep(std::time::Duration::from_millis(80));
                br#"{"responses":[
                    {"request":{"packageKey":{"system":"NPM","name":"vite"}},
                     "findings":{"packageKey":{"system":"NPM","name":"vite"},
                         "recommendedVersions":[],
                         "defaultVersion":{"versionKey":{"system":"NPM","name":"vite","version":"8.3.1"},
                             "isDefault":true,
                             "findings":[{"type":"COOLDOWN","risk":"RISK_HIGH",
                                 "cooldownContext":{"end":"2026-10-09T12:26:19Z"}}]},
                         "packageFindings":[]}},
                    {"request":{"packageKey":{"system":"NPM","name":"left-pad"}},
                     "findings":{"packageKey":{"system":"NPM","name":"left-pad"},
                         "recommendedVersions":[],
                         "defaultVersion":{"versionKey":{"system":"NPM","name":"left-pad","version":"1.3.0"},
                             "isDefault":true,
                             "findings":[{"type":"LOW_USAGE","risk":"RISK_MEDIUM"}]},
                         "packageFindings":[]}}
                ],"nextPageToken":""}"#
                    .to_vec()
            })
            .create_async()
            .await;

        let mocked_deps_dev = Arc::new(deps_core::DepsDevClient::for_test(
            Arc::new(deps_core::HttpCache::new()),
            server.url(),
        ));
        let mut state = ServerState::new();
        state.deps_dev = mocked_deps_dev;
        state.set_gossip_enabled(true);
        let state = Arc::new(state);

        let uri = crate::lsp_types_interop::to_lsp_uri(&test_uri("/test/package.json"));
        let domain_uri = crate::lsp_types_interop::from_lsp_uri(&uri).expect("valid uri");
        let ecosystem = state
            .ecosystem_registry
            .get(EcosystemId::Npm)
            .expect("npm ecosystem not found");

        let content_v1 = r#"{"dependencies":{"vite":"^8.0.0","left-pad":"^1.0.0"}}"#.to_string();
        let parse_result_v1 = Arc::clone(&ecosystem)
            .parse_manifest(&content_v1, &domain_uri)
            .await
            .expect("v1 manifest must parse");
        state.documents.insert(
            uri.clone(),
            DocumentState::new_from_parse_result(EcosystemId::Npm, content_v1, parse_result_v1),
        );

        let prefetch = tokio::spawn(run_gossip_prefetch(
            uri.clone(),
            Arc::clone(&state),
            Arc::clone(&ecosystem),
            FetchTimeout::constant::<5>(),
        ));

        // Let the fetch start (and enter its 80ms sleep) before simulating an edit that
        // drops "left-pad" — mirrors a real edit rebuilding `DocumentState` wholesale.
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let content_v2 = r#"{"dependencies":{"vite":"^8.0.0"}}"#.to_string();
        let parse_result_v2 = Arc::clone(&ecosystem)
            .parse_manifest(&content_v2, &domain_uri)
            .await
            .expect("v2 manifest must parse");
        if let Some(mut doc) = state.documents.get_mut(&uri) {
            *doc =
                DocumentState::new_from_parse_result(EcosystemId::Npm, content_v2, parse_result_v2);
        }

        let changed = prefetch.await.expect("prefetch task must not panic");
        assert_eq!(
            changed,
            PrefetchOutcome::Merged,
            "the surviving \"vite\" finding must count as a change"
        );

        let doc = state.get_document(&uri).expect("document must still exist");
        assert!(
            doc.signals
                .gossip_findings
                .contains_key(&NormalizedName::for_test("vite")),
            "still-declared \"vite\" must survive the content-change filter"
        );
        assert!(
            !doc.signals
                .gossip_findings
                .contains_key(&NormalizedName::for_test("left-pad")),
            "removed \"left-pad\" must not be merged in despite being in the fetch result"
        );
    }

    /// Code-review finding #2 regression: a dependency's stale, previously-fetched
    /// `gossip_findings` entry surviving edit-to-edit (mirrors `diff::preserve_cache`'s
    /// carry-forward) must not be force-refreshed once the same-named dependency's *current*
    /// declared source is no longer a public registry — re-sourcing "vite" to a git URL
    /// between the fetch that populated `gossip_findings` and the version-mismatch check
    /// must exclude it from the mismatched list, so only one `findingsbatch` call (the
    /// original, legitimate registry-sourced prefetch) ever happens.
    #[tokio::test]
    async fn spawn_gossip_mismatch_refetch_skips_dependency_resourced_off_registry() {
        let mut server = mockito::Server::new_async().await;
        let batch = server
            .mock("POST", "/v3alpha/findingsbatch")
            .expect(1)
            .with_status(200)
            .with_body(
                r#"{"responses":[{"request":{"packageKey":{"system":"NPM","name":"vite"}},
                    "findings":{"packageKey":{"system":"NPM","name":"vite"},
                        "recommendedVersions":[],
                        "defaultVersion":{"versionKey":{"system":"NPM","name":"vite","version":"8.4.0"},
                            "isDefault":true,
                            "findings":[{"type":"COOLDOWN","risk":"RISK_HIGH",
                                "cooldownContext":{"end":"2026-10-09T12:26:19Z"}}]},
                        "packageFindings":[]}}],
                    "nextPageToken":""}"#,
            )
            .create_async()
            .await;

        let mocked_deps_dev = Arc::new(deps_core::DepsDevClient::for_test(
            Arc::new(deps_core::HttpCache::new()),
            server.url(),
        ));
        let mut state = ServerState::new();
        state.deps_dev = mocked_deps_dev;
        state.set_gossip_enabled(true);
        let state = Arc::new(state);

        let uri = crate::lsp_types_interop::to_lsp_uri(&test_uri("/test/package.json"));
        let domain_uri = crate::lsp_types_interop::from_lsp_uri(&uri).expect("valid uri");
        let ecosystem = state
            .ecosystem_registry
            .get(EcosystemId::Npm)
            .expect("npm ecosystem not found");

        let content_registry = r#"{"dependencies":{"vite":"^8.0.0"}}"#.to_string();
        let parse_result_registry = Arc::clone(&ecosystem)
            .parse_manifest(&content_registry, &domain_uri)
            .await
            .expect("registry-sourced manifest must parse");
        let mut doc = DocumentState::new_from_parse_result(
            EcosystemId::Npm,
            content_registry,
            parse_result_registry,
        );
        doc.update_cached_versions(HashMap::from([(
            NormalizedName::for_test("vite"),
            deps_core::PackageVersions::latest_only("8.4.0"),
        )]));
        state.documents.insert(uri.clone(), doc);

        // Legitimate prefetch while "vite" is still registry-sourced: populates
        // `gossip_findings` with version "8.4.0", matching `cached_versions.latest` — no
        // mismatch yet.
        run_gossip_prefetch(
            uri.clone(),
            Arc::clone(&state),
            Arc::clone(&ecosystem),
            FetchTimeout::constant::<5>(),
        )
        .await;
        let seeded = state
            .with_document(&uri, |doc| {
                doc.signals
                    .gossip_findings
                    .contains_key(&NormalizedName::for_test("vite"))
            })
            .unwrap_or(false);
        assert!(
            seeded,
            "the registry-sourced prefetch must have seeded \"vite\""
        );

        // Re-source "vite" to a git URL (content edit), carrying `gossip_findings` forward
        // exactly as `diff::preserve_cache` does across a real edit, then land a new
        // registry-version fetch that makes the carried-forward entry mismatched.
        let content_git =
            r#"{"dependencies":{"vite":"git+https://github.com/example/vite.git"}}"#.to_string();
        let parse_result_git = Arc::clone(&ecosystem)
            .parse_manifest(&content_git, &domain_uri)
            .await
            .expect("git-sourced manifest must parse");
        let mut new_doc =
            DocumentState::new_from_parse_result(EcosystemId::Npm, content_git, parse_result_git);
        if let Some(old_doc) = state.get_document(&uri) {
            new_doc
                .signals
                .gossip_findings
                .clone_from(&old_doc.signals.gossip_findings);
        }
        new_doc.update_cached_versions(HashMap::from([(
            NormalizedName::for_test("vite"),
            deps_core::PackageVersions::latest_only("9.0.0"),
        )]));
        state.documents.insert(uri.clone(), new_doc);

        let (client, config) = crate::test_utils::test_helpers::create_test_client_and_config();
        spawn_gossip_mismatch_refetch_if_needed(&uri, &state, &client, &ecosystem, &config);

        // Give a wrongly-spawned refetch a chance to run before asserting the call count.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        batch.assert_async().await;
    }

    /// Issue #1476 critic S1 (blocking) regression: a superseding GOSSIP prefetch (P2) racing
    /// an in-flight one (P1) via `ServerState::track_gossip_task` must not cause P1's result to
    /// be lost. Before the fix, tracking P2 aborted P1 while P1 still held its
    /// `DepsDevClient::gossip_findings_batch` in-flight claim (the abort is asynchronous, so a
    /// synchronous claim check right after would still see the name claimed) — P1 got killed
    /// before ever writing the memo, and the document lost its GOSSIP data until an unrelated
    /// later edit. P1 must instead run to its own completion and merge its findings regardless
    /// of P2 superseding it.
    #[tokio::test]
    async fn run_gossip_prefetch_survives_a_superseding_registration_mid_fetch() {
        let mut server = mockito::Server::new_async().await;
        let _batch = server
            .mock("POST", "/v3alpha/findingsbatch")
            .with_status(200)
            .with_body_from_request(|_req| {
                // Long enough for the test to register a superseding P2 after P1 has started
                // but before P1's own fetch returns.
                std::thread::sleep(std::time::Duration::from_millis(80));
                br#"{"responses":[
                    {"request":{"packageKey":{"system":"NPM","name":"vite"}},
                     "findings":{"packageKey":{"system":"NPM","name":"vite"},
                         "recommendedVersions":[],
                         "defaultVersion":{"versionKey":{"system":"NPM","name":"vite","version":"8.4.0"},
                             "isDefault":true,
                             "findings":[{"type":"COOLDOWN","risk":"RISK_HIGH",
                                 "cooldownContext":{"end":"2026-10-09T12:26:19Z"}}]},
                         "packageFindings":[]}}
                ],"nextPageToken":""}"#
                    .to_vec()
            })
            .create_async()
            .await;

        let mocked_deps_dev = Arc::new(deps_core::DepsDevClient::for_test(
            Arc::new(deps_core::HttpCache::new()),
            server.url(),
        ));
        let mut state = ServerState::new();
        state.deps_dev = mocked_deps_dev;
        state.set_gossip_enabled(true);
        let state = Arc::new(state);

        let uri = crate::lsp_types_interop::to_lsp_uri(&test_uri("/test/package.json"));
        let domain_uri = crate::lsp_types_interop::from_lsp_uri(&uri).expect("valid uri");
        let ecosystem = state
            .ecosystem_registry
            .get(EcosystemId::Npm)
            .expect("npm ecosystem not found");

        let content = r#"{"dependencies":{"vite":"^8.0.0"}}"#.to_string();
        let parse_result = Arc::clone(&ecosystem)
            .parse_manifest(&content, &domain_uri)
            .await
            .expect("manifest must parse");
        state.documents.insert(
            uri.clone(),
            DocumentState::new_from_parse_result(EcosystemId::Npm, content, parse_result),
        );

        // P1: the in-flight prefetch, tracked at the older generation.
        let p1_generation = state.next_gossip_task_generation();
        let p1_state = Arc::clone(&state);
        let p1_ecosystem = Arc::clone(&ecosystem);
        let p1_uri = uri.clone();
        let p1 = tokio::spawn(async move {
            run_gossip_prefetch(
                p1_uri,
                p1_state,
                p1_ecosystem,
                FetchTimeout::constant::<5>(),
            )
            .await
        });
        state
            .track_gossip_task(uri.clone(), p1_generation, p1.abort_handle())
            .await;

        // Let P1 start (and claim its in-flight names) before P2 supersedes it.
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;

        // P2: a superseding registration racing P1's still-in-flight fetch.
        let p2_generation = state.next_gossip_task_generation();
        let p2 = tokio::spawn(async {
            tokio::time::sleep(std::time::Duration::from_secs(10)).await;
        });
        state
            .track_gossip_task(uri.clone(), p2_generation, p2.abort_handle())
            .await;

        let changed = p1.await.expect("P1 must not panic or be aborted");
        assert_eq!(
            changed,
            PrefetchOutcome::Merged,
            "P1 must still complete and report a merged change despite P2 superseding it"
        );

        let doc = state.get_document(&uri).expect("document must still exist");
        assert!(
            doc.signals
                .gossip_findings
                .contains_key(&NormalizedName::for_test("vite")),
            "P1's findings must be merged despite P2 superseding it mid-fetch"
        );
    }
}
