//! deps.dev GOSSIP findings of open documents (spec 072): asks about the versions each
//! document's release-age verdicts rest on, before OSV phase B reads them, so the version a
//! diagnostic names is also the version phase B checks.

use super::osv_scan::{OsvScanResult, run_osv_phase_b_and_commit, run_osv_scan_phase_a};
use super::state::ServerState;
use deps_core::lsp_helpers::EcosystemFormatter;
use deps_core::policy_config::{FETCH_TIMEOUT_CEILING, FetchTimeout};
use deps_core::{
    Dependency, Ecosystem, FreshnessSettings, GossipFindingsMap, GossipVersionLookup,
    NormalizedName, PackageKey, ParseResult,
};
use deps_engine::classify::gossip::{Lookaheads, SettleDocument, settle_gossip_findings};
use std::collections::HashSet;
use std::future::Future;
use std::sync::Arc;
use tower_lsp_server::Client;
use tower_lsp_server::ls_types::Uri;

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

/// What deps.dev answers, within the fetch timeout, about the versions the release-age
/// verdicts of `document` rest on.
///
/// Starts from no known findings, so the client's memo decides how fresh an answer is. `None`
/// while GOSSIP is disabled, the server is offline, or no name of `document` qualifies; asks
/// nothing while freshness is disabled.
pub(crate) async fn look_up_gossip_findings(
    state: &ServerState,
    ecosystem: &dyn Ecosystem,
    document: SettleDocument<'_>,
    freshness: FreshnessSettings,
    fetch_timeout: FetchTimeout,
) -> Option<GossipFindingsMap> {
    if !state.gossip_checks().is_active() {
        return None;
    }
    let lookup = GossipVersionLookup::new(
        ecosystem.ecosystem_id(),
        document.manifest,
        ecosystem.formatter(),
        state.network_mode(),
        Some(&state.deps_dev),
    )?;
    let mut findings = GossipFindingsMap::new();
    let deadline =
        tokio::time::Instant::now() + fetch_timeout.as_duration().min(FETCH_TIMEOUT_CEILING);
    settle_gossip_findings(
        &lookup,
        document,
        freshness,
        &mut findings,
        &mut Lookaheads::default(),
        deadline,
    )
    .await;
    Some(findings)
}

/// Settles the findings of `uri`'s document and merges them in. Returns whether the document's
/// findings changed.
async fn settle_document_gossip(
    uri: &Uri,
    state: &ServerState,
    ecosystem: &dyn Ecosystem,
    fetch_timeout: FetchTimeout,
) -> bool {
    let Some((manifest, cached_versions, resolved_versions, candidates)) = state
        .with_document(uri, |doc| {
            Some((
                doc.manifest_arc()?,
                doc.signals.cached_versions.clone(),
                doc.signals.resolved_versions.clone(),
                Arc::clone(&doc.signals.resolved_version_candidates),
            ))
        })
        .flatten()
    else {
        return false;
    };
    let document = SettleDocument {
        manifest: manifest.as_ref(),
        cached_versions: &cached_versions,
        resolved_versions: &resolved_versions,
        resolved_version_candidates: &candidates,
    };
    let freshness = state.freshness();
    let Some(mut findings) =
        look_up_gossip_findings(state, ecosystem, document, freshness, fetch_timeout).await
    else {
        return false;
    };

    let formatter = ecosystem.formatter();
    state.documents.get_mut(uri).is_some_and(|mut doc| {
        // An edit during the wait may have re-sourced a name since the lookup was built.
        let public = doc
            .parse_result()
            .map(|parsed| publicly_sourced_names(parsed, formatter))
            .unwrap_or_default();
        findings.retain(|name, _| public.contains(name));
        doc.merge_gossip_findings(findings)
    })
}

/// Runs OSV `phase_a` beside the GOSSIP settle, then phase B over what both left in the
/// document.
///
/// Phase B also runs, with a fresh phase A, when findings changed since it last committed
/// and `phase_a` found nothing to do: an edit can abort the task that merged them before it
/// checked the version a verdict now names.
pub(super) async fn settle_and_check(
    uri: &Uri,
    state: &Arc<ServerState>,
    client: &Client,
    ecosystem: &Arc<dyn Ecosystem>,
    fetch_timeout: FetchTimeout,
    phase_a: impl Future<Output = Option<OsvScanResult>> + Send,
) {
    let (phase_a, changed) = tokio::join!(
        phase_a,
        settle_document_gossip(uri, state, ecosystem.as_ref(), fetch_timeout)
    );
    if changed {
        state.spawn_refresh_requests(client);
    }

    let unchecked = state
        .with_document(uri, |doc| doc.signals.has_unchecked_gossip_findings())
        .unwrap_or(false);
    let phase_a = match phase_a {
        Some(result) => Some(result),
        None if unchecked && state.osv_checks().is_active() => {
            run_osv_scan_phase_a(
                uri.clone(),
                Arc::clone(state),
                Arc::clone(ecosystem),
                fetch_timeout,
            )
            .await
        }
        None => None,
    };
    let Some(phase_a) = phase_a else {
        return;
    };
    run_osv_phase_b_and_commit(
        uri,
        state,
        ecosystem.ecosystem_id(),
        ecosystem.formatter(),
        fetch_timeout,
        phase_a,
    )
    .await;
    // Issue #1517: a client that re-requested hints before this commit saw the pre-phase-B
    // state.
    state.spawn_refresh_requests(client);
}

#[cfg(all(test, feature = "npm"))]
mod tests {
    use super::*;
    use crate::document::DocumentState;
    use deps_core::test_util::test_uri;
    use deps_core::{CooldownWindow, EcosystemId, FreshnessSettings, NetworkMode};
    use std::collections::HashMap;

    const BATCH_PATH: &str = "/v3alpha/findingsbatch";

    /// A state whose deps.dev client talks to `server`, with GOSSIP and freshness on.
    fn state_over(server: &mockito::ServerGuard) -> ServerState {
        let mut state = ServerState::new();
        state.deps_dev = Arc::new(deps_core::DepsDevClient::for_test(
            Arc::new(deps_core::HttpCache::new()),
            server.url(),
        ));
        state.set_gossip_enabled(true);
        state.set_freshness(FreshnessSettings::Enabled {
            cooldown: CooldownWindow::from_secs(3_600),
        });
        state
    }

    /// Opens an npm document declaring `vite` whose cached latest is `8.4.0`.
    #[expect(clippy::expect_used, reason = "test fixture")]
    async fn open_vite(state: &ServerState, uri: &Uri) -> Arc<dyn Ecosystem> {
        let ecosystem = state
            .ecosystem_registry
            .get(EcosystemId::Npm)
            .expect("npm ecosystem");
        let domain_uri = crate::lsp_types_interop::from_lsp_uri(uri).expect("valid uri");
        let content = r#"{"dependencies":{"vite":"^8.0.0"}}"#;
        let parse_result = Arc::clone(&ecosystem)
            .parse_manifest(content, &domain_uri)
            .await
            .expect("manifest parses");
        let mut doc = DocumentState::new_from_parse_result(
            EcosystemId::Npm,
            content.to_string(),
            parse_result,
        );
        doc.update_cached_versions(HashMap::from([(
            NormalizedName::for_test("vite"),
            deps_core::PackageVersions::latest_only("8.4.0"),
        )]));
        state.documents.insert(uri.clone(), doc);
        ecosystem
    }

    /// Answers every asked version with no finding of its own.
    #[expect(
        clippy::expect_used,
        clippy::indexing_slicing,
        reason = "test responder"
    )]
    fn echo(request: &mockito::Request) -> Vec<u8> {
        let body: serde_json::Value =
            serde_json::from_slice(request.body().expect("body")).expect("JSON body");
        let responses: Vec<serde_json::Value> = body["requests"]
            .as_array()
            .expect("requests")
            .iter()
            .map(|asked| {
                serde_json::json!({
                    "request": asked,
                    "findings": {"requestedVersion": {"versionKey": asked["versionKey"]}},
                })
            })
            .collect();
        serde_json::to_vec(&serde_json::json!({"responses": responses})).expect("serializable")
    }

    fn uri() -> Uri {
        crate::lsp_types_interop::to_lsp_uri(&test_uri("/test/package.json"))
    }

    async fn settle(state: &ServerState, ecosystem: &Arc<dyn Ecosystem>) -> bool {
        settle_document_gossip(
            &uri(),
            state,
            ecosystem.as_ref(),
            FetchTimeout::constant::<5>(),
        )
        .await
    }

    #[tokio::test]
    async fn merges_each_answered_version_and_marks_it_unchecked() {
        let mut server = mockito::Server::new_async().await;
        let batch = server
            .mock("POST", BATCH_PATH)
            .with_body_from_request(echo)
            .expect(1)
            .create_async()
            .await;
        let state = state_over(&server);
        let ecosystem = open_vite(&state, &uri()).await;

        assert!(settle(&state, &ecosystem).await);
        assert!(!settle(&state, &ecosystem).await, "answered from the memo");

        batch.assert_async().await;
        state
            .with_document(&uri(), |doc| {
                let findings = &doc.signals.gossip_findings[&NormalizedName::for_test("vite")];
                assert!(findings.for_version("8.4.0").is_some());
                assert!(doc.signals.has_unchecked_gossip_findings());
            })
            .expect("open");
    }

    #[tokio::test]
    async fn asks_nothing_while_gossip_or_freshness_is_off_or_offline() {
        let mut server = mockito::Server::new_async().await;
        let batch = server
            .mock("POST", BATCH_PATH)
            .expect(0)
            .create_async()
            .await;
        let state = state_over(&server);
        let ecosystem = open_vite(&state, &uri()).await;

        state.set_gossip_enabled(false);
        assert!(!settle(&state, &ecosystem).await);
        state.set_gossip_enabled(true);
        state.set_freshness(FreshnessSettings::Disabled);
        assert!(!settle(&state, &ecosystem).await);
        state.set_freshness(FreshnessSettings::default());
        state.cache.set_offline(NetworkMode::Offline);
        assert!(!settle(&state, &ecosystem).await);

        batch.assert_async().await;
    }

    /// An edit can abort the task between the findings merge and phase B; the next one may start
    /// no phase A of its own and merge nothing new.
    #[tokio::test]
    async fn findings_left_unchecked_by_an_aborted_task_are_checked_by_the_next_settle() {
        let mut server = mockito::Server::new_async().await;
        let _batch = server
            .mock("POST", BATCH_PATH)
            .with_body_from_request(echo)
            .create_async()
            .await;
        let osv = server
            .mock("POST", "/v1/querybatch")
            .with_body_from_request(|request| {
                let body: serde_json::Value =
                    serde_json::from_slice(request.body().expect("body")).expect("JSON body");
                let asked = body["queries"].as_array().expect("queries").len();
                let results = vec![serde_json::json!({}); asked];
                serde_json::to_vec(&serde_json::json!({"results": results})).expect("serializable")
            })
            .expect_at_least(1)
            .create_async()
            .await;
        let mut state = state_over(&server);
        state.osv = Arc::new(deps_core::osv::OsvClient::for_test(
            Arc::new(deps_core::HttpCache::new()),
            server.url(),
        ));
        let state = Arc::new(state);
        let ecosystem = open_vite(&state, &uri()).await;
        assert!(settle(&state, &ecosystem).await);

        let (client, _config) = crate::test_utils::test_helpers::create_test_client_and_config();
        settle_and_check(
            &uri(),
            &state,
            &client,
            &ecosystem,
            FetchTimeout::constant::<5>(),
            std::future::ready(None),
        )
        .await;

        osv.assert_async().await;
        state
            .with_document(&uri(), |doc| {
                assert!(!doc.signals.has_unchecked_gossip_findings());
            })
            .expect("open");
    }

    #[tokio::test]
    async fn a_failing_deps_dev_is_asked_once_and_changes_nothing() {
        let mut server = mockito::Server::new_async().await;
        let batch = server
            .mock("POST", BATCH_PATH)
            .with_status(500)
            .expect(1)
            .create_async()
            .await;
        let state = state_over(&server);
        let ecosystem = open_vite(&state, &uri()).await;

        assert!(!settle(&state, &ecosystem).await);
        assert!(!settle(&state, &ecosystem).await);

        batch.assert_async().await;
    }

    /// A settle that times out merges nothing; its request still completes, so the next
    /// settle, as a later edit runs it, merges the answer and owes the advisory check.
    #[tokio::test]
    async fn an_answer_that_outlives_the_settle_serves_the_next_one() {
        let mut server = mockito::Server::new_async().await;
        let batch = server
            .mock("POST", BATCH_PATH)
            .with_chunked_body(|writer| {
                std::thread::sleep(std::time::Duration::from_millis(1_500));
                let version =
                    serde_json::json!({"system": "NPM", "name": "vite", "version": "8.4.0"});
                let asked = serde_json::json!({"versionKey": version});
                let answer = serde_json::json!({"responses": [{
                    "request": asked,
                    "findings": {"requestedVersion": {"versionKey": version}},
                }]});
                writer.write_all(answer.to_string().as_bytes())
            })
            .expect(1)
            .create_async()
            .await;
        let state = state_over(&server);
        let ecosystem = open_vite(&state, &uri()).await;

        assert!(
            !settle_document_gossip(
                &uri(),
                &state,
                ecosystem.as_ref(),
                FetchTimeout::constant::<1>()
            )
            .await,
            "the answer is late"
        );
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        assert!(settle(&state, &ecosystem).await);

        state
            .with_document(&uri(), |doc| {
                assert!(doc.signals.has_unchecked_gossip_findings());
            })
            .expect("open");
        batch.assert_async().await;
    }
}
