//! Phase B's OSV round for the newest eligible version under a held `latest`, so a version
//! diagnostics would name is verified the same way `latest` itself is.

use super::state::ServerState;
use deps_core::lsp_helpers::cooldown_fallback_view;
use deps_core::osv::{LatestStatusMap, VulnKeys};
use deps_core::{
    CachedVersionsMap, GossipFindingsMap, ParsedManifest, PublishTime, ResolvedCandidatesMap,
    ResolvedVersionsMap,
};
use std::sync::Arc;
use std::time::Instant;
use tower_lsp_server::ls_types::Uri;

/// The document data the fallback view is built from, read in the same guard as phase B's own
/// targets.
pub(super) struct FallbackViewInputs {
    pub(super) manifest: Arc<dyn ParsedManifest>,
    pub(super) cached_versions: CachedVersionsMap,
    pub(super) resolved_versions: ResolvedVersionsMap,
    pub(super) resolved_version_candidates: Arc<ResolvedCandidatesMap>,
    pub(super) gossip_findings: GossipFindingsMap,
}

/// Checks the newest eligible versions of held dependencies against OSV before `deadline`.
///
/// Returns `None` when no dependency names such a version.
pub(super) async fn run_fallback_check(
    state: &ServerState,
    uri: &Uri,
    deadline: Instant,
    vuln_keys: &VulnKeys,
    inputs: &FallbackViewInputs,
) -> Option<LatestStatusMap> {
    let manifest = inputs.manifest.as_ref();
    let gossip = state
        .gossip_checks()
        .is_active()
        .then_some(&inputs.gossip_findings);
    let view = cooldown_fallback_view(
        &inputs.cached_versions,
        &inputs.resolved_versions,
        &inputs.resolved_version_candidates,
        manifest,
        gossip,
        state.freshness(),
        PublishTime::now(),
    );
    if !view.is_substituted() {
        return None;
    }

    let candidate_tags = deps_engine::classify::osv::candidate_tag_sources(manifest, vuln_keys);
    let (targets, mut status) = deps_engine::classify::osv::build_fallback_check_targets(
        manifest,
        &view,
        vuln_keys,
        &candidate_tags,
    );
    if targets.is_empty() {
        tracing::debug!(?uri, "no OSV target for any newest eligible version");
        return Some(status);
    }
    let timeout = deadline.saturating_duration_since(Instant::now());
    status.extend(
        state
            .osv
            .check_candidates(manifest.ecosystem_id(), &targets, timeout)
            .await,
    );
    Some(status)
}

#[cfg(test)]
#[cfg(feature = "cargo")]
mod tests {
    use super::*;
    use deps_core::NormalizedName;
    use deps_core::lsp_helpers::{CooldownFallback, PackageVersions};
    use deps_core::osv::{OsvClient, UpgradeStatus};
    use deps_core::{CooldownWindow, FreshnessSettings};
    use std::assert_matches;
    use std::collections::HashMap;
    use std::time::Duration;

    const ADVISORY: &str = "MAL-2026-00001";

    /// A document locked at `serde 1.0.0` whose `latest` (3.0.0, just published) is held and
    /// whose newest eligible version is 2.0.0.
    async fn held_serde(server: &mockito::ServerGuard) -> (ServerState, Uri, FallbackViewInputs) {
        let mut state = ServerState::new();
        state.osv = Arc::new(OsvClient::for_test(
            Arc::new(deps_core::HttpCache::new()),
            server.url(),
        ));
        state.set_freshness(FreshnessSettings::Enabled {
            cooldown: CooldownWindow::from_secs(3_600),
        });

        let url = deps_core::test_util::test_uri("/test/Cargo.toml");
        let uri = crate::lsp_types_interop::to_lsp_uri(&url);
        let ecosystem = state
            .ecosystem_registry
            .for_uri(&url)
            .expect("Cargo ecosystem");
        let manifest: Arc<dyn ParsedManifest> = Arc::from(
            ecosystem
                .parse_manifest("[dependencies]\nserde = \"1.0.0\"\n", &url)
                .await
                .expect("parses"),
        );
        let name = NormalizedName::for_test("serde");
        let versions = PackageVersions::new(
            "3.0.0".into(),
            Arc::from(vec!["3.0.0".into(), "2.0.0".into(), "1.0.0".into()]),
        )
        .with_published_at(PublishTime::now())
        .with_cooldown_fallback(CooldownFallback::new(
            "2.0.0".into(),
            PublishTime::from_unix_secs(1_000),
        ));
        let inputs = FallbackViewInputs {
            manifest,
            cached_versions: HashMap::from([(name.clone(), versions)]),
            resolved_versions: HashMap::from([(name, "1.0.0".into())]),
            resolved_version_candidates: Arc::default(),
            gossip_findings: GossipFindingsMap::new(),
        };
        (state, uri, inputs)
    }

    async fn check(
        state: &ServerState,
        uri: &Uri,
        inputs: &FallbackViewInputs,
    ) -> Option<LatestStatusMap> {
        let vuln_keys = inputs
            .manifest
            .vulnerability_keys(&inputs.resolved_versions, None);
        let deadline = Instant::now() + Duration::from_secs(5);
        run_fallback_check(state, uri, deadline, &vuln_keys, inputs).await
    }

    /// A batch mock that only answers a query for the version that would be named.
    async fn batch_for_eligible(
        server: &mut mockito::ServerGuard,
        status: usize,
        body: &str,
    ) -> mockito::Mock {
        server
            .mock("POST", "/v1/querybatch")
            .match_body(mockito::Matcher::Regex(r#""version":"2\.0\.0""#.into()))
            .with_status(status)
            .with_body(body)
            .expect_at_least(1)
            .create_async()
            .await
    }

    #[tokio::test]
    async fn a_clean_eligible_version_is_reported_clean() {
        let mut server = mockito::Server::new_async().await;
        let batch = batch_for_eligible(&mut server, 200, r#"{"results":[{}]}"#).await;
        let (state, uri, inputs) = held_serde(&server).await;

        let status = check(&state, &uri, &inputs).await.expect("held");

        batch.assert_async().await;
        assert_matches!(
            status.values().collect::<Vec<_>>().as_slice(),
            [UpgradeStatus::CandidateClean { version }] if version == "2.0.0"
        );
    }

    #[tokio::test]
    async fn a_flagged_eligible_version_is_reported_vulnerable() {
        let mut server = mockito::Server::new_async().await;
        let body = format!(
            r#"{{"results":[{{"vulns":[{{"id":"{ADVISORY}","modified":"2026-01-01T00:00:00Z"}}]}}]}}"#
        );
        let batch = batch_for_eligible(&mut server, 200, &body).await;
        let _record = server
            .mock("GET", format!("/v1/vulns/{ADVISORY}").as_str())
            .with_status(200)
            .with_body(format!(
                r#"{{"id":"{ADVISORY}","modified":"2026-01-01T00:00:00Z","summary":"s",
                "affected":[{{"package":{{"name":"serde","ecosystem":"crates.io"}},
                "ranges":[{{"type":"SEMVER","events":[{{"introduced":"2.0.0"}}]}}]}}]}}"#
            ))
            .create_async()
            .await;
        let (state, uri, inputs) = held_serde(&server).await;

        let status = check(&state, &uri, &inputs).await.expect("held");

        batch.assert_async().await;
        assert_matches!(
            status.values().collect::<Vec<_>>().as_slice(),
            [UpgradeStatus::CandidateVulnerable { version, .. }] if version == "2.0.0"
        );
    }

    #[tokio::test]
    async fn an_unavailable_osv_leaves_the_eligible_version_unverified() {
        let mut server = mockito::Server::new_async().await;
        let batch = batch_for_eligible(&mut server, 500, "").await;
        let (state, uri, inputs) = held_serde(&server).await;

        let status = check(&state, &uri, &inputs).await.expect("held");

        batch.assert_async().await;
        assert_matches!(
            status.values().collect::<Vec<_>>().as_slice(),
            [UpgradeStatus::CandidateUnverified { version, .. }] if version == "2.0.0"
        );
    }

    #[tokio::test]
    async fn nothing_held_runs_no_round() {
        let server = mockito::Server::new_async().await;
        let (state, uri, inputs) = held_serde(&server).await;
        state.set_freshness(FreshnessSettings::Disabled);

        assert!(check(&state, &uri, &inputs).await.is_none());
    }

    /// #2721: under one held "latest", each declared build has its own substitute to verify.
    #[cfg(feature = "maven")]
    #[tokio::test]
    async fn each_declared_build_has_its_own_substitute_checked() {
        let mut server = mockito::Server::new_async().await;
        let _batch = server
            .mock("POST", "/v1/querybatch")
            .with_body_from_request(|request| {
                let body = request.body().map_or(&[][..], Vec::as_slice);
                let queries = serde_json::from_slice::<serde_json::Value>(body)
                    .ok()
                    .and_then(|body| body["queries"].as_array().map(Vec::len))
                    .unwrap_or_default();
                serde_json::json!({ "results": vec![serde_json::json!({}); queries] })
                    .to_string()
                    .into_bytes()
            })
            .create_async()
            .await;
        let (state, uri, mut inputs) = held_serde(&server).await;
        let url = deps_core::test_util::test_uri("/test/pom.xml");
        let dependency = |version: &str| {
            format!(
                "<dependency><groupId>com.google.guava</groupId><artifactId>guava</artifactId>\
                 <version>{version}</version></dependency>\n"
            )
        };
        let pom = format!(
            "<project><dependencies>\n{}{}</dependencies></project>\n",
            dependency("31.1-android"),
            dependency("31.1-jre"),
        );
        let ecosystem = state
            .ecosystem_registry
            .for_uri(&url)
            .expect("Maven ecosystem");
        inputs.manifest = Arc::from(ecosystem.parse_manifest(&pom, &url).await.expect("parses"));
        let available = [
            "33.8.0-jre",
            "33.8.0-android",
            "33.7.0-jre",
            "33.7.0-android",
        ];
        let old = PublishTime::from_unix_secs(1_000);
        let now = PublishTime::now();
        let versions = PackageVersions::new(available[0].into(), available.map(Into::into).into())
            .with_published_at(now)
            .with_publish_times(Arc::from(vec![Some(now), Some(now), Some(old), Some(old)]))
            .with_cooldown_candidates(deps_core::lsp_helpers::CooldownCandidates::new(
                available[1..]
                    .iter()
                    .map(|version| {
                        let published = if version.starts_with("33.8") {
                            now
                        } else {
                            old
                        };
                        CooldownFallback::new((*version).into(), published)
                    })
                    .collect(),
                deps_core::lsp_helpers::CandidatesEnd::Exhausted,
            ));
        inputs.cached_versions =
            HashMap::from([(NormalizedName::for_test("com.google.guava:guava"), versions)]);
        inputs.resolved_versions = HashMap::new();

        let status = check(&state, &uri, &inputs).await.expect("held");

        let mut checked: Vec<_> = status
            .values()
            .map(|status| match status {
                UpgradeStatus::CandidateClean { version } => version.to_string(),
                other => format!("{other:?}"),
            })
            .collect();
        checked.sort();
        assert_eq!(checked, ["33.7.0-android", "33.7.0-jre"]);
    }
}
