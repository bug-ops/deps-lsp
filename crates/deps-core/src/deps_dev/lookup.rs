//! The one version-scoped GOSSIP lookup: which findings deps.dev holds for exact versions.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::time::Instant;

use super::memo::CallOutcome;
use super::types::{GossipRequestKeyWire, GossipVersionRequestKeyWire};
use super::{
    DepsDevClient, DepsDevScope, DepsDevSystem, GossipFindings, GossipFindingsMap,
    GossipVersionMemoKey, gossip_findings_from_entry,
};
use crate::lsp_helpers::EcosystemFormatter;
use crate::{ConcreteVersion, EcosystemId, NetworkMode, NormalizedName, PackageKey, ParseResult};

/// Most versions one `findingsbatch` call asks about; the endpoint answers 100 per page.
const LOOKUP_CHUNK: usize = 100;

/// Consecutive failed calls after which a lookup stops sending requests.
const MAX_CONSECUTIVE_FAILURES: usize = 2;

/// The right to ask deps.dev about exact versions of one document's dependencies.
///
/// Only [`Self::new`] builds one, so holding it proves the user opted in, the network is
/// online, deps.dev covers the ecosystem and each askable name resolves against public
/// registry content. Clones share the failure state.
#[derive(Debug, Clone)]
pub struct GossipVersionLookup {
    client: Arc<DepsDevClient>,
    system: DepsDevSystem,
    packages: Arc<HashMap<NormalizedName, PackageKey>>,
    failures: Arc<AtomicUsize>,
}

impl GossipVersionLookup {
    /// A lookup over the dependencies of `manifest`.
    ///
    /// Returns `None` when `client` is `None` (GOSSIP disabled), `network` is offline,
    /// deps.dev does not cover `ecosystem`, or no name qualifies. A name that *any*
    /// occurrence sources privately is excluded, because its version list may be private.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::sync::Arc;
    /// use deps_core::cache::HttpCache;
    /// use deps_core::deps_dev::{DepsDevClient, GossipVersionLookup};
    /// use deps_core::test_util::{StubDependency, StubFormatter, stub_parse_result};
    /// use deps_core::{EcosystemId, NetworkMode};
    ///
    /// let client = Arc::new(DepsDevClient::new(Arc::new(HttpCache::new())));
    /// let manifest = stub_parse_result(1);
    /// let formatter = StubFormatter::<StubDependency>::default();
    /// let lookup = |network| {
    ///     GossipVersionLookup::new(EcosystemId::Npm, &manifest, &formatter, network, Some(&client))
    /// };
    ///
    /// assert!(lookup(NetworkMode::Online).is_some());
    /// assert!(lookup(NetworkMode::Offline).is_none());
    /// ```
    #[must_use]
    pub fn new(
        ecosystem: EcosystemId,
        manifest: &dyn ParseResult,
        formatter: &dyn EcosystemFormatter,
        network: NetworkMode,
        client: Option<&Arc<DepsDevClient>>,
    ) -> Option<Self> {
        let client = client?;
        let scope = DepsDevScope::new(ecosystem, network)?;
        let dependencies = manifest.dependencies();
        let private: HashSet<NormalizedName> = dependencies
            .iter()
            .filter(|dep| !formatter.source_is_public_registry_content(&dep.source()))
            .map(|dep| PackageKey::new(dep.name(), formatter).normalized().clone())
            .collect();
        let packages: HashMap<NormalizedName, PackageKey> = dependencies
            .into_iter()
            .filter_map(|dep| scope.target(dep, formatter))
            .filter(|target| !private.contains(target.normalized()))
            .map(|target| (target.normalized().clone(), target.key))
            .collect();

        (!packages.is_empty()).then(|| Self {
            client: Arc::clone(client),
            system: scope.0,
            packages: Arc::new(packages),
            failures: Arc::default(),
        })
    }

    /// The findings held for the `wanted` versions, asking deps.dev about those not memoized.
    ///
    /// Never fails: a version deps.dev did not answer for by `deadline` is absent from the
    /// result. A request already sent is not cancelled by the deadline or by dropping this
    /// future, so its answer serves the next call. No request is sent for a memoized version,
    /// a name the lookup does not cover, or after two consecutive failed calls.
    pub async fn fetch(
        &self,
        wanted: &[(NormalizedName, ConcreteVersion)],
        deadline: Instant,
    ) -> GossipFindingsMap {
        let asked = self.covered(wanted);
        let pending = self.unanswered(&asked);
        if !pending.is_empty() && !self.is_closed() {
            let calls: Vec<_> = pending
                .chunks(LOOKUP_CHUNK)
                .map(|chunk| tokio::spawn(self.clone().call(chunk.to_vec())))
                .collect();
            // The calls write their own answers; a timeout or a panic leaves them unanswered.
            let _ = tokio::time::timeout_at(deadline, futures::future::join_all(calls)).await;
        }

        let mut found = GossipFindingsMap::new();
        for key in asked {
            let outcome = self.client.gossip_versions.get_fresh(&key);
            if let Some(findings) = outcome.and_then(CallOutcome::into_value) {
                found.entry(key.name).or_default().record(findings);
            }
        }
        found
    }

    /// The distinct `wanted` versions this lookup may ask about.
    fn covered(&self, wanted: &[(NormalizedName, ConcreteVersion)]) -> Vec<GossipVersionMemoKey> {
        let mut seen = HashSet::new();
        wanted
            .iter()
            .filter(|&pair| {
                let (name, version) = pair;
                self.packages.contains_key(name)
                    && !version.as_str().is_empty()
                    && seen.insert(pair)
            })
            .map(|(name, version)| GossipVersionMemoKey {
                system: self.system,
                name: name.clone(),
                version: version.as_str().to_string(),
            })
            .collect()
    }

    /// Whether deps.dev has answered for every `wanted` version this lookup covers.
    #[cfg(feature = "lsp-responses")]
    pub(crate) fn is_answered(&self, wanted: &[(NormalizedName, ConcreteVersion)]) -> bool {
        self.covered(wanted).iter().all(|key| {
            matches!(
                self.client.gossip_versions.get_fresh(key),
                Some(CallOutcome::Definitive(_))
            )
        })
    }

    fn unanswered(&self, keys: &[GossipVersionMemoKey]) -> Vec<GossipVersionMemoKey> {
        keys.iter()
            .filter(|key| self.client.gossip_versions.get_fresh(key).is_none())
            .cloned()
            .collect()
    }

    /// One `findingsbatch` call, run detached so that it outlives an impatient caller.
    async fn call(self, keys: Vec<GossipVersionMemoKey>) {
        let _permit = self.client.gossip_permit().await;
        // Another call may have answered while this one waited for its permit.
        let keys = self.unanswered(&keys);
        if keys.is_empty() || self.is_closed() {
            return;
        }

        let system = self.system.as_path_segment().to_uppercase();
        let asked: Vec<(GossipVersionMemoKey, String)> = keys
            .into_iter()
            .filter_map(|key| {
                let declared = self
                    .packages
                    .get(&key.name)?
                    .declared()
                    .as_str()
                    .to_string();
                Some((key, declared))
            })
            .collect();
        let requests: Vec<GossipRequestKeyWire> = asked
            .iter()
            .map(|(key, declared)| {
                GossipRequestKeyWire::VersionKey(GossipVersionRequestKeyWire {
                    system: system.clone(),
                    name: declared.clone(),
                    version: key.version.clone(),
                })
            })
            .collect();

        let responses = self.client.post_findings_batch(&requests).await;
        self.record_call(responses.is_some());

        let mut answers: HashMap<(String, String), Option<GossipFindings>> = responses
            .unwrap_or_default()
            .into_iter()
            .filter_map(|entry| match entry.request {
                GossipRequestKeyWire::VersionKey(request) => {
                    let findings = entry
                        .findings
                        .requested_version
                        .as_ref()
                        .map(gossip_findings_from_entry);
                    Some(((request.name, request.version), findings))
                }
                GossipRequestKeyWire::PackageKey(_) => None,
            })
            .collect();

        for (key, declared) in asked {
            let outcome = match answers.remove(&(declared, key.version.clone())) {
                Some(findings) => {
                    CallOutcome::Definitive(findings.map(|findings| GossipFindings {
                        version: key.version.clone(),
                        ..findings
                    }))
                }
                None => CallOutcome::Degraded(None),
            };
            self.client.gossip_versions.insert(key, outcome);
        }
    }

    fn is_closed(&self) -> bool {
        self.failures.load(Ordering::SeqCst) >= MAX_CONSECUTIVE_FAILURES
    }

    /// Counts consecutive failures; a closed lookup stays closed.
    fn record_call(&self, succeeded: bool) {
        let previous = self
            .failures
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |failures| {
                (failures < MAX_CONSECUTIVE_FAILURES)
                    .then(|| if succeeded { 0 } else { failures + 1 })
            });
        if !succeeded && previous == Ok(MAX_CONSECUTIVE_FAILURES - 1) {
            tracing::warn!(
                "deps.dev did not answer twice in a row; \
                 the local release-age window decides instead"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;
    use std::time::Duration;

    use super::*;
    use crate::cache::HttpCache;
    use crate::lsp_helpers::ProbeDependency;
    use crate::test_util::{StubDependency, StubFormatter};
    use crate::{DependencySource, PackageName};

    const BATCH_PATH: &str = "/v3alpha/findingsbatch";

    struct Manifest {
        dependencies: Vec<StubDependency>,
        uri: url::Url,
    }

    impl Manifest {
        fn new(dependencies: &[(&str, DependencySource)]) -> Self {
            Self {
                dependencies: dependencies
                    .iter()
                    .map(|(name, source)| {
                        StubDependency::probe(PackageName::new(*name), source.clone())
                    })
                    .collect(),
                uri: crate::test_util::test_uri("/project/package.json"),
            }
        }
    }

    impl ParseResult for Manifest {
        fn dependencies(&self) -> Vec<&dyn crate::Dependency> {
            self.dependencies
                .iter()
                .map(|dep| dep as &dyn crate::Dependency)
                .collect()
        }

        fn workspace_root(&self) -> Option<&std::path::Path> {
            None
        }

        fn uri(&self) -> &url::Url {
            &self.uri
        }
    }

    fn lookup_over(url: &str, manifest: &Manifest) -> Option<GossipVersionLookup> {
        let client = Arc::new(DepsDevClient::for_test(Arc::new(HttpCache::new()), url));
        GossipVersionLookup::new(
            EcosystemId::Npm,
            manifest,
            &StubFormatter::<StubDependency>::default(),
            NetworkMode::Online,
            Some(&client),
        )
    }

    fn lookup(url: &str) -> GossipVersionLookup {
        let manifest = Manifest::new(&[("left-pad", DependencySource::Registry)]);
        lookup_over(url, &manifest).expect("a public npm dependency qualifies")
    }

    fn pairs(versions: impl IntoIterator<Item = String>) -> Vec<(NormalizedName, ConcreteVersion)> {
        let name = NormalizedName::for_test("left-pad");
        versions
            .into_iter()
            .map(|version| (name.clone(), ConcreteVersion::new(version)))
            .collect()
    }

    fn versions(count: usize) -> Vec<(NormalizedName, ConcreteVersion)> {
        pairs((0..count).map(|i| format!("1.{i}.0")))
    }

    fn soon() -> Instant {
        Instant::now() + Duration::from_secs(10)
    }

    /// Answers each asked version with `entry`'s extra fields, as `findingsbatch` does.
    fn echo(request: &mockito::Request, extra: &serde_json::Value) -> Vec<u8> {
        let body: serde_json::Value =
            serde_json::from_slice(request.body().expect("body")).expect("JSON body");
        let responses: Vec<serde_json::Value> = body["requests"]
            .as_array()
            .expect("requests")
            .iter()
            .map(|asked| {
                let mut version = serde_json::json!({"versionKey": asked["versionKey"]});
                if let (Some(version), Some(extra)) = (version.as_object_mut(), extra.as_object()) {
                    version.extend(extra.clone());
                }
                serde_json::json!({
                    "request": asked,
                    "findings": {"requestedVersion": version},
                })
            })
            .collect();
        serde_json::to_vec(&serde_json::json!({"responses": responses})).expect("serializable")
    }

    async fn server_answering(
        extra: serde_json::Value,
        requests: usize,
    ) -> (mockito::ServerGuard, mockito::Mock) {
        let mut server = mockito::Server::new_async().await;
        let mock = server
            .mock("POST", BATCH_PATH)
            .with_body_from_request(move |request| echo(request, &extra))
            .expect(requests)
            .create_async()
            .await;
        (server, mock)
    }

    #[tokio::test]
    async fn answers_the_asked_version_once() {
        let cooling = serde_json::json!({"cooldownEnd": "2999-01-01T00:00:00Z"});
        let (server, mock) = server_answering(cooling, 1).await;
        let lookup = lookup(&server.url());
        let name = NormalizedName::for_test("left-pad");

        for _ in 0..2 {
            let found = lookup.fetch(&pairs(["1.3.0".into()]), soon()).await;
            let finding = found[&name].for_version("1.3.0").expect("answered");
            assert!(finding.cooldown.is_some());
            assert!(found[&name].for_version("1.2.0").is_none());
        }
        mock.assert_async().await;
    }

    #[tokio::test]
    async fn an_answer_without_a_cooldown_end_carries_no_cooldown() {
        let (server, _mock) = server_answering(serde_json::json!({}), 1).await;
        let found = lookup(&server.url())
            .fetch(&pairs(["9.9.9".into()]), soon())
            .await;
        let finding = found[&NormalizedName::for_test("left-pad")]
            .for_version("9.9.9")
            .expect("answered");
        assert_matches!(finding.cooldown, None);
    }

    #[tokio::test]
    async fn carries_low_usage_context() {
        let low_usage = serde_json::json!({"findings": [{
            "type": "LOW_USAGE",
            "risk": "HIGH",
            "lowUsageContext": {"alternativePackages": ["pad-left"]},
        }]});
        let (server, _mock) = server_answering(low_usage, 1).await;
        let found = lookup(&server.url())
            .fetch(&pairs(["1.0.0".into()]), soon())
            .await;
        let finding = found[&NormalizedName::for_test("left-pad")]
            .for_version("1.0.0")
            .and_then(|finding| finding.low_usage.as_ref())
            .expect("low usage");
        assert_eq!(finding.alternative_packages, ["pad-left"]);
    }

    #[tokio::test]
    async fn asks_in_chunks_and_remembers_more_than_the_package_memo_holds() {
        let (server, mock) = server_answering(serde_json::json!({}), 6).await;
        let lookup = lookup(&server.url());
        let wanted = versions(600);

        for _ in 0..2 {
            let found = lookup.fetch(&wanted, soon()).await;
            assert!(
                found[&NormalizedName::for_test("left-pad")]
                    .for_version("1.599.0")
                    .is_some()
            );
        }
        mock.assert_async().await;
    }

    #[cfg(feature = "test-util")]
    #[tokio::test]
    async fn two_consecutive_failures_close_the_lookup() {
        let mut server = mockito::Server::new_async().await;
        let mock = server
            .mock("POST", BATCH_PATH)
            .with_status(500)
            .expect(2)
            .create_async()
            .await;
        let lookup = lookup(&server.url());

        let output = crate::test_util::capture_tracing_output_async(async {
            for version in ["1.0.0", "2.0.0", "3.0.0", "4.0.0"] {
                let found = lookup.fetch(&pairs([version.into()]), soon()).await;
                assert!(found.is_empty());
            }
        })
        .await;

        mock.assert_async().await;
        assert_eq!(output.matches("did not answer twice").count(), 1);
    }

    #[tokio::test]
    async fn a_late_answer_serves_the_next_call() {
        let mut server = mockito::Server::new_async().await;
        let mock = server
            .mock("POST", BATCH_PATH)
            .with_body_from_request(|request| {
                std::thread::sleep(Duration::from_millis(300));
                echo(request, &serde_json::json!({}))
            })
            .expect(1)
            .create_async()
            .await;
        let lookup = lookup(&server.url());
        let wanted = pairs(["1.0.0".into()]);

        let early = lookup
            .fetch(&wanted, Instant::now() + Duration::from_millis(50))
            .await;
        assert!(early.is_empty());

        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(!lookup.fetch(&wanted, soon()).await.is_empty());
        mock.assert_async().await;
    }

    #[tokio::test]
    async fn a_name_any_occurrence_sources_privately_is_never_asked() {
        let (server, mock) = server_answering(serde_json::json!({}), 0).await;
        let private = DependencySource::Path {
            path: "../left-pad".into(),
        };
        let manifest = Manifest::new(&[
            ("left-pad", DependencySource::Registry),
            ("left-pad", private.clone()),
            ("right-pad", DependencySource::Registry),
        ]);
        let lookup = lookup_over(&server.url(), &manifest).expect("right-pad qualifies");

        assert!(lookup.fetch(&versions(1), soon()).await.is_empty());
        assert!(lookup_over(&server.url(), &Manifest::new(&[("left-pad", private)])).is_none());
        mock.assert_async().await;
    }
}
