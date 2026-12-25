//! Tool behaviour against a mock of every upstream, through the `test-util` HTTP mirror.

#![expect(clippy::unwrap_used, reason = "test fixtures")]

use std::assert_matches;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use deps_core::config_trust::OperatorPath;
use deps_core::net_policy::MapEnv;
use deps_core::osv::OsvEndpoint;
use deps_core::policy_config::{CachePersistence, PolicyConfig};
use deps_engine::routing::RoutingOracle;
use serde_json::{Value, json};

use super::{check, docs, resolve, suggest};
use crate::failure::FailureKind;
use crate::server::State;
use crate::workspace::WorkspaceRoot;

const ADVISORY: &str = "GHSA-2222-2222-2222";

/// One registry identity per ecosystem.
const IDENTITIES: [(&str, &str); 15] = [
    ("cargo", "serde"),
    ("npm", "@types/node"),
    ("deno", "@std/path"),
    ("pypi", "requests"),
    ("go", "github.com/pkg/errors"),
    ("bundler", "rack"),
    ("dart", "http"),
    ("maven", "junit:junit"),
    ("gradle", "junit:junit"),
    ("composer", "monolog/monolog"),
    ("nuget", "Serilog"),
    ("swift", "apple/swift-nio"),
    ("github-actions", "actions/checkout"),
    ("pre-commit", "pre-commit/pre-commit-hooks"),
    ("gitlab-ci", "components/sast/sast"),
];

struct Fixture {
    server: mockito::ServerGuard,
    dir: tempfile::TempDir,
}

impl Fixture {
    async fn new() -> Self {
        Self {
            server: mockito::Server::new_async().await,
            dir: tempfile::tempdir().unwrap(),
        }
    }

    fn write(&self, name: &str, content: &str) {
        std::fs::write(self.dir.path().join(name), content).unwrap();
    }

    fn state(&self, adjust: impl FnOnce(&mut PolicyConfig)) -> Arc<State> {
        let mut policy = PolicyConfig::default();
        policy.cache.persistence = CachePersistence::Memory;
        policy.supply_chain.enabled = false;
        adjust(&mut policy);
        let env = MapEnv::new().with_var("DEPS_CLI_TEST_HTTP_MIRROR", &self.server.url());
        let (handles, _) = deps_cli::runtime::build_runtime_handles(
            &policy,
            &env,
            deps_core::operator_routing::OperatorRoutes::default(),
            &OsvEndpoint::Public,
        );
        Arc::new(State {
            root: WorkspaceRoot::new(self.dir.path()).unwrap(),
            docs: deps_engine::library_docs::DocsSources::new(Arc::clone(handles.cache())),
            operator_ecosystems: handles.operator_index_registry(self.dir.path()),
            handles,
            policy,
            update_ignore: Vec::new(),
            routing: self.oracle(),
        })
    }

    /// Reads operator settings from inside the fixture only.
    fn oracle(&self) -> Arc<RoutingOracle> {
        let dir = self.dir.path();
        let env = MapEnv::new().with_var("CARGO_HOME", &dir.join("cargo-home").to_string_lossy());
        let home = OperatorPath::for_test(dir.join("home"));
        let oracle = RoutingOracle::new(dir.to_path_buf(), Some(home), Arc::new(env));
        Arc::new(oracle.with_system_root(dir.join("system")))
    }

    async fn get(&mut self, path: mockito::Matcher, status: usize, body: &str) -> mockito::Mock {
        self.server
            .mock("GET", path)
            .match_query(mockito::Matcher::Any)
            .with_status(status)
            .with_body(body)
            .expect_at_least(0)
            .create_async()
            .await
    }

    /// Serves `body` for the upstream URL ending in `path`; the mirror prefixes the host.
    async fn serve(&mut self, path: &str, body: &str) -> mockito::Mock {
        self.get(mockito::Matcher::Regex(format!("{path}$")), 200, body)
            .await
    }

    #[cfg(feature = "cargo")]
    async fn osv(&mut self, fixed: Option<&str>) {
        let events = fixed.map_or_else(
            || vec![json!({"introduced": "0"})],
            |fixed| vec![json!({"introduced": "0"}), json!({"fixed": fixed})],
        );
        let record = json!({
            "id": ADVISORY,
            "modified": "2024-01-01T00:00:00Z",
            "affected": [{
                "package": {"ecosystem": "crates.io", "name": "demo"},
                "ranges": [{"type": "SEMVER", "events": events}]
            }]
        });
        self.server
            .mock(
                "POST",
                mockito::Matcher::Regex("/v1/querybatch$".to_string()),
            )
            // Only 1.0.0 is affected, so a fix target passes its verification query.
            .with_body_from_request(|request| {
                let body: Value = serde_json::from_slice(request.body().unwrap()).unwrap();
                let results: Vec<Value> = body
                    .get("queries")
                    .and_then(Value::as_array)
                    .unwrap()
                    .iter()
                    .map(|query| {
                        if query.get("version").and_then(Value::as_str) == Some("1.0.0") {
                            json!({"vulns": [
                                {"id": ADVISORY, "modified": "2024-01-01T00:00:00Z"}
                            ]})
                        } else {
                            json!({})
                        }
                    })
                    .collect();
                json!({"results": results}).to_string().into_bytes()
            })
            .expect_at_least(0)
            .create_async()
            .await;
        self.serve(&format!("/v1/vulns/{ADVISORY}"), &record.to_string())
            .await;
    }

    #[cfg(feature = "cargo")]
    async fn crate_versions(&mut self, name: &str, versions: &[&str]) {
        let body: Vec<String> = versions
            .iter()
            .map(|version| {
                json!({
                    "name": name, "vers": version, "deps": [], "cksum": "0",
                    "features": {}, "yanked": false
                })
                .to_string()
            })
            .collect();
        let mut chars = name.chars();
        let first: String = chars.by_ref().take(2).collect();
        let second: String = chars.take(2).collect();
        let path = format!("/{first}/{second}/{name}");
        self.serve(&path, &body.join("\n")).await;
    }
}

async fn resolve_latest(state: &Arc<State>, input: Value) -> Result<Value, FailureKind> {
    let input = serde_json::from_value(input).unwrap();
    resolve::resolve(state, input)
        .await
        .map(|output| serde_json::to_value(output).unwrap())
        .map_err(|failure| failure.kind)
}

async fn suggest_update(state: &Arc<State>, input: Value) -> Result<Value, FailureKind> {
    let input = serde_json::from_value(input).unwrap();
    suggest::suggest(state, input)
        .await
        .map(|output| serde_json::to_value(output).unwrap())
        .map_err(|failure| failure.kind)
}

#[tokio::test]
async fn every_identity_row_reaches_its_registry() {
    for (ecosystem, package) in IDENTITIES {
        let mut fixture = Fixture::new().await;
        let state = fixture.state(|_| {});
        let id: deps_core::EcosystemId = ecosystem.parse().unwrap();
        if state.handles.ecosystem_registry().get(id).is_none() {
            continue;
        }
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&hits);
        for method in ["GET", "POST"] {
            let counter = Arc::clone(&counter);
            fixture
                .server
                .mock(method, mockito::Matcher::Any)
                .with_status(404)
                .with_body_from_request(move |_| {
                    counter.fetch_add(1, Ordering::SeqCst);
                    Vec::new()
                })
                .expect_at_least(0)
                .create_async()
                .await;
        }
        let state = fixture.state(|_| {});
        let outcome =
            resolve_latest(&state, json!({"ecosystem": ecosystem, "package": package})).await;

        assert!(hits.load(Ordering::SeqCst) > 0, "{ecosystem} {package}");
        assert_matches!(
            outcome,
            Err(FailureKind::PackageNotFound | FailureKind::RegistryUnavailable),
            "{ecosystem} {package}"
        );
    }
}

#[cfg(feature = "gitlab-ci")]
#[tokio::test]
async fn a_gitlab_component_identity_resolves_from_releases() {
    for package in [
        "components/sast/sast",
        "gitlab.com/components/sast/sast",
        "components/opentofu/validate",
    ] {
        let mut fixture = Fixture::new().await;
        fixture
            .get(
                mockito::Matcher::Regex("releases".to_string()),
                200,
                r#"[{"tag_name":"3.5.0","commit":{"id":"0123456789012345678901234567890123456789"}}]"#,
            )
            .await;
        let state = fixture.state(|_| {});

        let output = resolve_latest(
            &state,
            json!({"ecosystem": "gitlab-ci", "package": package}),
        )
        .await;

        assert_eq!(output.unwrap()["latest"], "3.5.0", "{package}");
    }
}

#[cfg(feature = "gitlab-ci")]
#[tokio::test]
async fn an_identity_without_a_project_is_not_a_gitlab_package() {
    let fixture = Fixture::new().await;
    let state = fixture.state(|_| {});

    let outcome = resolve_latest(
        &state,
        json!({"ecosystem": "gitlab-ci", "package": "components/sast"}),
    )
    .await;

    assert_eq!(outcome, Err(FailureKind::InvalidPackageName));
}

#[cfg(all(feature = "github-actions", feature = "pre-commit"))]
#[tokio::test]
async fn a_malformed_requirement_is_invalid_input() {
    let fixture = Fixture::new().await;
    let state = fixture.state(|_| {});

    for ecosystem in ["github-actions", "pre-commit"] {
        let outcome = resolve_latest(
            &state,
            json!({"ecosystem": ecosystem, "package": "actions/checkout",
                   "requirement": "!!! nonsense"}),
        )
        .await;
        assert_eq!(outcome, Err(FailureKind::InvalidInput), "{ecosystem}");
    }
}

#[cfg(feature = "cargo")]
#[tokio::test]
async fn an_oversized_argument_is_invalid_input() {
    let fixture = Fixture::new().await;
    let state = fixture.state(|_| {});

    let outcome = resolve_latest(
        &state,
        json!({"ecosystem": "cargo", "package": "a".repeat(4097)}),
    )
    .await;

    assert_eq!(outcome, Err(FailureKind::InvalidInput));
}

#[cfg(feature = "npm")]
#[tokio::test]
async fn a_deprecated_latest_is_not_yanked() {
    let mut fixture = Fixture::new().await;
    fixture
        .get(
            mockito::Matcher::Any,
            200,
            r#"{"name":"left-pad","dist-tags":{"latest":"1.3.0"},
                "versions":{"1.3.0":{"version":"1.3.0","deprecated":"use padStart"}}}"#,
        )
        .await;
    let state = fixture.state(|_| {});

    let output = resolve_latest(&state, json!({"ecosystem": "npm", "package": "left-pad"}))
        .await
        .unwrap();

    assert_eq!(output["yanked_latest"], false);
    assert_eq!(output["deprecated"], "use padStart");
}

#[cfg(feature = "cargo")]
#[tokio::test]
async fn offline_without_cached_data_is_never_up_to_date() {
    let fixture = Fixture::new().await;
    fixture.write("Cargo.toml", "[dependencies]\ndemo = \"=1.0.0\"\n");
    let state = fixture.state(|policy| policy.network.offline = true);

    let output = suggest_update(&state, json!({"path": "Cargo.toml", "package": "demo"}))
        .await
        .unwrap();

    assert_eq!(output["up_to_date"], false);
    assert_eq!(output["unchecked"], "offline");
}

#[cfg(feature = "cargo")]
#[tokio::test]
async fn a_failed_osv_scan_is_never_up_to_date() {
    let mut fixture = Fixture::new().await;
    fixture.write("Cargo.toml", "[dependencies]\ndemo = \"=1.0.0\"\n");
    fixture.crate_versions("demo", &["1.0.0"]).await;
    fixture
        .server
        .mock(
            "POST",
            mockito::Matcher::Regex("/v1/querybatch$".to_string()),
        )
        .with_status(500)
        .expect_at_least(1)
        .create_async()
        .await;
    let state = fixture.state(|_| {});

    let outcome = suggest_update(
        &state,
        json!({"path": "Cargo.toml", "package": "demo", "mode": "security"}),
    )
    .await;

    assert_eq!(outcome, Err(FailureKind::AdvisoryUnavailable));
}

#[cfg(feature = "cargo")]
async fn security_plan(lock: Option<&str>, requirement: &str, fixed: Option<&str>) -> Value {
    let mut fixture = Fixture::new().await;
    fixture.write(
        "Cargo.toml",
        &format!("[dependencies]\ndemo = \"{requirement}\"\n"),
    );
    if let Some(version) = lock {
        fixture.write(
            "Cargo.lock",
            &format!(
                "[[package]]\nname = \"demo\"\nversion = \"{version}\"\n\
                 source = \"registry+https://github.com/rust-lang/crates.io-index\"\n"
            ),
        );
    }
    fixture.crate_versions("demo", &["1.0.0", "1.2.0"]).await;
    fixture.osv(fixed).await;
    let state = fixture.state(|_| {});
    suggest_update(
        &state,
        json!({"path": "Cargo.toml", "package": "demo", "mode": "security"}),
    )
    .await
    .unwrap()
}

#[cfg(feature = "cargo")]
#[tokio::test]
async fn a_fix_the_requirement_admits_requires_a_lockfile_update() {
    let output = security_plan(Some("1.0.0"), "1.0", Some("1.2.0")).await;

    assert_eq!(output["up_to_date"], false);
    assert_eq!(output["updates"][0]["outcome"], "requires_lockfile_update");
    assert_eq!(output["updates"][0]["advisory_ids"], json!([ADVISORY]));
}

#[cfg(feature = "cargo")]
#[tokio::test]
async fn an_advisory_without_a_fix_is_unfixable() {
    let output = security_plan(None, "=1.0.0", None).await;

    assert_eq!(output["up_to_date"], false);
    assert_eq!(output["updates"][0]["outcome"], "unfixable");
    assert!(output["updates"][0]["reason"].is_string());
}

#[cfg(feature = "cargo")]
#[tokio::test]
async fn an_ignored_update_is_skipped_and_not_up_to_date() {
    let mut fixture = Fixture::new().await;
    fixture.write("Cargo.toml", "[dependencies]\ndemo = \"=1.0.0\"\n");
    fixture.crate_versions("demo", &["1.0.0", "1.2.0"]).await;
    let mut state = fixture.state(|policy| policy.diagnostics.vulnerabilities_enabled = false);
    fixture.write("deps.toml", "[update]\nignore = [{ name = \"demo\" }]\n");
    let path = fixture.dir.path().join("deps.toml");
    let lookup = deps_cli::config::check_config_lookup(&[fixture.dir.path().to_path_buf()], None);
    let config = deps_cli::config::load_for_check(Some(&path), &lookup).unwrap();
    Arc::get_mut(&mut state).unwrap().update_ignore = config.update.ignore;

    let output = suggest_update(&state, json!({"path": "Cargo.toml", "package": "demo"}))
        .await
        .unwrap();

    assert_eq!(output["up_to_date"], false);
    assert_eq!(output["updates"][0]["outcome"], "skipped");
}

#[cfg(feature = "cargo")]
#[tokio::test]
async fn coverage_reports_what_was_not_determined() {
    let fixture = Fixture::new().await;
    fixture.write("Cargo.toml", "[dependencies]\ndemo = \"=1.0.0\"\n");
    let state = fixture.state(|policy| policy.network.offline = true);
    let input = serde_json::from_value(json!({"source": {"path": "Cargo.toml"}})).unwrap();

    let output = serde_json::to_value(check::check(&state, input).await.unwrap()).unwrap();

    assert_eq!(output["coverage"]["osv_unchecked"], 1);
}

#[tokio::test]
async fn nonsense_is_not_a_requirement_in_any_ecosystem() {
    let fixture = Fixture::new().await;
    let state = fixture.state(|policy| policy.network.offline = true);

    for (ecosystem, package) in IDENTITIES {
        let id: deps_core::EcosystemId = ecosystem.parse().unwrap();
        if state.handles.ecosystem_registry().get(id).is_none() {
            continue;
        }
        let outcome = resolve_latest(
            &state,
            json!({"ecosystem": ecosystem, "package": package,
                   "requirement": "!!! nonsense"}),
        )
        .await;
        assert_eq!(outcome, Err(FailureKind::InvalidInput), "{ecosystem}");
    }
}

/// `check_manifest` and `resolve_latest` answer the same question the same way.
#[cfg(feature = "maven")]
#[tokio::test]
async fn both_tools_skip_a_release_candidate_the_range_admits() {
    let mut fixture = Fixture::new().await;
    fixture.write(
        "pom.xml",
        "<project><dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId>\
         <version>[2.0,2.15)</version></dependency></dependencies></project>",
    );
    fixture
        .get(
            mockito::Matcher::Any,
            200,
            "<metadata><versioning><versions><version>2.14.1</version>\
             <version>2.15.0-rc3</version><version>2.16.0</version></versions></versioning>\
             </metadata>",
        )
        .await;
    let state = fixture.state(|policy| policy.diagnostics.vulnerabilities_enabled = false);

    let resolved = resolve_latest(
        &state,
        json!({"ecosystem": "maven", "package": "g:a", "requirement": "[2.0,2.15)"}),
    )
    .await
    .unwrap();
    let input = serde_json::from_value(json!({"source": {"path": "pom.xml"}})).unwrap();
    let checked = serde_json::to_value(check::check(&state, input).await.unwrap()).unwrap();

    assert_eq!(resolved["latest_satisfying"], "2.14.1");
    assert_eq!(
        checked["dependencies"][0]["latest_satisfying"],
        json!({"status": "listed", "version": "2.14.1"})
    );
}

#[cfg(feature = "maven")]
#[tokio::test]
async fn an_unresolved_property_is_neither_satisfiable_nor_up_to_date() {
    let mut fixture = Fixture::new().await;
    fixture.write(
        "pom.xml",
        "<project><dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId>\
         <version>${a.version}</version></dependency></dependencies></project>",
    );
    fixture
        .get(
            mockito::Matcher::Any,
            200,
            "<metadata><versioning><versions><version>1.0.0</version></versions></versioning>\
             </metadata>",
        )
        .await;
    let state = fixture.state(|policy| policy.diagnostics.vulnerabilities_enabled = false);
    let input = serde_json::from_value(json!({"source": {"path": "pom.xml"}})).unwrap();

    let checked = serde_json::to_value(check::check(&state, input).await.unwrap()).unwrap();
    let planned = suggest_update(&state, json!({"path": "pom.xml", "package": "g:a"}))
        .await
        .unwrap();

    assert_eq!(
        checked["dependencies"][0]["latest_satisfying"],
        json!({"status": "unmodellable"})
    );
    assert_eq!(checked["coverage"]["latest_satisfying_unresolved"], 1);
    assert_eq!(planned["up_to_date"], false);
    assert_eq!(planned["latest_osv_unchecked"], true);
}

#[cfg(feature = "cargo")]
#[tokio::test]
async fn an_unlocked_range_is_a_permanent_unchecked_state_in_security_mode() {
    let mut fixture = Fixture::new().await;
    fixture.write("Cargo.toml", "[dependencies]\ndemo = \"1\"\n");
    fixture.crate_versions("demo", &["1.0.0"]).await;
    fixture.osv(None).await;
    let state = fixture.state(|_| {});

    let output = suggest_update(
        &state,
        json!({"path": "Cargo.toml", "package": "demo", "mode": "security"}),
    )
    .await
    .unwrap();

    assert_eq!(output["up_to_date"], false);
    assert_eq!(output["unchecked"], "no_concrete_version");
}

#[cfg(feature = "cargo")]
#[tokio::test]
async fn a_package_the_registry_does_not_know_is_not_found() {
    let mut fixture = Fixture::new().await;
    fixture.write("Cargo.toml", "[dependencies]\ndemo = \"1\"\n");
    fixture.get(mockito::Matcher::Any, 404, "").await;
    let state = fixture.state(|policy| policy.diagnostics.vulnerabilities_enabled = false);

    let outcome = suggest_update(&state, json!({"path": "Cargo.toml", "package": "demo"})).await;

    assert_eq!(outcome, Err(FailureKind::PackageNotFound));
}

#[tokio::test]
async fn requirements_real_tools_accept_are_well_formed() {
    let fixture = Fixture::new().await;
    let state = fixture.state(|policy| policy.network.offline = true);

    for (ecosystem, package, requirement) in [
        ("cargo", "serde", ">=1.0, <2"),
        ("npm", "react", "latest"),
        ("npm", "react", "^1.0.0 || ~2.3 - 3"),
        ("pypi", "requests", "==1.*,!=1.2"),
        ("bundler", "rails", "~> 1.2"),
        ("dart", "http", "any"),
        ("maven", "g:a", "[1.0,2.0),(3.0,)"),
        ("maven", "g:a", "RELEASE"),
        ("gradle", "g:a", "1.+"),
        ("gradle", "g:a", "latest.release"),
        ("gradle", "g:a", "1.7.15!!"),
        ("gradle", "g:a", "[1.7,1.8)!!1.7.25"),
        ("composer", "monolog/monolog", "<>1.0.0"),
        ("composer", "monolog/monolog", "!= 1.0.0"),
        ("composer", "monolog/monolog", "1.0 - 2.0"),
        ("composer", "monolog/monolog", "dev-main#abc123"),
        ("bundler", "rails", "!= 1.0"),
        ("pypi", "requests", "===1.0"),
        ("pypi", "requests", ">=1!1.0"),
        ("swift", "apple/swift-nio", ">=1.0.0, <=2.0.0"),
        ("composer", "monolog/monolog", "*@dev"),
        ("composer", "monolog/monolog", "*@beta"),
        ("composer", "monolog/monolog", "^1.0@dev || 2.x"),
        ("composer", "monolog/monolog", "dev-main as 1.0"),
        ("nuget", "Serilog", "*-*"),
        ("go", "golang.org/x/net", "master"),
        ("go", "golang.org/x/net", "v1.2.3"),
        ("gitlab-ci", "components/sast/sast", "~latest"),
    ] {
        let id: deps_core::EcosystemId = ecosystem.parse().unwrap();
        if state.handles.ecosystem_registry().get(id).is_none() {
            continue;
        }
        let outcome = resolve_latest(
            &state,
            json!({"ecosystem": ecosystem, "package": package, "requirement": requirement}),
        )
        .await;
        assert_ne!(
            outcome,
            Err(FailureKind::InvalidInput),
            "{ecosystem} {requirement}"
        );
    }
}

#[cfg(feature = "cargo")]
#[tokio::test]
async fn offline_and_disabled_scanning_are_permanent_states() {
    let fixture = Fixture::new().await;
    fixture.write("Cargo.toml", "[dependencies]\ndemo = \"1\"\n");
    for (offline, mode, reason) in [
        (true, "latest", "offline"),
        (true, "security", "offline"),
        (false, "security", "scan_disabled"),
    ] {
        let state = fixture.state(|policy| {
            policy.network.offline = offline;
            policy.diagnostics.vulnerabilities_enabled = false;
        });

        let output = suggest_update(
            &state,
            json!({"path": "Cargo.toml", "package": "demo", "mode": mode}),
        )
        .await
        .unwrap();

        assert_eq!(output["up_to_date"], false, "{mode}");
        assert_eq!(output["unchecked"], reason, "{mode}");
    }
}

#[cfg(feature = "maven")]
#[tokio::test]
async fn a_declaration_without_a_version_is_never_up_to_date() {
    let mut fixture = Fixture::new().await;
    fixture.write(
        "pom.xml",
        "<project><dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId>\
         </dependency></dependencies></project>",
    );
    fixture
        .get(
            mockito::Matcher::Any,
            200,
            "<metadata><versioning><versions><version>1.0.0</version></versions></versioning>\
             </metadata>",
        )
        .await;
    let state = fixture.state(|policy| policy.diagnostics.vulnerabilities_enabled = false);

    let output = suggest_update(&state, json!({"path": "pom.xml", "package": "g:a"}))
        .await
        .unwrap();

    assert_eq!(output["up_to_date"], false);
    assert_eq!(output["unchecked"], "no_requirement");
}

#[cfg(feature = "npm")]
#[tokio::test]
async fn a_dist_tag_is_answered_without_being_parsed_as_a_range() {
    let mut fixture = Fixture::new().await;
    fixture
        .get(
            mockito::Matcher::Any,
            200,
            "{\"dist-tags\":{\"latest\":\"1.0.0\",\"next\":\"2.0.0-rc.1\"},\
             \"versions\":{\"1.0.0\":{},\"2.0.0-rc.1\":{}}}",
        )
        .await;
    let state = fixture.state(|policy| policy.diagnostics.vulnerabilities_enabled = false);

    for (requirement, satisfying) in [("latest", json!("1.0.0")), ("next", json!(null))] {
        let output = resolve_latest(
            &state,
            json!({"ecosystem": "npm", "package": "left-pad", "requirement": requirement}),
        )
        .await
        .unwrap();

        assert_eq!(output["latest"], "1.0.0", "{requirement}");
        assert_eq!(output["latest_satisfying"], satisfying, "{requirement}");
    }
}

/// #2574: both picks carry an OSV.dev verdict.
#[cfg(feature = "cargo")]
#[tokio::test]
async fn resolve_latest_reports_the_advisories_of_each_pick() {
    let mut fixture = Fixture::new().await;
    fixture.crate_versions("demo", &["1.0.0", "1.0.1"]).await;
    fixture.osv(Some("1.0.1")).await;
    let state = fixture.state(|_| {});

    let output = resolve_latest(
        &state,
        json!({"ecosystem": "cargo", "package": "demo", "requirement": "=1.0.0"}),
    )
    .await
    .unwrap();

    assert_eq!(output["latest_advisories"], json!({"status": "clean"}));
    assert_eq!(
        output["latest_satisfying_advisories"],
        json!({"status": "vulnerable", "advisory_ids": [ADVISORY], "total_advisories": 1})
    );
}

#[cfg(feature = "cargo")]
#[tokio::test]
async fn resolve_latest_never_reads_an_unanswered_query_as_clean() {
    for (disabled, reason) in [(false, "advisory_unavailable"), (true, "scan_disabled")] {
        let mut fixture = Fixture::new().await;
        fixture.crate_versions("demo", &["1.0.0"]).await;
        fixture
            .server
            .mock(
                "POST",
                mockito::Matcher::Regex("/v1/querybatch$".to_string()),
            )
            .with_status(500)
            .expect_at_least(usize::from(!disabled))
            .create_async()
            .await;
        let state = fixture.state(|policy| {
            if disabled {
                policy.diagnostics.vulnerabilities_enabled = false;
            }
        });

        let output = resolve_latest(&state, json!({"ecosystem": "cargo", "package": "demo"}))
            .await
            .unwrap();

        assert_eq!(
            output["latest_advisories"],
            json!({"status": "unchecked", "reason": reason})
        );
    }
}

/// `actions/checkout` tags `v4.2.9` and `v4.3.0` share one commit and only `4.2.9` is affected.
/// `commit_url` is what confirms the repository's canonical casing.
#[cfg(feature = "github-actions")]
async fn resolve_tagged_action(commit_url: bool) -> Value {
    let mut fixture = Fixture::new().await;
    let sha = "a".repeat(40);
    let tags: Vec<Value> = ["v4.3.0", "v4.2.9"]
        .iter()
        .map(|name| {
            let mut commit = json!({"sha": sha});
            if commit_url {
                commit.as_object_mut().unwrap().insert(
                    "url".to_string(),
                    json!(format!(
                        "https://api.github.com/repos/actions/checkout/commits/{sha}"
                    )),
                );
            }
            json!({"name": name, "commit": commit})
        })
        .collect();
    fixture
        .serve("/repos/actions/checkout/tags", &json!(tags).to_string())
        .await;
    fixture
        .server
        .mock(
            "POST",
            mockito::Matcher::Regex("/v1/querybatch$".to_string()),
        )
        .with_body_from_request(|request| {
            let body: Value = serde_json::from_slice(request.body().unwrap()).unwrap();
            let hit = json!({"vulns": [{"id": ADVISORY, "modified": "2024-01-01T00:00:00Z"}]});
            let count = body.get("queries").and_then(Value::as_array).unwrap().len();
            json!({"results": vec![hit; count]})
                .to_string()
                .into_bytes()
        })
        .expect_at_least(0)
        .create_async()
        .await;
    let record = json!({
        "id": ADVISORY,
        "modified": "2024-01-01T00:00:00Z",
        "affected": [{
            "package": {"ecosystem": "GitHub Actions", "name": "actions/checkout"},
            "ranges": [{"type": "SEMVER", "events": [{"introduced": "4.2.9"}, {"fixed": "4.3.0"}]}]
        }]
    });
    fixture
        .serve(&format!("/v1/vulns/{ADVISORY}"), &record.to_string())
        .await;
    let state = fixture.state(|_| {});

    resolve_latest(
        &state,
        json!({"ecosystem": "github-actions", "package": "actions/checkout"}),
    )
    .await
    .unwrap()
}

#[cfg(feature = "github-actions")]
#[tokio::test]
async fn resolve_latest_sees_an_advisory_under_a_sibling_tag() {
    let output = resolve_tagged_action(true).await;

    assert_eq!(
        output["latest_advisories"],
        json!({"status": "vulnerable", "advisory_ids": [ADVISORY], "total_advisories": 1}),
        "{output:#}"
    );
}

#[cfg(feature = "github-actions")]
#[tokio::test]
async fn resolve_latest_reports_an_unconfirmed_name_as_unavailable() {
    let output = resolve_tagged_action(false).await;

    assert_eq!(
        output["latest_advisories"],
        json!({"status": "unchecked", "reason": "advisory_unavailable"}),
        "{output:#}"
    );
}

/// `OSV.dev` matches Swift names case-sensitively, so the query carries the casing the tags
/// response confirmed, not the one asked.
#[cfg(feature = "swift")]
#[tokio::test]
async fn resolve_latest_checks_swift_advisories_under_the_canonical_name() {
    let mut fixture = Fixture::new().await;
    let sha = "a".repeat(40);
    fixture
        .get(
            mockito::Matcher::Regex("(?i)/repos/apple/swift-nio/tags".into()),
            200,
            &json!([{"name": "2.0.0", "commit": {
                "sha": sha,
                "url": format!("https://api.github.com/repos/apple/swift-nio/commits/{sha}")
            }}])
            .to_string(),
        )
        .await;
    fixture
        .server
        .mock(
            "POST",
            mockito::Matcher::Regex("/v1/querybatch$".to_string()),
        )
        .with_body_from_request(|request| {
            let body: Value = serde_json::from_slice(request.body().unwrap()).unwrap();
            let results: Vec<Value> = body["queries"]
                .as_array()
                .unwrap()
                .iter()
                .map(|query| {
                    if query["package"]["name"] == "github.com/apple/swift-nio" {
                        json!({"vulns": [{"id": ADVISORY, "modified": "2024-01-01T00:00:00Z"}]})
                    } else {
                        json!({})
                    }
                })
                .collect();
            json!({"results": results}).to_string().into_bytes()
        })
        .expect_at_least(0)
        .create_async()
        .await;
    let record = json!({
        "id": ADVISORY,
        "modified": "2024-01-01T00:00:00Z",
        "affected": [{
            "package": {"ecosystem": "SwiftURL", "name": "github.com/apple/swift-nio"},
            "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]
        }]
    });
    fixture
        .serve(&format!("/v1/vulns/{ADVISORY}"), &record.to_string())
        .await;
    let state = fixture.state(|_| {});

    let output = resolve_latest(
        &state,
        json!({"ecosystem": "swift", "package": "Apple/Swift-NIO"}),
    )
    .await
    .unwrap();

    assert_eq!(
        output["latest_advisories"],
        json!({"status": "vulnerable", "advisory_ids": [ADVISORY], "total_advisories": 1}),
        "{output:#}"
    );
}

/// An advisory whose record cannot be fetched is missing from the ids but not from the total.
#[cfg(feature = "cargo")]
#[tokio::test]
async fn resolve_latest_counts_the_advisories_it_cannot_list() {
    let mut fixture = Fixture::new().await;
    fixture.crate_versions("demo", &["1.0.0"]).await;
    fixture.osv(None).await;
    let unfetched = "GHSA-3333-3333-3333";
    fixture
        .server
        .mock(
            "POST",
            mockito::Matcher::Regex("/v1/querybatch$".to_string()),
        )
        .with_body(
            json!({"results": [{"vulns": [
                {"id": ADVISORY, "modified": "2024-01-01T00:00:00Z"},
                {"id": unfetched, "modified": "2024-01-01T00:00:00Z"}
            ]}]})
            .to_string(),
        )
        .create_async()
        .await;
    fixture
        .get(
            mockito::Matcher::Regex(format!("/v1/vulns/{unfetched}$")),
            500,
            "",
        )
        .await;
    let state = fixture.state(|_| {});

    let output = resolve_latest(&state, json!({"ecosystem": "cargo", "package": "demo"}))
        .await
        .unwrap();

    assert_eq!(
        output["latest_advisories"],
        json!({"status": "vulnerable", "advisory_ids": [ADVISORY], "total_advisories": 2}),
        "{output:#}"
    );
}

/// #2588: a hit under one spelling does not make the count exact when the other's query failed.
#[cfg(feature = "go")]
#[tokio::test]
async fn resolve_latest_marks_the_count_as_a_floor_after_a_failed_alias_query() {
    let mut fixture = Fixture::new().await;
    fixture
        .get(
            mockito::Matcher::Regex("/lib/@v/list$".to_string()),
            200,
            "v1.0.0\n",
        )
        .await;
    fixture.osv(None).await;
    fixture
        .server
        .mock(
            "POST",
            mockito::Matcher::Regex("/v1/querybatch$".to_string()),
        )
        .with_body(
            json!({"results": [
                {"vulns": [{"id": ADVISORY, "modified": "2024-01-01T00:00:00Z"}]},
                {"next_page_token": "more"}
            ]})
            .to_string(),
        )
        .create_async()
        .await;
    fixture
        .server
        .mock("POST", mockito::Matcher::Regex("/v1/query$".to_string()))
        .with_status(500)
        .create_async()
        .await;
    let state = fixture.state(|_| {});

    let output = resolve_latest(
        &state,
        json!({"ecosystem": "go", "package": "github.com/Owner/lib"}),
    )
    .await
    .unwrap();

    assert_eq!(
        output["latest_advisories"],
        json!({
            "status": "vulnerable",
            "advisory_ids": [ADVISORY],
            "total_advisories": 1,
            "total_is_lower_bound": true
        }),
        "{output:#}"
    );
}

/// FR-002: a member's `workspace = true` is documented from the root declaration and lock file.
#[tokio::test]
async fn library_docs_follows_a_cargo_workspace_dependency() {
    let mut fixture = Fixture::new().await;
    fixture.write(
        "Cargo.toml",
        "[workspace]\nmembers = [\"m\"]\n[workspace.dependencies]\nserde = \"1\"\n\
         local = { path = \"local\" }\n",
    );
    std::fs::create_dir(fixture.dir.path().join("m")).unwrap();
    fixture.write(
        "m/Cargo.toml",
        "[package]\nname = \"m\"\nversion = \"0.1.0\"\n[dependencies]\n\
         serde = { workspace = true }\nlocal = { workspace = true }\n",
    );
    fixture.write(
        "Cargo.lock",
        "version = 4\n[[package]]\nname = \"serde\"\nversion = \"1.0.1\"\n\
         source = \"registry+https://github.com/rust-lang/crates.io-index\"\n",
    );
    let _api = fixture
        .serve(
            "/api/v1/crates/serde/1.0.1",
            &json!({"version": {"crate": "serde", "num": "1.0.1"}}).to_string(),
        )
        .await;
    let _readme = fixture
        .get(mockito::Matcher::Regex("serde-1.0.1.html$".into()), 404, "")
        .await;
    let state = fixture.state(|_| {});
    let ask = |package: &str| {
        let input = serde_json::from_value(json!({"package": package, "path": "m/Cargo.toml"}));
        docs::library_docs(&state, input.unwrap())
    };

    let public = serde_json::to_value(ask("serde").await.unwrap()).unwrap();
    let private = serde_json::to_value(ask("local").await.unwrap()).unwrap();

    assert_eq!(public["method"], "lockfile", "{public}");
    assert_eq!(public["requested"], "1.0.1", "{public}");
    assert_eq!(private["availability"], "private_source", "{private}");
}

/// A private declaration the member inherits wins over its own public one, however the root
/// names it.
#[tokio::test]
async fn an_inherited_private_declaration_wins_over_a_public_one() {
    let cases = [
        (
            "serde",
            r#"serde = { version = "1", registry = "corp" }"#,
            "serde.workspace = true",
        ),
        (
            "renamed",
            r#"corp = { package = "serde", version = "1", registry = "corp" }"#,
            "corp.workspace = true",
        ),
    ];
    for (case, root, inherited) in cases {
        let mut fixture = Fixture::new().await;
        fixture.write(
            "Cargo.toml",
            &format!("[workspace]\nmembers = [\"m\"]\n[workspace.dependencies]\n{root}\n"),
        );
        std::fs::create_dir(fixture.dir.path().join("m")).unwrap();
        fixture.write(
            "m/Cargo.toml",
            &format!(
                "[package]\nname = \"m\"\nversion = \"0.1.0\"\n[dependencies]\n\
                 serde = \"1\"\n[dev-dependencies]\n{inherited}\n"
            ),
        );
        let public = fixture
            .serve("/api/v1/crates/serde/1.0.1", "{}")
            .await
            .expect(0);
        let state = fixture.state(|_| {});

        let input = json!({"package": "serde", "path": "m/Cargo.toml", "version": "1.0.1"});
        let docs = library_docs(&state, input).await.unwrap();
        let input = json!({"ecosystem": "cargo", "package": "serde", "path": "m/Cargo.toml"});
        let latest = resolve_latest(&state, input).await;

        assert_eq!(docs["availability"], "private_source", "{case}: {docs}");
        assert_eq!(latest, Err(FailureKind::PrivateSource), "{case}");
        public.assert_async().await;
    }
}

async fn library_docs(state: &Arc<State>, input: Value) -> Result<Value, crate::failure::Failure> {
    let output = docs::library_docs(state, serde_json::from_value(input).unwrap()).await?;
    Ok(serde_json::to_value(output).unwrap())
}

/// NFR-SEC-007: a repository the project declares itself makes routing unknown.
#[tokio::test]
async fn library_docs_keeps_names_off_public_hosts_when_the_project_reroutes() {
    let fixture = Fixture::new().await;
    fixture.write(
        "pom.xml",
        "<project><repositories><repository><id>c</id><url>https://r.example/</url></repository>\
         </repositories><dependencies><dependency><groupId>a.b</groupId><artifactId>c</artifactId>\
         <version>1.0</version></dependency></dependencies></project>",
    );
    let state = fixture.state(|_| {});

    let body = library_docs(&state, json!({"package": "a.b:c", "path": "pom.xml"}))
        .await
        .unwrap();

    assert_eq!(body["availability"], "private_source", "{body}");
}

#[tokio::test]
async fn library_docs_refuses_a_malformed_version_and_links_a_component_project() {
    let fixture = Fixture::new().await;
    let state = fixture.state(|_| {});

    for version in ["1.0.0/../2", "1.0.0?q"] {
        let input = json!({"package": "serde", "ecosystem": "cargo", "version": version});
        let failed = library_docs(&state, input).await.unwrap_err();
        assert_eq!(failed.kind, FailureKind::InvalidInput);
    }
    let input = json!({"package": "gitlab.com/components/sast/sast", "ecosystem": "gitlab-ci"});
    let body = library_docs(&state, input).await.unwrap();
    assert_eq!(
        body["untrusted"]["links"]["repository"], "https://gitlab.com/components/sast",
        "{body}"
    );
}

/// An extract of an uncacheable packument is confirmed with one conditional request per call.
#[tokio::test]
async fn library_docs_revalidates_an_oversized_packument_on_every_call() {
    let mut fixture = Fixture::new().await;
    let packument = json!({
        "readme": "Widget readme",
        "filler": "x".repeat(deps_core::cache::MAX_CACHEABLE_ENTRY_BYTES),
        "versions": {"1.0.0": {}},
    })
    .to_string();
    let full = fixture
        .server
        .mock("GET", mockito::Matcher::Regex("/widget$".into()))
        .match_header("if-none-match", mockito::Matcher::Missing)
        .with_header("etag", "\"v1\"")
        .with_body(packument)
        .expect(1)
        .create_async()
        .await;
    let unchanged = fixture
        .server
        .mock("GET", mockito::Matcher::Regex("/widget$".into()))
        .match_header("if-none-match", "\"v1\"")
        .with_status(304)
        .expect(2)
        .create_async()
        .await;
    let state = fixture.state(|_| {});

    for _ in 0..3 {
        let input = json!({"package": "widget", "ecosystem": "npm", "version": "1.0.0"});
        let body = library_docs(&state, input).await.unwrap();
        assert_eq!(body["untrusted"]["content"], "Widget readme", "{body}");
    }

    full.assert_async().await;
    unchanged.assert_async().await;

    unchanged.remove_async().await;
    let failing = fixture
        .get(mockito::Matcher::Regex("/widget$".into()), 500, "")
        .await;
    let input = json!({"package": "widget", "ecosystem": "npm", "version": "1.0.0"});
    let body = library_docs(&state, input).await.unwrap();
    assert_eq!(body["untrusted"]["content"], "Widget readme", "{body}");
    failing.assert_async().await;
}

/// Any private declaration wins, npm's local protocols are private, and so is an inherited Cargo
/// dependency whose root cannot be read, even with a version.
#[tokio::test]
async fn library_docs_classifies_mixed_local_and_inherited_declarations() {
    let fixture = Fixture::new().await;
    fixture.write(
        "package.json",
        r#"{"dependencies": {"both": "file:../both", "local": "workspace:*",
            "patched": "patch:left-pad@1.0.0"}, "devDependencies": {"both": "^1.0.0"}}"#,
    );
    fixture.write(
        "Cargo.toml",
        "[package]\nname = \"m\"\nversion = \"0.1.0\"\n[dependencies]\n\
         serde = { workspace = true }\n",
    );
    let state = fixture.state(|_| {});

    for package in ["both", "local", "patched"] {
        let input = json!({"package": package, "path": "package.json", "version": "1.0.0"});
        let body = library_docs(&state, input).await.unwrap();
        assert_eq!(body["availability"], "private_source", "{package}: {body}");
    }
    let input = json!({"package": "serde", "path": "Cargo.toml", "version": "1.0.1"});
    let body = library_docs(&state, input).await.unwrap();
    assert_eq!(body["availability"], "private_source", "{body}");
}

#[tokio::test]
async fn library_docs_reads_composer_branches_from_the_dev_document() {
    let mut fixture = Fixture::new().await;
    let document = json!({"packages": {"acme/widget": [
        {"version": "dev-main", "description": "a branch"},
    ]}});
    let dev = fixture
        .serve("/p2/acme/widget~dev.json", &document.to_string())
        .await;
    let state = fixture.state(|_| {});

    let input = json!({"package": "acme/widget", "ecosystem": "composer", "version": "dev-main"});
    let body = library_docs(&state, input).await.unwrap();

    assert_eq!(body["untrusted"]["description"], "a branch", "{body}");
    dev.assert_async().await;
}

/// A plugin marker absent from Central may still exist on the Plugin Portal, which is not asked.
#[tokio::test]
async fn library_docs_does_not_deny_a_plugin_marker_missing_from_central() {
    let mut fixture = Fixture::new().await;
    let _missing = fixture
        .get(mockito::Matcher::Regex(r"\.pom$".into()), 404, "")
        .await;
    let state = fixture.state(|_| {});

    let input = json!({
        "package": "com.example.plug:com.example.plug.gradle.plugin",
        "ecosystem": "gradle",
        "version": "1.0.0",
    });
    let failure = library_docs(&state, input).await.unwrap_err();

    assert_eq!(failure.kind, crate::failure::FailureKind::DocsUnavailable);
}
