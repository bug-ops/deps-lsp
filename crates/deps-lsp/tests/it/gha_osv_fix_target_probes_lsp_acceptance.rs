//! #2428 acceptance: when an OSV security fix targets an older release outside the post-fetch
//! 5-release probe window (`v1.1.0`, while 6+ newer releases exist), `deps-lsp` must still run
//! `target_probes` after the OSV scan commits and withhold the `@v1.1.0` code action when `v1.1.0`
//! lacks the called workflow path.

#![cfg(feature = "github-actions")]

#[path = "../common/isolated.rs"]
mod isolated;

use std::sync::Arc;
use std::time::Duration;

use deps_core::osv::OsvClient;
use deps_github_actions::GithubActionsEcosystem;
use deps_lsp::Backend;
use deps_lsp::config::DepsConfig;
use deps_lsp::document::handle_document_open;
use deps_lsp::handlers::code_actions::handle_code_actions;
use deps_lsp::lsp_types_interop::to_lsp_uri;
use serde_json::json;
use tokio::sync::RwLock;
use tower_lsp_server::LspService;

const ADVISORY: &str = "GHSA-2428-0000-0001";
const WORKFLOW: &str =
    "on: push\njobs:\n  call:\n    uses: org/repo/.github/workflows/ci.yml@v1.0.0\n";

fn sha(ch: char) -> String {
    ch.to_string().repeat(40)
}

#[tokio::test]
async fn lsp_withholds_older_osv_fix_code_action_when_target_lacks_called_workflow() {
    let mut github = mockito::Server::new_async().await;
    let tags = [
        ("v1.0.0", sha('1')),
        ("v1.1.0", sha('2')),
        ("v1.2.0", sha('3')),
        ("v1.3.0", sha('4')),
        ("v1.4.0", sha('5')),
        ("v1.5.0", sha('6')),
        ("v1.6.0", sha('7')),
        ("v1.7.0", sha('8')),
        ("v2.0.0", sha('9')),
    ];
    let tags_json = format!(
        "[{}]",
        tags.iter()
            .map(|(name, commit_sha)| format!(
                r#"{{"name":"{name}","commit":{{"sha":"{commit_sha}","url":"https://api.github.com/repos/org/repo/commits/{commit_sha}"}}}}"#
            ))
            .collect::<Vec<_>>()
            .join(",")
    );
    let _tags_mock = github
        .mock("GET", "/repos/org/repo/tags")
        .match_query(mockito::Matcher::Any)
        .with_status(200)
        .with_body(tags_json)
        .expect_at_least(1)
        .create_async()
        .await;

    // Every candidate newer than v1.0.0 (including the OSV fix target v1.1.0) lacks ci.yml.
    let fix_target_probe = github
        .mock("GET", "/repos/org/repo/contents/.github/workflows/ci.yml")
        .match_query(mockito::Matcher::UrlEncoded("ref".into(), "v1.1.0".into()))
        .with_status(404)
        .with_body("{}")
        .expect_at_least(1)
        .create_async()
        .await;
    let _other_probes = github
        .mock("GET", "/repos/org/repo/contents/.github/workflows/ci.yml")
        .match_query(mockito::Matcher::Any)
        .with_status(404)
        .with_body("{}")
        .expect_at_least(0)
        .create_async()
        .await;

    let mut osv = mockito::Server::new_async().await;
    let _osv_batch = osv
        .mock("POST", "/v1/querybatch")
        .with_status(200)
        .with_body(format!(
            r#"{{"results":[{{"vulns":[{{"id":"{ADVISORY}","modified":"2025-01-01T00:00:00Z"}}]}}]}}"#
        ))
        .expect_at_least(1)
        .create_async()
        .await;
    let _osv_vuln = osv
        .mock("GET", format!("/v1/vulns/{ADVISORY}").as_str())
        .with_status(200)
        .with_body(format!(
            r#"{{"id":"{ADVISORY}","modified":"2025-01-01T00:00:00Z","summary":"vuln",
            "database_specific":{{"severity":"HIGH"}},
            "affected":[{{"package":{{"name":"org/repo","ecosystem":"GitHub Actions"}},
            "ranges":[{{"type":"SEMVER","events":[{{"introduced":"0"}},{{"fixed":"1.1.0"}}]}}]}}]}}"#
        ))
        .expect_at_least(1)
        .create_async()
        .await;

    let dir = tempfile::tempdir().expect("tempdir");
    let workflow_path = dir.path().join(".github/workflows/main.yml");
    std::fs::create_dir_all(workflow_path.parent().expect("parent")).expect("mkdir");
    std::fs::write(&workflow_path, WORKFLOW).expect("write workflow");

    let mut state = isolated::isolated_state();
    state.osv = Arc::new(OsvClient::for_test(Arc::clone(&state.cache), osv.url()));
    state
        .ecosystem_registry
        .register(Arc::new(GithubActionsEcosystem::for_test(
            Arc::clone(&state.cache),
            github.url(),
        )));
    let state = Arc::new(state);
    let config = Arc::new(RwLock::new(
        serde_json::from_value::<DepsConfig>(json!({
            "supply_chain": {"enabled": false},
            "typosquat": {"enabled": false},
            "gossip": {"enabled": false},
            "diagnostics": {"vulnerabilities_enabled": true}
        }))
        .expect("config"),
    ));

    let slot = std::sync::Mutex::new(None);
    let (_service, _socket) = LspService::new(|client| {
        *slot.lock().expect("slot") = Some(client.clone());
        Backend::with_state(client, isolated::isolated_state())
    });
    let client = slot.into_inner().expect("slot").expect("client");
    let uri = to_lsp_uri(&url::Url::from_file_path(&workflow_path).expect("file url"));

    handle_document_open(
        uri.clone(),
        WORKFLOW.to_owned(),
        Some(1),
        Arc::clone(&state),
        client.clone(),
        Arc::clone(&config),
    )
    .await
    .expect("document opens");

    // Wait for background OSV scan + target_probes to probe v1.1.0.
    let probed = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if fix_target_probe.matched_async().await {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap_or(false);

    let params = serde_json::from_value(json!({
        "textDocument": {"uri": uri.as_str()},
        "range": {"start": {"line": 3, "character": 15}, "end": {"line": 3, "character": 15}},
        "context": {"diagnostics": []}
    }))
    .expect("code action params");
    let actions = handle_code_actions(state, params, client, config).await;

    assert!(
        probed,
        "target_probes must probe the OSV fix target v1.1.0 for the called workflow path"
    );
    assert!(
        !actions.iter().any(|action| match action {
            tower_lsp_server::ls_types::CodeActionOrCommand::CodeAction(ca) =>
                ca.title.contains("1.1.0"),
            tower_lsp_server::ls_types::CodeActionOrCommand::Command(cmd) =>
                cmd.title.contains("1.1.0"),
        }),
        "must withhold security fix action to v1.1.0 once proven to lack ci.yml; got: {actions:?}"
    );
}
