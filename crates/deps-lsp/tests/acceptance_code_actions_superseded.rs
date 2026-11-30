//! #2229 acceptance: code actions whose document is replaced while they are being generated are
//! dropped, because their edits carry positions of the previous text. Real handlers against a
//! `mockito` sparse index.

#![cfg(feature = "cargo")]
#![expect(clippy::expect_used, reason = "test code")]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use deps_core::net_policy::{MapEnv, PRIVATE_REGISTRY_HOSTS_ENV};
use deps_lsp::Backend;
use deps_lsp::config::DepsConfig;
use deps_lsp::document::{ServerState, handle_document_change, handle_document_open};
use deps_lsp::handlers::code_actions::handle_code_actions;
use deps_lsp::lsp_types_interop::to_lsp_uri;
use serde_json::json;
use tokio::sync::RwLock;
use tower_lsp_server::ls_types::Uri;
use tower_lsp_server::{Client, LspService};

const MANIFEST: &str =
    "[package]\nname = \"fx\"\nversion = \"0.1.0\"\n\n[dependencies]\nrmcp = \"1.0.0\"\n";
const DEP_LINE: u32 = 5;

struct Fixture {
    state: Arc<ServerState>,
    config: Arc<RwLock<DepsConfig>>,
    client: Client,
    uri: Uri,
    slow: Arc<AtomicBool>,
    index_requests: Arc<AtomicUsize>,
    _service: LspService<Backend>,
    _dir: tempfile::TempDir,
    _index: mockito::ServerGuard,
    _mock: mockito::Mock,
}

async fn fixture() -> Fixture {
    let slow = Arc::new(AtomicBool::new(false));
    let index_requests = Arc::new(AtomicUsize::new(0));
    let mut index = mockito::Server::new_async().await;
    let (delayed, hits) = (Arc::clone(&slow), Arc::clone(&index_requests));
    let mock = index
        .mock("GET", "/rm/cp/rmcp")
        .with_chunked_body(move |writer| {
            hits.fetch_add(1, Ordering::SeqCst);
            if delayed.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(800));
            }
            let lines = ["2.0.0", "1.0.0"].map(|v| {
                format!(r#"{{"name":"rmcp","vers":"{v}","yanked":false,"features":{{}},"deps":[],"pubtime":"2020-01-01T00:00:00Z"}}"#)
            });
            writer.write_all(lines.join("\n").as_bytes())
        })
        .expect_at_least(0)
        .create_async()
        .await;

    let dir = tempfile::tempdir().expect("temp dir");
    let root = dir.path().canonicalize().expect("canonical");
    std::fs::create_dir_all(root.join(".cargo")).expect("cargo dir");
    std::fs::write(
        root.join(".cargo/config.toml"),
        format!(
            "[source.crates-io]\nreplace-with = \"mirror\"\n[source.mirror]\nregistry = \"sparse+{}\"\n",
            index.url()
        ),
    )
    .expect("config");
    let path = root.join("Cargo.toml");
    std::fs::write(&path, MANIFEST).expect("manifest");

    let host = index.host_with_port();
    let home = root.join("home").display().to_string();
    let env = MapEnv::new().with_var("HOME", &home).with_var(
        PRIVATE_REGISTRY_HOSTS_ENV,
        host.split(':').next().expect("host"),
    );
    let state = Arc::new(ServerState::from_env_source(&env));
    state
        .cache
        .set_registry_policy(deps_core::policy_config::WorkspaceRegistriesSetting::All.to_policy());
    let config: DepsConfig = serde_json::from_value(json!({
        "registries": {"workspace_registries": "all"},
        "supply_chain": {"enabled": false},
        "typosquat": {"enabled": false},
        "gossip": {"enabled": false},
        "diagnostics": {"vulnerabilities_enabled": false},
    }))
    .expect("config");
    let config = Arc::new(RwLock::new(config));

    let slot = std::sync::Mutex::new(None);
    let (service, _socket) = LspService::new(|client| {
        *slot.lock().expect("slot") = Some(client.clone());
        Backend::new(client)
    });
    let client = slot.into_inner().expect("slot").expect("client");
    let fx = Fixture {
        uri: to_lsp_uri(&url::Url::from_file_path(&path).expect("file url")),
        state,
        config,
        client,
        slow,
        index_requests,
        _service: service,
        _dir: dir,
        _index: index,
        _mock: mock,
    };
    fx.open(MANIFEST.to_owned()).await;
    tokio::time::timeout(Duration::from_secs(10), async {
        while !fx
            .state
            .with_document(&fx.uri, |doc| {
                matches!(
                    doc.loading_state(),
                    deps_core::LoadingState::Loaded | deps_core::LoadingState::Failed
                )
            })
            .unwrap_or(false)
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("load settles");
    fx
}

impl Fixture {
    async fn open(&self, content: String) {
        handle_document_open(
            self.uri.clone(),
            content,
            Some(1),
            Arc::clone(&self.state),
            self.client.clone(),
            Arc::clone(&self.config),
        )
        .await
        .expect("document opens");
    }

    /// Number of code actions on the dependency line.
    fn actions(&self) -> impl Future<Output = usize> + Send + 'static {
        let params = serde_json::from_value(json!({
            "textDocument": {"uri": self.uri.as_str()},
            "range": {"start": {"line": DEP_LINE, "character": 10},
                      "end": {"line": DEP_LINE, "character": 10}},
            "context": {"diagnostics": []},
        }))
        .expect("action params");
        let actions = handle_code_actions(
            Arc::clone(&self.state),
            params,
            self.client.clone(),
            Arc::clone(&self.config),
        );
        async move { actions.await.len() }
    }

    /// Starts a code action request and returns once it is waiting on the registry.
    async fn actions_in_flight(&self) -> tokio::task::JoinHandle<usize> {
        self.slow.store(true, Ordering::SeqCst);
        let before = self.index_requests.load(Ordering::SeqCst);
        let pending = tokio::spawn(self.actions());
        tokio::time::timeout(Duration::from_secs(5), async {
            while self.index_requests.load(Ordering::SeqCst) == before {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("code actions query the registry");
        self.slow.store(false, Ordering::SeqCst);
        pending
    }

    fn moved_down() -> String {
        format!("# one\n# two\n{MANIFEST}")
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn undisturbed_request_returns_actions() {
    let fx = fixture().await;
    assert!(fx.actions().await > 0);

    let pending = fx.actions_in_flight().await;
    assert!(pending.await.expect("join") > 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn change_committed_during_generation_drops_the_actions() {
    let fx = fixture().await;
    let pending = fx.actions_in_flight().await;

    let follow_up = handle_document_change(
        fx.uri.clone(),
        Fixture::moved_down(),
        Some(2),
        Arc::clone(&fx.state),
        fx.client.clone(),
        Arc::clone(&fx.config),
    )
    .await
    .expect("change commits");
    assert!(
        !pending.is_finished(),
        "the change landed during generation"
    );

    assert_eq!(pending.await.expect("join"), 0);
    drop(follow_up);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reopen_at_the_same_version_during_generation_drops_the_actions() {
    let fx = fixture().await;
    let pending = fx.actions_in_flight().await;

    fx.open(Fixture::moved_down()).await;
    assert!(
        !pending.is_finished(),
        "the reopen landed during generation"
    );

    assert_eq!(pending.await.expect("join"), 0);
}
