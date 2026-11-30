//! #2238 acceptance: completion is computed on the text that is current when the response is
//! produced; otherwise the response is incomplete and empty. Real `Backend` handlers against a
//! `mockito` sparse index.

#![cfg(feature = "cargo")]
#![expect(clippy::expect_used, reason = "test code")]

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::Poll;
use std::time::{Duration, Instant};

use deps_core::net_policy::{MapEnv, PRIVATE_REGISTRY_HOSTS_ENV};
use deps_lsp::Backend;
use deps_lsp::document::ServerState;
use deps_lsp::lsp_types_interop::to_lsp_uri;
use serde_json::json;
use tower::Service as _;
use tower_lsp_server::jsonrpc::Request;
use tower_lsp_server::ls_types::{
    CompletionResponse, DidChangeTextDocumentParams, DidOpenTextDocumentParams,
    TextDocumentContentChangeEvent, TextDocumentItem, Uri, VersionedTextDocumentIdentifier,
};
use tower_lsp_server::{LanguageServer as _, LspService};

const MANIFEST: &str =
    "[package]\nname = \"fx\"\nversion = \"0.1.0\"\n\n[dependencies]\nrmcp = \"1.0.0\"\n";
/// Line and column inside the version string of `MANIFEST`.
const DEP_LINE: u32 = 5;
const COLUMN: u32 = 9;

struct Fixture {
    service: LspService<Backend>,
    uri: Uri,
    slow: Arc<AtomicBool>,
    index_requests: Arc<AtomicUsize>,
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
    let state = ServerState::from_env_source(&env);
    let (mut service, _socket) =
        LspService::build(|client| Backend::with_state(client, state)).finish();
    let initialize = Request::build("initialize")
        .id(1_i64)
        .params(json!({
            "capabilities": {},
            "initializationOptions": {
                "registries": {"workspace_registries": "all"},
                "supply_chain": {"enabled": false},
                "typosquat": {"enabled": false},
                "gossip": {"enabled": false},
                "diagnostics": {"vulnerabilities_enabled": false},
            },
        }))
        .finish();
    let response = service.call(initialize).await.expect("initialize");
    assert!(response.is_some_and(|r| r.is_ok()));

    let fx = Fixture {
        uri: to_lsp_uri(&url::Url::from_file_path(&path).expect("file url")),
        service,
        slow,
        index_requests,
        _dir: dir,
        _index: index,
        _mock: mock,
    };
    fx.open(MANIFEST.to_owned()).await;
    tokio::time::timeout(Duration::from_secs(10), async {
        while fx.completion(DEP_LINE).await.items == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("completion offers versions once loaded");
    fx
}

struct Completion {
    is_incomplete: bool,
    items: usize,
}

impl Fixture {
    async fn open(&self, content: String) {
        self.service
            .inner()
            .did_open(DidOpenTextDocumentParams {
                text_document: TextDocumentItem {
                    uri: self.uri.clone(),
                    language_id: "toml".into(),
                    version: 1,
                    text: content,
                },
            })
            .await;
    }

    fn change(&self, content: String) -> impl Future<Output = ()> + '_ {
        self.service
            .inner()
            .did_change(DidChangeTextDocumentParams {
                text_document: VersionedTextDocumentIdentifier {
                    uri: self.uri.clone(),
                    version: 2,
                },
                content_changes: vec![TextDocumentContentChangeEvent {
                    range: None,
                    range_length: None,
                    text: content,
                }],
            })
    }

    /// Completion inside the version string on `line`.
    async fn completion(&self, line: u32) -> Completion {
        let params = serde_json::from_value(json!({
            "textDocument": {"uri": self.uri.as_str()},
            "position": {"line": line, "character": COLUMN},
        }))
        .expect("completion params");
        let response = self
            .service
            .inner()
            .completion(params)
            .await
            .expect("completion");
        let (is_incomplete, items) = match response {
            Some(CompletionResponse::List(list)) => (list.is_incomplete, list.items.len()),
            Some(CompletionResponse::Array(items)) => (false, items.len()),
            None => (false, 0),
        };
        Completion {
            is_incomplete,
            items,
        }
    }

    fn moved_down() -> String {
        format!("# one\n# two\n{MANIFEST}")
    }

    /// Runs completion against a slow registry and `disturb` while it waits.
    async fn completion_disturbed_by(&self, disturb: impl Future<Output = ()>) -> Completion {
        self.slow.store(true, Ordering::SeqCst);
        let before = self.index_requests.load(Ordering::SeqCst);
        let (completion, ()) = tokio::join!(self.completion(DEP_LINE), async {
            tokio::time::timeout(Duration::from_secs(5), async {
                while self.index_requests.load(Ordering::SeqCst) == before {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("completion queries the registry");
            self.slow.store(false, Ordering::SeqCst);
            disturb.await;
        });
        completion
    }
}

fn assert_withheld(completion: &Completion) {
    assert_eq!(
        completion.items, 0,
        "items of a text that is no longer current"
    );
    assert!(completion.is_incomplete, "the client must ask again");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn completion_waits_for_a_change_that_is_still_committing() {
    let fx = fixture().await;
    // Large enough that the first poll leaves the change pending, well inside the 200 ms wait.
    let content = format!("{}{}", Fixture::moved_down(), "# filler\n".repeat(2_000));
    let mut change = std::pin::pin!(fx.change(content));
    let first = std::future::poll_fn(|cx| Poll::Ready(change.as_mut().poll(cx))).await;
    assert!(first.is_pending(), "the change must still be in flight");

    // Line `DEP_LINE + 2` holds a version only in the new text.
    let (completion, ()) = tokio::join!(fx.completion(DEP_LINE + 2), change);

    assert!(
        completion.items > 0,
        "completion is computed on the new text"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn completion_is_withheld_when_a_received_change_never_commits() {
    let fx = fixture().await;
    // Over the document size limit: the version is recorded and the text is dropped.
    fx.change(format!("{MANIFEST}# {}\n", "x".repeat(11_000_000)))
        .await;

    let started = Instant::now();
    let completion = fx.completion(DEP_LINE).await;

    assert_withheld(&completion);
    assert!(
        started.elapsed() >= Duration::from_millis(200),
        "completion waits for the change before giving up"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn change_committed_during_generation_withholds_the_completion() {
    let fx = fixture().await;

    let completion = fx
        .completion_disturbed_by(fx.change(Fixture::moved_down()))
        .await;

    assert_withheld(&completion);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reopen_during_generation_withholds_the_completion() {
    let fx = fixture().await;

    let completion = fx
        .completion_disturbed_by(fx.open(Fixture::moved_down()))
        .await;

    assert_withheld(&completion);
}
