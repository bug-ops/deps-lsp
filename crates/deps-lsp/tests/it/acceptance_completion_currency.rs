//! #2238 acceptance: completion is computed on the text that is current when the response is
//! produced; otherwise the response is incomplete and empty. Real `Backend` handlers against a
//! `mockito` sparse index.

#![cfg(feature = "cargo")]
#![expect(clippy::expect_used, reason = "test code")]

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, mpsc};
use std::task::Poll;
use std::time::Duration;

use deps_core::net_policy::{MapEnv, PRIVATE_REGISTRY_HOSTS_ENV};
use deps_lsp::Backend;
use deps_lsp::document::ServerState;
use deps_lsp::lsp_types_interop::to_lsp_uri;
use futures::StreamExt as _;
use serde_json::json;
use tokio::sync::oneshot;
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

/// Armed by a test to keep one index response back: the first sender reports that the request
/// arrived, and the response goes out once the sender paired with the receiver is dropped.
type Hold = Arc<Mutex<Option<(oneshot::Sender<()>, mpsc::Receiver<()>)>>>;

struct Fixture {
    service: LspService<Backend>,
    uri: Uri,
    hold: Hold,
    _dir: tempfile::TempDir,
    _index: mockito::ServerGuard,
    _mock: mockito::Mock,
}

async fn fixture() -> Fixture {
    let hold = Hold::default();
    let mut index = mockito::Server::new_async().await;
    let held = Arc::clone(&hold);
    let mock = index
        .mock("GET", "/rm/cp/rmcp")
        .with_chunked_body(move |writer| {
            let armed = held.lock().expect("hold").take();
            if let Some((arrived, release)) = armed {
                arrived.send(()).ok();
                // Bounded, so that a failing test cannot leave the server thread blocked.
                release.recv_timeout(Duration::from_secs(30)).ok();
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
    let (mut service, mut socket) =
        LspService::build(|client| Backend::with_state(client, state)).finish();
    let (published_tx, published) = oneshot::channel();
    tokio::spawn(async move {
        let mut published_tx = Some(published_tx);
        while let Some(message) = socket.next().await {
            if message.method() == "textDocument/publishDiagnostics"
                && let Some(published_tx) = published_tx.take()
            {
                published_tx.send(()).ok();
            }
        }
    });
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
        hold,
        _dir: dir,
        _index: index,
        _mock: mock,
    };
    fx.open(MANIFEST.to_owned()).await;
    // The open's background fetch publishes last: after this, only completion queries the index.
    tokio::time::timeout(Duration::from_secs(30), published)
        .await
        .expect("the open publishes diagnostics")
        .expect("client socket is open");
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

    /// Runs completion, and `disturb` while the completion's index request is unanswered.
    ///
    /// The completion is not polled while `disturb` runs, so it cannot finish before `disturb`
    /// does, however long that takes.
    async fn completion_disturbed_by(&self, disturb: impl Future<Output = ()>) -> Completion {
        let (arrived_tx, arrived) = oneshot::channel();
        let (release, release_rx) = mpsc::channel();
        *self.hold.lock().expect("hold") = Some((arrived_tx, release_rx));
        let mut completion = std::pin::pin!(self.completion(DEP_LINE));
        tokio::select! {
            _ = &mut completion => panic!("completion finished while the index held its answer"),
            arrived = arrived => arrived.expect("completion queries the index"),
        }
        disturb.await;
        drop(release);
        completion.await
    }
}

async fn poll_once<F: Future>(mut future: Pin<&mut F>) -> Poll<F::Output> {
    std::future::poll_fn(|cx| Poll::Ready(future.as_mut().poll(cx))).await
}

fn assert_withheld(completion: &Completion) {
    assert_eq!(
        completion.items, 0,
        "items of a text that is no longer current"
    );
    assert!(completion.is_incomplete, "the client must ask again");
}

// A hand-built runtime: with one blocking thread, a test job occupying it keeps the change's parse
// queued, so the change stays in flight until the test releases that job.
#[test]
fn completion_waits_for_a_change_that_is_still_committing() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .max_blocking_threads(1)
        .enable_all()
        .build()
        .expect("runtime");
    runtime.block_on(async {
        let fx = fixture().await;
        let (release, release_rx) = mpsc::channel::<()>();
        tokio::task::spawn_blocking(move || {
            release_rx.recv_timeout(Duration::from_secs(30)).ok();
        });
        let mut change = std::pin::pin!(fx.change(Fixture::moved_down()));
        let first = poll_once(change.as_mut()).await;
        assert!(first.is_pending(), "the change must still be in flight");

        // Line `DEP_LINE + 2` holds a version only in the new text.
        let mut completion = std::pin::pin!(fx.completion(DEP_LINE + 2));
        let first = poll_once(completion.as_mut()).await;
        assert!(first.is_pending(), "completion waits for the change");
        // Not polled until the change has committed, so its bounded wait cannot run out first.
        drop(release);
        change.await;
        let completion = completion.await;

        assert!(
            completion.items > 0,
            "completion is computed on the new text"
        );
    });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn completion_is_withheld_when_a_received_change_never_commits() {
    let fx = fixture().await;
    // Over the document size limit: the version is recorded and the text is dropped.
    fx.change(format!("{MANIFEST}# {}\n", "x".repeat(11_000_000)))
        .await;

    let completion = fx.completion(DEP_LINE).await;

    assert_withheld(&completion);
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
