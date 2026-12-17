use std::ffi::OsStr;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Output, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::time::Duration;

use serde_json::{Value, json};

const REPLY_TIMEOUT: Duration = Duration::from_mins(1);

pub(crate) const OFFLINE: &str = "[network]\noffline = true\n";

/// A canonical temporary directory tree.
pub(crate) struct Tree {
    _dir: tempfile::TempDir,
    pub(crate) path: PathBuf,
}

impl Tree {
    pub(crate) fn new() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().canonicalize().expect("canonical tempdir");
        Self { _dir: dir, path }
    }

    pub(crate) fn write(&self, relative: &str, content: &str) -> PathBuf {
        let path = self.path.join(relative);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
        std::fs::write(&path, content).expect("write fixture");
        path
    }
}

/// Removes ambient settings that would change what a child process reads or where it connects.
pub(crate) fn isolate(command: &mut Command, home: &Path) {
    for name in [
        "DEPS_OSV_BASE_URL",
        "DEPS_GITHUB_BASE_URL",
        "GITHUB_TOKEN",
        "RUST_LOG",
        "HTTP_PROXY",
        "http_proxy",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        command.env_remove(name);
    }
    command
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("XDG_CACHE_HOME", home.join("cache"))
        // Windows: the disk cache never creates its root, so it has to exist already.
        .env("LOCALAPPDATA", home)
        .env("HTTPS_PROXY", "http://127.0.0.1:9")
        .env("NO_PROXY", "127.0.0.1,localhost")
        .env("no_proxy", "127.0.0.1,localhost");
}

/// Runs the binary with a closed stdin, for startup behaviour.
pub(crate) fn run_to_exit<I, S>(cwd: &Path, home: &Path, args: I) -> Output
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let mut command = Command::new(env!("CARGO_BIN_EXE_deps-mcp"));
    isolate(&mut command, home);
    command
        .args(args)
        .current_dir(cwd)
        .stdin(Stdio::null())
        .output()
        .expect("run deps-mcp")
}

/// The answer to one `tools/call`.
#[derive(Debug)]
pub(crate) enum Reply {
    /// A tool result; `body` is its `structuredContent`.
    Tool { is_error: bool, body: Value },
    /// A JSON-RPC protocol error.
    #[expect(dead_code, reason = "read through `Debug` in assertion messages")]
    Protocol(Value),
}

impl Reply {
    pub(crate) fn ok(self) -> Value {
        match self {
            Self::Tool {
                is_error: false,
                body,
            } => body,
            other => panic!("expected a successful tool result, got {other:#?}"),
        }
    }

    /// The `{kind, message}` of an `isError` result.
    pub(crate) fn failure(self) -> (String, String) {
        match self {
            Self::Tool {
                is_error: true,
                body,
            } => (string_field(&body, "kind"), string_field(&body, "message")),
            other => panic!("expected an isError tool result, got {other:#?}"),
        }
    }

    pub(crate) fn kind(self) -> String {
        self.failure().0
    }
}

fn string_field(body: &Value, key: &str) -> String {
    body.get(key)
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("no string {key}: {body:#}"))
        .to_owned()
}

/// Builder for one server process.
pub(crate) struct Setup<'a> {
    root: &'a Path,
    config: Option<&'a str>,
    envs: Vec<(&'static str, String)>,
}

impl<'a> Setup<'a> {
    pub(crate) fn new(root: &'a Path) -> Self {
        Self {
            root,
            config: None,
            envs: Vec::new(),
        }
    }

    /// `toml` is written outside the workspace root and passed as `--config`.
    pub(crate) fn config(mut self, toml: &'a str) -> Self {
        self.config = Some(toml);
        self
    }

    pub(crate) fn env(mut self, name: &'static str, value: impl Into<String>) -> Self {
        self.envs.push((name, value.into()));
        self
    }

    pub(crate) fn start(self) -> Server {
        let state = Tree::new();
        let mut command = Command::new(env!("CARGO_BIN_EXE_deps-mcp"));
        isolate(&mut command, &state.path);
        command.arg("--workspace-root").arg(self.root);
        if let Some(toml) = self.config {
            command
                .arg("--config")
                .arg(state.write("explicit.toml", toml));
        }
        command.envs(self.envs);
        Server::spawn(command.current_dir(self.root), state)
    }
}

pub(crate) struct Server {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: Receiver<String>,
    next_id: u64,
    pub(crate) info: Value,
    _state: Tree,
}

impl Server {
    /// Spawns `command` and completes the MCP handshake; `state` keeps its files alive.
    pub(crate) fn spawn(command: &mut Command, state: Tree) -> Self {
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn deps-mcp");
        let stdout = child.stdout.take().expect("stdout");
        let (sender, lines) = channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { break };
                if sender.send(line).is_err() {
                    break;
                }
            }
        });
        let mut server = Self {
            stdin: child.stdin.take(),
            child,
            lines,
            next_id: 0,
            info: Value::Null,
            _state: state,
        };
        let reply = server.request(
            "initialize",
            &json!({
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "acceptance", "version": "0"}
            }),
        );
        server.info = reply.get("result").cloned().unwrap_or_default();
        server.send(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
        server
    }

    fn send(&mut self, message: &Value) {
        let stdin = self.stdin.as_mut().expect("stdin open");
        writeln!(stdin, "{message}").expect("write request");
        stdin.flush().expect("flush");
    }

    /// Every stdout line must be a JSON-RPC message: stdout is protocol-only.
    pub(crate) fn request(&mut self, method: &str, params: &Value) -> Value {
        self.next_id += 1;
        let id = self.next_id;
        self.send(&json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}));
        loop {
            let line = self
                .lines
                .recv_timeout(REPLY_TIMEOUT)
                .unwrap_or_else(|error| panic!("no reply to {method}: {error}"));
            let message: Value = serde_json::from_str(&line)
                .unwrap_or_else(|error| panic!("non-JSON on stdout ({error}): {line}"));
            assert_eq!(
                message.get("jsonrpc").and_then(Value::as_str),
                Some("2.0"),
                "not JSON-RPC: {line}"
            );
            if message.get("id").and_then(Value::as_u64) == Some(id) {
                return message;
            }
        }
    }

    pub(crate) fn call(&mut self, tool: &str, arguments: Value) -> Reply {
        let mut message =
            self.request("tools/call", &json!({"name": tool, "arguments": arguments}));
        if let Some(error) = message.get("error") {
            return Reply::Protocol(error.clone());
        }
        let result = message.get_mut("result").expect("result");
        Reply::Tool {
            is_error: result
                .get("isError")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            body: result
                .get_mut("structuredContent")
                .map(Value::take)
                .unwrap_or_default(),
        }
    }

    pub(crate) fn check_path(&mut self, path: &str) -> Reply {
        self.call("check_manifest", json!({"source": {"path": path}}))
    }

    /// Closes stdin and returns the exit status.
    pub(crate) fn close(mut self) -> std::process::ExitStatus {
        drop(self.stdin.take());
        let deadline = std::time::Instant::now() + REPLY_TIMEOUT;
        loop {
            if let Some(status) = self.child.try_wait().expect("wait") {
                return status;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "server did not exit at EOF"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        // Both fail harmlessly when the child already exited.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Every object, at any depth, that has `key`.
#[cfg(feature = "test-util")]
pub(crate) fn objects_with<'v>(value: &'v Value, key: &str) -> Vec<&'v Value> {
    let mut found = Vec::new();
    let mut pending = vec![value];
    while let Some(next) = pending.pop() {
        match next {
            Value::Object(map) => {
                if map.contains_key(key) {
                    found.push(next);
                }
                pending.extend(map.values());
            }
            Value::Array(items) => pending.extend(items),
            _ => {}
        }
    }
    found
}

pub(crate) fn dependency<'v>(body: &'v Value, name: &str) -> &'v Value {
    body["dependencies"]
        .as_array()
        .expect("dependencies array")
        .iter()
        .find(|dependency| dependency["name"] == name)
        .unwrap_or_else(|| panic!("no dependency {name}: {body:#}"))
}
