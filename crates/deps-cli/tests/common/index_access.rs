//! Fixtures (tester-owned) for the #2666 and #2667 acceptance tests: one mock for every index,
//! and a fake `keyring` program that records how it was run.
//!
//! Included with `#[path = "common/index_access.rs"] mod index_access;`.

#![expect(clippy::expect_used, reason = "test code")]
#![expect(dead_code, reason = "each including file uses a part of the fixtures")]

#[path = "batch11.rs"]
pub(crate) mod batch11;

use batch11::{Run, Sandbox};
use mockito::{Matcher, Mock, ServerGuard};

pub(crate) const MIRROR: &str = "https://mirror.corp.invalid/simple";
pub(crate) const EXTRA: &str = "https://extra.corp.invalid/simple";

pub(crate) const MIRROR_PAGE: &str = "/mirror.corp.invalid/simple/zzcorp/";
pub(crate) const EXTRA_PAGE: &str = "/extra.corp.invalid/simple/zzcorp/";
pub(crate) const PUBLIC_PAGE: &str = "/pypi.org/simple/zzcorp/";

/// A simple-API page of `zzcorp` listing `versions`.
pub(crate) fn page(versions: &[&str]) -> String {
    let mut links = String::new();
    for v in versions {
        links.push_str("<a href=\"../../packages/zzcorp-");
        links.push_str(v);
        links.push_str(".tar.gz\">zzcorp-");
        links.push_str(v);
        links.push_str(".tar.gz</a>");
    }
    format!("<!DOCTYPE html><html><body>{links}</body></html>")
}

/// The same listing as the public index serves it: PEP 691 JSON, the only form read from it.
pub(crate) fn public_page(versions: &[&str]) -> String {
    let files: Vec<serde_json::Value> = versions
        .iter()
        .map(|v| {
            serde_json::json!({
                "filename": format!("zzcorp-{v}.tar.gz"),
                "url": format!("../../packages/zzcorp-{v}.tar.gz"),
                "hashes": {},
            })
        })
        .collect();
    serde_json::json!({
        "meta": {"api-version": "1.1"},
        "name": "zzcorp",
        "versions": versions,
        "files": files,
    })
    .to_string()
}

/// `path` answers `status` with `body` to a request whose `Authorization` matches `login`,
/// exactly `hits` times when given, at least once otherwise.
pub(crate) async fn answer(
    server: &mut ServerGuard,
    path: &str,
    login: Matcher,
    status: usize,
    body: &str,
    hits: Option<usize>,
) -> Mock {
    let content_type = if path == PUBLIC_PAGE {
        "application/vnd.pypi.simple.v1+json"
    } else {
        "text/html"
    };
    let mock = server
        .mock("GET", path)
        .match_query(Matcher::Any)
        .with_status(status)
        .with_header("content-type", content_type)
        .with_body(body);
    // A header matcher of `Any` would require the header to be there.
    let mock = match login {
        Matcher::Any => mock,
        login => mock.match_header("authorization", login),
    };
    match hits {
        Some(hits) => mock.expect(hits),
        None => mock.expect_at_least(1),
    }
    .create_async()
    .await
}

/// `path` lists `versions` to any request, which must come.
pub(crate) async fn lists(server: &mut ServerGuard, path: &str, versions: &[&str]) -> Mock {
    let body = if path == PUBLIC_PAGE {
        public_page(versions)
    } else {
        page(versions)
    };
    answer(server, path, Matcher::Any, 200, &body, None).await
}

/// `path` must not be asked.
pub(crate) async fn untouched(server: &mut ServerGuard, path: &str) -> Mock {
    server
        .mock("GET", path)
        .match_query(Matcher::Any)
        .expect(0)
        .create_async()
        .await
}

/// `Authorization` of `Basic` with the base64 text `encoded`.
pub(crate) fn basic(encoded: &str) -> Matcher {
    Matcher::Exact(format!("Basic {encoded}"))
}

/// A project pinning `zzcorp==1.0.0` in `requirements.txt`.
pub(crate) fn requirements() -> Sandbox {
    let sandbox = Sandbox::new();
    sandbox.write("project/requirements.txt", "zzcorp==1.0.0\n");
    sandbox
}

/// A project pinning `zzcorp==1.0.0` in `pyproject.toml`.
pub(crate) fn pyproject() -> Sandbox {
    let sandbox = Sandbox::new();
    sandbox.write(
        "project/pyproject.toml",
        "[project]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"zzcorp==1.0.0\"]\n",
    );
    sandbox
}

/// The user's netrc under both of its names.
pub(crate) fn netrc(sandbox: &Sandbox, content: &str) {
    sandbox.write("home/.netrc", content);
    sandbox.write("home/_netrc", content);
}

/// PDM's user configuration, wherever the platform keeps it.
pub(crate) fn pdm_config(sandbox: &Sandbox, content: &str) {
    sandbox.write("home/.config/pdm/config.toml", content);
    sandbox.write("home/Library/Application Support/pdm/config.toml", content);
}

/// uv's user configuration.
pub(crate) fn uv_config(sandbox: &Sandbox, content: &str) {
    sandbox.write("home/.config/uv/uv.toml", content);
    sandbox.write("home/AppData/uv/uv.toml", content);
}

pub(crate) fn outdated_to(run: &Run, version: &str) {
    let found = run.findings("outdated");
    assert!(
        found.len() == 1 && found.iter().all(|f| f.contains(version)),
        "expected {version}: {}",
        run.all()
    );
}

/// The `deps-cli:` lines of `run` naming `setting`.
pub(crate) fn notices(run: &Run, setting: &str) -> Vec<String> {
    run.stderr
        .lines()
        .filter(|line| line.starts_with("deps-cli:") && line.contains(setting))
        .map(str::to_owned)
        .collect()
}

/// A shell body printing the login `kruser` / `krpass` in either form of the command.
pub(crate) const KEYRING_ANSWERS: &str = "case \"$*\" in\n\
    *--mode=creds*) printf '{\"username\":\"kruser\",\"password\":\"krpass\"}\\n' ;;\n\
    *) printf 'krpass\\n' ;;\n\
    esac\n";

/// Writes an executable `keyring` at `dir` (relative to the sandbox) that appends its arguments
/// to `<dir>.args` and its environment to `<dir>.env` under `log/`, then runs `body`.
#[cfg(unix)]
pub(crate) fn keyring_program(sandbox: &Sandbox, dir: &str, body: &str) {
    use std::os::unix::fs::PermissionsExt;

    let log = sandbox.path("log");
    std::fs::create_dir_all(&log).expect("log dir");
    let name = dir.replace('/', "_");
    let path = format!("{dir}/keyring");
    sandbox.write(
        &path,
        &format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{log}/{name}.args'\n/usr/bin/env >> '{log}/{name}.env'\n{body}",
            log = log.display()
        ),
    );
    std::fs::set_permissions(sandbox.path(&path), std::fs::Permissions::from_mode(0o755))
        .expect("chmod");
}

/// The argument lines the program written at `dir` received.
pub(crate) fn keyring_calls(sandbox: &Sandbox, dir: &str) -> Vec<String> {
    log_of(sandbox, dir, "args")
        .lines()
        .map(str::to_owned)
        .collect()
}

pub(crate) fn log_of(sandbox: &Sandbox, dir: &str, kind: &str) -> String {
    let path = sandbox.path(&format!("log/{}.{kind}", dir.replace('/', "_")));
    std::fs::read_to_string(path).unwrap_or_default()
}
