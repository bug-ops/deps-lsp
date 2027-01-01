//! Acceptance tests (tester-owned) for the keyring lookup of #2666 through `deps-cli check`,
//! with a fake `keyring` program. No code of the checked project may run.

#![cfg(all(unix, feature = "test-util", feature = "pypi"))]

#[path = "../common/index_access.rs"]
mod index_access;

use index_access::batch11::{Sandbox, assert_all, forbid_public};
use index_access::{
    KEYRING_ANSWERS, MIRROR, MIRROR_PAGE, answer, basic, keyring_calls, keyring_program, log_of,
    netrc, notices, outdated_to, page, requirements, untouched,
};
use mockito::Matcher;

const NAMED: &str = "https://named@mirror.corp.invalid/simple";
const NAMED_EMPTY: &str = "bmFtZWQ6";
const NAMED_KEYRING: &str = "bmFtZWQ6a3JwYXNz";
const KEYRING_BASIC: &str = "a3J1c2VyOmtycGFzcw==";
const PATH: (&str, &str) = ("PATH", "{root}/bin:/usr/bin:/bin");

fn with_keyring(body: &str) -> Sandbox {
    let sandbox = requirements();
    keyring_program(&sandbox, "bin", body);
    sandbox
}

/// D3, pip: asked only after a 401, by service name alone when the URL names no user.
#[tokio::test]
async fn test_check_pip_asks_keyring_after_a_401() {
    let mut server = mockito::Server::new_async().await;
    let public = forbid_public(&mut server).await;
    let anonymous = answer(&mut server, MIRROR_PAGE, Matcher::Missing, 401, "", Some(1)).await;
    let authorized = answer(
        &mut server,
        MIRROR_PAGE,
        basic(KEYRING_BASIC),
        200,
        &page(&["1.0.0", "2.0.0"]),
        None,
    )
    .await;
    let sandbox = with_keyring(KEYRING_ANSWERS);

    let run = sandbox
        .check(
            &server.url(),
            &[
                ("PIP_INDEX_URL", MIRROR),
                ("PIP_KEYRING_PROVIDER", "subprocess"),
                PATH,
            ],
        )
        .await;

    anonymous.assert_async().await;
    authorized.assert_async().await;
    assert_all(&public).await;
    outdated_to(&run, "2.0.0");
    let calls = keyring_calls(&sandbox, "bin");
    assert_eq!(calls.len(), 1, "{calls:?}");
    assert!(
        calls[0].starts_with("--mode=creds --output=json get https://mirror.corp.invalid"),
        "{calls:?}"
    );
}

/// D3, pip: a user name is sent with an empty password first, then keyring is asked for it.
#[tokio::test]
async fn test_check_pip_sends_the_lone_user_before_asking_keyring() {
    let mut server = mockito::Server::new_async().await;
    let public = forbid_public(&mut server).await;
    let first = answer(
        &mut server,
        MIRROR_PAGE,
        basic(NAMED_EMPTY),
        401,
        "",
        Some(1),
    )
    .await;
    let second = answer(
        &mut server,
        MIRROR_PAGE,
        basic(NAMED_KEYRING),
        200,
        &page(&["1.0.0", "2.0.0"]),
        None,
    )
    .await;
    let sandbox = with_keyring(KEYRING_ANSWERS);

    let run = sandbox
        .check(
            &server.url(),
            &[
                ("PIP_INDEX_URL", NAMED),
                ("PIP_KEYRING_PROVIDER", "subprocess"),
                PATH,
            ],
        )
        .await;

    first.assert_async().await;
    second.assert_async().await;
    assert_all(&public).await;
    outdated_to(&run, "2.0.0");
    let calls = keyring_calls(&sandbox, "bin");
    assert!(
        calls.len() == 1
            && calls[0].starts_with("get https://mirror.corp.invalid")
            && calls[0].ends_with(" named"),
        "{calls:?}"
    );
}

/// A2.6: a lone token the index accepts is never a process argument under pip.
#[tokio::test]
async fn test_check_pip_accepted_lone_token_never_reaches_keyring() {
    let mut server = mockito::Server::new_async().await;
    let public = forbid_public(&mut server).await;
    let index = answer(
        &mut server,
        MIRROR_PAGE,
        basic("VDBLRU4tbG9uZTo="),
        200,
        &page(&["1.0.0", "2.0.0"]),
        None,
    )
    .await;
    let sandbox = with_keyring(KEYRING_ANSWERS);

    let run = sandbox
        .check(
            &server.url(),
            &[
                (
                    "PIP_INDEX_URL",
                    "https://T0KEN-lone@mirror.corp.invalid/simple",
                ),
                ("PIP_KEYRING_PROVIDER", "subprocess"),
                PATH,
            ],
        )
        .await;

    index.assert_async().await;
    assert_all(&public).await;
    outdated_to(&run, "2.0.0");
    assert!(keyring_calls(&sandbox, "bin").is_empty());
}

/// D3, uv: a user name without a password asks keyring before any request.
#[tokio::test]
async fn test_check_uv_asks_keyring_before_the_request() {
    let mut server = mockito::Server::new_async().await;
    let public = forbid_public(&mut server).await;
    let empty = answer(
        &mut server,
        MIRROR_PAGE,
        basic(NAMED_EMPTY),
        401,
        "",
        Some(0),
    )
    .await;
    let index = answer(
        &mut server,
        MIRROR_PAGE,
        basic(NAMED_KEYRING),
        200,
        &page(&["1.0.0", "2.0.0"]),
        None,
    )
    .await;
    let sandbox = with_keyring(KEYRING_ANSWERS);

    let run = sandbox
        .check(
            &server.url(),
            &[
                ("UV_DEFAULT_INDEX", NAMED),
                ("UV_KEYRING_PROVIDER", "subprocess"),
                PATH,
            ],
        )
        .await;

    empty.assert_async().await;
    index.assert_async().await;
    assert_all(&public).await;
    outdated_to(&run, "2.0.0");
    assert_eq!(keyring_calls(&sandbox, "bin").len(), 1);
}

/// D3: keyring is off for uv when unset, and for any tool when disabled.
#[tokio::test]
async fn test_check_keyring_stays_off_unless_the_tool_uses_it() {
    for envs in [
        vec![("UV_DEFAULT_INDEX", NAMED)],
        vec![
            ("PIP_INDEX_URL", NAMED),
            ("PIP_KEYRING_PROVIDER", "disabled"),
        ],
    ] {
        let mut server = mockito::Server::new_async().await;
        let public = forbid_public(&mut server).await;
        let index = answer(&mut server, MIRROR_PAGE, basic(NAMED_EMPTY), 401, "", None).await;
        let sandbox = with_keyring(KEYRING_ANSWERS);
        let mut envs = envs;
        envs.push(PATH);

        sandbox.check(&server.url(), &envs).await;

        index.assert_async().await;
        assert_all(&public).await;
        assert!(keyring_calls(&sandbox, "bin").is_empty(), "{envs:?}");
    }
}

/// D3 and A2.10: `deps-cli` cannot answer a prompt, so pip's default use of keyring is skipped
/// and the notice says how to turn it on.
#[tokio::test]
async fn test_check_default_keyring_use_is_skipped_and_named() {
    let mut server = mockito::Server::new_async().await;
    let public = forbid_public(&mut server).await;
    let index = answer(&mut server, MIRROR_PAGE, Matcher::Missing, 401, "", None).await;
    let sandbox = with_keyring(KEYRING_ANSWERS);

    let run = sandbox
        .check(&server.url(), &[("PIP_INDEX_URL", MIRROR), PATH])
        .await;

    index.assert_async().await;
    assert_all(&public).await;
    assert!(keyring_calls(&sandbox, "bin").is_empty());
    assert!(
        run.stderr.contains("PIP_KEYRING_PROVIDER=subprocess"),
        "{}",
        run.all()
    );
}

/// D3 order: netrc comes before keyring.
#[tokio::test]
async fn test_check_netrc_login_wins_over_keyring() {
    let mut server = mockito::Server::new_async().await;
    let public = forbid_public(&mut server).await;
    let index = answer(
        &mut server,
        MIRROR_PAGE,
        basic("bmV0dXNlcjpuZXRwYXNz"),
        200,
        &page(&["1.0.0", "2.0.0"]),
        None,
    )
    .await;
    let sandbox = with_keyring(KEYRING_ANSWERS);
    netrc(
        &sandbox,
        "machine mirror.corp.invalid login netuser password netpass\n",
    );

    let run = sandbox
        .check(
            &server.url(),
            &[
                ("PIP_INDEX_URL", MIRROR),
                ("PIP_KEYRING_PROVIDER", "subprocess"),
                PATH,
            ],
        )
        .await;

    index.assert_async().await;
    assert_all(&public).await;
    outdated_to(&run, "2.0.0");
    assert!(keyring_calls(&sandbox, "bin").is_empty());
}

/// A2.10: a login that could not be had is told apart from a missing one.
#[tokio::test]
async fn test_check_notice_tells_an_unavailable_login_from_a_missing_one() {
    let mut lines = Vec::new();
    for body in ["exit 1\n", "echo boom >&2\nexit 2\n"] {
        let mut server = mockito::Server::new_async().await;
        let index = answer(&mut server, MIRROR_PAGE, Matcher::Missing, 401, "", None).await;
        let sandbox = with_keyring(body);

        let run = sandbox
            .check(
                &server.url(),
                &[
                    ("PIP_INDEX_URL", MIRROR),
                    ("PIP_KEYRING_PROVIDER", "subprocess"),
                    PATH,
                ],
            )
            .await;

        index.assert_async().await;
        assert!(!keyring_calls(&sandbox, "bin").is_empty(), "{}", run.all());
        assert!(!run.all().contains("boom"), "{}", run.all());
        lines.push(notices(&run, "PIP_INDEX_URL").join("\n"));
    }

    assert_ne!(lines[0], lines[1]);
}

/// D4 and A2.12: an index whose keyring lookup failed or was refused gets no request, and no
/// later index hears the name.
#[tokio::test]
async fn test_check_uv_unavailable_keyring_login_ends_the_search() {
    for body in [
        "echo boom >&2\nexit 2\n",
        "echo 'keyring.errors.KeyringLocked: refused' >&2\nexit 1\n",
    ] {
        let mut server = mockito::Server::new_async().await;
        let public = forbid_public(&mut server).await;
        let extra = untouched(&mut server, index_access::EXTRA_PAGE).await;
        let sandbox = with_keyring(body);

        let run = sandbox
            .check(
                &server.url(),
                &[
                    ("UV_INDEX", "https://named@extra.corp.invalid/simple"),
                    ("UV_KEYRING_PROVIDER", "subprocess"),
                    PATH,
                ],
            )
            .await;

        extra.assert_async().await;
        assert_all(&public).await;
        assert!(!keyring_calls(&sandbox, "bin").is_empty(), "{}", run.all());
        assert!(run.findings("outdated").is_empty(), "{}", run.all());
    }
}

/// Checks `manifest_dir` from `project/` with `path` as `PATH`: the program in `bin/` is the one
/// run, and none of `planted` is.
async fn assert_only_outside_keyring_runs(
    sandbox: Sandbox,
    manifest_dir: &str,
    path: &str,
    planted: &[&str],
    extra_envs: &[(&str, &str)],
) {
    let mut server = mockito::Server::new_async().await;
    let _anonymous = answer(&mut server, MIRROR_PAGE, Matcher::Missing, 401, "", None).await;
    let authorized = answer(
        &mut server,
        MIRROR_PAGE,
        basic(KEYRING_BASIC),
        200,
        &page(&["1.0.0", "2.0.0"]),
        None,
    )
    .await;
    let target = sandbox.path(manifest_dir).display().to_string();
    let mut envs = vec![
        ("PIP_INDEX_URL", MIRROR),
        ("PIP_KEYRING_PROVIDER", "subprocess"),
        ("PATH", path),
    ];
    envs.extend_from_slice(extra_envs);

    let run = sandbox
        .run(
            &server.url(),
            &[
                "check",
                "--format",
                "json",
                "--cache-persistence",
                "memory",
                &target,
            ],
            &envs,
        )
        .await;

    for dir in planted {
        assert!(
            keyring_calls(&sandbox, dir).is_empty(),
            "{dir} ran: {}",
            run.all()
        );
    }
    authorized.assert_async().await;
    outdated_to(&run, "2.0.0");
}

/// A2.9: a program planted in the project, in its virtual environment, behind a relative `PATH`
/// entry or behind a link from outside is passed over.
#[tokio::test]
async fn test_check_keyring_planted_in_the_project_never_runs() {
    let sandbox = with_keyring(KEYRING_ANSWERS);
    for dir in ["project/tools", "project/.venv/bin", "project/relbin"] {
        keyring_program(&sandbox, dir, KEYRING_ANSWERS);
    }
    sandbox.write("project/.venv/pyvenv.cfg", "home = /usr/bin\n");
    std::fs::create_dir_all(sandbox.path("linkbin")).expect("dir");
    std::os::unix::fs::symlink(
        sandbox.path("project/tools/keyring"),
        sandbox.path("linkbin/keyring"),
    )
    .expect("symlink");

    assert_only_outside_keyring_runs(
        sandbox,
        "project",
        "relbin:{root}/project/.venv/bin:{root}/project/tools:{root}/linkbin:{root}/bin:/usr/bin:/bin",
        &["project/tools", "project/.venv/bin", "project/relbin"],
        &[],
    )
    .await;
}

/// A2.9: with no `.git` anywhere, the virtual environment above the checked folder is part of the
/// workspace, also when the command runs elsewhere.
#[tokio::test]
async fn test_check_keyring_in_a_parent_virtualenv_never_runs() {
    let sandbox = with_keyring(KEYRING_ANSWERS);
    sandbox.write("work/app/requirements.txt", "zzcorp==1.0.0\n");
    sandbox.write("work/.venv/pyvenv.cfg", "home = /usr/bin\n");
    keyring_program(&sandbox, "work/.venv/bin", KEYRING_ANSWERS);

    assert_only_outside_keyring_runs(
        sandbox,
        "work/app",
        "{root}/work/.venv/bin:{root}/bin:/usr/bin:/bin",
        &["work/.venv/bin"],
        &[],
    )
    .await;
}

/// A2.9 and the child environment contract: nothing that loads project code reaches the program.
#[tokio::test]
async fn test_check_keyring_child_gets_no_project_paths() {
    let sandbox = with_keyring(KEYRING_ANSWERS);
    sandbox.write("project/xdg/python_keyring/keyringrc.cfg", "[backend]\n");
    let mut server = mockito::Server::new_async().await;
    let _anonymous = answer(&mut server, MIRROR_PAGE, Matcher::Missing, 401, "", None).await;
    let _authorized = answer(
        &mut server,
        MIRROR_PAGE,
        basic(KEYRING_BASIC),
        200,
        &page(&["1.0.0", "2.0.0"]),
        None,
    )
    .await;

    let run = sandbox
        .check(
            &server.url(),
            &[
                ("PIP_INDEX_URL", MIRROR),
                ("PIP_KEYRING_PROVIDER", "subprocess"),
                (
                    "PATH",
                    "{root}/project/.venv/bin:{root}/bin:/usr/bin:/bin:relbin",
                ),
                ("PYTHONPATH", "{root}/project"),
                ("PYTHONHOME", "{root}/project"),
                ("VIRTUAL_ENV", "{root}/project/.venv"),
                ("XDG_CONFIG_HOME", "{root}/project/xdg"),
                ("SSL_CERT_FILE", "{root}/project/ca.pem"),
                ("GITHUB_TOKEN", "ghp_must_not_pass"),
                ("PYTHON_KEYRING_BACKEND", "corp.Backend"),
            ],
        )
        .await;

    outdated_to(&run, "2.0.0");
    let env = log_of(&sandbox, "bin", "env");
    for name in [
        "PYTHONPATH=",
        "PYTHONHOME=",
        "VIRTUAL_ENV=",
        "XDG_CONFIG_HOME=",
        "SSL_CERT_FILE=",
        "GITHUB_TOKEN=",
        "PIP_INDEX_URL=",
    ] {
        assert!(
            !env.lines().any(|line| line.starts_with(name)),
            "{name} passed: {env}"
        );
    }
    let path = env
        .lines()
        .find_map(|line| line.strip_prefix("PATH="))
        .expect("PATH");
    assert!(
        path.split(':')
            .all(|entry| entry.starts_with('/') && !entry.contains("/project")),
        "{path}"
    );
    for kept in [
        "PYTHON_KEYRING_BACKEND=corp.Backend",
        "PYTHONIOENCODING=utf-8",
    ] {
        assert!(env.lines().any(|line| line == kept), "{kept}: {env}");
    }
}
