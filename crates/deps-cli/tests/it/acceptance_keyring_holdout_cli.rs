//! Holdout acceptance tests (tester-owned) for the keyring lookup of #2666.

#![cfg(all(unix, feature = "test-util", feature = "pypi"))]

#[path = "../common/index_access.rs"]
mod index_access;

use index_access::batch11::{Sandbox, assert_all, forbid_public};
use index_access::{
    KEYRING_ANSWERS, MIRROR, MIRROR_PAGE, answer, basic, keyring_calls, keyring_program,
    outdated_to, page, requirements,
};
use mockito::{Matcher, ServerGuard};

const KEYRING_BASIC: &str = "a3J1c2VyOmtycGFzcw==";

async fn needs_login(server: &mut ServerGuard) -> [mockito::Mock; 2] {
    let anonymous = answer(server, MIRROR_PAGE, Matcher::Missing, 401, "", None).await;
    let authorized = answer(
        server,
        MIRROR_PAGE,
        basic(KEYRING_BASIC),
        200,
        &page(&["1.0.0", "2.0.0"]),
        None,
    )
    .await;
    [anonymous, authorized]
}

fn envs(path: &str) -> [(&str, &str); 3] {
    [
        ("PIP_INDEX_URL", MIRROR),
        ("PIP_KEYRING_PROVIDER", "subprocess"),
        ("PATH", path),
    ]
}

/// D3: `update` opens its folders too, so keyring works there.
#[tokio::test]
async fn test_update_reads_versions_with_the_keyring_login() {
    let mut server = mockito::Server::new_async().await;
    let public = forbid_public(&mut server).await;
    let index = needs_login(&mut server).await;
    let sandbox = requirements();
    keyring_program(&sandbox, "bin", KEYRING_ANSWERS);

    let run = sandbox
        .run(
            &server.url(),
            &[
                "update",
                "--cache-persistence",
                "memory",
                "--cooldown",
                "0",
                "requirements.txt",
            ],
            &envs("{root}/bin:/usr/bin:/bin"),
        )
        .await;

    assert_all(&index).await;
    assert_all(&public).await;
    assert!(
        sandbox.read("project/requirements.txt").contains("2.0.0"),
        "{}",
        run.all()
    );
}

/// Critic note M1: a virtual environment directly in home holds the operator's own program, also
/// for a project below home.
#[tokio::test]
async fn test_check_keyring_in_a_home_virtualenv_is_used() {
    let mut server = mockito::Server::new_async().await;
    let index = needs_login(&mut server).await;
    let sandbox = Sandbox::new();
    sandbox.write("home/work/requirements.txt", "zzcorp==1.0.0\n");
    sandbox.write("home/.venv/pyvenv.cfg", "home = /usr/bin\n");
    keyring_program(&sandbox, "home/.venv/bin", KEYRING_ANSWERS);
    let target = sandbox.path("home/work").display().to_string();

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
            &envs("{root}/home/.venv/bin:/usr/bin:/bin"),
        )
        .await;

    assert_all(&index).await;
    outdated_to(&run, "2.0.0");
}

/// D3 service names: the index URL, then its host.
#[tokio::test]
async fn test_check_keyring_tries_the_host_after_the_url() {
    let mut server = mockito::Server::new_async().await;
    let index = needs_login(&mut server).await;
    let sandbox = requirements();
    keyring_program(
        &sandbox,
        "bin",
        "case \"$*\" in\n\
         *https://*) exit 1 ;;\n\
         *) printf '{\"username\":\"kruser\",\"password\":\"krpass\"}\\n' ;;\n\
         esac\n",
    );

    let run = sandbox
        .check(&server.url(), &envs("{root}/bin:/usr/bin:/bin"))
        .await;

    assert_all(&index).await;
    outdated_to(&run, "2.0.0");
    let calls = keyring_calls(&sandbox, "bin");
    assert_eq!(calls.len(), 2, "{calls:?}");
    assert!(calls[0].contains("https://"), "{calls:?}");
    assert!(calls[1].ends_with(" mirror.corp.invalid"), "{calls:?}");
}

/// Contract "Keyring child process": a user name starting with `-` is no argument.
#[tokio::test]
async fn test_check_user_starting_with_a_dash_is_not_passed_to_keyring() {
    let mut server = mockito::Server::new_async().await;
    let index = answer(&mut server, MIRROR_PAGE, basic("LXg6"), 401, "", None).await;
    let sandbox = requirements();
    keyring_program(&sandbox, "bin", KEYRING_ANSWERS);

    sandbox
        .check(
            &server.url(),
            &[
                ("PIP_INDEX_URL", "https://-x@mirror.corp.invalid/simple"),
                ("PIP_KEYRING_PROVIDER", "subprocess"),
                ("PATH", "{root}/bin:/usr/bin:/bin"),
            ],
        )
        .await;

    index.assert_async().await;
    assert!(
        keyring_calls(&sandbox, "bin")
            .iter()
            .all(|call| !call.contains("-x")),
        "{:?}",
        keyring_calls(&sandbox, "bin")
    );
}

/// D3, uv: without an entry the user name goes out with an empty password.
#[tokio::test]
async fn test_check_uv_without_a_keyring_entry_sends_the_lone_user() {
    let mut server = mockito::Server::new_async().await;
    let public = forbid_public(&mut server).await;
    let index = answer(
        &mut server,
        MIRROR_PAGE,
        basic("bmFtZWQ6"),
        200,
        &page(&["1.0.0", "2.0.0"]),
        None,
    )
    .await;
    let sandbox = requirements();
    keyring_program(&sandbox, "bin", "exit 1\n");

    let run = sandbox
        .check(
            &server.url(),
            &[
                (
                    "UV_DEFAULT_INDEX",
                    "https://named@mirror.corp.invalid/simple",
                ),
                ("UV_KEYRING_PROVIDER", "subprocess"),
                ("PATH", "{root}/bin:/usr/bin:/bin"),
            ],
        )
        .await;

    index.assert_async().await;
    assert_all(&public).await;
    outdated_to(&run, "2.0.0");
    assert!(!keyring_calls(&sandbox, "bin").is_empty());
}
