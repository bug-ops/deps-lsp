//! Acceptance tests (tester-owned) for the limits on logins of #2666: when `keyring` is not run,
//! and how often an index and `keyring` are asked.

#![cfg(all(unix, feature = "test-util", feature = "pypi"))]

#[path = "../common/index_access.rs"]
mod index_access;

use index_access::batch11::assert_all;
use index_access::{
    KEYRING_ANSWERS, MIRROR, MIRROR_PAGE, answer, basic, keyring_calls, keyring_program, netrc,
    page, requirements,
};
use mockito::Matcher;

const NAMED: &str = "https://named@mirror.corp.invalid/simple";
const NAMED_KEYRING: &str = "bmFtZWQ6a3JwYXNz";
const PATH: (&str, &str) = ("PATH", "{root}/bin:/usr/bin:/bin");

/// Contract "Keyring results": offline mode never starts the program.
#[tokio::test]
async fn test_check_offline_never_runs_keyring() {
    for (offline, runs) in [(false, 1), (true, 0)] {
        let mut server = mockito::Server::new_async().await;
        let index = answer(
            &mut server,
            MIRROR_PAGE,
            basic(NAMED_KEYRING),
            200,
            &page(&["1.0.0", "2.0.0"]),
            Some(runs),
        )
        .await;
        let sandbox = requirements();
        keyring_program(&sandbox, "bin", KEYRING_ANSWERS);
        let mut args = vec!["check", "--format", "json", "--cache-persistence", "memory"];
        if offline {
            args.push("--offline");
        }
        args.push(".");

        sandbox
            .run(
                &server.url(),
                &args,
                &[
                    ("UV_DEFAULT_INDEX", NAMED),
                    ("UV_KEYRING_PROVIDER", "subprocess"),
                    PATH,
                ],
            )
            .await;

        index.assert_async().await;
        assert_eq!(
            keyring_calls(&sandbox, "bin").len(),
            runs,
            "offline: {offline}"
        );
    }
}

/// D3: a rejected netrc login is final, so there is no second request and no keyring run.
#[tokio::test]
async fn test_check_rejected_netrc_login_is_not_retried_and_keyring_is_not_asked() {
    let mut server = mockito::Server::new_async().await;
    let rejected = answer(
        &mut server,
        MIRROR_PAGE,
        basic("bmV0dXNlcjpuZXRwYXNz"),
        401,
        "",
        Some(1),
    )
    .await;
    let other = answer(
        &mut server,
        MIRROR_PAGE,
        basic("a3J1c2VyOmtycGFzcw=="),
        200,
        "",
        Some(0),
    )
    .await;
    let sandbox = requirements();
    keyring_program(&sandbox, "bin", KEYRING_ANSWERS);
    netrc(
        &sandbox,
        "machine mirror.corp.invalid login netuser password netpass\n",
    );

    sandbox
        .check(
            &server.url(),
            &[
                ("PIP_INDEX_URL", MIRROR),
                ("PIP_KEYRING_PROVIDER", "subprocess"),
                PATH,
            ],
        )
        .await;

    assert_all(&[rejected, other]).await;
    assert!(keyring_calls(&sandbox, "bin").is_empty());
}

/// Contract "Keyring results": lookups that run at once share one process per service and user.
#[tokio::test]
async fn test_check_concurrent_lookups_share_one_keyring_run() {
    let mut server = mockito::Server::new_async().await;
    let index = server
        .mock(
            "GET",
            Matcher::Regex(r"^/mirror\.corp\.invalid/simple/zz".into()),
        )
        .match_header("authorization", basic(NAMED_KEYRING))
        .with_header("content-type", "text/html")
        .with_body(page(&["1.0.0"]))
        .expect(5)
        .create_async()
        .await;
    let sandbox = requirements();
    sandbox.write(
        "project/requirements.txt",
        "zzone==1.0.0\nzztwo==1.0.0\nzzthree==1.0.0\nzzfour==1.0.0\nzzfive==1.0.0\n",
    );
    keyring_program(&sandbox, "bin", "/bin/sleep 1\nprintf 'krpass\\n'\n");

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

    index.assert_async().await;
    let calls = keyring_calls(&sandbox, "bin");
    assert_eq!(calls.len(), 1, "{calls:?} {}", run.all());
}
