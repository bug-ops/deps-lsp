//! Holdout acceptance tests (tester-owned) for #2666.

#![cfg(all(unix, feature = "test-util", feature = "pypi", feature = "maven"))]

#[path = "../common/index_access.rs"]
mod index_access;

use index_access::batch11::{Sandbox, assert_all, forbid_public, metadata};
use index_access::{
    MIRROR, MIRROR_PAGE, answer, basic, keyring_calls, keyring_program, netrc, outdated_to, page,
    pdm_config, pyproject, requirements, untouched,
};
use mockito::Matcher;

const NETRC: &str = "machine mirror.corp.invalid login netuser password netpass\n";
const NETRC_BASIC: &str = "bmV0dXNlcjpuZXRwYXNz";
const TOOL_BASIC: &str = "dG9vbHVzZXI6dG9vbHBhc3M=";

/// Checks `sandbox` against an index that answers only a request whose login matches `login`.
async fn assert_sent(sandbox: Sandbox, envs: &[(&str, &str)], login: Matcher) {
    let mut server = mockito::Server::new_async().await;
    let public = forbid_public(&mut server).await;
    let index = answer(
        &mut server,
        MIRROR_PAGE,
        login,
        200,
        &page(&["1.0.0", "2.0.0"]),
        None,
    )
    .await;

    let run = sandbox.check(&server.url(), envs).await;

    index.assert_async().await;
    assert_all(&public).await;
    outdated_to(&run, "2.0.0");
}

/// Contract "Netrc": a `NETRC` inside the workspace is not read.
#[tokio::test]
async fn test_check_netrc_inside_the_workspace_is_not_read() {
    let control = requirements();
    netrc(&control, NETRC);
    assert_sent(control, &[("PIP_INDEX_URL", MIRROR)], basic(NETRC_BASIC)).await;

    let sandbox = requirements();
    sandbox.write("project/netrc", NETRC);
    let envs = [("PIP_INDEX_URL", MIRROR), ("NETRC", "{root}/project/netrc")];
    assert_sent(sandbox, &envs, Matcher::Missing).await;
}

/// D3: PDM's stored `pypi.username` and `pypi.password`.
#[tokio::test]
async fn test_check_pdm_config_login_is_sent() {
    let sandbox = pyproject();
    pdm_config(
        &sandbox,
        &format!("[pypi]\nurl = \"{MIRROR}\"\nusername = \"tooluser\"\npassword = \"toolpass\"\n"),
    );
    assert_sent(sandbox, &[], basic(TOOL_BASIC)).await;
}

/// A2.8: an index named by a file that is not the operator's own gets no netrc login.
#[tokio::test]
async fn test_check_index_from_a_redirected_config_file_gets_no_netrc_login() {
    let control = pyproject();
    netrc(&control, NETRC);
    assert_sent(control, &[("PDM_PYPI_URL", MIRROR)], basic(NETRC_BASIC)).await;

    let sandbox = pyproject();
    netrc(&sandbox, NETRC);
    sandbox.write("home/other.toml", &format!("[pypi]\nurl = \"{MIRROR}\"\n"));
    let mut server = mockito::Server::new_async().await;
    let public = forbid_public(&mut server).await;
    let leaked = server
        .mock("GET", Matcher::Any)
        .match_header("authorization", Matcher::Regex(".+".into()))
        .expect(0)
        .create_async()
        .await;

    sandbox
        .check(
            &server.url(),
            &[("PDM_CONFIG_FILE", "{root}/home/other.toml")],
        )
        .await;

    leaked.assert_async().await;
    assert_all(&public).await;
}

/// D3: Pipenv reads netrc and no keyring.
#[tokio::test]
async fn test_check_pipenv_uses_netrc_and_no_keyring() {
    let sandbox = Sandbox::new();
    sandbox.write("project/Pipfile", "[packages]\nzzcorp = \"==1.0.0\"\n");
    netrc(&sandbox, NETRC);
    assert_sent(
        sandbox,
        &[("PIPENV_PYPI_MIRROR", MIRROR)],
        basic(NETRC_BASIC),
    )
    .await;

    let mut server = mockito::Server::new_async().await;
    let index = answer(&mut server, MIRROR_PAGE, Matcher::Missing, 401, "", None).await;
    let sandbox = Sandbox::new();
    sandbox.write("project/Pipfile", "[packages]\nzzcorp = \"==1.0.0\"\n");
    keyring_program(&sandbox, "bin", "printf 'krpass\\n'\n");

    sandbox
        .check(
            &server.url(),
            &[
                ("PIPENV_PYPI_MIRROR", MIRROR),
                ("PIP_KEYRING_PROVIDER", "subprocess"),
                ("PATH", "{root}/bin:/usr/bin:/bin"),
            ],
        )
        .await;

    index.assert_async().await;
    assert!(keyring_calls(&sandbox, "bin").is_empty());
}

/// Contract `OperatorIndex::merge`: equal logins agree, two different ones leave the packages
/// unresolved.
#[tokio::test]
async fn test_check_two_settings_with_different_logins_ask_nobody() {
    let same = "https://tooluser:toolpass@mirror.corp.invalid/simple";
    assert_sent(
        requirements(),
        &[("PIP_INDEX_URL", same), ("UV_INDEX_URL", same)],
        basic(TOOL_BASIC),
    )
    .await;

    let mut server = mockito::Server::new_async().await;
    let public = forbid_public(&mut server).await;
    let index = untouched(&mut server, MIRROR_PAGE).await;
    let run = requirements()
        .check(
            &server.url(),
            &[
                ("PIP_INDEX_URL", same),
                (
                    "UV_INDEX_URL",
                    "https://other:otherpass@mirror.corp.invalid/simple",
                ),
            ],
        )
        .await;

    index.assert_async().await;
    assert_all(&public).await;
    assert!(run.findings("outdated").is_empty(), "{}", run.all());
}

/// D3: a Maven mirror gets the URL login only, never netrc.
#[tokio::test]
async fn test_check_maven_mirror_gets_the_url_login_and_no_netrc_login() {
    const METADATA: &str = "/mirror.corp.invalid/maven2/com/corp/zzcorp/maven-metadata.xml";
    const POM: &str = "<project><modelVersion>4.0.0</modelVersion><groupId>a</groupId>\
        <artifactId>b</artifactId><version>1</version><dependencies><dependency>\
        <groupId>com.corp</groupId><artifactId>zzcorp</artifactId><version>1.0.0</version>\
        </dependency></dependencies></project>";
    for (url, login) in [
        (
            "https://tooluser:toolpass@mirror.corp.invalid/maven2",
            basic(TOOL_BASIC),
        ),
        ("https://mirror.corp.invalid/maven2", Matcher::Missing),
    ] {
        let mut server = mockito::Server::new_async().await;
        let public = forbid_public(&mut server).await;
        let index = server
            .mock("GET", METADATA)
            .match_header("authorization", login)
            .with_body(metadata(&["1.0.0", "2.0.0"], "2.0.0"))
            .expect_at_least(1)
            .create_async()
            .await;
        let sandbox = Sandbox::new();
        sandbox.write("project/pom.xml", POM);
        netrc(&sandbox, NETRC);

        let run = sandbox
            .check(&server.url(), &[("MAVEN_REPO_CENTRAL", url)])
            .await;

        index.assert_async().await;
        assert_all(&public).await;
        assert_eq!(run.findings("outdated").len(), 1, "{}", run.all());
    }
}
