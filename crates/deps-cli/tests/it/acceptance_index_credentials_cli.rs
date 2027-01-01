//! Acceptance tests (tester-owned) for #2666 through `deps-cli check`: an operator index that
//! needs a login is read with the operator's own login, and that login goes nowhere else.

#![cfg(all(feature = "test-util", feature = "pypi", feature = "dart"))]
#![expect(clippy::expect_used, reason = "test code")]

#[path = "../common/index_access.rs"]
mod index_access;

use index_access::batch11::{assert_all, forbid_public};
use index_access::{
    MIRROR, MIRROR_PAGE, answer, basic, netrc, notices, outdated_to, page, pyproject, requirements,
    untouched, uv_config,
};
use mockito::Matcher;

const URL_LOGIN: &str = "https://user:s3cr3t@mirror.corp.invalid/simple";
const URL_LOGIN_BASIC: &str = "dXNlcjpzM2NyM3Q=";
const NETRC: &str = "machine mirror.corp.invalid login netuser password netpass\n";
const NETRC_BASIC: &str = "bmV0dXNlcjpuZXRwYXNz";
const TOOL_BASIC: &str = "dG9vbHVzZXI6dG9vbHBhc3M=";

/// Runs one setting against an index that answers only the login `encoded`.
async fn assert_login(
    sandbox: index_access::batch11::Sandbox,
    envs: &[(&str, &str)],
    encoded: &str,
) {
    let mut server = mockito::Server::new_async().await;
    let public = forbid_public(&mut server).await;
    let index = answer(
        &mut server,
        MIRROR_PAGE,
        basic(encoded),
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

/// Runs one setting against an index whose request must carry no login.
async fn assert_anonymous(sandbox: index_access::batch11::Sandbox, envs: &[(&str, &str)]) {
    let mut server = mockito::Server::new_async().await;
    let public = forbid_public(&mut server).await;
    let index = answer(
        &mut server,
        MIRROR_PAGE,
        Matcher::Missing,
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

/// A2.5: the login of the URL is sent as a Basic header.
#[tokio::test]
async fn test_check_url_login_is_sent_to_the_index() {
    assert_login(
        requirements(),
        &[("PIP_INDEX_URL", URL_LOGIN)],
        URL_LOGIN_BASIC,
    )
    .await;
}

/// D3: userinfo is percent-decoded before it is sent.
#[tokio::test]
async fn test_check_url_login_is_percent_decoded() {
    let url = "https://u%40x:p%3Aw@mirror.corp.invalid/simple";
    assert_login(requirements(), &[("PIP_INDEX_URL", url)], "dUB4OnA6dw==").await;
}

/// D3: a lone user name, which may be a token, is sent with an empty password.
#[tokio::test]
async fn test_check_lone_url_token_is_sent_with_an_empty_password() {
    let url = "https://T0KEN-lone@mirror.corp.invalid/simple";
    assert_login(requirements(), &[("UV_INDEX_URL", url)], "VDBLRU4tbG9uZTo=").await;
}

/// A2.7: netrc, for pip, from `~/.netrc` and from `NETRC`.
#[tokio::test]
async fn test_check_netrc_login_is_sent_for_pip() {
    let sandbox = requirements();
    netrc(&sandbox, NETRC);
    assert_login(sandbox, &[("PIP_INDEX_URL", MIRROR)], NETRC_BASIC).await;

    let sandbox = requirements();
    sandbox.write("home/elsewhere-netrc", NETRC);
    let envs = [
        ("PIP_INDEX_URL", MIRROR),
        ("NETRC", "{root}/home/elsewhere-netrc"),
    ];
    assert_login(sandbox, &envs, NETRC_BASIC).await;
}

/// D3: the `default` netrc entry is honoured.
#[tokio::test]
async fn test_check_netrc_default_entry_is_sent() {
    let sandbox = requirements();
    netrc(&sandbox, "default login netuser password netpass\n");
    assert_login(sandbox, &[("UV_INDEX_URL", MIRROR)], NETRC_BASIC).await;
}

/// D3 order: the URL login comes before netrc.
#[tokio::test]
async fn test_check_url_login_wins_over_netrc() {
    let sandbox = requirements();
    netrc(&sandbox, NETRC);
    assert_login(sandbox, &[("PIP_INDEX_URL", URL_LOGIN)], URL_LOGIN_BASIC).await;
}

/// D3 order: uv's `UV_INDEX_<NAME>_*` settings come before netrc.
#[tokio::test]
async fn test_check_uv_named_index_variables_win_over_netrc() {
    let sandbox = requirements();
    netrc(&sandbox, NETRC);
    let envs = [
        (
            "UV_DEFAULT_INDEX",
            "corp=https://mirror.corp.invalid/simple",
        ),
        ("UV_INDEX_CORP_USERNAME", "tooluser"),
        ("UV_INDEX_CORP_PASSWORD", "toolpass"),
    ];
    assert_login(sandbox, &envs, TOOL_BASIC).await;
}

/// D3 order: PDM's own variables come before netrc.
#[tokio::test]
async fn test_check_pdm_variables_win_over_netrc() {
    let sandbox = pyproject();
    netrc(&sandbox, NETRC);
    let envs = [
        ("PDM_PYPI_URL", MIRROR),
        ("PDM_PYPI_USERNAME", "tooluser"),
        ("PDM_PYPI_PASSWORD", "toolpass"),
    ];
    assert_login(sandbox, &envs, TOOL_BASIC).await;
}

/// D3: netrc is read for the tools that read it, and `pub` does not.
#[tokio::test]
async fn test_check_netrc_login_is_not_sent_to_a_dart_mirror() {
    let sandbox = requirements();
    netrc(&sandbox, NETRC);
    assert_login(sandbox, &[("PIP_INDEX_URL", MIRROR)], NETRC_BASIC).await;

    let mut server = mockito::Server::new_async().await;
    let index = answer(
        &mut server,
        "/mirror.corp.invalid/api/packages/zzcorp",
        Matcher::Missing,
        200,
        r#"{"name":"zzcorp","latest":{"version":"2.0.0"},"versions":[{"version":"2.0.0"}]}"#,
        None,
    )
    .await;
    let sandbox = index_access::batch11::Sandbox::new();
    sandbox.write(
        "project/pubspec.yaml",
        "name: a\ndependencies:\n  zzcorp: \"1.0.0\"\n",
    );
    netrc(&sandbox, NETRC);

    sandbox
        .check(
            &server.url(),
            &[("PUB_HOSTED_URL", "https://mirror.corp.invalid")],
        )
        .await;

    index.assert_async().await;
}

/// D3: `authenticate = "never"` sends no login, also when another tool names the same URL.
#[tokio::test]
async fn test_check_uv_authenticate_never_silences_every_login() {
    let never = format!(
        "[[index]]\nname = \"corp\"\nurl = \"{MIRROR}\"\ndefault = true\nauthenticate = \"never\"\n"
    );
    let control = requirements();
    netrc(&control, NETRC);
    assert_login(control, &[("PIP_INDEX_URL", MIRROR)], NETRC_BASIC).await;

    let sandbox = requirements();
    netrc(&sandbox, NETRC);
    uv_config(&sandbox, &never);
    assert_anonymous(sandbox, &[("PIP_INDEX_URL", MIRROR)]).await;
}

/// D3: `authenticate = "always"` without a login makes no request.
#[tokio::test]
async fn test_check_uv_authenticate_always_without_a_login_sends_nothing() {
    let always = format!(
        "[[index]]\nname = \"corp\"\nurl = \"{MIRROR}\"\ndefault = true\nauthenticate = \"always\"\n"
    );
    let sandbox = requirements();
    netrc(&sandbox, NETRC);
    uv_config(&sandbox, &always);
    assert_login(sandbox, &[], NETRC_BASIC).await;

    let mut server = mockito::Server::new_async().await;
    let public = forbid_public(&mut server).await;
    let index = untouched(&mut server, MIRROR_PAGE).await;
    let sandbox = requirements();
    uv_config(&sandbox, &always);

    let run = sandbox.check(&server.url(), &[]).await;

    index.assert_async().await;
    assert_all(&public).await;
    assert!(run.findings("outdated").is_empty(), "{}", run.all());
}

/// Contract "Netrc": an unreadable netrc does not stop a sole index from being asked.
#[tokio::test]
async fn test_check_malformed_netrc_asks_a_sole_index_without_a_login() {
    let control = requirements();
    netrc(&control, NETRC);
    assert_login(control, &[("PIP_INDEX_URL", MIRROR)], NETRC_BASIC).await;

    let sandbox = requirements();
    netrc(&sandbox, "machine\n\"unterminated");
    assert_anonymous(sandbox, &[("PIP_INDEX_URL", MIRROR)]).await;
}

/// A2.8: an index the manifest declares gets no netrc login, on the same host too.
#[tokio::test]
async fn test_check_workspace_declared_index_never_gets_the_netrc_login() {
    let control = requirements();
    netrc(&control, NETRC);
    assert_login(control, &[("PIP_INDEX_URL", MIRROR)], NETRC_BASIC).await;

    let sandbox = index_access::batch11::Sandbox::new();
    sandbox.write(
        "project/requirements.txt",
        &format!("--index-url {MIRROR}\nzzcorp==1.0.0\n"),
    );
    netrc(&sandbox, NETRC);
    assert_anonymous(sandbox, &[]).await;
}

/// A2.5: a redirect off the origin takes no login with it, because it is not followed.
#[tokio::test]
async fn test_check_login_does_not_follow_a_redirect_off_the_origin() {
    let mut server = mockito::Server::new_async().await;
    let mut elsewhere = mockito::Server::new_async().await;
    let leaked = elsewhere
        .mock("GET", Matcher::Any)
        .expect(0)
        .create_async()
        .await;
    let public = forbid_public(&mut server).await;
    let index = server
        .mock("GET", MIRROR_PAGE)
        .match_header("authorization", basic(URL_LOGIN_BASIC))
        .with_status(302)
        .with_header("location", &format!("{}/stolen", elsewhere.url()))
        .expect_at_least(1)
        .create_async()
        .await;

    let run = requirements()
        .check(&server.url(), &[("PIP_INDEX_URL", URL_LOGIN)])
        .await;

    index.assert_async().await;
    leaked.assert_async().await;
    assert_all(&public).await;
    assert!(run.findings("outdated").is_empty(), "{}", run.all());
}

/// A2.5: a file the index links to on another origin gets no login.
#[tokio::test]
async fn test_check_login_is_not_sent_to_the_origin_of_a_file_link() {
    let mut server = mockito::Server::new_async().await;
    let public = forbid_public(&mut server).await;
    let files = server
        .mock("GET", Matcher::Regex(r"^/files\.corp\.invalid/".into()))
        .match_header("authorization", Matcher::Regex(".+".into()))
        .expect(0)
        .create_async()
        .await;
    let body = "<!DOCTYPE html><html><body>\
        <a href=\"https://files.corp.invalid/zzcorp-1.0.0.tar.gz\" data-core-metadata=\"true\">zzcorp-1.0.0.tar.gz</a>\
        <a href=\"https://files.corp.invalid/zzcorp-2.0.0.tar.gz\" data-core-metadata=\"true\">zzcorp-2.0.0.tar.gz</a>\
        </body></html>";
    let index = answer(
        &mut server,
        MIRROR_PAGE,
        basic(URL_LOGIN_BASIC),
        200,
        body,
        None,
    )
    .await;

    let run = requirements()
        .check(&server.url(), &[("PIP_INDEX_URL", URL_LOGIN)])
        .await;

    index.assert_async().await;
    files.assert_async().await;
    assert_all(&public).await;
    outdated_to(&run, "2.0.0");
}

fn files_containing(dir: &std::path::Path, needles: &[&str]) -> Vec<std::path::PathBuf> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir).expect("read dir").flatten() {
        let path = entry.path();
        if path.is_dir() {
            found.extend(files_containing(&path, needles));
        } else if let Ok(bytes) = std::fs::read(&path) {
            let text = String::from_utf8_lossy(&bytes);
            if needles.iter().any(|needle| text.contains(needle)) {
                found.push(path);
            }
        }
    }
    found
}

/// A2.6: the login is in no output at `trace`, in no report format and in no cache file.
#[tokio::test]
async fn test_check_login_appears_in_no_output_and_no_cache_file() {
    const SECRETS: [&str; 2] = ["s3cr3t", URL_LOGIN_BASIC];
    for (format, status) in [("json", 200), ("sarif", 200), ("table", 200), ("json", 401)] {
        let mut server = mockito::Server::new_async().await;
        let public = forbid_public(&mut server).await;
        let index = answer(
            &mut server,
            MIRROR_PAGE,
            basic(URL_LOGIN_BASIC),
            status,
            &page(&["1.0.0", "2.0.0"]),
            None,
        )
        .await;
        let sandbox = requirements();

        let run = sandbox
            .run(
                &server.url(),
                &[
                    "check",
                    "--format",
                    format,
                    "--cache-persistence",
                    "disk",
                    ".",
                ],
                &[
                    ("PIP_INDEX_URL", URL_LOGIN),
                    ("XDG_CACHE_HOME", "{root}/cache"),
                    ("RUST_LOG", "trace"),
                ],
            )
            .await;

        index.assert_async().await;
        assert_all(&public).await;
        for secret in SECRETS {
            assert!(
                !run.all().contains(secret),
                "{format} {status}: {secret} in {}",
                run.all()
            );
        }
        let leaked = files_containing(&sandbox.root(), &SECRETS);
        assert!(leaked.is_empty(), "{format} {status}: {leaked:?}");
    }
}

/// The one notice of a 401 from the index under `url`.
async fn refusal(url: &str) -> String {
    let mut server = mockito::Server::new_async().await;
    let public = forbid_public(&mut server).await;
    let index = answer(&mut server, MIRROR_PAGE, Matcher::Any, 401, "", None).await;

    let run = requirements()
        .check(
            &server.url(),
            &[("PIP_INDEX_URL", url), ("PIP_KEYRING_PROVIDER", "disabled")],
        )
        .await;

    index.assert_async().await;
    assert_all(&public).await;
    let lines = notices(&run, "PIP_INDEX_URL");
    assert_eq!(lines.len(), 1, "{}", run.all());
    lines.into_iter().next().expect("one line")
}

/// A2.10: the refused-access notice tells "no login found" from "login rejected".
#[tokio::test]
async fn test_check_refusal_notice_tells_a_missing_login_from_a_rejected_one() {
    let missing = refusal(MIRROR).await;
    let rejected = refusal(URL_LOGIN).await;

    assert_ne!(missing, rejected);
    for line in [&missing, &rejected] {
        assert!(!line.contains("credentials are not used"), "{line}");
    }
}

/// D3 and contract "Public PyPI with userinfo": the public index stays public, without the login.
#[tokio::test]
async fn test_check_public_pypi_url_with_userinfo_is_read_anonymously() {
    let mut server = mockito::Server::new_async().await;
    let public = answer(
        &mut server,
        index_access::PUBLIC_PAGE,
        Matcher::Missing,
        200,
        &index_access::public_page(&["1.0.0", "2.0.0"]),
        None,
    )
    .await;

    let run = requirements()
        .check(
            &server.url(),
            &[("PIP_INDEX_URL", "https://u:t0ken@pypi.org/simple")],
        )
        .await;

    public.assert_async().await;
    outdated_to(&run, "2.0.0");
}
