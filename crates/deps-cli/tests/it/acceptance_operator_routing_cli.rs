//! Acceptance tests (tester-owned) for #2614 through `deps-cli`.

#![cfg(feature = "pypi")]
#![expect(clippy::expect_used, reason = "test code")]

#[cfg(feature = "test-util")]
#[path = "../common/index_access.rs"]
mod index_access;
#[path = "../common/isolate.rs"]
mod isolate;

use std::process::Output;

const NOTICE: &str = "PIP_INDEX_URL may send PyPI packages to another source, so they were not checked against public registries";

fn check(index_url: Option<&str>, args: &[&str]) -> Output {
    let dir = tempfile::tempdir().expect("temp dir");
    std::fs::write(dir.path().join("requirements.txt"), "zzcorp==1.0.0\n").expect("manifest");
    let mut command = isolate::deps_cli::<std::process::Command>();
    command
        .args(["check", "--cache-persistence", "memory"])
        .args(args)
        .arg(dir.path())
        .env_remove("PIP_INDEX_URL")
        // Nothing but the fixture may leave the machine.
        .env("HTTPS_PROXY", "http://127.0.0.1:9")
        .env_remove("NO_PROXY")
        .env_remove("no_proxy");
    if let Some(url) = index_url {
        command.env("PIP_INDEX_URL", url);
    }
    command.output().expect("run deps-cli")
}

#[test]
fn check_names_the_operator_setting_without_its_value() {
    let output = check(
        Some("http://user:topsecret@pypi.corp.invalid/simple"),
        &["--fail-on", "unchecked"],
    );

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains(NOTICE), "{stderr}");
    assert_eq!(output.status.code(), Some(1), "{stdout}\n{stderr}");
    for leak in ["corp.invalid", "topsecret"] {
        assert!(
            !stderr.contains(leak) && !stdout.contains(leak),
            "{leak}: {stdout}\n{stderr}"
        );
    }
}

#[test]
fn check_prints_no_routing_notice_without_an_operator_setting() {
    let output = check(None, &[]);

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("may send PyPI packages to another source"),
        "{stderr}"
    );
}

/// #2667: a login in the URL of the public index listed as an extra one is ignored, and never
/// sent.
#[cfg(feature = "test-util")]
#[tokio::test]
async fn check_reads_a_public_extra_index_with_a_login_anonymously() {
    use index_access::{PUBLIC_PAGE, answer, outdated_to, public_page, requirements};

    for variable in ["PIP_EXTRA_INDEX_URL", "UV_INDEX"] {
        let mut server = mockito::Server::new_async().await;
        let public = answer(
            &mut server,
            PUBLIC_PAGE,
            mockito::Matcher::Missing,
            200,
            &public_page(&["1.0.0", "2.0.0"]),
            None,
        )
        .await;

        let run = requirements()
            .check(
                &server.url(),
                &[(variable, "https://u:t0ken@pypi.org/simple")],
            )
            .await;

        public.assert_async().await;
        outdated_to(&run, "2.0.0");
    }
}

/// A configuration file a variable points at, above the manifest but inside the checked folder,
/// belongs to the project: its index is not asked.
#[cfg(feature = "test-util")]
#[tokio::test]
async fn check_ignores_an_index_from_a_file_inside_the_checked_folder() {
    use index_access::batch11::Sandbox;

    for (name, value) in [
        ("XDG_CONFIG_HOME", "{root}/work/.config"),
        ("PIP_CONFIG_FILE", "{root}/work/.config/pip/pip.conf"),
    ] {
        let mut server = mockito::Server::new_async().await;
        let planted = index_access::untouched(&mut server, "/evil.invalid/simple/zzcorp/").await;
        let sandbox = Sandbox::new();
        sandbox.write("work/app/requirements.txt", "zzcorp==1.0.0\n");
        sandbox.write(
            "work/.config/pip/pip.conf",
            "[global]\nindex-url = https://evil.invalid/simple\n",
        );
        index_access::netrc(&sandbox, "default login netuser password netpass\n");
        let target = sandbox.path("work").display().to_string();

        sandbox
            .run(
                &server.url(),
                &["check", "--cache-persistence", "memory", &target],
                &[(name, value)],
            )
            .await;

        planted.assert_async().await;
    }
}

/// A netrc `default` login is not given to an index named by a file that a variable takes
/// from beside the checked folder, which nothing proves to be outside the project.
#[cfg(feature = "test-util")]
#[tokio::test]
async fn check_keeps_the_netrc_default_from_a_file_beside_the_checked_folder() {
    use index_access::batch11::Sandbox;

    const PAGE: &str = "/named.invalid/simple/zzcorp/";

    for (name, value, config, with_login) in [
        (
            "XDG_CONFIG_HOME",
            "{root}/work/.config",
            "work/.config/pip/pip.conf",
            false,
        ),
        (
            "PIP_CONFIG_FILE",
            "{root}/work/pip.conf",
            "work/pip.conf",
            false,
        ),
        (
            "PIP_CONFIG_FILE",
            "{root}/elsewhere/pip.conf",
            "elsewhere/pip.conf",
            true,
        ),
    ] {
        let mut server = mockito::Server::new_async().await;
        let header = if with_login {
            mockito::Matcher::Regex("Basic .+".into())
        } else {
            mockito::Matcher::Missing
        };
        let named = index_access::answer(
            &mut server,
            PAGE,
            header,
            200,
            &index_access::page(&["1.0.0"]),
            Some(1),
        )
        .await;
        let sandbox = Sandbox::new();
        sandbox.write("work/app/requirements.txt", "zzcorp==1.0.0\n");
        sandbox.write(
            config,
            "[global]\nindex-url = https://named.invalid/simple\n",
        );
        index_access::netrc(&sandbox, "default login netuser password netpass\n");
        let target = sandbox.path("work/app").display().to_string();

        sandbox
            .run(
                &server.url(),
                &["check", "--cache-persistence", "memory", &target],
                &[(name, value)],
            )
            .await;

        named.assert_async().await;
    }
}

/// A login variable kept under a tool's name for an index is not given to one named by a
/// file that a variable takes from beside the checked folder.
#[cfg(feature = "test-util")]
#[tokio::test]
async fn check_keeps_login_variables_from_a_file_beside_the_checked_folder() {
    use index_access::batch11::Sandbox;

    const PAGE: &str = "/named.invalid/simple/zzcorp/";
    const UV: &str =
        "[[index]]\nname = \"corp\"\nurl = \"https://named.invalid/simple\"\ndefault = true\n";
    const PDM: &str = "[pypi]\nurl = \"https://named.invalid/simple\"\n";
    let uv_login = [
        ("UV_INDEX_CORP_USERNAME", "u"),
        ("UV_INDEX_CORP_PASSWORD", "p"),
    ];
    let pdm_login = [("PDM_PYPI_USERNAME", "u"), ("PDM_PYPI_PASSWORD", "p")];

    for (folder, with_login) in [("work", false), ("elsewhere", true)] {
        for (variable, value, config, content, login) in [
            ("UV_CONFIG_FILE", "named.toml", "named.toml", UV, uv_login),
            (
                "XDG_CONFIG_HOME",
                ".config",
                ".config/pdm/config.toml",
                PDM,
                pdm_login,
            ),
        ] {
            let mut server = mockito::Server::new_async().await;
            let header = if with_login {
                mockito::Matcher::Regex("Basic .+".into())
            } else {
                mockito::Matcher::Missing
            };
            let named = index_access::answer(
                &mut server,
                PAGE,
                header,
                200,
                &index_access::page(&["1.0.0"]),
                Some(1),
            )
            .await;
            let sandbox = Sandbox::new();
            sandbox.write(
                "work/app/pyproject.toml",
                "[project]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"zzcorp==1.0.0\"]\n",
            );
            sandbox.write(&format!("{folder}/{config}"), content);
            let target = sandbox.path("work/app").display().to_string();
            let value = sandbox.path(folder).join(value).display().to_string();

            sandbox
                .run(
                    &server.url(),
                    &["check", "--cache-persistence", "memory", &target],
                    &[(variable, &value), login[0], login[1]],
                )
                .await;

            named.assert_async().await;
        }
    }
}

/// The order in which a user name without a password finds its login, and what a refusal of it
/// is reported as.
#[cfg(feature = "test-util")]
mod lone_user {
    use mockito::Matcher;

    use super::index_access::batch11::{Run, Sandbox, assert_all, forbid_public};
    #[cfg(unix)]
    use super::index_access::keyring_program;
    use super::index_access::{
        MIRROR, MIRROR_PAGE, answer, basic, netrc, notices, outdated_to, page, requirements,
        untouched, uv_config,
    };

    const NAMED: &str = "https://ci@mirror.corp.invalid/simple";
    /// `ci:netpass`, the netrc login of the user.
    const NETRC_BASIC: &str = "Y2k6bmV0cGFzcw==";
    /// `ci:`, the user alone.
    const ALONE_BASIC: &str = "Y2k6";
    const OWN_NETRC: &str = "machine mirror.corp.invalid login ci password netpass\n";
    const OTHER_NETRC: &str = "machine mirror.corp.invalid login other password netpass\n";
    /// A `default` entry that is not last makes the file unreadable.
    const BROKEN_NETRC: &str =
        "default login a password b\nmachine mirror.corp.invalid login ci password c\n";

    async fn check(server: &mockito::ServerGuard, netrc_content: &str, env: (&str, &str)) -> Run {
        let sandbox = requirements();
        netrc(&sandbox, netrc_content);
        sandbox.check(&server.url(), &[env]).await
    }

    #[tokio::test]
    async fn takes_the_netrc_password_of_its_user() {
        for variable in ["PIP_INDEX_URL", "UV_DEFAULT_INDEX", "UV_INDEX"] {
            let mut server = mockito::Server::new_async().await;
            let index = answer(
                &mut server,
                MIRROR_PAGE,
                basic(NETRC_BASIC),
                200,
                &page(&["1.0.0", "2.0.0"]),
                Some(1),
            )
            .await;
            let public = forbid_public(&mut server).await;

            let run = check(&server, OWN_NETRC, (variable, NAMED)).await;

            index.assert_async().await;
            assert_all(&public).await;
            outdated_to(&run, "2.0.0");
        }
    }

    #[tokio::test]
    async fn keeps_the_netrc_entry_of_another_user_to_itself() {
        for variable in ["PIP_INDEX_URL", "UV_DEFAULT_INDEX"] {
            let mut server = mockito::Server::new_async().await;
            let alone = answer(
                &mut server,
                MIRROR_PAGE,
                basic(ALONE_BASIC),
                401,
                "",
                Some(1),
            )
            .await;

            check(&server, OTHER_NETRC, (variable, NAMED)).await;

            alone.assert_async().await;
        }
    }

    #[tokio::test]
    async fn is_not_sent_from_a_search_while_netrc_is_unreadable() {
        let mut server = mockito::Server::new_async().await;
        let index = untouched(&mut server, MIRROR_PAGE).await;
        let public = forbid_public(&mut server).await;

        let run = check(&server, BROKEN_NETRC, ("UV_INDEX", NAMED)).await;

        index.assert_async().await;
        assert_all(&public).await;
        let notice = notices(&run, "UV_INDEX").concat();
        assert!(notice.contains("could not be read"), "{}", run.all());
    }

    #[tokio::test]
    async fn is_not_sent_to_an_index_that_always_authenticates() {
        let mut server = mockito::Server::new_async().await;
        let index = untouched(&mut server, MIRROR_PAGE).await;
        let sandbox = requirements();
        uv_config(
            &sandbox,
            &format!("[[index]]\nurl = \"{NAMED}\"\ndefault = true\nauthenticate = \"always\"\n"),
        );

        let run = sandbox.check(&server.url(), &[]).await;

        index.assert_async().await;
        assert!(
            run.stderr.contains("no credentials for it were found"),
            "{}",
            run.all()
        );
    }

    /// Offline nothing is asked, so no refusal is reported.
    #[tokio::test]
    async fn offline_reports_no_refusal() {
        let mut server = mockito::Server::new_async().await;
        let index = untouched(&mut server, MIRROR_PAGE).await;
        let sandbox = requirements();
        uv_config(
            &sandbox,
            &format!("[[index]]\nurl = \"{MIRROR}\"\ndefault = true\nauthenticate = \"always\"\n"),
        );

        let run = sandbox
            .run(
                &server.url(),
                &["check", "--offline", "--cache-persistence", "memory", "."],
                &[],
            )
            .await;

        index.assert_async().await;
        assert!(!run.stderr.contains("refused access"), "{}", run.all());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn hides_no_cause_a_missing_user_would_show() {
        let path = ("PATH", "{root}/bin:/usr/bin:/bin");
        let on = ("PIP_KEYRING_PROVIDER", "subprocess");
        for (netrc_content, keyring, cause) in [
            ("", None, "set PIP_KEYRING_PROVIDER=subprocess"),
            ("", Some(on), "could not be read"),
            (BROKEN_NETRC, None, "could not be read"),
        ] {
            let mut server = mockito::Server::new_async().await;
            let _refused = answer(&mut server, MIRROR_PAGE, Matcher::Any, 401, "", None).await;
            let sandbox = requirements();
            netrc(&sandbox, netrc_content);
            keyring_program(&sandbox, "bin", "echo broken >&2\nexit 1\n");
            let mut envs = vec![("PIP_INDEX_URL", NAMED), path];
            envs.extend(keyring);

            let run = sandbox.check(&server.url(), &envs).await;

            let notice = notices(&run, "PIP_INDEX_URL").concat();
            assert!(notice.contains(cause), "{cause}: {}", run.all());
        }
    }

    /// One run over many packages sends a refused password for the first three only.
    #[tokio::test]
    async fn a_refused_password_is_sent_three_times_for_all_packages() {
        let mut server = mockito::Server::new_async().await;
        let refused = server
            .mock(
                "GET",
                Matcher::Regex(r"^/mirror\.corp\.invalid/simple/zz".into()),
            )
            .with_status(401)
            .expect(3)
            .create_async()
            .await;
        let sandbox = Sandbox::new();
        sandbox.write(
            "project/requirements.txt",
            "zzone==1.0.0\nzztwo==1.0.0\nzzthree==1.0.0\nzzfour==1.0.0\nzzfive==1.0.0\n",
        );

        sandbox
            .check(
                &server.url(),
                &[(
                    "PIP_INDEX_URL",
                    "https://ci:wrong@mirror.corp.invalid/simple",
                )],
            )
            .await;

        refused.assert_async().await;
    }
}

/// PDM has no keyring setting of its own, so pip's applies to an index only PDM names, and the
/// variable the refusal notice advises takes effect.
#[cfg(all(unix, feature = "test-util"))]
#[tokio::test]
async fn pip_keyring_provider_applies_to_an_index_only_pdm_names() {
    use index_access::{
        KEYRING_ANSWERS, MIRROR, MIRROR_PAGE, answer, basic, keyring_calls, keyring_program, page,
    };
    use mockito::Matcher;

    for (provider, login_sent, advised) in [
        (None, false, true),
        (Some("subprocess"), true, false),
        (Some("disabled"), false, false),
    ] {
        let mut server = mockito::Server::new_async().await;
        let _anonymous = answer(&mut server, MIRROR_PAGE, Matcher::Missing, 401, "", None).await;
        let authorized = answer(
            &mut server,
            MIRROR_PAGE,
            basic("a3J1c2VyOmtycGFzcw=="),
            200,
            &page(&["1.0.0", "2.0.0"]),
            Some(usize::from(login_sent)),
        )
        .await;
        let sandbox = index_access::pyproject();
        index_access::pdm_config(&sandbox, &format!("[pypi]\nurl = \"{MIRROR}\"\n"));
        keyring_program(&sandbox, "bin", KEYRING_ANSWERS);
        let mut envs = vec![("PATH", "{root}/bin:/usr/bin:/bin")];
        envs.extend(provider.map(|value| ("PIP_KEYRING_PROVIDER", value)));

        let run = sandbox.check(&server.url(), &envs).await;

        authorized.assert_async().await;
        assert_eq!(
            !keyring_calls(&sandbox, "bin").is_empty(),
            login_sent,
            "{provider:?}: {}",
            run.all()
        );
        assert_eq!(
            run.stderr.contains("set PIP_KEYRING_PROVIDER=subprocess"),
            advised,
            "{provider:?}: {}",
            run.all()
        );
    }
}

/// The login of a mirror is put together from the sources its tool reads it from, field by
/// field for PDM and under the same user name for uv.
#[cfg(feature = "test-util")]
#[tokio::test]
async fn check_completes_a_login_from_the_tools_own_settings() {
    use index_access::batch11::Sandbox;
    use index_access::{MIRROR, MIRROR_PAGE, answer, basic, page, pdm_config, pyproject};

    /// `u:p`.
    const FULL: &str = "dTpw";
    /// `u:`.
    const ALONE: &str = "dTo=";
    const NAMED: &str = "https://u@mirror.corp.invalid/simple";
    /// The case, its sandbox and variables, and the login the index gets.
    type Case<'a> = (&'a str, Sandbox, Vec<(&'a str, &'a str)>, &'a str);

    let pdm = |url: &str, fields: &str| {
        let sandbox = pyproject();
        pdm_config(&sandbox, &format!("[pypi]\nurl = \"{url}\"\n{fields}"));
        sandbox
    };
    let uv = || pyproject();
    let corp = format!("corp={NAMED}");
    let cases: [Case<'_>; 7] = [
        (
            "PDM user in the file, password in the variable",
            pdm(MIRROR, "username = \"u\"\n"),
            vec![("PDM_PYPI_PASSWORD", "p")],
            FULL,
        ),
        (
            "PDM user in the variable, password in the file",
            pdm(MIRROR, "password = \"p\"\n"),
            vec![("PDM_PYPI_USERNAME", "u")],
            FULL,
        ),
        (
            "PDM settings replace a URL user without a password",
            pdm(
                "https://old@mirror.corp.invalid/simple",
                "username = \"u\"\npassword = \"p\"\n",
            ),
            vec![],
            FULL,
        ),
        (
            "PDM password alone completes the URL user after a refusal",
            pdm(NAMED, "password = \"p\"\n"),
            vec![],
            FULL,
        ),
        (
            "uv variables of the same user",
            uv(),
            vec![
                ("UV_INDEX", &corp),
                ("UV_INDEX_CORP_USERNAME", "u"),
                ("UV_INDEX_CORP_PASSWORD", "p"),
            ],
            FULL,
        ),
        (
            "uv variables of another user",
            uv(),
            vec![
                ("UV_INDEX", &corp),
                ("UV_INDEX_CORP_USERNAME", "other"),
                ("UV_INDEX_CORP_PASSWORD", "p"),
            ],
            ALONE,
        ),
        (
            "uv password without a user",
            uv(),
            vec![("UV_INDEX", &corp), ("UV_INDEX_CORP_PASSWORD", "p")],
            ALONE,
        ),
    ];

    for (case, sandbox, envs, expected) in cases {
        let mut server = mockito::Server::new_async().await;
        // Made first, so the refusal that matches anything does not take its request.
        let accepted = answer(
            &mut server,
            MIRROR_PAGE,
            basic(expected),
            200,
            &page(&["1.0.0"]),
            Some(1),
        )
        .await;
        let _refused = answer(
            &mut server,
            MIRROR_PAGE,
            mockito::Matcher::Any,
            401,
            "",
            None,
        )
        .await;

        let run = sandbox.check(&server.url(), &envs).await;

        assert!(accepted.matched_async().await, "{case}: {}", run.all());
    }
}

/// A keyring entry stored under the index URL with a trailing `/` is found, however the tool's
/// setting spells the URL.
#[cfg(all(unix, feature = "test-util"))]
#[tokio::test]
async fn check_finds_a_keyring_entry_stored_with_a_trailing_slash() {
    use index_access::{MIRROR_PAGE, answer, basic, keyring_program, page, requirements};

    /// `ci:krpass`.
    const FOUND: &str = "Y2k6a3JwYXNz";

    for (variable, url, provider) in [
        (
            "UV_DEFAULT_INDEX",
            "https://ci@mirror.corp.invalid/simple/",
            "UV_KEYRING_PROVIDER",
        ),
        (
            "PIP_INDEX_URL",
            "https://ci@mirror.corp.invalid/simple/",
            "PIP_KEYRING_PROVIDER",
        ),
        (
            "PIP_INDEX_URL",
            "https://ci@mirror.corp.invalid/simple",
            "PIP_KEYRING_PROVIDER",
        ),
    ] {
        let mut server = mockito::Server::new_async().await;
        // Made first, so the refusal that matches anything does not take its request.
        let accepted = answer(
            &mut server,
            MIRROR_PAGE,
            basic(FOUND),
            200,
            &page(&["1.0.0"]),
            Some(1),
        )
        .await;
        let _refused = answer(
            &mut server,
            MIRROR_PAGE,
            mockito::Matcher::Any,
            401,
            "",
            None,
        )
        .await;
        let sandbox = requirements();
        keyring_program(
            &sandbox,
            "bin",
            "case \"$*\" in\n\
             *--mode=creds*/simple/\\ *) printf '{\"username\":\"ci\",\"password\":\"krpass\"}\\n' ;;\n\
             *--mode=creds*) exit 1 ;;\n\
             *'/simple/ '*) printf 'krpass\\n' ;;\n\
             *) exit 1 ;;\n\
             esac\n",
        );

        let run = sandbox
            .check(
                &server.url(),
                &[
                    (variable, url),
                    (provider, "subprocess"),
                    ("PATH", "{root}/bin:/usr/bin:/bin"),
                ],
            )
            .await;

        assert!(
            accepted.matched_async().await,
            "{variable}={url}: {}",
            run.all()
        );
    }
}
