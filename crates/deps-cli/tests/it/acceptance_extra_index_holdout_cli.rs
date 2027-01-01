//! Holdout acceptance tests (tester-owned) for #2667.

#![cfg(all(unix, feature = "test-util", feature = "pypi"))]

#[path = "../common/index_access.rs"]
mod index_access;

use std::os::unix::fs::PermissionsExt;

use index_access::batch11::assert_all;
use index_access::{
    EXTRA, EXTRA_PAGE, MIRROR, MIRROR_PAGE, PUBLIC_PAGE, answer, lists, outdated_to, page,
    pyproject, requirements, untouched, uv_config,
};
use mockito::Matcher;

const YANKED: &str = "<!DOCTYPE html><html><body>\
    <a data-yanked=\"bad\" href=\"zzcorp-1.0.0.tar.gz\">zzcorp-1.0.0.tar.gz</a></body></html>";

/// Contract "Search lookup": a version is yanked only when every index yanks it.
#[tokio::test]
async fn test_check_version_is_yanked_only_when_every_index_yanks_it() {
    let listed = page(&["1.0.0"]);
    for (second, yanked) in [(listed.as_str(), false), (YANKED, true)] {
        let mut server = mockito::Server::new_async().await;
        let primary = answer(&mut server, MIRROR_PAGE, Matcher::Any, 200, YANKED, None).await;
        let extra = answer(&mut server, EXTRA_PAGE, Matcher::Any, 200, second, None).await;

        let run = requirements()
            .check(
                &server.url(),
                &[("PIP_INDEX_URL", MIRROR), ("PIP_EXTRA_INDEX_URL", EXTRA)],
            )
            .await;

        assert_all(&[primary, extra]).await;
        assert_eq!(!run.findings("yanked").is_empty(), yanked, "{}", run.all());
    }
}

/// D4 levels, pip: the variable replaces what `pip.conf` sets for the same key.
#[tokio::test]
async fn test_check_pip_variable_replaces_the_configured_extra_index() {
    const THIRD_PAGE: &str = "/third.corp.invalid/simple/zzcorp/";
    let conf = format!("[global]\nindex-url = {MIRROR}\nextra-index-url = {EXTRA}\n");
    for from_variable in [false, true] {
        let mut server = mockito::Server::new_async().await;
        let primary = lists(&mut server, MIRROR_PAGE, &["1.0.0"]).await;
        let (used, unused, envs) = if from_variable {
            (
                THIRD_PAGE,
                EXTRA_PAGE,
                vec![("PIP_EXTRA_INDEX_URL", "https://third.corp.invalid/simple")],
            )
        } else {
            (EXTRA_PAGE, THIRD_PAGE, vec![])
        };
        let used = lists(&mut server, used, &["3.0.0"]).await;
        let unused = untouched(&mut server, unused).await;
        let sandbox = requirements();
        sandbox.write("home/.pip/pip.conf", &conf);

        let run = sandbox.check(&server.url(), &envs).await;

        assert_all(&[primary, used, unused]).await;
        outdated_to(&run, "3.0.0");
    }
}

/// D4 order, uv: `UV_INDEX` comes before the indexes of `uv.toml`, the default one last.
#[tokio::test]
async fn test_check_uv_variable_index_is_asked_before_the_configured_one() {
    let mut server = mockito::Server::new_async().await;
    let from_variable = lists(&mut server, EXTRA_PAGE, &["1.0.0", "2.0.0"]).await;
    let from_file = untouched(&mut server, MIRROR_PAGE).await;
    let public = untouched(&mut server, PUBLIC_PAGE).await;
    let sandbox = requirements();
    uv_config(
        &sandbox,
        &format!("[[index]]\nname = \"corp\"\nurl = \"{MIRROR}\"\n"),
    );

    let run = sandbox.check(&server.url(), &[("UV_INDEX", EXTRA)]).await;

    assert_all(&[from_variable, from_file, public]).await;
    outdated_to(&run, "2.0.0");
}

/// D4, uv: `extra-index-url` of `uv.toml` is a member before the public index.
#[tokio::test]
async fn test_check_uv_configured_extra_index_url_is_searched_first() {
    let mut server = mockito::Server::new_async().await;
    let extra = answer(&mut server, EXTRA_PAGE, Matcher::Any, 404, "", None).await;
    let public = lists(&mut server, PUBLIC_PAGE, &["1.0.0", "2.0.0"]).await;
    let sandbox = requirements();
    uv_config(&sandbox, &format!("extra-index-url = [\"{EXTRA}\"]\n"));

    let run = sandbox.check(&server.url(), &[]).await;

    assert_all(&[extra, public]).await;
    outdated_to(&run, "2.0.0");
}

/// Contract `IndexSearch::new`: equal members collapse, so one index is asked once.
#[tokio::test]
async fn test_check_extra_index_equal_to_the_index_is_asked_once() {
    let mut server = mockito::Server::new_async().await;
    let only = answer(
        &mut server,
        MIRROR_PAGE,
        Matcher::Any,
        200,
        &page(&["1.0.0", "2.0.0"]),
        Some(1),
    )
    .await;
    let public = untouched(&mut server, PUBLIC_PAGE).await;

    let run = requirements()
        .check(
            &server.url(),
            &[("PIP_INDEX_URL", MIRROR), ("PIP_EXTRA_INDEX_URL", MIRROR)],
        )
        .await;

    assert_all(&[only, public]).await;
    outdated_to(&run, "2.0.0");
}

/// A2.17: no lock tool runs when an updated pin names a searched dependency.
#[tokio::test]
async fn test_update_never_runs_a_lock_tool_for_a_searched_package() {
    for variable in ["PIP_EXTRA_INDEX_URL", "UV_INDEX"] {
        let mut server = mockito::Server::new_async().await;
        let _extra = lists(&mut server, EXTRA_PAGE, &["1.0.0", "2.0.0"]).await;
        let _public = lists(&mut server, PUBLIC_PAGE, &["1.0.0"]).await;
        let sandbox = pyproject();
        sandbox.write(
            "project/uv.lock",
            "version = 1\n\n[[package]]\nname = \"zzcorp\"\nversion = \"1.0.0\"\n",
        );
        sandbox.write(
            "bin/uv",
            "#!/bin/sh\nprintf 'ran\\n' >> \"$(dirname \"$0\")/calls\"\n",
        );
        std::fs::set_permissions(
            sandbox.path("bin/uv"),
            std::fs::Permissions::from_mode(0o755),
        )
        .expect("chmod");

        let run = sandbox
            .run(
                &server.url(),
                &[
                    "update",
                    "--format",
                    "json",
                    "--lockfile",
                    "regenerate",
                    "--cache-persistence",
                    "memory",
                    "--cooldown",
                    "0",
                    "pyproject.toml",
                ],
                &[(variable, EXTRA), ("PATH", "{root}/bin:/usr/bin:/bin")],
            )
            .await;

        assert!(
            sandbox.read("project/pyproject.toml").contains("2.0.0"),
            "{}",
            run.all()
        );
        assert!(!sandbox.path("bin/calls").exists(), "{}", run.all());
        assert!(run.stdout.contains("operator-index"), "{}", run.all());
    }
}
