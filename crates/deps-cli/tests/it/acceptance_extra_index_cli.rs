//! Acceptance tests (tester-owned) for #2667 through `deps-cli`: which indexes are asked about a
//! name when the operator configured several.

#![cfg(all(feature = "test-util", feature = "pypi"))]

#[path = "../common/index_access.rs"]
mod index_access;

use index_access::batch11::{Sandbox, assert_all};
use index_access::{
    EXTRA, EXTRA_PAGE, MIRROR, MIRROR_PAGE, PUBLIC_PAGE, answer, lists, notices, outdated_to, page,
    pdm_config, pyproject, requirements, untouched, uv_config,
};
use mockito::{Matcher, ServerGuard};

const THIRD: &str = "https://third.corp.invalid/simple";
const THIRD_PAGE: &str = "/third.corp.invalid/simple/zzcorp/";

async fn no_advisory_services(server: &mut ServerGuard) -> Vec<mockito::Mock> {
    let mut mocks = Vec::new();
    for method in ["GET", "POST"] {
        mocks.push(
            server
                .mock(
                    method,
                    Matcher::Regex(r"^/api\.(osv|deps)\.dev/".to_string()),
                )
                .expect(0)
                .create_async()
                .await,
        );
    }
    mocks
}

/// D4, pip: `index-url` and every extra index are asked, the highest version wins, and the public
/// index is replaced.
#[tokio::test]
async fn test_check_pip_asks_every_index_and_takes_the_highest_version() {
    let mut server = mockito::Server::new_async().await;
    let primary = lists(&mut server, MIRROR_PAGE, &["1.0.0", "2.0.0"]).await;
    let extra = lists(&mut server, EXTRA_PAGE, &["1.0.0", "3.0.0"]).await;
    let public = untouched(&mut server, PUBLIC_PAGE).await;

    let run = requirements()
        .check(
            &server.url(),
            &[("PIP_INDEX_URL", MIRROR), ("PIP_EXTRA_INDEX_URL", EXTRA)],
        )
        .await;

    assert_all(&[primary, extra, public]).await;
    outdated_to(&run, "3.0.0");
}

/// D4, pip: without `index-url` the public index is a member.
#[tokio::test]
async fn test_check_pip_extra_index_keeps_the_public_index() {
    let mut server = mockito::Server::new_async().await;
    let public = lists(&mut server, PUBLIC_PAGE, &["1.0.0", "4.0.0"]).await;
    let extra = lists(&mut server, EXTRA_PAGE, &["1.0.0", "3.0.0"]).await;
    let third = lists(&mut server, THIRD_PAGE, &["2.0.0"]).await;
    let advisories = no_advisory_services(&mut server).await;
    let both = format!("{EXTRA} {THIRD}");

    let run = requirements()
        .check(&server.url(), &[("PIP_EXTRA_INDEX_URL", &both)])
        .await;

    assert_all(&[public, extra, third]).await;
    assert_all(&advisories).await;
    outdated_to(&run, "4.0.0");
    assert!(run.all().contains("not verified"), "{}", run.all());
}

/// D4, pip: one member that fails ends the lookup with no versions and a notice.
#[tokio::test]
async fn test_check_pip_one_failing_index_gives_no_versions() {
    for status in [401, 500] {
        let mut server = mockito::Server::new_async().await;
        let primary = lists(&mut server, MIRROR_PAGE, &["1.0.0", "2.0.0"]).await;
        let extra = answer(&mut server, EXTRA_PAGE, Matcher::Any, status, "", None).await;

        let run = requirements()
            .check(
                &server.url(),
                &[("PIP_INDEX_URL", MIRROR), ("PIP_EXTRA_INDEX_URL", EXTRA)],
            )
            .await;

        assert_all(&[primary, extra]).await;
        assert!(run.findings("outdated").is_empty(), "{}", run.all());
        assert!(!notices(&run, "PIP_").is_empty(), "{status}: {}", run.all());
    }
}

/// D4: an S3 `AccessDenied` is a miss for pip (#2380) and ends the search for uv.
#[tokio::test]
async fn test_check_s3_access_denied_is_a_miss_for_pip_only() {
    const DENIED: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
        <Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>";

    let mut server = mockito::Server::new_async().await;
    let extra = answer(&mut server, EXTRA_PAGE, Matcher::Any, 403, DENIED, None).await;
    let public = lists(&mut server, PUBLIC_PAGE, &["1.0.0", "2.0.0"]).await;
    let run = requirements()
        .check(&server.url(), &[("PIP_EXTRA_INDEX_URL", EXTRA)])
        .await;
    assert_all(&[extra, public]).await;
    outdated_to(&run, "2.0.0");

    let mut server = mockito::Server::new_async().await;
    let extra = answer(&mut server, EXTRA_PAGE, Matcher::Any, 403, DENIED, None).await;
    let public = untouched(&mut server, PUBLIC_PAGE).await;
    let run = requirements()
        .check(&server.url(), &[("UV_INDEX", EXTRA)])
        .await;
    assert_all(&[extra, public]).await;
    assert!(run.findings("outdated").is_empty(), "{}", run.all());
}

/// D4, uv: the first index that has the package answers; no later one is asked.
#[tokio::test]
async fn test_check_uv_stops_at_the_first_index_with_the_package() {
    let mut server = mockito::Server::new_async().await;
    let first = lists(&mut server, EXTRA_PAGE, &["1.0.0", "2.0.0"]).await;
    let second = untouched(&mut server, THIRD_PAGE).await;
    let public = untouched(&mut server, PUBLIC_PAGE).await;
    let both = format!("{EXTRA} {THIRD}");

    let run = requirements()
        .check(&server.url(), &[("UV_INDEX", &both)])
        .await;

    assert_all(&[first, second, public]).await;
    outdated_to(&run, "2.0.0");
}

/// D4, uv: a 404 moves to the next index, the public one last.
#[tokio::test]
async fn test_check_uv_asks_the_next_index_after_a_404() {
    let mut server = mockito::Server::new_async().await;
    let first = answer(&mut server, EXTRA_PAGE, Matcher::Any, 404, "", None).await;
    let second = answer(&mut server, THIRD_PAGE, Matcher::Any, 404, "", None).await;
    let public = lists(&mut server, PUBLIC_PAGE, &["1.0.0", "2.0.0"]).await;
    let both = format!("{EXTRA} {THIRD}");

    let run = requirements()
        .check(&server.url(), &[("UV_INDEX", &both)])
        .await;

    assert_all(&[first, second, public]).await;
    outdated_to(&run, "2.0.0");
}

/// A2.12: every other answer ends the search, and pypi.org never hears the name.
#[tokio::test]
async fn test_check_uv_any_other_answer_ends_the_search() {
    let empty = page(&[]);
    for (status, body) in [(200, empty.as_str()), (401, ""), (403, ""), (500, "")] {
        let mut server = mockito::Server::new_async().await;
        let first = answer(&mut server, EXTRA_PAGE, Matcher::Any, status, body, None).await;
        let second = untouched(&mut server, THIRD_PAGE).await;
        let public = untouched(&mut server, PUBLIC_PAGE).await;
        let both = format!("{EXTRA} {THIRD}");

        let run = requirements()
            .check(&server.url(), &[("UV_INDEX", &both)])
            .await;

        assert_all(&[first, second, public]).await;
        assert!(
            run.findings("outdated").is_empty(),
            "{status}: {}",
            run.all()
        );
    }
}

/// D4, uv: its own exception, a 403 from `download.pytorch.org` counts as a 404.
#[tokio::test]
async fn test_check_uv_pytorch_403_moves_to_the_next_index() {
    let mut server = mockito::Server::new_async().await;
    let torch = answer(
        &mut server,
        "/download.pytorch.org/whl/cpu/zzcorp/",
        Matcher::Any,
        403,
        "",
        None,
    )
    .await;
    let public = lists(&mut server, PUBLIC_PAGE, &["1.0.0", "2.0.0"]).await;

    let run = requirements()
        .check(
            &server.url(),
            &[("UV_INDEX", "https://download.pytorch.org/whl/cpu")],
        )
        .await;

    assert_all(&[torch, public]).await;
    outdated_to(&run, "2.0.0");
}

/// D4: the accepted `[[index]]` keys keep the index usable, anything else leaves the packages
/// unresolved.
#[tokio::test]
async fn test_check_uv_index_keys_outside_the_accepted_set_leave_packages_unresolved() {
    let table = format!("[[index]]\nname = \"corp\"\nurl = \"{EXTRA}\"\n");
    let mut server = mockito::Server::new_async().await;
    let extra = lists(&mut server, EXTRA_PAGE, &["1.0.0", "2.0.0"]).await;
    let sandbox = requirements();
    uv_config(
        &sandbox,
        &format!(
            "{table}format = \"simple\"\npublish-url = \"https://up.corp.invalid\"\ncache-control = {{ api = \"no-cache\" }}\n"
        ),
    );
    let run = sandbox.check(&server.url(), &[]).await;
    extra.assert_async().await;
    outdated_to(&run, "2.0.0");

    for key in [
        "format = \"flat\"",
        "ignore-error-codes = [404]",
        "some-future-key = true",
    ] {
        let mut server = mockito::Server::new_async().await;
        let extra = untouched(&mut server, EXTRA_PAGE).await;
        let public = untouched(&mut server, PUBLIC_PAGE).await;
        let sandbox = requirements();
        uv_config(&sandbox, &format!("{table}{key}\n"));

        let run = sandbox.check(&server.url(), &[]).await;

        assert_all(&[extra, public]).await;
        assert!(run.findings("outdated").is_empty(), "{key}: {}", run.all());
    }
}

/// D4: an `explicit = true` index is no member for other packages.
#[tokio::test]
async fn test_check_uv_explicit_index_is_not_a_member() {
    let mut server = mockito::Server::new_async().await;
    let first = answer(&mut server, THIRD_PAGE, Matcher::Any, 404, "", None).await;
    let primary = lists(&mut server, MIRROR_PAGE, &["1.0.0", "2.0.0"]).await;
    let explicit = untouched(&mut server, EXTRA_PAGE).await;
    let public = untouched(&mut server, PUBLIC_PAGE).await;
    let sandbox = requirements();
    uv_config(
        &sandbox,
        &format!("[[index]]\nname = \"pinned\"\nurl = \"{EXTRA}\"\nexplicit = true\n"),
    );

    let run = sandbox
        .check(
            &server.url(),
            &[("UV_DEFAULT_INDEX", MIRROR), ("UV_INDEX", THIRD)],
        )
        .await;

    assert_all(&[first, primary, explicit, public]).await;
    outdated_to(&run, "2.0.0");
}

/// D4, PDM: `pypi.url` and the stored indexes are all asked, and the public one is replaced.
#[tokio::test]
async fn test_check_pdm_asks_every_stored_index() {
    let config = format!("[pypi]\nurl = \"{MIRROR}\"\n[pypi.corp]\nurl = \"{EXTRA}\"\n");
    let mut server = mockito::Server::new_async().await;
    let primary = lists(&mut server, MIRROR_PAGE, &["1.0.0", "2.0.0"]).await;
    let extra = lists(&mut server, EXTRA_PAGE, &["3.0.0"]).await;
    let public = untouched(&mut server, PUBLIC_PAGE).await;
    let sandbox = pyproject();
    pdm_config(&sandbox, &config);

    let run = sandbox.check(&server.url(), &[]).await;

    assert_all(&[primary, extra, public]).await;
    outdated_to(&run, "3.0.0");
}

/// D4, PDM: `pypi.ignore_stored_index = true` leaves the packages unresolved: no index, the
/// public one included, hears their names, and a notice says why.
#[tokio::test]
async fn test_check_pdm_ignore_stored_index_leaves_packages_unresolved() {
    let config = format!(
        "[pypi]\nurl = \"{MIRROR}\"\nignore_stored_index = true\n[pypi.corp]\nurl = \"{EXTRA}\"\n"
    );
    let mut server = mockito::Server::new_async().await;
    let primary = untouched(&mut server, MIRROR_PAGE).await;
    let extra = untouched(&mut server, EXTRA_PAGE).await;
    let public = untouched(&mut server, PUBLIC_PAGE).await;
    let sandbox = pyproject();
    pdm_config(&sandbox, &config);

    let run = sandbox.check(&server.url(), &[]).await;

    assert_all(&[primary, extra, public]).await;
    assert!(run.findings("outdated").is_empty(), "{}", run.all());
    assert!(
        !notices(&run, "PDM configuration").is_empty(),
        "{}",
        run.all()
    );
}

/// D4 "Agreement between tools": the same extra index under pip and uv is two different searches.
#[tokio::test]
async fn test_check_pip_and_uv_searches_that_differ_leave_packages_unresolved() {
    let mut server = mockito::Server::new_async().await;
    let extra = lists(&mut server, EXTRA_PAGE, &["1.0.0", "2.0.0"]).await;
    let public = lists(&mut server, PUBLIC_PAGE, &["1.0.0"]).await;
    let run = requirements()
        .check(&server.url(), &[("PIP_EXTRA_INDEX_URL", EXTRA)])
        .await;
    assert_all(&[extra, public]).await;
    outdated_to(&run, "2.0.0");

    let mut server = mockito::Server::new_async().await;
    let extra = untouched(&mut server, EXTRA_PAGE).await;
    let public = untouched(&mut server, PUBLIC_PAGE).await;
    let run = requirements()
        .check(
            &server.url(),
            &[("PIP_EXTRA_INDEX_URL", EXTRA), ("UV_INDEX", EXTRA)],
        )
        .await;
    assert_all(&[extra, public]).await;
    assert!(run.findings("outdated").is_empty(), "{}", run.all());
}

/// Contract `IndexSearch::new`: eight members are searched, nine are not.
#[tokio::test]
async fn test_check_more_than_eight_indexes_leave_packages_unresolved() {
    for (extras, searched) in [(7, true), (8, false)] {
        let mut server = mockito::Server::new_async().await;
        let any = server
            .mock("GET", Matcher::Regex(r"/simple/zzcorp/$".into()))
            .with_header("content-type", "text/html")
            .with_body(page(&["1.0.0", "2.0.0"]))
            .expect(if searched { 8 } else { 0 })
            .create_async()
            .await;
        let list = (0..extras)
            .map(|n| format!("https://i{n}.corp.invalid/simple"))
            .collect::<Vec<_>>()
            .join(" ");

        requirements()
            .check(
                &server.url(),
                &[("PIP_INDEX_URL", MIRROR), ("PIP_EXTRA_INDEX_URL", &list)],
            )
            .await;

        any.assert_async().await;
    }
}

/// A2.14: a dependency the manifest routes itself keeps its source.
#[tokio::test]
async fn test_check_manifest_pinned_dependency_keeps_its_source_under_a_search() {
    let mut server = mockito::Server::new_async().await;
    let pinned = lists(
        &mut server,
        "/private.corp.invalid/simple/zzcorp/",
        &["1.0.0", "2.0.0"],
    )
    .await;
    let searched = untouched(&mut server, EXTRA_PAGE).await;
    let plain = lists(
        &mut server,
        "/extra.corp.invalid/simple/zzplain/",
        &["1.0.0"],
    )
    .await;
    let sandbox = Sandbox::new();
    sandbox.write(
        "project/pyproject.toml",
        "[project]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"zzcorp==1.0.0\", \"zzplain==1.0.0\"]\n\
         [[tool.uv.index]]\nname = \"corp\"\nurl = \"https://private.corp.invalid/simple\"\nexplicit = true\n\
         [tool.uv.sources]\nzzcorp = { index = \"corp\" }\n",
    );

    let run = sandbox.check(&server.url(), &[("UV_INDEX", EXTRA)]).await;

    assert_all(&[pinned, searched, plain]).await;
    outdated_to(&run, "2.0.0");
}
