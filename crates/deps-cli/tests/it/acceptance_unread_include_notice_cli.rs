//! Acceptance tests (tester-owned) for #2678: the notice names the unread source that keeps the
//! operator's index from being queried.

#![cfg(all(feature = "test-util", feature = "pypi"))]

#[path = "../common/batch11.rs"]
mod batch11;

use batch11::Sandbox;

const INDEX: &str = "https://mirror.corp.invalid/simple";

fn suffix(source: &str) -> String {
    format!(
        "{source} was not read, so the PyPI index set by PIP_INDEX_URL is not queried and \
         packages were not checked"
    )
}

/// Checks `requirements` under `PIP_INDEX_URL`; no request may leave.
async fn check(requirements: &str) -> batch11::Run {
    let mut server = mockito::Server::new_async().await;
    let nothing = server
        .mock("GET", mockito::Matcher::Any)
        .expect(0)
        .create_async()
        .await;
    let sandbox = Sandbox::new();
    sandbox.write("project/requirements.txt", requirements);
    let run = sandbox
        .check(&server.url(), &[("PIP_INDEX_URL", INDEX)])
        .await;
    nothing.assert_async().await;
    run
}

#[tokio::test]
async fn test_check_names_the_unread_include_and_the_setting() {
    let run = check("-r ${BASE}/x.txt\nzzcorp==1.0.0\n").await;
    assert!(
        run.stderr.contains(&suffix("${BASE}/x.txt")),
        "{}",
        run.all()
    );
}

#[tokio::test]
async fn test_check_names_an_unread_constraint_url_without_its_credentials() {
    let run =
        check("-c https://user:zz-secret@example.invalid/constraints.txt\nzzcorp==1.0.0\n").await;
    assert!(
        run.stderr
            .contains("was not read, so the PyPI index set by PIP_INDEX_URL"),
        "{}",
        run.all()
    );
    assert!(run.stderr.contains("constraints.txt"), "{}", run.all());
    assert!(!run.all().contains("zz-secret"), "{}", run.all());
}

#[tokio::test]
async fn test_check_names_every_unread_source_once() {
    let run = check("-r ${BASE}/x.txt\n-r ${OTHER}/y.txt\nzzcorp==1.0.0\nzzother==1.0.0\n").await;
    for source in ["${BASE}/x.txt", "${OTHER}/y.txt"] {
        assert_eq!(
            run.stderr.matches(&suffix(source)).count(),
            1,
            "{source}: {}",
            run.all()
        );
    }
}
