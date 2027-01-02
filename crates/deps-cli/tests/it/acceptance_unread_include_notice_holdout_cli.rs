//! Holdout acceptance tests (tester-owned) for #2678.

#![cfg(all(feature = "test-util", feature = "pypi"))]

#[path = "../common/batch11.rs"]
mod batch11;

use batch11::Sandbox;

#[tokio::test]
async fn test_check_names_an_unreadable_ancestor_file_under_a_setting() {
    let server = mockito::Server::new_async().await;
    let sandbox = Sandbox::new();
    sandbox
        .write(
            "project/pyproject.toml",
            "[project]\nname = \"p\"\nversion = \"1\"\ndependencies = [\"zzcorp==1.0.0\"]\n",
        )
        .write("hatch.toml", "[[[\n");

    let run = sandbox
        .run(
            &server.url(),
            &["check", "--cache-persistence", "memory", "pyproject.toml"],
            &[("PIP_INDEX_URL", "https://mirror.corp.invalid/simple")],
        )
        .await;

    assert!(
        run.stderr.lines().any(|line| line.contains("hatch.toml")
            && line.contains("was not read, so the PyPI index set by PIP_INDEX_URL")),
        "{}",
        run.all()
    );
}

/// A setting that is not an index to query keeps the generic notice.
#[tokio::test]
async fn test_check_non_public_setting_keeps_the_generic_notice_and_a_sole_index_does_not() {
    let server = mockito::Server::new_async().await;
    let sandbox = Sandbox::new();
    sandbox.write(
        "project/requirements.txt",
        "-r ${BASE}/x.txt\nzzcorp==1.0.0\n",
    );

    let sole = sandbox
        .check(
            &server.url(),
            &[("PIP_INDEX_URL", "https://mirror.corp.invalid/simple")],
        )
        .await;
    assert!(
        sole.stderr.contains("${BASE}/x.txt was not read"),
        "{}",
        sole.all()
    );

    let other = sandbox
        .check(&server.url(), &[("PIP_CONSTRAINT", "nowhere.txt")])
        .await;
    assert!(
        other
            .stderr
            .contains("PIP_CONSTRAINT may send PyPI packages to another source"),
        "{}",
        other.all()
    );
    assert!(!other.stderr.contains("is not queried"), "{}", other.all());
}
