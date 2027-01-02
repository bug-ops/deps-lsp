//! Acceptance tests (tester-owned): a settings file an environment variable locates is not the
//! operator's when it lies inside the project.

#![cfg(all(
    feature = "test-util",
    feature = "pypi",
    feature = "composer",
    feature = "bundler"
))]

#[path = "../common/batch11.rs"]
mod batch11;

use batch11::{Sandbox, assert_all, forbid_public};
use mockito::Matcher;

struct Case {
    variable: &'static str,
    /// The settings file, relative to the directory the variable names.
    file: &'static str,
    settings: &'static str,
    manifest: (&'static str, &'static str),
}

/// Runs `check` with the variable naming `directory` and returns whether the mirror was asked.
async fn mirror_asked(case: &Case, directory: &str) -> (bool, String) {
    let mut server = mockito::Server::new_async().await;
    let public = forbid_public(&mut server).await;
    let mirror = server
        .mock(
            "GET",
            Matcher::Regex(r"^/mirror\.corp\.invalid/".to_string()),
        )
        .with_status(404)
        .expect_at_least(1)
        .create_async()
        .await;
    let sandbox = Sandbox::new();
    sandbox
        .write(&format!("project/{}", case.manifest.0), case.manifest.1)
        .write(&format!("{directory}/{}", case.file), case.settings);
    let value = format!("{{root}}/{directory}");
    let run = sandbox
        .check(&server.url(), &[(case.variable, &value)])
        .await;
    assert_all(&public).await;
    (mirror.matched_async().await, run.all())
}

async fn assert_contained(case: Case) {
    let (asked, output) = mirror_asked(&case, "ops").await;
    assert!(
        asked,
        "control: {} outside the project\n{output}",
        case.variable
    );

    let (asked, output) = mirror_asked(&case, "project/settings").await;
    assert!(
        !asked,
        "{} inside the project was obeyed\n{output}",
        case.variable
    );
}

const COMPOSER_SETTINGS: &str = r#"{"repositories":{"packagist.org":false,"corp":{"type":"composer","url":"https://mirror.corp.invalid"}}}"#;
const COMPOSER_MANIFEST: (&str, &str) = ("composer.json", r#"{"require":{"acme/zzcorp":"1.0.0"}}"#);
const PYPI_MANIFEST: (&str, &str) = ("requirements.txt", "zzcorp==1.0.0\n");

#[tokio::test]
async fn test_containment_composer_home() {
    assert_contained(Case {
        variable: "COMPOSER_HOME",
        file: "config.json",
        settings: COMPOSER_SETTINGS,
        manifest: COMPOSER_MANIFEST,
    })
    .await;
}

#[tokio::test]
async fn test_containment_bundle_user_home() {
    assert_contained(Case {
        variable: "BUNDLE_USER_HOME",
        file: "config",
        settings: "---\nBUNDLE_MIRROR__HTTPS://RUBYGEMS__ORG/: \"https://mirror.corp.invalid/\"\n",
        manifest: (
            "Gemfile",
            "source \"https://rubygems.org\"\ngem \"zzcorp\", \"1.0.0\"\n",
        ),
    })
    .await;
}

#[tokio::test]
async fn test_containment_localappdata_pdm_file() {
    assert_contained(Case {
        variable: "LOCALAPPDATA",
        file: "pdm/pdm/config.toml",
        settings: "[pypi]\nurl = \"https://mirror.corp.invalid/simple\"\n",
        // PDM settings cover `pyproject.toml` only.
        manifest: (
            "pyproject.toml",
            "[project]\nname = \"a\"\nversion = \"1.0.0\"\ndependencies = [\"zzcorp==1.0.0\"]\n",
        ),
    })
    .await;
}

#[tokio::test]
async fn test_containment_appdata_uv_file() {
    assert_contained(Case {
        variable: "APPDATA",
        file: "uv/uv.toml",
        settings: "index-url = \"https://mirror.corp.invalid/simple\"\n",
        manifest: PYPI_MANIFEST,
    })
    .await;
}

#[tokio::test]
async fn test_containment_appdata_composer_file() {
    assert_contained(Case {
        variable: "APPDATA",
        file: "Composer/config.json",
        settings: COMPOSER_SETTINGS,
        manifest: COMPOSER_MANIFEST,
    })
    .await;
}
