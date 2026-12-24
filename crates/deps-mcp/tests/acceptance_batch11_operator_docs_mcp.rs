//! Acceptance tests (tester-owned): `library_docs` behind an operator index names the package to
//! no public host.

#![cfg(all(
    feature = "test-util",
    feature = "pypi",
    feature = "dart",
    feature = "composer",
    feature = "bundler",
    feature = "maven"
))]
#![expect(clippy::expect_used, reason = "test code")]

#[path = "acceptance/harness.rs"]
#[expect(dead_code, reason = "shared harness, partly used here")]
mod harness;

use std::sync::{Arc, Mutex, PoisonError};

use harness::{Setup, Tree};
use serde_json::json;

const PRIVATE: &str = "/mirror.corp.invalid/";

struct Case {
    ecosystem: &'static str,
    package: &'static str,
    manifest: (&'static str, &'static str),
    /// A value starting with `@` is a path in a directory beside the workspace.
    env: (&'static str, &'static str),
    settings: Option<(&'static str, &'static str)>,
}

/// Calls `library_docs` and returns every request naming the package.
fn requests_naming(case: &Case, rerouted: bool) -> (Vec<String>, String) {
    let mut server = mockito::Server::new();
    let seen: Arc<Mutex<Vec<String>>> = Arc::default();
    let record = Arc::clone(&seen);
    let _get = server
        .mock("GET", mockito::Matcher::Any)
        .with_status(404)
        .with_body_from_request(move |request| {
            record
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(request.path_and_query().to_owned());
            Vec::new()
        })
        .expect_at_least(0)
        .create();
    let record = Arc::clone(&seen);
    let _post = server
        .mock("POST", mockito::Matcher::Any)
        .with_body_from_request(move |request| {
            let body = String::from_utf8_lossy(request.body().expect("body")).into_owned();
            record
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(format!("{} {body}", request.path_and_query()));
            b"{}".to_vec()
        })
        .expect_at_least(0)
        .create();

    let (root, operator) = (Tree::new(), Tree::new());
    root.write(case.manifest.0, case.manifest.1);
    let mut setup = Setup::new(&root.path).env("DEPS_CLI_TEST_HTTP_MIRROR", server.url());
    if rerouted {
        if let Some((file, content)) = case.settings {
            operator.write(file, content);
        }
        let value = case.env.1.strip_prefix('@').map_or_else(
            || case.env.1.to_owned(),
            |relative| operator.path.join(relative).to_string_lossy().into_owned(),
        );
        setup = setup.env(case.env.0, value);
    }
    let reply = setup.start().call(
        "library_docs",
        json!({"path": case.manifest.0, "package": case.package, "version": "1.0.0"}),
    );
    let outcome = match reply {
        harness::Reply::Tool { body, .. } => body.to_string(),
        harness::Reply::Protocol { .. } => "protocol error".to_owned(),
    };
    let short = case
        .package
        .rsplit(['/', ':'])
        .next()
        .expect("name")
        .to_owned();
    let naming = seen
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .filter(|sent| sent.contains(&short))
        .cloned()
        .collect();
    (naming, outcome)
}

#[track_caller]
fn assert_stays_private(case: Case) {
    let (public, outcome) = requests_naming(&case, false);
    assert!(
        public.iter().any(|sent| !sent.starts_with(PRIVATE)),
        "control: {} asked no public host: {outcome}",
        case.ecosystem
    );

    let (sent, outcome) = requests_naming(&case, true);
    let leaked: Vec<_> = sent
        .iter()
        .filter(|sent| !sent.starts_with(PRIVATE))
        .collect();
    assert!(
        leaked.is_empty(),
        "{}: {leaked:?}: {outcome}",
        case.ecosystem
    );
}

#[test]
fn test_library_docs_pypi_operator_index() {
    assert_stays_private(Case {
        ecosystem: "pypi",
        package: "zzcorp",
        manifest: ("requirements.txt", "zzcorp==1.0.0\n"),
        env: ("PIP_INDEX_URL", "https://mirror.corp.invalid/simple"),
        settings: None,
    });
}

#[test]
fn test_library_docs_dart_operator_index() {
    assert_stays_private(Case {
        ecosystem: "dart",
        package: "zzcorp",
        manifest: ("pubspec.yaml", "name: a\ndependencies:\n  zzcorp: 1.0.0\n"),
        env: ("PUB_HOSTED_URL", "https://mirror.corp.invalid"),
        settings: None,
    });
}

#[test]
fn test_library_docs_composer_operator_index() {
    assert_stays_private(Case {
        ecosystem: "composer",
        package: "acme/zzcorp",
        manifest: ("composer.json", r#"{"require":{"acme/zzcorp":"1.0.0"}}"#),
        env: ("COMPOSER_HOME", "@composer"),
        settings: Some((
            "composer/config.json",
            r#"{"repositories":{"packagist.org":false,"corp":{"type":"composer","url":"https://mirror.corp.invalid"}}}"#,
        )),
    });
}

#[test]
fn test_library_docs_bundler_operator_mirror() {
    assert_stays_private(Case {
        ecosystem: "bundler",
        package: "zzcorp",
        manifest: (
            "Gemfile",
            "source \"https://rubygems.org\"\ngem \"zzcorp\", \"1.0.0\"\n",
        ),
        env: (
            "BUNDLE_MIRROR__HTTPS://RUBYGEMS__ORG/",
            "https://mirror.corp.invalid/",
        ),
        settings: None,
    });
}

#[test]
fn test_library_docs_maven_operator_repository() {
    assert_stays_private(Case {
        ecosystem: "maven",
        package: "com.corp:zzcorp",
        manifest: (
            "pom.xml",
            "<project><dependencies><dependency><groupId>com.corp</groupId><artifactId>zzcorp</artifactId><version>1.0.0</version></dependency></dependencies></project>",
        ),
        env: ("MAVEN_REPO_CENTRAL", "https://mirror.corp.invalid/maven2"),
        settings: None,
    });
}
