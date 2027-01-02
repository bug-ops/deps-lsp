//! Holdout acceptance tests (tester-owned) for #2656, #2640, #2641 and #2660.

#![cfg(all(
    feature = "test-util",
    feature = "pypi",
    feature = "dart",
    feature = "composer",
    feature = "bundler",
    feature = "maven"
))]

#[path = "../common/batch11.rs"]
mod batch11;

use batch11::{Sandbox, assert_all, forbid_public, metadata, serve};

const INDEX: &str = "https://mirror.corp.invalid/simple";

/// #2656: other unrecognised text, and a recognised union that matches nothing.
#[tokio::test]
async fn test_check_composer_gate_separates_unrecognised_text_from_an_empty_union() {
    for (requirement, expected) in [("^8 || ^9", 1), ("bar:2.0", 0)] {
        let mut server = mockito::Server::new_async().await;
        serve(
            &mut server,
            "/repo.packagist.org/p2/example/lib.json",
            r#"{"packages":{"example/lib":[{"version":"1.0.0","version_normalized":"1.0.0.0"}]}}"#,
        )
        .await;
        let sandbox = Sandbox::new();
        sandbox.write(
            "project/composer.json",
            &format!("{{\"require\":{{\"example/lib\":\"{requirement}\"}}}}"),
        );
        let run = sandbox.check(&server.url(), &[]).await;
        assert_eq!(
            run.findings("unsatisfiable").len(),
            expected,
            "{requirement}: {}",
            run.all()
        );
    }
}

/// Checks the sandbox and expects nothing at the mirror and nothing public.
async fn assert_withheld(sandbox: &Sandbox, envs: &[(&str, &str)]) {
    let mut server = mockito::Server::new_async().await;
    let public = forbid_public(&mut server).await;
    let mirror = server
        .mock("GET", mockito::Matcher::Regex("^/mirror".into()))
        .expect(0)
        .create_async()
        .await;
    let run = sandbox.check(&server.url(), envs).await;
    assert!(mirror.matched_async().await, "{envs:?}: {}", run.all());
    assert_all(&public).await;
    assert!(run.findings("outdated").is_empty(), "{}", run.all());
}

/// Guard, passes before the change. #2641: a named file inside the project is not trusted, directly or through a symlink.
#[tokio::test]
async fn test_check_configuration_file_inside_the_project_is_not_trusted() {
    let conf = format!("[global]\nindex-url = {INDEX}\n");
    let sandbox = Sandbox::new();
    sandbox
        .write("project/.git/HEAD", "ref: refs/heads/main\n")
        .write("project/requirements.txt", "zzcorp==1.0.0\n")
        .write("project/ci/pip.conf", &conf);
    assert_withheld(
        &sandbox,
        &[("PIP_CONFIG_FILE", "{root}/project/ci/pip.conf")],
    )
    .await;

    #[cfg(unix)]
    {
        sandbox.write("home/pip.conf", &conf);
        std::os::unix::fs::symlink(
            sandbox.path("home/pip.conf"),
            sandbox.path("project/link.conf"),
        )
        .expect("symlink");
        assert_withheld(&sandbox, &[("PIP_CONFIG_FILE", "{root}/project/link.conf")]).await;
    }
}

/// Guard, passes before the change. #2641: two URLs, a credential or plain HTTP give no index; PDM moves no requirements file.
#[tokio::test]
async fn test_check_unusable_or_inapplicable_settings_stay_unresolved() {
    let sandbox = Sandbox::new();
    sandbox.write("project/requirements.txt", "zzcorp==1.0.0\n");
    sandbox.write(
        "home/uv.toml",
        "index-url = \"https://mirror.other.invalid/simple\"\n",
    );
    for envs in [
        vec![
            ("PIP_INDEX_URL", INDEX),
            ("UV_CONFIG_FILE", "{root}/home/uv.toml"),
        ],
        vec![("PDM_PYPI_URL", INDEX)],
        vec![(
            "PIPENV_PYPI_MIRROR",
            "https://u:p@mirror.corp.invalid/simple",
        )],
    ] {
        assert_withheld(&sandbox, &envs).await;
    }
}

/// Guard, passes before the change. #2660: an extra index in the manifest itself keeps its chain down to pypi.org.
#[tokio::test]
async fn test_check_manifest_declared_extra_index_still_ends_at_pypi() {
    let mut server = mockito::Server::new_async().await;
    let pypi = server
        .mock("GET", mockito::Matcher::Regex("^/pypi\\.org/".into()))
        .with_status(404)
        .expect_at_least(1)
        .create_async()
        .await;
    let _extra = server
        .mock(
            "GET",
            mockito::Matcher::Regex("^/mirror\\.corp\\.invalid/".into()),
        )
        .with_status(404)
        .create_async()
        .await;
    let sandbox = Sandbox::new();
    sandbox.write(
        "project/requirements.txt",
        "--extra-index-url https://mirror.corp.invalid/simple\nzzcorp==1.0.0\n",
    );
    let run = sandbox.check(&server.url(), &[]).await;
    assert!(pypi.matched_async().await, "{}", run.all());
}

/// Checks `manifest` against a mirror serving `index`, with the public registries forbidden.
async fn mirrored(
    manifest: (&str, &str),
    home: (&str, &str),
    index: &[(&str, &str)],
) -> batch11::Run {
    let mut server = mockito::Server::new_async().await;
    let public = forbid_public(&mut server).await;
    for (path, body) in index {
        serve(&mut server, &format!("/mirror.corp.invalid{path}"), body).await;
    }
    let sandbox = Sandbox::new();
    sandbox.write(manifest.0, manifest.1).write(home.0, home.1);
    let run = sandbox.check(&server.url(), &[]).await;
    assert_all(&public).await;
    run
}

const POM: &str = "<project><modelVersion>4.0.0</modelVersion><groupId>a</groupId><artifactId>b</artifactId>\
    <version>1</version><dependencies><dependency><groupId>com.corp</groupId>\
    <artifactId>zzcorp</artifactId><version>1.0.0</version></dependency></dependencies></project>";

/// #2640: the other spellings of a sole replacement.
#[tokio::test]
async fn test_check_other_sole_replacement_spellings_are_queried() {
    let meta = metadata(&["1.0.0", "2.0.0"], "2.0.0");
    let run = mirrored(
        ("project/pom.xml", POM),
        (
            "home/.m2/settings.xml",
            "<settings><mirrors><mirror><id>c</id><mirrorOf>external:*</mirrorOf>\
             <url>https://mirror.corp.invalid/maven2</url></mirror></mirrors></settings>",
        ),
        &[("/maven2/com/corp/zzcorp/maven-metadata.xml", &meta)],
    )
    .await;
    assert_eq!(run.findings("outdated").len(), 1, "{}", run.all());

    let run = mirrored(
        ("project/composer.json", r#"{"require":{"corp/zzcorp":"1.0.0"}}"#),
        (
            "home/.composer/config.json",
            r#"{"repositories":{"packagist.org":false,"corp":{"type":"composer","url":"https://mirror.corp.invalid"}}}"#,
        ),
        &[
            ("/packages.json", r#"{"metadata-url":"/p2/%package%.json"}"#),
            (
                "/p2/corp/zzcorp.json",
                r#"{"packages":{"corp/zzcorp":[{"version":"2.0.0","version_normalized":"2.0.0.0"},{"version":"1.0.0","version_normalized":"1.0.0.0"}]}}"#,
            ),
        ],
    )
    .await;
    assert_eq!(run.findings("outdated").len(), 1, "{}", run.all());
}

/// #2640: a `metadata-url` on another origin is "no data", and nothing is asked there.
#[tokio::test]
async fn test_check_composer_metadata_url_on_another_origin_is_no_data() {
    let run = mirrored(
        ("project/composer.json", r#"{"require":{"corp/zzcorp":"1.0.0"}}"#),
        (
            "home/.composer/config.json",
            r#"{"repositories":{"packagist.org":{"type":"composer","url":"https://mirror.corp.invalid"}}}"#,
        ),
        &[(
            "/packages.json",
            r#"{"metadata-url":"https://repo.packagist.org/p2/%package%.json"}"#,
        )],
    )
    .await;
    assert!(run.stderr.contains("returned no data"), "{}", run.all());
}

/// Guard, passes before the change. #2640: a second mirror, or a Bundler fallback timeout, is no sole replacement.
#[tokio::test]
async fn test_check_ambiguous_mirrors_stay_unresolved() {
    let sandbox = Sandbox::new();
    sandbox.write("project/pom.xml", POM).write(
        "home/.m2/settings.xml",
        "<settings><mirrors>\
         <mirror><id>a</id><mirrorOf>central</mirrorOf><url>https://mirror.corp.invalid/a</url></mirror>\
         <mirror><id>b</id><mirrorOf>*</mirrorOf><url>https://mirror.corp.invalid/b</url></mirror>\
         </mirrors></settings>",
    );
    assert_withheld(&sandbox, &[]).await;

    let sandbox = Sandbox::new();
    sandbox.write(
        "project/Gemfile",
        "source \"https://rubygems.org\"\ngem \"zzcorp\", \"1.0.0\"\n",
    );
    assert_withheld(
        &sandbox,
        &[
            (
                "BUNDLE_MIRROR__HTTPS://RUBYGEMS__ORG/",
                "https://mirror.corp.invalid/",
            ),
            (
                "BUNDLE_MIRROR__HTTPS://RUBYGEMS__ORG/__FALLBACK_TIMEOUT",
                "3",
            ),
        ],
    )
    .await;
}
