//! #2583 acceptance: `update --security-only` names a dependency it had no version to scan, also
//! without a lock file, while `check` keeps not counting it as a coverage gap.

#![cfg(all(feature = "nuget", feature = "test-util"))]
#![expect(clippy::expect_used, reason = "test code")]
#![expect(clippy::indexing_slicing, reason = "test code indexes JSON values")]

#[path = "../common/isolate.rs"]
mod isolate;

use std::process::Output;

const PROPERTY_ITEM: &str =
    "<PackageReference Include=\"Newtonsoft.Json\" Version=\"$(NjVersion)\" />";

/// A conditional definition, so the value behind `$(NjVersion)` stays unknown.
const NJ_PROPERTY: &str = "<NjVersion Condition=\"'$(Unset)' == ''\">12.0.1</NjVersion>";

fn project(items: &str) -> String {
    format!(
        "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><TargetFramework>net8.0</TargetFramework>\
         {NJ_PROPERTY}</PropertyGroup><ItemGroup>{items}</ItemGroup></Project>"
    )
}

async fn run(subcommand: &[&str], name: &str, manifest: &str) -> Output {
    let mut mirror = mockito::Server::new_async().await;
    let _versions = mirror
        .mock(
            "GET",
            mockito::Matcher::Regex("newtonsoft.json/index.json".into()),
        )
        .with_body(r#"{"versions":["12.0.1","13.0.3"]}"#)
        .expect_at_least(0)
        .create_async()
        .await;
    let _index = mirror
        .mock("GET", "/api.nuget.org/v3/index.json")
        .with_body(
            r#"{"version":"3.0.0","resources":[{"@id":"https://api.nuget.org/v3-flatcontainer/","@type":"PackageBaseAddress/3.0.0"},{"@id":"https://api.nuget.org/v3/registration5-gz-semver2/","@type":"RegistrationsBaseUrl/3.6.0"}]}"#,
        )
        .expect_at_least(0)
        .create_async()
        .await;
    let _registration = mirror
        .mock(
            "GET",
            mockito::Matcher::Regex("registration.*newtonsoft".into()),
        )
        .with_body(r#"{"count":0,"items":[]}"#)
        .expect_at_least(0)
        .create_async()
        .await;
    let _serilog = mirror
        .mock("GET", mockito::Matcher::Regex("serilog/index.json".into()))
        .with_body(r#"{"versions":["2.10.0"]}"#)
        .expect_at_least(0)
        .create_async()
        .await;
    let _batch = mirror
        .mock("POST", "/api.osv.dev/v1/querybatch")
        .with_body_from_request(|request| {
            let body: serde_json::Value =
                serde_json::from_slice(request.body().expect("body")).expect("batch json");
            let count = body["queries"].as_array().expect("queries").len();
            serde_json::json!({ "results": vec![serde_json::json!({}); count] })
                .to_string()
                .into_bytes()
        })
        .expect_at_least(0)
        .create_async()
        .await;
    let dir = tempfile::tempdir().expect("temp dir");
    std::fs::write(dir.path().join(name), manifest).expect("manifest");
    std::fs::write(
        dir.path().join("explicit.toml"),
        "[supply_chain]\nenabled = false\n[typosquat]\nenabled = false\n[gossip]\nenabled = false\n",
    )
    .expect("config");

    isolate::deps_cli::<tokio::process::Command>()
        .args(subcommand)
        .args(["--cache-persistence", "memory", "--config", "explicit.toml"])
        .arg(name)
        .current_dir(dir.path())
        .env("HOME", dir.path())
        .env("XDG_CACHE_HOME", dir.path().join("cache"))
        .env("DEPS_CLI_TEST_HTTP_MIRROR", mirror.url())
        .env_remove("DEPS_OSV_BASE_URL")
        .output()
        .await
        .expect("run deps-cli")
}

fn notices(output: &Output) -> Vec<String> {
    String::from_utf8_lossy(&output.stderr)
        .lines()
        .filter(|line| line.starts_with("deps-cli: notice:"))
        .map(str::to_owned)
        .collect()
}

const UPDATE: &[&str] = &["update", "--security-only", "--dry-run"];

#[tokio::test]
async fn update_security_only_names_a_property_reference_without_a_lock_file() {
    let props = format!(
        "<Project><PropertyGroup>{NJ_PROPERTY}</PropertyGroup><ItemGroup>{}\
         </ItemGroup></Project>",
        PROPERTY_ITEM.replace("PackageReference", "PackageVersion")
    );

    for (name, manifest) in [
        ("App.csproj", project(PROPERTY_ITEM)),
        ("Directory.Packages.props", props),
    ] {
        let output = run(UPDATE, name, &manifest).await;

        let notices = notices(&output);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(0), "{name}: {stderr}");
        let [notice] = notices.as_slice() else {
            panic!("{name}: one notice: {stderr}");
        };
        assert!(notice.contains("Newtonsoft.Json"), "{name}: {notice}");
        assert!(notice.contains(name), "{name}: {notice}");

        let check = run(&["check", "--fail-on", "unchecked"], name, &manifest).await;
        assert_eq!(check.status.code(), Some(0), "{name}: check is unchanged");
    }
}

/// Only the unversioned dependency is named, and a `--package` filter excluding it silences it.
#[tokio::test]
async fn update_security_only_notice_lists_only_requested_unversioned_dependencies() {
    let manifest = project(&format!(
        "{PROPERTY_ITEM}<PackageReference Include=\"Serilog\" Version=\"[2.10.0]\" />"
    ));

    let all = run(UPDATE, "App.csproj", &manifest).await;
    let other = run(
        &[
            "update",
            "--security-only",
            "--dry-run",
            "--package",
            "Serilog",
        ],
        "App.csproj",
        &manifest,
    )
    .await;

    let listed = notices(&all);
    assert!(
        listed.iter().any(|line| line.contains("Newtonsoft.Json")),
        "{listed:?}"
    );
    assert!(
        listed.iter().all(|line| !line.contains("Serilog")),
        "{listed:?}"
    );
    assert!(
        notices(&other)
            .iter()
            .all(|line| !line.contains("Newtonsoft.Json")),
        "{:?}",
        notices(&other)
    );
}

/// #2597: a declaration that could not be read is counted, and its name is not echoed, whatever
/// `--package` requests.
#[tokio::test]
async fn update_security_only_counts_a_declaration_that_could_not_be_read() {
    let manifest = project("<PackageReference Include=\"Bad&#27;[31mName\" Version=\"$(A)\" />");

    for extra in [&[][..], &["--package", "Serilog"]] {
        let output = run(&[UPDATE, extra].concat(), "App.csproj", &manifest).await;

        let notices = notices(&output);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(0), "{stderr}");
        let [notice] = notices.as_slice() else {
            panic!("{extra:?}: one notice: {stderr}");
        };
        assert!(
            notice.contains(
                "vulnerability data not checked for 1 declaration that could not be read"
            ),
            "{notice}"
        );
        assert!(notice.contains("App.csproj"), "{notice}");
        assert!(!stderr.contains('\u{1b}'), "{stderr:?}");
    }
}
