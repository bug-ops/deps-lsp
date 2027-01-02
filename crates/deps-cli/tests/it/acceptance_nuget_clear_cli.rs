//! Acceptance tests (tester-owned) for #2663: `<clear/>` drops earlier entries in every NuGet
//! section, observed by whether the public feed is asked.

#![cfg(all(feature = "test-util", feature = "nuget"))]

#[path = "../common/batch11.rs"]
mod batch11;

use batch11::{Sandbox, serve};

const PROJECT: &str = "<Project Sdk=\"Microsoft.NET.Sdk\"><ItemGroup>\
    <PackageReference Include=\"Widget\" Version=\"1.0.0\" /></ItemGroup></Project>\n";

const SOURCES: &str = r#"<packageSources><clear /><add key="feed" value="https://api.nuget.org/v3/index.json" /></packageSources>"#;

fn config(sections: &str) -> String {
    format!("<?xml version=\"1.0\"?><configuration>{sections}</configuration>")
}

/// Whether checking the project with these config files reports the newer public version.
async fn reports_the_public_version(files: &[(&str, String)]) -> (bool, String) {
    let mut server = mockito::Server::new_async().await;
    let mut mocks = Vec::new();
    for (path, body) in [
        (
            "/api.nuget.org/v3/index.json",
            r#"{"version":"3.0.0","resources":[{"@id":"https://api.nuget.org/v3-flatcontainer/","@type":"PackageBaseAddress/3.0.0"},{"@id":"https://api.nuget.org/v3/registration/","@type":"RegistrationsBaseUrl/3.6.0"}]}"#,
        ),
        (
            "/api.nuget.org/v3-flatcontainer/widget/index.json",
            r#"{"versions":["1.0.0","2.0.0"]}"#,
        ),
        (
            "/api.nuget.org/v3/registration/widget/index.json",
            r#"{"items":[{"lower":"1.0.0","upper":"2.0.0","items":[{"catalogEntry":{"version":"1.0.0","listed":true}},{"catalogEntry":{"version":"2.0.0","listed":true}}]}]}"#,
        ),
    ] {
        mocks.push(serve(&mut server, path, body).await);
    }
    let sandbox = Sandbox::new();
    sandbox.write("project/app/App.csproj", PROJECT);
    for (path, content) in files {
        sandbox.write(path, content);
    }
    assert!(!mocks.is_empty());
    let run = sandbox.check(&server.url(), &[]).await;
    let found = run.findings("outdated");
    (found.iter().any(|f| f.contains("2.0.0")), run.all())
}

/// The entries before `<clear/>` are dropped; those after it stay.
async fn assert_clear_drops(section: &str, entry: &str, clear: &str) {
    let before = config(&format!("{SOURCES}<{section}>{entry}{clear}</{section}>"));
    let after = config(&format!("{SOURCES}<{section}>{clear}{entry}</{section}>"));

    let (asked, output) = reports_the_public_version(&[("project/app/NuGet.Config", after)]).await;
    assert!(!asked, "control: an entry after <clear/> holds: {output}");
    let (asked, output) = reports_the_public_version(&[("project/app/NuGet.Config", before)]).await;
    assert!(asked, "an entry before <clear/> still holds: {output}");
}

#[tokio::test]
async fn test_check_nuget_clear_in_disabled_sources_drops_earlier_entries() {
    assert_clear_drops(
        "disabledPackageSources",
        r#"<add key="feed" value="true" />"#,
        "<clear />",
    )
    .await;
}

#[tokio::test]
async fn test_check_nuget_clear_in_source_mapping_drops_earlier_entries() {
    assert_clear_drops(
        "packageSourceMapping",
        r#"<packageSource key="ghost"><package pattern="*" /></packageSource>"#,
        "<clear />",
    )
    .await;
}

#[tokio::test]
async fn test_check_nuget_clear_in_credentials_drops_earlier_entries() {
    assert_clear_drops(
        "packageSourceCredentials",
        r#"<feed><add key="Username" value="u" /><add key="ClearTextPassword" value="p" /></feed>"#,
        "<clear></clear>",
    )
    .await;
}
