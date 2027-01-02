//! Holdout acceptance tests (tester-owned) for #2663: a leaf file clears what its parent
//! declared, and a parent does not clear its leaf.

#![cfg(all(feature = "test-util", feature = "nuget"))]

#[path = "../common/batch11.rs"]
mod batch11;

use batch11::{Sandbox, serve};

const PROJECT: &str = "<Project Sdk=\"Microsoft.NET.Sdk\"><ItemGroup>\
    <PackageReference Include=\"Widget\" Version=\"1.0.0\" /></ItemGroup></Project>\n";
const DISABLE: &str = "<configuration><packageSources><clear /><add key=\"feed\" value=\"https://api.nuget.org/v3/index.json\" /></packageSources><disabledPackageSources><add key=\"feed\" value=\"true\" /></disabledPackageSources></configuration>";
const CLEAR: &str =
    "<configuration><disabledPackageSources><clear /></disabledPackageSources></configuration>";

async fn reports_the_public_version(parent: &str, leaf: &str) -> (bool, String) {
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
    sandbox
        .write("project/app/App.csproj", PROJECT)
        .write("project/NuGet.Config", parent)
        .write("project/app/NuGet.Config", leaf);
    assert!(!mocks.is_empty());
    let run = sandbox.check(&server.url(), &[]).await;
    let found = run.findings("outdated");
    (found.iter().any(|f| f.contains("2.0.0")), run.all())
}

#[tokio::test]
async fn test_check_nuget_leaf_clear_drops_the_parent_entry_but_not_the_reverse() {
    let (asked, output) = reports_the_public_version(CLEAR, DISABLE).await;
    assert!(!asked, "a parent cleared its leaf: {output}");

    let (asked, output) = reports_the_public_version(DISABLE, CLEAR).await;
    assert!(asked, "the leaf did not clear its parent: {output}");
}
