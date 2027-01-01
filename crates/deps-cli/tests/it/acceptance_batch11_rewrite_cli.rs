//! Acceptance tests (tester-owned) for #2649, #2650, #2655, #2657 and #2659 through `deps-cli`.

#![cfg(all(
    feature = "test-util",
    feature = "nuget",
    feature = "maven",
    feature = "gradle"
))]
#![expect(clippy::expect_used, reason = "test code")]

#[path = "../common/batch11.rs"]
mod batch11;

use batch11::{ADVISORY, Sandbox, metadata, nuget_org, osv, serve};

const SECURITY: [&str; 2] = ["--security-only", "--dry-run"];
const NJ: &str = "Newtonsoft.Json";

fn csproj(properties: &str, reference: &str) -> String {
    format!(
        "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><TargetFramework>net8.0</TargetFramework>\
         {properties}</PropertyGroup><ItemGroup>{reference}</ItemGroup></Project>"
    )
}

fn reference(version: &str) -> String {
    format!("<PackageReference Include=\"{NJ}\" Version=\"{version}\" />")
}

fn lock(resolved: &str) -> String {
    format!(
        r#"{{"version":1,"dependencies":{{"net8.0":{{"{NJ}":{{"type":"Direct","requested":"[{resolved}, )","resolved":"{resolved}"}}}}}}}}"#
    )
}

fn is_nj_10(version: &str) -> bool {
    version == "10" || version.starts_with("10.")
}

fn is_12_0_1(version: &str) -> bool {
    version == "12.0.1"
}

/// #2649: without a lock file, `10*` and `1*` are checked at their floor as `10` is.
#[tokio::test]
async fn test_check_major_star_floor_without_lock_file_reports_the_floors_advisory() {
    let mut server = mockito::Server::new_async().await;
    nuget_org(&mut server, &["10.0.1", "13.0.3"]).await;
    osv(&mut server, "NuGet", NJ, "13.0.1", is_nj_10).await;

    for spelling in ["10", "1*"] {
        let sandbox = Sandbox::new();
        sandbox.write("project/App.csproj", &csproj("", &reference(spelling)));
        let run = sandbox.check(&server.url(), &[]).await;
        let found = run.findings("vulnerable");
        assert!(
            found.iter().any(|f| f.contains(ADVISORY)),
            "{spelling}: {}",
            run.all()
        );
        assert!(
            !run.stderr.contains("no resolved or exact version"),
            "{spelling}: {}",
            run.stderr
        );
    }
}

/// #2650: a version held in a property gets the outcome of the same literal.
#[tokio::test]
async fn test_security_update_floating_property_matches_the_literal_outcome() {
    let mut server = mockito::Server::new_async().await;
    nuget_org(&mut server, &["12.0.1", "12.0.3"]).await;
    osv(&mut server, "NuGet", NJ, "12.0.3", is_12_0_1).await;

    // NuGet restores the lower bound of a range, so no lock file update can fix one.
    for (value, outcome) in [
        ("12.*", "[requires-lockfile-update]"),
        ("[12.0.1, 13.0.0)", "[unfixable]"),
    ] {
        for (properties, version) in [
            (String::new(), value),
            (format!("<NjVersion>{value}</NjVersion>"), "$(NjVersion)"),
            (format!("<njversion>{value}</njversion>"), "$(NjVersion)"),
        ] {
            let sandbox = Sandbox::new();
            sandbox
                .write(
                    "project/App.csproj",
                    &csproj(&properties, &reference(version)),
                )
                .write("project/packages.lock.json", &lock("12.0.1"));
            let run = sandbox.update(&server.url(), "App.csproj", &SECURITY).await;
            let line = run.lines_about(NJ);
            assert!(
                line.contains(outcome),
                "{properties}{version}: {}",
                run.all()
            );
            assert!(!line.contains("not a plain literal"), "{line}");
        }
    }
}

/// #2650: a known property value is judged by `check`, and `update` edits neither the reference
/// nor the definition.
#[tokio::test]
async fn test_check_and_update_known_property_value_is_reported_and_never_edited() {
    let mut server = mockito::Server::new_async().await;
    nuget_org(&mut server, &["12.0.1", "13.0.3"]).await;
    let manifest = csproj("<NjVersion>12.0.1</NjVersion>", &reference("$(NjVersion)"));
    let sandbox = Sandbox::new();
    sandbox.write("project/App.csproj", &manifest);

    let check = sandbox.check(&server.url(), &[]).await;
    let found = check.findings("outdated");
    assert!(
        found.iter().any(|f| f.contains("13.0.3")),
        "{}",
        check.all()
    );

    let update = sandbox.update(&server.url(), "App.csproj", &[]).await;
    assert_eq!(
        sandbox.read("project/App.csproj"),
        manifest,
        "{}",
        update.all()
    );
}

/// #2655: a centrally pinned version names `Directory.Packages.props` and gives no lock file
/// advice, whether the pin is a literal or a property.
#[tokio::test]
async fn test_security_update_central_version_names_the_central_file() {
    let mut server = mockito::Server::new_async().await;
    nuget_org(&mut server, &["12.0.1", "13.0.1"]).await;
    osv(&mut server, "NuGet", NJ, "13.0.1", is_12_0_1).await;

    for (property, pin) in [
        ("", "12.0.1"),
        ("<NjVersion>12.0.1</NjVersion>", "$(NjVersion)"),
    ] {
        let sandbox = Sandbox::new();
        sandbox
            .write(
                "project/Directory.Packages.props",
                &format!(
                    "<Project><PropertyGroup><ManagePackageVersionsCentrally>true\
                     </ManagePackageVersionsCentrally>{property}</PropertyGroup><ItemGroup>\
                     <PackageVersion Include=\"{NJ}\" Version=\"{pin}\" /></ItemGroup></Project>"
                ),
            )
            .write(
                "project/App.csproj",
                &csproj("", &format!("<PackageReference Include=\"{NJ}\" />")),
            )
            .write("project/packages.lock.json", &lock("12.0.1"));

        let run = sandbox.update(&server.url(), "App.csproj", &SECURITY).await;
        let line = run.lines_about(NJ);
        assert!(
            line.contains("[skipped]") && line.contains("Directory.Packages.props"),
            "{pin}: {}",
            run.all()
        );
        assert!(
            !run.all().contains("--lockfile regenerate"),
            "{}",
            run.all()
        );
    }
}

const GUAVA: &str = "com.google.guava:guava";
const GUAVA_METADATA: &str = "/repo1.maven.org/maven2/com/google/guava/guava/maven-metadata.xml";

fn catalog(sandbox: &Sandbox, version: &str) {
    sandbox
        .write(
            "project/settings.gradle",
            "dependencyResolutionManagement { repositories { mavenCentral() } }\n",
        )
        .write(
            "project/gradle/libs.versions.toml",
            &format!("[libraries]\nguava = {{ module = \"{GUAVA}\", version = \"{version}\" }}\n"),
        );
}

fn pom(sandbox: &Sandbox, version: &str) {
    sandbox.write(
        "project/pom.xml",
        &format!(
            "<project><modelVersion>4.0.0</modelVersion><groupId>a</groupId><artifactId>b</artifactId>\
             <version>1</version><dependencies><dependency><groupId>com.google.guava</groupId>\
             <artifactId>guava</artifactId><version>{version}</version></dependency></dependencies></project>"
        ),
    );
}

fn guava_vulnerable(version: &str) -> bool {
    version.starts_with("20.0")
}

/// Runs the security update over both JVM manifests and expects `target` in each.
async fn assert_guava_target(declared: &str, versions: &[&str], fixed: &str, target: &str) {
    let mut server = mockito::Server::new_async().await;
    serve(
        &mut server,
        GUAVA_METADATA,
        &metadata(versions, versions.last().expect("versions")),
    )
    .await;
    osv(&mut server, "Maven", GUAVA, fixed, guava_vulnerable).await;

    for (write, manifest) in [
        (pom as fn(&Sandbox, &str), "pom.xml"),
        (catalog, "gradle/libs.versions.toml"),
    ] {
        let sandbox = Sandbox::new();
        write(&sandbox, declared);
        let run = sandbox.update(&server.url(), manifest, &SECURITY).await;
        let line = run.lines_about(GUAVA);
        assert!(
            line.contains("[applied]") && line.contains(&format!("-> {target}")),
            "{manifest} {declared}: {}",
            run.all()
        );
    }
}

/// #2657: without a flavour in the declared version, the flavour of the latest release is picked.
#[tokio::test]
async fn test_security_update_unflavoured_version_takes_the_latest_releases_flavour() {
    assert_guava_target(
        "20.0",
        &[
            "20.0",
            "32.0.0-android",
            "32.0.0-jre",
            "33.8.0-android",
            "33.8.0-jre",
        ],
        "32.0.0-android",
        "32.0.0-jre",
    )
    .await;
}

/// #2657: the declared flavour is kept.
#[tokio::test]
async fn test_security_update_declared_android_flavour_is_kept() {
    assert_guava_target(
        "20.0-android",
        &[
            "20.0-android",
            "32.0.0-android",
            "32.0.0-jre",
            "33.8.0-android",
            "33.8.0-jre",
        ],
        "32.0.0-jre",
        "32.0.0-android",
    )
    .await;
}

/// #2657: a base without the wanted flavour moves to the smallest higher version that has it.
#[tokio::test]
async fn test_security_update_missing_flavour_takes_the_smallest_higher_version() {
    assert_guava_target(
        "20.0",
        &["20.0", "32.0.0-android", "32.0.1-jre", "32.1.0-jre"],
        "32.0.0-android",
        "32.0.1-jre",
    )
    .await;
}

/// Runs `check` on a project whose `NuGet.Config` lists feed A, then `between`, then feed B, and
/// returns how often each feed was asked.
async fn feeds_asked(between: &str) -> (bool, bool, String) {
    let mut server = mockito::Server::new_async().await;
    let feed_a = server
        .mock(
            "GET",
            mockito::Matcher::Regex("^/feed-a\\.example\\.com/".into()),
        )
        .with_status(404)
        .expect_at_least(1)
        .create_async()
        .await;
    let feed_b = server
        .mock(
            "GET",
            mockito::Matcher::Regex("^/feed-b\\.example\\.com/".into()),
        )
        .with_status(404)
        .expect_at_least(1)
        .create_async()
        .await;
    let sandbox = Sandbox::new();
    sandbox
        .write(
            "project/NuGet.Config",
            &format!(
                "<configuration><packageSources>\
                 <add key=\"a\" value=\"https://feed-a.example.com/v3/index.json\" />{between}\
                 <add key=\"b\" value=\"https://feed-b.example.com/v3/index.json\" />\
                 </packageSources></configuration>"
            ),
        )
        .write("project/App.csproj", &csproj("", &reference("1.0.0")));
    let run = sandbox.check(&server.url(), &[]).await;
    (
        feed_a.matched_async().await,
        feed_b.matched_async().await,
        run.all(),
    )
}

/// #2659: `<clear/>` drops the sources added above it in the same file.
#[tokio::test]
async fn test_check_clear_drops_sources_added_above_it() {
    let (a, b, log) = feeds_asked("").await;
    assert!(
        a && b,
        "control: both feeds are asked without a clear\n{log}"
    );

    let (a, b, log) = feeds_asked("<clear />").await;
    assert!(!a, "the cleared feed was asked\n{log}");
    assert!(b, "the feed added after the clear was not asked\n{log}");
}
