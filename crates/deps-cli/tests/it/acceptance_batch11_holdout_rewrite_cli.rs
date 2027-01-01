//! Holdout acceptance tests (tester-owned) for #2649, #2650, #2655, #2657 and #2659.

#![cfg(all(feature = "test-util", feature = "nuget", feature = "maven"))]

#[path = "../common/batch11.rs"]
mod batch11;

use std::sync::Arc;

use batch11::{Sandbox, metadata, nuget_org, osv, serve};
use deps_cli::analyze::{AnalysisScope, analyze_manifest};
use deps_cli::report::CheckContext;
use deps_core::cache::LoopbackMirror;
use deps_core::lsp_helpers::exemption::OperatorExemptions;
use deps_core::net_policy::{MapEnv, RegistryEnvironment};
use deps_core::osv::{OsvClient, ScanOutcome, UpgradeStatus};
use deps_core::policy_config::PolicyConfig;
use deps_core::tower_lsp_server::ls_types::Position;
use deps_core::{EcosystemId, EcosystemRegistry, FreshnessSettings, HttpCache};
use deps_engine::setup::{EcosystemRuntime, register_ecosystems};

const NJ: &str = "Newtonsoft.Json";
const SECURITY: [&str; 2] = ["--security-only", "--dry-run"];

fn csproj(properties: &str, version: &str) -> String {
    format!(
        "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><TargetFramework>net8.0</TargetFramework>\
         {properties}</PropertyGroup><ItemGroup><PackageReference Include=\"{NJ}\" \
         Version=\"{version}\" /></ItemGroup></Project>"
    )
}

fn is_nj_13_0_1(version: &str) -> bool {
    version == "13.0.1"
}

fn is_12_0_1(version: &str) -> bool {
    version == "12.0.1"
}

/// Guard, passes before the change. #2649: a lock file still wins over the floor, and another float is not given a floor.
#[tokio::test]
async fn test_check_major_star_lock_file_wins_and_other_floats_are_unchanged() {
    let mut server = mockito::Server::new_async().await;
    nuget_org(&mut server, &["10.0.1", "13.0.1", "13.0.3"]).await;
    osv(&mut server, "NuGet", NJ, "13.0.2", is_nj_13_0_1).await;

    let locked = Sandbox::new();
    locked
        .write("project/App.csproj", &csproj("", "1*"))
        .write(
            "project/packages.lock.json",
            r#"{"version":1,"dependencies":{"net8.0":{"Newtonsoft.Json":{"type":"Direct","requested":"[10, )","resolved":"13.0.1"}}}}"#,
        );
    let run = locked.check(&server.url(), &[]).await;
    assert_eq!(run.findings("vulnerable").len(), 1, "{}", run.all());

    let float = Sandbox::new();
    float.write("project/App.csproj", &csproj("", "10.*"));
    let run = float.check(&server.url(), &[]).await;
    assert!(run.findings("vulnerable").is_empty(), "{}", run.all());
}

/// Guard, passes before the change. #2650: a property that is not known keeps today's answer.
#[tokio::test]
async fn test_security_update_unknown_property_stays_not_literal() {
    let mut server = mockito::Server::new_async().await;
    nuget_org(&mut server, &["12.0.1", "12.0.3"]).await;
    osv(&mut server, "NuGet", NJ, "12.0.3", is_12_0_1).await;

    for properties in [
        "<Nj Condition=\"'$(X)'==''\">12.*</Nj>",
        "<Nj>12.*</Nj><Nj>12.*</Nj>",
        "<Nj>$(Other)</Nj>",
    ] {
        let sandbox = Sandbox::new();
        sandbox
            .write("project/App.csproj", &csproj(properties, "$(Nj)"))
            .write(
                "project/packages.lock.json",
                r#"{"version":1,"dependencies":{"net8.0":{"Newtonsoft.Json":{"type":"Direct","requested":"[12.0.1, )","resolved":"12.0.1"}}}}"#,
            );
        let run = sandbox.update(&server.url(), "App.csproj", &SECURITY).await;
        assert!(
            run.lines_about(NJ).contains("not a plain literal"),
            "{properties}: {}",
            run.all()
        );
    }
}

/// #2659: a user-profile source removed by `<clear/>` lends no credential.
#[tokio::test]
async fn test_check_clear_drops_the_user_profile_credential_of_a_cleared_source() {
    let source = "<add key=\"corp\" value=\"https://feed-a.example.com/v3/index.json\" />";
    // NuGet keeps the user-level file under `%APPDATA%` on Windows, under the home elsewhere.
    let user_config = if cfg!(windows) {
        "home/AppData/NuGet/NuGet.Config"
    } else {
        "home/.nuget/NuGet/NuGet.Config"
    };
    for (clear, expected) in [("", true), ("<clear />", false)] {
        let mut server = mockito::Server::new_async().await;
        let authorized = server
            .mock("GET", mockito::Matcher::Any)
            .match_header("authorization", mockito::Matcher::Regex(".+".into()))
            .with_status(404)
            .expect_at_least(1)
            .create_async()
            .await;
        let sandbox = Sandbox::new();
        sandbox
            .write(
                user_config,
                &format!(
                    "<configuration><packageSources>{source}{clear}</packageSources>\
                     <packageSourceCredentials><corp><add key=\"Username\" value=\"u\" />\
                     <add key=\"ClearTextPassword\" value=\"p\" /></corp></packageSourceCredentials>\
                     </configuration>"
                ),
            )
            .write(
                "project/NuGet.Config",
                &format!("<configuration><packageSources>{source}</packageSources></configuration>"),
            )
            .write("project/App.csproj", &csproj("", "1.0.0"));
        let run = sandbox.check(&server.url(), &[]).await;
        assert_eq!(
            authorized.matched_async().await,
            expected,
            "clear={clear:?}: {}",
            run.all()
        );
    }
}

const GUAVA: &str = "com.google.guava:guava";

fn is_guava_20(version: &str) -> bool {
    version.starts_with("20.0")
}

async fn guava(versions: &[&str], fixed: &str) -> (mockito::ServerGuard, Sandbox) {
    let mut server = mockito::Server::new_async().await;
    serve(
        &mut server,
        "/repo1.maven.org/maven2/com/google/guava/guava/maven-metadata.xml",
        &metadata(versions, versions.last().copied().unwrap_or_default()),
    )
    .await;
    osv(&mut server, "Maven", GUAVA, fixed, is_guava_20).await;
    let sandbox = Sandbox::new();
    sandbox.write(
        "project/pom.xml",
        "<project><modelVersion>4.0.0</modelVersion><groupId>a</groupId><artifactId>b</artifactId>\
         <version>1</version><dependencies><dependency><groupId>com.google.guava</groupId>\
         <artifactId>guava</artifactId><version>20.0</version></dependency></dependencies></project>",
    );
    (server, sandbox)
}

/// Guard, passes before the change. #2657: with no release of the wanted flavour the target stays.
#[tokio::test]
async fn test_security_update_without_a_flavour_candidate_keeps_the_target() {
    let (server, sandbox) = guava(&["20.0", "32.0.0-android", "33.0.0"], "32.0.0-android").await;
    let run = sandbox.update(&server.url(), "pom.xml", &SECURITY).await;
    assert!(
        run.lines_about(GUAVA).contains("-> 32.0.0-android"),
        "{}",
        run.all()
    );
}

/// #2657: the editor's quick fix writes the release `update` writes. `check` names no target.
#[tokio::test]
async fn test_code_action_offers_the_flavoured_target() {
    let (server, sandbox) = guava(
        &["20.0", "32.0.0-android", "32.0.0-jre", "33.8.0-jre"],
        "32.0.0-android",
    )
    .await;

    let cache = Arc::new(HttpCache::new());
    let mirror = url::Url::parse(&server.url()).expect("mirror url");
    cache.mirror_requests_for_test(LoopbackMirror::new(mirror).expect("loopback"));
    let policy = PolicyConfig::default();
    let runtime =
        EcosystemRuntime::from_policy(&policy, &RegistryEnvironment::read(&MapEnv::new()));
    let registry = EcosystemRegistry::new();
    let _ = register_ecosystems(&registry, Arc::clone(&cache), &runtime);
    let ctx = CheckContext {
        cache: Arc::clone(&cache),
        osv: Arc::new(OsvClient::new(Arc::clone(&cache))),
        deps_dev: Arc::new(deps_core::DepsDevClient::new(Arc::clone(&cache))),
        lockfile_cache: Arc::new(deps_core::lockfile::LockFileCache::new()),
        policy: policy.clone(),
        advisory_exemptions: Arc::new(OperatorExemptions::none()),
    };
    let manifest = sandbox.path("project/pom.xml");
    let content = sandbox.read("project/pom.xml");
    let ecosystem = registry.get(EcosystemId::Maven).expect("maven");
    let mut analysis = analyze_manifest(
        &ecosystem,
        &manifest,
        &content,
        &ctx,
        AnalysisScope::vulnerabilities_only(),
    )
    .await
    .expect("analyze_manifest");

    // The editor checks a fix target against OSV before offering it: this verdict clears the
    // `-jre` release only, so an action for any other target is not offered.
    for outcome in analysis
        .vulnerabilities
        .iter_mut()
        .flat_map(|map| map.values_mut())
    {
        if let ScanOutcome::Vulnerable(found) = outcome {
            found.fix_target_status = UpgradeStatus::CandidateClean {
                version: "32.0.0-jre".into(),
            };
        }
    }

    let (before, _) = content.split_once("20.0").expect("version");
    let column = u32::try_from(before.len() + 1).expect("column");
    let actions = analysis
        .parse_result
        .generate_code_actions(
            Position::new(0, column),
            &analysis.uri,
            analysis.version_data(),
            FreshnessSettings::default(),
            &content,
        )
        .await;
    let fixes: Vec<String> = actions
        .iter()
        .map(|action| format!("{action:?}"))
        .filter(|action| action.contains(batch11::ADVISORY))
        .collect();

    assert_eq!(fixes.len(), 1, "{actions:#?}");
    assert!(
        fixes.iter().all(|fix| fix.contains("32.0.0-jre")),
        "{fixes:#?}"
    );
}

/// Guard, passes before the change. #2655: the default mode's rows for a central version stay.
#[tokio::test]
async fn test_default_update_central_version_rows_are_unchanged() {
    let mut server = mockito::Server::new_async().await;
    nuget_org(&mut server, &["12.0.1", "13.0.1"]).await;
    let sandbox = Sandbox::new();
    sandbox
        .write(
            "project/Directory.Packages.props",
            "<Project><PropertyGroup><ManagePackageVersionsCentrally>true\
             </ManagePackageVersionsCentrally></PropertyGroup><ItemGroup>\
             <PackageVersion Include=\"Newtonsoft.Json\" Version=\"12.0.1\" /></ItemGroup></Project>",
        )
        .write(
            "project/App.csproj",
            "<Project Sdk=\"Microsoft.NET.Sdk\"><ItemGroup>\
             <PackageReference Include=\"Newtonsoft.Json\" /></ItemGroup></Project>",
        );
    let before = sandbox.read("project/App.csproj");
    let run = sandbox
        .update(&server.url(), "App.csproj", &["--dry-run"])
        .await;
    assert!(run.stdout.contains("No eligible updates."), "{}", run.all());
    assert_eq!(sandbox.read("project/App.csproj"), before);
}
