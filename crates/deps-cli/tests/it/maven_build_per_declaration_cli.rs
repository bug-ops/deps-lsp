//! Regression tests for #2721 and #2722: a plain update keeps the build each declaration names.

#![cfg(all(feature = "test-util", feature = "maven", feature = "gradle"))]

#[path = "../common/batch11.rs"]
mod batch11;

use batch11::{ADVISORY, Sandbox, metadata, osv, serve};

const GUAVA: &str = "com.google.guava:guava";
const GUAVA_METADATA: &str = "/repo1.maven.org/maven2/com/google/guava/guava/maven-metadata.xml";
const RELEASES: [&str; 4] = ["31.1-android", "31.1-jre", "33.8.0-android", "33.8.0-jre"];

async fn guava_server() -> mockito::ServerGuard {
    let mut server = mockito::Server::new_async().await;
    serve(
        &mut server,
        GUAVA_METADATA,
        &metadata(&RELEASES, "33.8.0-jre"),
    )
    .await;
    osv(&mut server, "Maven", GUAVA, "1.0", |_| false).await;
    server
}

fn dependency(version: &str) -> String {
    format!(
        "<dependency><groupId>com.google.guava</groupId><artifactId>guava</artifactId>\
         <version>{version}</version></dependency>"
    )
}

/// A `pom.xml` declaring `main` and, in a profile, `profile`.
fn two_build_pom(main: &str, profile: &str) -> String {
    format!(
        "<project><modelVersion>4.0.0</modelVersion><groupId>a</groupId><artifactId>b</artifactId>\
         <version>1</version><dependencies>{}</dependencies><profiles><profile><id>p</id>\
         <dependencies>{}</dependencies></profile></profiles></project>",
        dependency(main),
        dependency(profile),
    )
}

/// #2721: each declaration keeps its own build, whichever of the two is written first.
#[tokio::test]
async fn test_update_keeps_the_build_of_each_declaration() {
    let server = guava_server().await;
    for (main, profile) in [("31.1-android", "31.1-jre"), ("31.1-jre", "31.1-android")] {
        let sandbox = Sandbox::new();
        sandbox.write("project/pom.xml", &two_build_pom(main, profile));

        let run = sandbox.update(&server.url(), "pom.xml", &[]).await;

        let written = sandbox.read("project/pom.xml");
        let expected = two_build_pom(
            &main.replace("31.1", "33.8.0"),
            &profile.replace("31.1", "33.8.0"),
        );
        assert_eq!(written, expected, "{main}/{profile}: {}", run.all());
        assert!(!run.all().contains(ADVISORY), "{}", run.all());
    }
}

/// #2722: the lock file resolves the other build, the declaration decides the update.
#[tokio::test]
async fn test_update_keeps_the_declared_build_over_the_locked_one() {
    let server = guava_server().await;
    for (declared, locked, expected) in [
        ("31.1-android", "31.1-jre", "33.8.0-android"),
        ("31.1-jre", "31.1-android", "33.8.0-jre"),
    ] {
        let sandbox = Sandbox::new();
        let build = format!(
            "repositories {{ mavenCentral() }}\ndependencies {{\n    implementation '{GUAVA}:{declared}'\n}}\n"
        );
        sandbox.write("project/build.gradle", &build).write(
            "project/gradle.lockfile",
            &format!("{GUAVA}:{locked}=compileClasspath\nempty=\n"),
        );

        let run = sandbox.update(&server.url(), "build.gradle", &[]).await;

        assert_eq!(
            sandbox.read("project/build.gradle"),
            build.replace(declared, expected),
            "{declared} locked to {locked}: {}",
            run.all()
        );
    }
}

/// #2721 with #2722: both builds declared while the lock file resolves only one of them.
#[tokio::test]
async fn test_update_keeps_each_declared_build_under_one_locked_version() {
    let server = guava_server().await;
    let sandbox = Sandbox::new();
    let build = format!(
        "repositories {{ mavenCentral() }}\ndependencies {{\n    implementation '{GUAVA}:31.1-android'\n    testImplementation '{GUAVA}:31.1-jre'\n}}\n"
    );
    sandbox.write("project/build.gradle", &build).write(
        "project/gradle.lockfile",
        &format!("{GUAVA}:31.1-jre=compileClasspath,testCompileClasspath\nempty=\n"),
    );

    let run = sandbox.update(&server.url(), "build.gradle", &[]).await;

    assert_eq!(
        sandbox.read("project/build.gradle"),
        build.replace("31.1", "33.8.0"),
        "{}",
        run.all()
    );
}

/// A Guava mirror whose directory listing puts the `held` releases inside any cooldown window.
async fn held_guava_server(releases: &[&str], held: &[&str]) -> mockito::ServerGuard {
    let mut server = mockito::Server::new_async().await;
    serve(
        &mut server,
        GUAVA_METADATA,
        &metadata(releases, "33.8.0-jre"),
    )
    .await;
    // A publish time in the future is inside any cooldown window on every run date.
    let listing = releases
        .iter()
        .map(|version| {
            let published = if held.contains(version) {
                "2099-01-01 00:00"
            } else {
                "2020-01-01 00:00"
            };
            format!("<a href=\"{version}/\" title=\"{version}/\">{version}/</a>   {published}         -\n")
        })
        .collect::<Vec<_>>()
        .concat();
    let directory = GUAVA_METADATA.trim_end_matches("maven-metadata.xml");
    serve(
        &mut server,
        directory,
        &format!("<html><body><pre id=\"contents\">{listing}</pre></body></html>"),
    )
    .await;
    osv(&mut server, "Maven", GUAVA, "1.0", |_| false).await;
    server
}

/// #2721: while the newest release of one build is inside the cooldown, its declaration is
/// offered an older release of that build, never the other build's.
#[tokio::test]
async fn test_check_offers_a_held_declaration_only_its_own_build() {
    let releases = [
        "31.1-android",
        "31.1-jre",
        "33.7.0-android",
        "33.7.0-jre",
        "33.8.0-android",
        "33.8.0-jre",
    ];
    let server = held_guava_server(&releases, &["33.8.0-jre"]).await;
    let sandbox = Sandbox::new();
    sandbox.write(
        "project/pom.xml",
        &two_build_pom("31.1-android", "31.1-jre"),
    );

    let run = sandbox.check(&server.url(), &[]).await;

    let outdated = run.findings("outdated");
    assert_eq!(outdated.len(), 2, "{}", run.all());
    assert!(
        outdated[0].contains("Newer version available: 33.8.0-android"),
        "{outdated:?}"
    );
    assert!(
        outdated[1].contains("Newer version available: 33.7.0-jre (33.8.0-jre published"),
        "{outdated:?}"
    );
}

/// #2721: a declaration whose own build's newest release is inside the cooldown is left as
/// it is, although the package-wide "latest" is not held.
#[tokio::test]
async fn test_update_holds_the_declaration_whose_build_is_inside_the_cooldown() {
    let server = held_guava_server(&RELEASES, &["33.8.0-android"]).await;
    let sandbox = Sandbox::new();
    sandbox.write(
        "project/pom.xml",
        &two_build_pom("31.1-android", "31.1-jre"),
    );

    let run = sandbox.update(&server.url(), "pom.xml", &[]).await;

    assert_eq!(
        sandbox.read("project/pom.xml"),
        two_build_pom("31.1-android", "33.8.0-jre"),
        "{}",
        run.all()
    );
}

/// #2721: with both builds' newest releases inside the cooldown, each declaration is moved to
/// the newest older release of its own build, and that release is verified against OSV.
#[tokio::test]
async fn test_update_substitutes_within_each_build_when_both_newest_are_held() {
    let releases = [
        "31.1-android",
        "31.1-jre",
        "33.7.0-android",
        "33.7.0-jre",
        "33.8.0-android",
        "33.8.0-jre",
    ];
    let server = held_guava_server(&releases, &["33.8.0-android", "33.8.0-jre"]).await;
    let sandbox = Sandbox::new();
    sandbox.write(
        "project/pom.xml",
        &two_build_pom("31.1-android", "31.1-jre"),
    );

    let check = sandbox.check(&server.url(), &[]).await;
    let run = sandbox.update(&server.url(), "pom.xml", &[]).await;

    let outdated = check.findings("outdated");
    assert_eq!(outdated.len(), 2, "{}", check.all());
    assert!(
        outdated
            .iter()
            .all(|finding| !finding.contains("not yet verified")),
        "{outdated:?}"
    );
    assert_eq!(
        sandbox.read("project/pom.xml"),
        two_build_pom("33.7.0-android", "33.7.0-jre"),
        "{}",
        run.all()
    );
}
