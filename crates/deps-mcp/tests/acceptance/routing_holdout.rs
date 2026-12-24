//! Holdout for #2614, #2617, #2622, #2623, #2624. Needs `mod routing_holdout;` in `main.rs`.

use serde_json::{Value, json};

use crate::harness::Tree;
use crate::library_docs::{
    Mirror, NUGET_INDEX, assert_never_looked_up, assert_refused, docs, find,
};

/// #2622: with every stable release unlisted, a listed prerelease is served.
#[test]
fn library_docs_nuget_latest_falls_back_to_a_listed_prerelease() {
    let mirror = Mirror::new();
    mirror
        .ok("/api.nuget.org/v3/index.json", NUGET_INDEX)
        .ok(
            "/api.nuget.org/v3-flatcontainer/widget/index.json",
            r#"{"versions":["1.0.0","2.0.0-beta"]}"#,
        )
        .ok(
            "/api.nuget.org/v3/registration/widget/index.json",
            r#"{"items":[{"lower":"1.0.0","upper":"2.0.0-beta","items":[{"catalogEntry":{"version":"1.0.0","listed":false}},{"catalogEntry":{"version":"2.0.0-beta","listed":true}}]}]}"#,
        )
        .ok(
            "/api.nuget.org/v3-flatcontainer/widget/2.0.0-beta/widget.nuspec",
            "<?xml version=\"1.0\"?><package><metadata><id>Widget</id><version>2.0.0-beta</version><description>d</description></metadata></package>",
        );
    let root = Tree::new();
    let mut server = mirror.start(&root);

    let body = docs(
        &mut server,
        json!({"ecosystem": "nuget", "package": "Widget"}),
    )
    .ok();

    assert_eq!(
        find(&body, "served").and_then(Value::as_str),
        Some("2.0.0-beta"),
        "{body:#}"
    );
}

/// #2614: the file forms of `MAVEN_ARGS` settings are still refused.
#[test]
fn lookups_follow_maven_args_settings_files() {
    for args in [
        "-s corp.xml",
        "-scorp.xml",
        "--settings=corp.xml",
        "-gs corp.xml",
    ] {
        let mirror = Mirror::new();
        let root = Tree::new();
        root.write(
            "corp.xml",
            "<settings><mirrors><mirror><mirrorOf>*</mirrorOf><url>https://maven.corp.invalid</url></mirror></mirrors></settings>",
        );
        let mut server = mirror.setup(&root).env("MAVEN_ARGS", args).start();

        assert_never_looked_up(&mirror, &mut server, "maven", "com.example:widget");
    }
}

/// #2617: the named package need not be declared, and a public manifest stays public.
#[test]
fn resolve_latest_path_without_private_routing_asks_the_registry() {
    let mirror = Mirror::new();
    let root = Tree::new();
    root.write("web/package.json", r#"{"name":"web"}"#);
    let mut server = mirror.start(&root);

    server.call(
        "resolve_latest",
        json!({"ecosystem": "npm", "package": "left-pad", "path": "web/package.json"}),
    );

    assert!(mirror.hits("left-pad") > 0, "{:?}", mirror.requests());
}

/// #2623: a `buildFileName` assignment makes the subproject scripts unknowable.
#[test]
fn library_docs_refuses_renamed_gradle_build_files() {
    let mirror = Mirror::new();
    let root = Tree::new();
    root.write(
        "settings.gradle",
        "include ':app'\nrootProject.children.each { it.buildFileName = \"${it.name}.gradle\" }\n",
    );
    root.write(
        "gradle/libs.versions.toml",
        "[libraries]\ninternal = { module = \"com.corp:internal\", version = \"1.0.0\" }\n",
    );
    root.write(
        "app/app.gradle",
        "repositories { maven { url 'https://nexus.corp.invalid/repo' } }\n",
    );
    let mut server = mirror.start(&root);

    let reply = docs(
        &mut server,
        json!({"ecosystem": "gradle", "package": "com.corp:internal", "path": "gradle/libs.versions.toml"}),
    );

    assert_refused(reply, "private_source");
    assert!(mirror.requests().is_empty(), "{:?}", mirror.requests());
}

/// #2624 with M7: a reassignment in another letter case stays private.
#[test]
fn resolve_latest_refuses_a_property_reassigned_in_another_case() {
    let mirror = Mirror::new();
    let root = Tree::new();
    root.write(
        "app.csproj",
        "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><Kind>ok</Kind></PropertyGroup><Import Project=\"eng/$(Kind).targets\" /></Project>",
    );
    root.write("eng/ok.targets", "<Project />");
    root.write(
        "Directory.Build.props",
        "<Project><PropertyGroup><KIND>$(Elsewhere)</KIND></PropertyGroup></Project>",
    );
    let mut server = mirror.start(&root);

    assert_never_looked_up(&mirror, &mut server, "nuget", "Contoso.Core");
}

/// #2622: a page URL outside the registry is never requested.
#[test]
fn library_docs_nuget_latest_refuses_a_foreign_page_url() {
    let mirror = Mirror::new();
    mirror
        .ok("/api.nuget.org/v3/index.json", NUGET_INDEX)
        .ok(
            "/api.nuget.org/v3-flatcontainer/widget/index.json",
            r#"{"versions":["1.0.0"]}"#,
        )
        .ok(
            "/api.nuget.org/v3/registration/widget/index.json",
            r#"{"items":[{"@id":"https://pages.corp.invalid/p.json","lower":"1.0.0","upper":"1.0.0"}]}"#,
        );
    let root = Tree::new();
    let mut server = mirror.start(&root);

    server.call(
        "library_docs",
        json!({"ecosystem": "nuget", "package": "Widget"}),
    );

    assert_eq!(mirror.hits("corp.invalid"), 0, "{:?}", mirror.requests());
}

/// #2614: `maven.repo.central` in `MAVEN_OPTS` still reroutes.
#[test]
fn lookups_follow_a_central_override_in_maven_opts() {
    let mirror = Mirror::new();
    let root = Tree::new();
    let mut server = mirror
        .setup(&root)
        .env(
            "MAVEN_OPTS",
            "-Xmx1g -Dmaven.repo.central=https://maven.corp.invalid",
        )
        .start();

    assert_never_looked_up(&mirror, &mut server, "maven", "com.example:widget");
}

/// JVM options read from another file, which is not read, may move the operator's settings.
#[test]
fn lookups_are_refused_when_jvm_options_name_an_options_file() {
    for (variable, ecosystem) in [("MAVEN_OPTS", "maven"), ("JAVA_OPTS", "gradle")] {
        let mirror = Mirror::new();
        let root = Tree::new();
        let mut server = mirror
            .setup(&root)
            .env(variable, "-XX:VMOptionsFile=jvm.options")
            .start();

        assert_never_looked_up(&mirror, &mut server, ecosystem, "com.example:widget");
    }
}
