//! Acceptance tests (tester-owned) for #2614, #2615, #2617, #2619, #2620, #2623, #2624,
//! #2626 and #2627: what `deps-mcp` names to which host.

#![expect(clippy::indexing_slicing, reason = "test code indexes JSON values")]

use std::assert_matches;
use std::sync::{Arc, Mutex, PoisonError};

use serde_json::{Value, json};

use crate::harness::{Reply, Server, Setup, Tree};
use crate::library_docs::{Mirror, assert_never_looked_up, assert_refused, docs, find};

/// A mirror that also records the OSV batch queries.
struct Traffic {
    mirror: Mirror,
    posts: Arc<Mutex<Vec<String>>>,
    _post: mockito::Mock,
}

impl Traffic {
    fn new() -> Self {
        let mut mirror = Mirror::new();
        let posts: Arc<Mutex<Vec<String>>> = Arc::default();
        let seen = Arc::clone(&posts);
        let post = mirror
            .server
            .mock("POST", mockito::Matcher::Any)
            .with_body_from_request(move |request| {
                let raw = request.body().expect("body");
                let body: Value = serde_json::from_slice(raw).unwrap_or_default();
                let count = body["queries"].as_array().map_or(0, Vec::len);
                seen.lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(body.to_string());
                json!({"results": vec![json!({"vulns": []}); count]})
                    .to_string()
                    .into_bytes()
            })
            .expect_at_least(0)
            .create();
        Self {
            mirror,
            posts,
            _post: post,
        }
    }

    /// Every request path or batch body that names `package`, except requests to `allowed`,
    /// a private host the project itself declares.
    fn naming(&self, package: &str, allowed: Option<&str>) -> Vec<String> {
        let posts = self.posts.lock().unwrap_or_else(PoisonError::into_inner);
        self.mirror
            .requests()
            .into_iter()
            .filter(|path| !allowed.is_some_and(|host| path.starts_with(&format!("/{host}/"))))
            .chain(posts.iter().cloned())
            .filter(|sent| sent.contains(package))
            .collect()
    }
}

/// One `check_manifest` of `manifest`; `variables` whose value starts with `@` are paths under
/// the root.
fn check(
    files: &[(&str, &[u8])],
    variables: &[(&'static str, &str)],
    manifest: &str,
) -> (Traffic, Tree, Value) {
    let traffic = Traffic::new();
    let root = Tree::new();
    for (file, content) in files {
        let path = root.path.join(file);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
        std::fs::write(path, content).expect("write fixture");
    }
    let setup = variables
        .iter()
        .fold(traffic.mirror.setup(&root), |setup, (name, value)| {
            let value = value.strip_prefix('@').map_or_else(
                || (*value).to_owned(),
                |relative| root.path.join(relative).to_string_lossy().into_owned(),
            );
            setup.env(name, value)
        });
    let body = setup.start().check_path(manifest).ok();
    (traffic, root, body)
}

fn notices(body: &Value) -> String {
    find(body, "coverage_notices").map_or_else(String::new, Value::to_string)
}

const REQUIREMENTS: (&str, &[u8]) = ("requirements.txt", b"zzcorp==1.0.0\n");
const GEMFILE: (&str, &[u8]) = (
    "Gemfile",
    b"source \"https://rubygems.org\"\ngem \"zzcorp\", \"1.0.0\"\n",
);
const PUBSPEC: (&str, &[u8]) = ("pubspec.yaml", b"name: a\ndependencies:\n  zzcorp: 1.0.0\n");
const COMPOSER: (&str, &[u8]) = ("composer.json", br#"{"require":{"acme/zzcorp":"1.0.0"}}"#);
const POM: (&str, &[u8]) = (
    "pom.xml",
    b"<project><dependencies><dependency><groupId>com.example</groupId><artifactId>zzcorp</artifactId><version>1.0.0</version></dependency></dependencies></project>",
);
const GRADLE: (&str, &[u8]) = (
    "build.gradle",
    b"repositories { mavenCentral() }\ndependencies { implementation 'com.example:zzcorp:1.0.0' }\n",
);
const MIRROR_SETTINGS: &[u8] = b"<settings><mirrors><mirror><mirrorOf>*</mirrorOf><url>https://maven.corp.invalid</url></mirror></mirrors></settings>";

/// #2614: operator routing reaches the parsers, and the notice names the setting only.
#[test]
fn check_manifest_keeps_operator_routed_packages_off_public_hosts() {
    let composer: &[u8] =
        br#"{"repositories":[{"type":"composer","url":"https://c.corp.invalid"}]}"#;
    let init: &[u8] =
        b"allprojects { repositories { maven { url 'https://maven.corp.invalid' } } }\n";
    type Case<'a> = (
        &'a [(&'a str, &'a [u8])],
        &'a [(&'static str, &'a str)],
        &'a str,
    );
    let cases: [Case; 8] = [
        (
            &[REQUIREMENTS],
            &[("PIP_INDEX_URL", "https://pypi.corp.invalid/simple")],
            "PIP_INDEX_URL",
        ),
        (
            &[REQUIREMENTS],
            &[("PIP_CONSTRAINT", "https://pins.corp.invalid/c.txt")],
            "PIP_CONSTRAINT",
        ),
        (
            &[REQUIREMENTS],
            &[("PIP_CONSTRAINT", "nowhere.txt")],
            "PIP_CONSTRAINT",
        ),
        (
            &[PUBSPEC],
            &[("PUB_HOSTED_URL", "https://pub.corp.invalid")],
            "PUB_HOSTED_URL",
        ),
        (
            &[GEMFILE],
            &[("BUNDLE_MIRROR__ALL", "https://gems.corp.invalid")],
            "BUNDLE_MIRROR__*",
        ),
        (
            &[COMPOSER, ("composer-home/config.json", composer)],
            &[("COMPOSER_HOME", "@composer-home")],
            "",
        ),
        (
            &[POM, ("mvn/conf/settings.xml", MIRROR_SETTINGS)],
            &[("MAVEN_HOME", "@mvn")],
            "",
        ),
        (
            &[GRADLE, ("gradle-home/init.d/corp.gradle", init)],
            &[("GRADLE_USER_HOME", "@gradle-home")],
            "",
        ),
    ];
    let mut failures = Vec::new();
    for (files, variables, setting) in cases {
        let manifest = files[0].0;

        let (traffic, root, body) = check(files, variables, manifest);

        let sent = traffic.naming("zzcorp", None);
        if !sent.is_empty() {
            failures.push(format!("{variables:?} {manifest}: sent {sent:?}"));
        }
        let notices = notices(&body);
        if !(notices.contains("operator_routing") && notices.contains(setting)) {
            failures.push(format!("{variables:?} {manifest}: notices {notices:?}"));
        }
        for leak in ["corp.invalid", "nowhere.txt", &root.path.to_string_lossy()] {
            assert!(!notices.contains(leak), "{leak}: {notices}");
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// The control: harmless operator settings leave a public package checked, with no notice.
#[test]
fn check_manifest_keeps_harmless_operator_settings_public() {
    type Case<'a> = (&'a [(&'a str, &'a [u8])], &'a [(&'static str, &'a str)]);
    let cases: [Case; 5] = [
        (&[REQUIREMENTS], &[]),
        (
            &[REQUIREMENTS, ("constraints.txt", b"zzcorp==1.0.0\n")],
            &[("PIP_CONSTRAINT", "constraints.txt")],
        ),
        (&[GEMFILE], &[("BUNDLE_GEMFILE", "Gemfile")]),
        (&[POM], &[("MAVEN_OPTS", "-Xss4m -server")]),
        (&[POM], &[("MAVEN_ARGS", "-B -V -ntp --strict-checksums")]),
    ];
    for (files, variables) in cases {
        let manifest = files[0].0;

        let (traffic, _root, body) = check(files, variables, manifest);

        assert!(
            !traffic.naming("zzcorp", None).is_empty(),
            "{variables:?}: {body:#}"
        );
        assert!(
            !notices(&body).contains("operator_routing"),
            "{variables:?}: {body:#}"
        );
    }
}

fn pyproject(tables: &str) -> Vec<u8> {
    format!(
        "[project]\nname = \"p\"\nversion = \"0.1.0\"\ndependencies = [\"zzcorp==1.0.0\"]\n\n{tables}"
    )
    .into_bytes()
}

/// #2615: routing declared in project files is not lost.
#[test]
fn check_manifest_keeps_project_routed_packages_off_public_hosts() {
    let unnamed = pyproject(
        "[[tool.uv.index]]\nurl = \"https://pypi.corp.invalid/simple\"\ndefault = true\n",
    );
    let index_url = pyproject("[tool.uv]\nindex-url = \"https://pypi.corp.invalid/simple\"\n");
    let pdm = pyproject(
        "[[tool.pdm.source]]\nname = \"pypi\"\nurl = \"https://pypi.corp.invalid/simple\"\n",
    );
    let package_json: &[u8] = br#"{"name":"a","dependencies":{"zzcorp":"1.0.0"}}"#;
    let csproj: &[u8] = b"<Project Sdk=\"Microsoft.NET.Sdk\"><ItemGroup><PackageReference Include=\"zzcorp\" Version=\"1.0.0\" /></ItemGroup></Project>";
    let cases: [&[(&str, &[u8])]; 5] = [
        &[("pyproject.toml", &unnamed)],
        &[("pyproject.toml", &index_url)],
        &[("pyproject.toml", &pdm)],
        &[
            ("package.json", package_json),
            (".npmrc", b"registry=https://npm.corp.invalid/\xff\xfe\n"),
        ],
        &[
            ("app.csproj", csproj),
            ("NuGet.Config", b"<configuration><packageSources><clear/>"),
        ],
    ];
    let mut failures = Vec::new();
    for files in cases {
        let (traffic, _root, _body) = check(files, &[], files[0].0);

        let sent = traffic.naming("zzcorp", Some("pypi.corp.invalid"));
        if !sent.is_empty() {
            failures.push(format!(
                "{}: sent {sent:?}",
                files.last().map_or("", |f| f.0)
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

fn resolve(server: &mut Server, arguments: Value) -> Reply {
    server.call("resolve_latest", arguments)
}

/// #2617: `path` applies the routing of a subproject.
#[test]
fn resolve_latest_path_applies_the_routing_below_the_workspace_root() {
    let mirror = Mirror::new();
    let root = Tree::new();
    root.write("web/.npmrc", "@acme:registry=https://npm.corp.invalid/\n");
    root.write("web/package.json", r#"{"name":"web"}"#);
    root.write("svc/go.mod", "module m\n");
    let mut server = mirror.start(&root);
    let at = |path: &str| json!({"ecosystem": "npm", "package": "@acme/internal", "path": path});

    let private = resolve(&mut server, at("web/package.json"));
    assert_refused(private, "private_source");
    assert_eq!(
        resolve(&mut server, at("svc/go.mod")).kind(),
        "ecosystem_mismatch"
    );
    let outside = resolve(&mut server, at("../package.json")).kind();
    assert_matches!(
        outside.as_str(),
        "outside_workspace" | "not_found",
        "{outside}"
    );
    assert!(mirror.requests().is_empty(), "{:?}", mirror.requests());
}

const CSPROJ_OPEN: &str = "<Project Sdk=\"Microsoft.NET.Sdk\">";
const PRIVATE_SOURCES: &str = "<Project><PropertyGroup><RestoreSources>https://nuget.corp.invalid/v3/index.json</RestoreSources></PropertyGroup></Project>";
const HARMLESS: &str =
    "<Project><PropertyGroup><Nullable>enable</Nullable></PropertyGroup></Project>";

/// #2626: a file imported through a property hook, or through an environment tool path, is read.
#[test]
fn resolve_latest_follows_msbuild_property_hooks() {
    for hook in [
        "DirectoryPackagesPropsPath",
        "DirectoryBuildPropsPath",
        "DirectoryBuildTargetsPath",
        "CustomBeforeMicrosoftCommonProps",
        "CustomAfterMicrosoftCommonTargets",
    ] {
        let mirror = Mirror::new();
        let root = Tree::new();
        root.write(
            "app.csproj",
            &format!(
                "{CSPROJ_OPEN}<PropertyGroup><{hook}>$(MSBuildThisFileDirectory)eng/feeds.props</{hook}></PropertyGroup></Project>"
            ),
        );
        root.write("eng/feeds.props", PRIVATE_SOURCES);
        let mut server = mirror.start(&root);

        assert_never_looked_up(&mirror, &mut server, "nuget", "Contoso.Core");
    }
}

#[test]
fn resolve_latest_does_not_trust_a_tool_path_set_in_the_environment() {
    for name in ["VSToolsPath", "MSBuildExtensionsPath"] {
        let mirror = Mirror::new();
        let root = Tree::new();
        root.write(
            "app.csproj",
            &format!("{CSPROJ_OPEN}<Import Project=\"$({name})/f.props\" /></Project>"),
        );
        root.write("tools/f.props", PRIVATE_SOURCES);
        let tools = root.path.join("tools").to_string_lossy().into_owned();
        let mut server = mirror.setup(&root).env(name, tools).start();

        assert_never_looked_up(&mirror, &mut server, "nuget", "Contoso.Core");
    }
}

/// #2627: restore takes packages from a fallback folder before any source.
#[test]
fn resolve_latest_refuses_a_project_with_fallback_package_folders() {
    let mirror = Mirror::new();
    let root = Tree::new();
    root.write(
        "NuGet.Config",
        "<configuration><packageSources><clear/><add key=\"nuget.org\" value=\"https://api.nuget.org/v3/index.json\"/></packageSources><fallbackPackageFolders><add key=\"local\" value=\"/srv/feed\"/></fallbackPackageFolders></configuration>",
    );
    let mut server = mirror.start(&root);

    assert_never_looked_up(&mirror, &mut server, "nuget", "Contoso.Core");
}

/// Whether a `resolve_latest` of a NuGet name in `root` reaches the public registry.
fn asks_nuget_org(files: &[(&str, &str)]) -> bool {
    let mirror = Mirror::new();
    let root = Tree::new();
    for (file, content) in files {
        root.write(file, content);
    }
    let mut server = mirror.start(&root);
    let reply = resolve(
        &mut server,
        json!({"ecosystem": "nuget", "package": "Newtonsoft.Json"}),
    );
    let refused = reply.kind() == "private_source";
    assert_eq!(
        refused,
        mirror.requests().is_empty(),
        "{:?}",
        mirror.requests()
    );
    !refused
}

fn importing(import: &str) -> String {
    format!(
        "{CSPROJ_OPEN}<PropertyGroup><ProjectType>Library</ProjectType></PropertyGroup><Import Project=\"{import}\" /></Project>"
    )
}

/// #2624: computed imports of a public project no longer refuse its packages.
#[test]
fn resolve_latest_answers_a_public_project_with_computed_imports() {
    for (import, imported) in [
        ("eng/$(ProjectType).targets", "eng/Library.targets"),
        ("eng/$(MSBuildProjectName).props", "eng/app.props"),
        (
            "$([MSBuild]::GetDirectoryNameOfFileAbove($(MSBuildThisFileDirectory), common.props))/common.props",
            "common.props",
        ),
    ] {
        let project = importing(import);

        assert!(
            asks_nuget_org(&[("app.csproj", &project), (imported, HARMLESS)]),
            "{import}"
        );
    }
}

/// #2624: a candidate of a computed import that reroutes still counts.
#[test]
fn resolve_latest_refuses_a_computed_import_with_a_private_candidate() {
    let project = importing("eng/$(ProjectType).targets");

    assert!(!asks_nuget_org(&[
        ("app.csproj", &project),
        ("eng/Library.targets", HARMLESS),
        ("eng/Feeds.TARGETS", PRIVATE_SOURCES),
    ]));
}

const CATALOG: &str =
    "[libraries]\ninternal = { module = \"com.corp:internal\", version = \"1.0.0\" }\n";
const PRIVATE_REPOSITORY: &str =
    "repositories { maven { url 'https://nexus.corp.invalid/repo' } }\n";

/// #2623: a repository declared only in a subproject build script is seen.
#[test]
fn library_docs_sees_repositories_of_included_gradle_projects() {
    for (settings, script) in [
        ("include ':app'\n", "app/build.gradle"),
        ("include ':a:b'\n", "a/build.gradle"),
    ] {
        let mirror = Mirror::new();
        let root = Tree::new();
        root.write("settings.gradle", settings);
        root.write("gradle/libs.versions.toml", CATALOG);
        root.write(script, PRIVATE_REPOSITORY);
        let mut server = mirror.start(&root);

        let reply = docs(
            &mut server,
            json!({"ecosystem": "gradle", "package": "com.corp:internal", "path": "gradle/libs.versions.toml"}),
        );

        assert_refused(reply, "private_source");
        assert!(mirror.requests().is_empty(), "{:?}", mirror.requests());
    }
}

/// An operator's OSV.dev endpoint that does not serve the Go modules index.
fn osv_without_go_index() -> (mockito::ServerGuard, Vec<mockito::Mock>) {
    let mut osv = mockito::Server::new();
    let batch = osv
        .mock("POST", mockito::Matcher::Regex("querybatch$".into()))
        .with_body_from_request(|request| {
            let body: Value =
                serde_json::from_slice(request.body().expect("body")).unwrap_or_default();
            let count = body["queries"].as_array().map_or(0, Vec::len);
            json!({"results": vec![json!({"vulns": []}); count]})
                .to_string()
                .into_bytes()
        })
        .expect_at_least(0)
        .create();
    (osv, vec![batch])
}

fn go_resolve_notices(version: &str, operator_endpoint: bool) -> String {
    let mirror = Traffic::new();
    let base = "/proxy.golang.org/github.com/dgrijalva/jwt-go/@v";
    mirror.mirror.ok(&format!("{base}/list"), version).ok(
        &format!("{base}/{version}.info"),
        json!({"Version": version, "Time": "2020-01-01T00:00:00Z"}).to_string(),
    );
    let (osv, _mocks) = osv_without_go_index();
    let root = Tree::new();
    let mut setup: Setup = mirror.mirror.setup(&root).env("GOPRIVATE", "");
    if operator_endpoint {
        setup = setup.env("DEPS_OSV_BASE_URL", osv.url());
    }
    let body = setup
        .start()
        .call(
            "resolve_latest",
            json!({"ecosystem": "go", "package": "github.com/dgrijalva/jwt-go"}),
        )
        .ok();
    notices(&body)
}

/// #2620: a client is told when published spellings could not be looked up.
#[test]
fn resolve_latest_reports_an_unavailable_go_module_index() {
    let notices = go_resolve_notices("v3.2.0+incompatible", true);

    assert!(notices.contains("go_module_index_unavailable"), "{notices}");
}

#[test]
fn resolve_latest_omits_the_go_index_notice_when_nothing_was_missed() {
    for (version, operator_endpoint) in [("v1.2.0", true), ("v3.2.0+incompatible", false)] {
        let notices = go_resolve_notices(version, operator_endpoint);

        assert!(!notices.contains("go_module_index"), "{version}: {notices}");
    }
}

/// #2619: a module absent from the vulndb index is also queried under its published spelling.
#[test]
fn check_manifest_queries_the_published_spelling_of_an_unindexed_go_module() {
    let traffic = Traffic::new();
    traffic.mirror.ok("/vuln.go.dev/index/modules.json", "[]");
    let root = Tree::new();
    root.write(
        "go.mod",
        "module m\n\nrequire github.com/kubeoperator/kubeoperator v3.0.0+incompatible\n",
    );
    let mut server = traffic.mirror.setup(&root).env("GOPRIVATE", "").start();

    server.check_path("go.mod").ok();

    assert!(
        !traffic
            .naming("github.com/KubeOperator/KubeOperator", None)
            .is_empty(),
        "{:?}",
        traffic.naming("kubeoperator", None)
    );
}
