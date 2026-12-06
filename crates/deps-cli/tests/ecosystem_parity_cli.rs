//! #2349 (spec 062 T025): one manifest per ecosystem checked by the real binary against one
//! mock standing in for every registry (`DEPS_CLI_TEST_HTTP_MIRROR`, feature `test-util`).
//!
//! Each manifest declares one dependency at an old version while the mock publishes a newer one,
//! so every ecosystem must report exactly one `outdated` finding.

#![cfg(all(
    feature = "test-util",
    feature = "cargo",
    feature = "npm",
    feature = "pypi",
    feature = "go",
    feature = "bundler",
    feature = "dart",
    feature = "maven",
    feature = "gradle",
    feature = "swift",
    feature = "composer",
    feature = "nuget",
    feature = "deno",
    feature = "github-actions",
    feature = "gitlab-ci",
    feature = "pre-commit"
))]

const SHA: &str = "0123456789abcdef0123456789abcdef01234567";

/// `(manifest path, manifest content)`, one per ecosystem.
const MANIFESTS: [(&str, &str); 15] = [
    (
        "cargo/Cargo.toml",
        "[package]\nname = \"p\"\nversion = \"0.1.0\"\n\n[dependencies]\nwidget = \"1.0.0\"\n",
    ),
    (
        "npm/package.json",
        "{\"name\":\"p\",\"dependencies\":{\"widget\":\"^1.0.0\"}}\n",
    ),
    ("pypi/requirements.txt", "widget==1.0.0\n"),
    (
        "go/go.mod",
        "module example.com/p\n\ngo 1.22\n\nrequire example.com/widget v1.0.0\n",
    ),
    (
        "bundler/Gemfile",
        "source \"https://rubygems.org\"\ngem \"widget\", \"1.0.0\"\n",
    ),
    (
        "dart/pubspec.yaml",
        "name: p\ndependencies:\n  widget: 1.0.0\n",
    ),
    (
        "maven/pom.xml",
        "<project><modelVersion>4.0.0</modelVersion><groupId>g</groupId><artifactId>p</artifactId>\
         <version>1</version><dependencies><dependency><groupId>com.example</groupId>\
         <artifactId>widget</artifactId><version>1.0.0</version></dependency></dependencies></project>\n",
    ),
    (
        "gradle/build.gradle",
        "dependencies {\n    implementation 'com.example:widget:1.0.0'\n}\n",
    ),
    (
        "swift/Package.swift",
        "// swift-tools-version:5.9\nimport PackageDescription\nlet package = Package(name: \"p\", \
         dependencies: [.package(url: \"https://github.com/owner/widget\", exact: \"1.0.0\")])\n",
    ),
    (
        "composer/composer.json",
        "{\"require\":{\"vendor/widget\":\"1.0.0\"}}\n",
    ),
    (
        "nuget/App.csproj",
        "<Project Sdk=\"Microsoft.NET.Sdk\"><ItemGroup>\
         <PackageReference Include=\"Widget\" Version=\"1.0.0\" /></ItemGroup></Project>\n",
    ),
    (
        "deno/deno.json",
        "{\"imports\":{\"widget\":\"jsr:@scope/widget@^1.0.0\"}}\n",
    ),
    (
        ".github/workflows/ci.yml",
        "on: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: owner/widget@v1.0.0\n",
    ),
    (
        "gitlab/.gitlab-ci.yml",
        "include:\n  - component: gitlab.com/group/widget/build@1.0.0\n",
    ),
    (
        "precommit/.pre-commit-config.yaml",
        "repos:\n  - repo: https://github.com/owner/widget\n    rev: v1.0.0\n    hooks:\n      - id: h\n",
    ),
];

/// `(mirrored path, response body)`: `/<real host>/<real path>`.
fn responses() -> Vec<(&'static str, String)> {
    let github_tags = format!(
        r#"[{{"name":"v2.0.0","commit":{{"sha":"{SHA}"}}}},{{"name":"v1.0.0","commit":{{"sha":"{SHA}"}}}},{{"name":"2.0.0","commit":{{"sha":"{SHA}"}}}},{{"name":"1.0.0","commit":{{"sha":"{SHA}"}}}}]"#
    );
    let maven = "<metadata><versioning><latest>2.0.0</latest><release>2.0.0</release><versions>\
                 <version>1.0.0</version><version>2.0.0</version></versions></versioning></metadata>";
    let gitlab = format!(
        r#"[{{"name":"2.0.0","tag_name":"2.0.0","commit":{{"id":"{SHA}"}}}},{{"name":"1.0.0","tag_name":"1.0.0","commit":{{"id":"{SHA}"}}}}]"#
    );
    vec![
        (
            "/index.crates.io/wi/dg/widget",
            ["1.0.0", "2.0.0"]
                .map(|v| {
                    format!(
                        r#"{{"name":"widget","vers":"{v}","yanked":false,"features":{{}},"deps":[]}}"#
                    )
                })
                .join("\n"),
        ),
        (
            "/registry.npmjs.org/widget",
            r#"{"dist-tags":{"latest":"2.0.0"},"versions":{"1.0.0":{},"2.0.0":{}}}"#.into(),
        ),
        (
            "/pypi.org/simple/widget/",
            r#"{"meta":{"api-version":"1.1"},"name":"widget","versions":["1.0.0","2.0.0"],"files":[{"filename":"widget-1.0.0.tar.gz","url":"u","hashes":{}},{"filename":"widget-2.0.0.tar.gz","url":"u","hashes":{}}]}"#.into(),
        ),
        (
            "/proxy.golang.org/example.com/widget/@v/list",
            "v1.0.0\nv1.1.0\n".into(),
        ),
        (
            "/rubygems.org/api/v1/versions/widget.json",
            r#"[{"number":"2.0.0","prerelease":false,"platform":"ruby"},{"number":"1.0.0","prerelease":false,"platform":"ruby"}]"#.into(),
        ),
        (
            "/pub.dev/api/packages/widget",
            r#"{"name":"widget","latest":{"version":"2.0.0"},"versions":[{"version":"1.0.0"},{"version":"2.0.0"}]}"#.into(),
        ),
        (
            "/repo1.maven.org/maven2/com/example/widget/maven-metadata.xml",
            maven.into(),
        ),
        ("/api.github.com/repos/owner/widget/tags", github_tags),
        (
            "/repo.packagist.org/p2/vendor/widget.json",
            r#"{"packages":{"vendor/widget":[{"version":"2.0.0","version_normalized":"2.0.0.0"},{"version":"1.0.0","version_normalized":"1.0.0.0"}]}}"#.into(),
        ),
        (
            "/api.nuget.org/v3/index.json",
            r#"{"version":"3.0.0","resources":[{"@id":"https://api.nuget.org/v3-flatcontainer/","@type":"PackageBaseAddress/3.0.0"},{"@id":"https://api.nuget.org/v3/registration/","@type":"RegistrationsBaseUrl/3.6.0"}]}"#.into(),
        ),
        (
            "/api.nuget.org/v3-flatcontainer/widget/index.json",
            r#"{"versions":["1.0.0","2.0.0"]}"#.into(),
        ),
        (
            "/api.nuget.org/v3/registration/widget/index.json",
            r#"{"items":[{"lower":"1.0.0","upper":"2.0.0","items":[{"catalogEntry":{"version":"1.0.0","listed":true}},{"catalogEntry":{"version":"2.0.0","listed":true}}]}]}"#.into(),
        ),
        (
            "/jsr.io/@scope/widget/meta.json",
            r#"{"versions":{"1.0.0":{},"2.0.0":{}}}"#.into(),
        ),
        (
            "/gitlab.com/api/v4/projects/group%2Fwidget/releases",
            gitlab.clone(),
        ),
        (
            "/gitlab.com/api/v4/projects/group%2Fwidget/repository/tags",
            gitlab,
        ),
    ]
}

#[tokio::test]
async fn every_ecosystem_reports_its_outdated_dependency() {
    let mut mock = mockito::Server::new_async().await;
    for (path, body) in responses() {
        mock.mock(
            "GET",
            mockito::Matcher::Regex(format!(r"^{}(\?.*)?$", regex::escape(path))),
        )
        .with_body(body)
        .create_async()
        .await;
    }

    let dir = tempfile::tempdir().expect("temp dir");
    let root = dir.path().canonicalize().expect("canonical");
    let (project, home) = (root.join("project"), root.join("home"));
    std::fs::create_dir_all(&home).expect("home dir");
    for (path, content) in MANIFESTS {
        let path = project.join(path);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("manifest dir");
        std::fs::write(path, content).expect("manifest");
    }

    let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_deps-cli"))
        .args([
            "check",
            "--format",
            "json",
            "--cache-persistence",
            "memory",
            ".",
        ])
        .current_dir(&project)
        .env_remove("GITHUB_TOKEN")
        .env_remove("GITLAB_TOKEN")
        .env("NO_PROXY", "127.0.0.1")
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("DEPS_CLI_TEST_HTTP_MIRROR", mock.url())
        .output()
        .await
        .expect("run deps-cli");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let report: serde_json::Value =
        serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("{e}\n{stdout}\n{stderr}"));

    let mut outdated: Vec<String> = report["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .filter(|finding| finding["category"] == "outdated")
        .map(|finding| {
            finding["manifest_path"]
                .as_str()
                .expect("manifest path")
                .replace('\\', "/")
                .trim_start_matches("./")
                .to_owned()
        })
        .collect();
    outdated.sort();
    let mut expected: Vec<&str> = MANIFESTS.iter().map(|(path, _)| *path).collect();
    expected.sort_unstable();
    assert_eq!(outdated, expected, "{stdout}\n{stderr}");
}
