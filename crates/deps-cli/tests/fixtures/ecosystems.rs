//! One manifest per ecosystem, and the registry responses that publish a newer version of its
//! dependency, served by one mock (`DEPS_CLI_TEST_HTTP_MIRROR`). Shared by the binary parity
//! suite and the `report` module tests.

const SHA: &str = "0123456789abcdef0123456789abcdef01234567";

/// `(manifest path, manifest content)`, one per ecosystem.
pub(crate) const MANIFESTS: [(&str, &str); 15] = [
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
pub(crate) fn responses() -> Vec<(&'static str, String)> {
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
