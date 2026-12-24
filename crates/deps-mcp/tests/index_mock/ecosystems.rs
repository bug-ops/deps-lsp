//! One operator index setting per ecosystem that `resolve_latest` covers (#2575).

use serde_json::{Value, json};

use super::Mock;
use crate::harness::{Server, Setup, Tree};

pub(crate) const HOST: &str = "/mirror.corp.invalid/";

pub(crate) struct Case {
    pub(crate) ecosystem: &'static str,
    pub(crate) package: &'static str,
    pub(crate) requirement: &'static str,
    /// Declares the package plainly.
    pub(crate) manifest: (&'static str, &'static str),
    /// Declares the package from a source of the project's own.
    pub(crate) own_source: &'static str,
    /// A value starting with `@` is a path in the operator's directory.
    env: (&'static str, &'static str),
    settings: Option<(&'static str, &'static str)>,
    index: &'static [(&'static str, &'static str)],
}

pub(crate) const PYPI: Case = Case {
    ecosystem: "pypi",
    package: "zzcorp",
    requirement: "<2",
    manifest: ("requirements.txt", "zzcorp==1.0.0\n"),
    own_source: "--index-url https://own.corp.invalid/simple\nzzcorp==1.0.0\n",
    env: ("PIP_INDEX_URL", "https://mirror.corp.invalid/simple"),
    settings: None,
    index: &[(
        "/mirror.corp.invalid/simple/zzcorp/",
        "<!DOCTYPE html><html><body><a href=\"zzcorp-1.0.0.tar.gz\">zzcorp-1.0.0.tar.gz</a>\
         <a href=\"zzcorp-2.0.0.tar.gz\">zzcorp-2.0.0.tar.gz</a></body></html>",
    )],
};

pub(crate) const DART: Case = Case {
    ecosystem: "dart",
    package: "zzcorp",
    requirement: "<2.0.0",
    manifest: (
        "pubspec.yaml",
        "name: a\ndependencies:\n  zzcorp: \"1.0.0\"\n",
    ),
    own_source: "name: a\ndependencies:\n  zzcorp:\n    hosted: https://own.corp.invalid\n    version: \"1.0.0\"\n",
    env: ("PUB_HOSTED_URL", "https://mirror.corp.invalid"),
    settings: None,
    index: &[(
        "/mirror.corp.invalid/api/packages/zzcorp",
        r#"{"name":"zzcorp","latest":{"version":"2.0.0"},"versions":[{"version":"1.0.0"},{"version":"2.0.0"}]}"#,
    )],
};

pub(crate) const COMPOSER: Case = Case {
    ecosystem: "composer",
    package: "corp/zzcorp",
    requirement: "<2.0",
    manifest: ("composer.json", r#"{"require":{"corp/zzcorp":"1.0.0"}}"#),
    own_source: r#"{"repositories":[{"type":"composer","url":"https://own.corp.invalid"}],"require":{"corp/zzcorp":"1.0.0"}}"#,
    env: ("COMPOSER_HOME", "@composer"),
    settings: Some((
        "composer/config.json",
        r#"{"repositories":{"packagist.org":{"type":"composer","url":"https://mirror.corp.invalid"}}}"#,
    )),
    index: &[
        (
            "/mirror.corp.invalid/packages.json",
            r#"{"metadata-url":"/p2/%package%.json"}"#,
        ),
        (
            "/mirror.corp.invalid/p2/corp/zzcorp.json",
            r#"{"packages":{"corp/zzcorp":[{"version":"2.0.0","version_normalized":"2.0.0.0"},{"version":"1.0.0","version_normalized":"1.0.0.0"}]}}"#,
        ),
    ],
};

pub(crate) const BUNDLER: Case = Case {
    ecosystem: "bundler",
    package: "zzcorp",
    requirement: "< 2.0",
    manifest: (
        "Gemfile",
        "source \"https://rubygems.org\"\ngem \"zzcorp\", \"1.0.0\"\n",
    ),
    own_source: "source \"https://own.corp.invalid\"\ngem \"zzcorp\", \"1.0.0\"\n",
    env: (
        "BUNDLE_MIRROR__HTTPS://RUBYGEMS__ORG/",
        "https://mirror.corp.invalid/",
    ),
    settings: None,
    index: &[(
        "/mirror.corp.invalid/info/zzcorp",
        "---\n1.0.0 |checksum:aa\n2.0.0 |checksum:bb\n",
    )],
};

pub(crate) const MAVEN: Case = Case {
    ecosystem: "maven",
    package: "com.corp:zzcorp",
    requirement: "[1.0,2.0)",
    manifest: (
        "pom.xml",
        "<project><modelVersion>4.0.0</modelVersion><groupId>a</groupId><artifactId>b</artifactId><version>1</version><dependencies><dependency><groupId>com.corp</groupId><artifactId>zzcorp</artifactId><version>1.0.0</version></dependency></dependencies></project>",
    ),
    own_source: "<project><modelVersion>4.0.0</modelVersion><groupId>a</groupId><artifactId>b</artifactId><version>1</version><repositories><repository><id>own</id><url>https://own.corp.invalid/maven2</url></repository></repositories><dependencies><dependency><groupId>com.corp</groupId><artifactId>zzcorp</artifactId><version>1.0.0</version></dependency></dependencies></project>",
    env: ("MAVEN_REPO_CENTRAL", "https://mirror.corp.invalid/maven2"),
    settings: None,
    index: &[(
        "/mirror.corp.invalid/maven2/com/corp/zzcorp/maven-metadata.xml",
        "<metadata><versioning><latest>2.0.0</latest><release>2.0.0</release><versions><version>1.0.0</version><version>2.0.0</version></versions></versioning></metadata>",
    )],
};

/// One server over a workspace, with `case`'s operator setting and a mock of its index.
pub(crate) struct Session {
    pub(crate) mock: Mock,
    pub(crate) server: Server,
    _root: Tree,
    _operator: Tree,
}

impl Case {
    /// Starts a server over `files`; `extra` variables are added after the case's own.
    pub(crate) fn session(
        &self,
        files: &[(&str, &str)],
        extra: &[(&'static str, &str)],
    ) -> Session {
        let mock = Mock::new();
        for (path, body) in self.index {
            mock.ok(path, body);
        }
        let (root, operator) = (Tree::new(), Tree::new());
        for (path, content) in files {
            root.write(path, content);
        }
        if let Some((path, content)) = self.settings {
            operator.write(path, content);
        }
        let value = self.env.1.strip_prefix('@').map_or_else(
            || self.env.1.to_owned(),
            |relative| operator.path.join(relative).to_string_lossy().into_owned(),
        );
        let mut setup = Setup::new(&root.path)
            .env("DEPS_CLI_TEST_HTTP_MIRROR", mock.url())
            .env(self.env.0, value);
        for (name, value) in extra {
            setup = setup.env(name, *value);
        }
        let server = setup.start();
        Session {
            mock,
            server,
            _root: root,
            _operator: operator,
        }
    }

    pub(crate) fn arguments(&self, path: Option<&str>) -> Value {
        let mut arguments = json!({
            "ecosystem": self.ecosystem,
            "package": self.package,
            "requirement": self.requirement,
        });
        if let Some(path) = path {
            arguments["path"] = json!(path);
        }
        arguments
    }

    /// The version comes from the operator's index, unscanned, and nothing public is asked.
    #[track_caller]
    pub(crate) fn assert_answered(&self, session: &mut Session, path: Option<&str>) {
        let reply = session.server.call("resolve_latest", self.arguments(path));
        let body = reply.ok();
        let eco = self.ecosystem;
        assert_eq!(body["latest"], "2.0.0", "{eco} {path:?}: {body:#}");
        assert_eq!(body["latest_satisfying"], "1.0.0", "{eco}: {body:#}");
        assert_eq!(
            body["latest_advisories"],
            json!({"status": "unchecked", "reason": "private_source"}),
            "{eco}: {body:#}"
        );
        let paths = session.mock.paths();
        assert!(
            !paths.is_empty() && paths.iter().all(|p| p.starts_with(HOST)),
            "{eco}: {paths:?}"
        );
        assert!(!body.to_string().contains("corp.invalid"), "{body:#}");
    }
}
