//! Swift, pre-commit and GitHub Actions name a package by its repository (`owner/repo`), so a
//! manifest that fetches a repository of that name from somewhere else than GitHub takes the
//! name off the public host.

use deps_core::github::is_github_host;
use deps_core::quote_scan::{ScanSyntax, blank_comments};

use super::{Evidence, Manifest, Project, unknown_if};

/// Characters that end a repository location in a manifest.
const DELIMITERS: [char; 12] = ['"', '\'', '`', ',', ';', '(', ')', '[', ']', '{', '}', '|'];

/// How an address that stays on GitHub starts.
const GITHUB_PREFIXES: [&str; 5] = [
    "https://github.com/",
    "https://www.github.com/",
    "http://github.com/",
    "git@github.com:",
    "github.com/",
];

/// Where Swift dependencies and the text typed into them may point.
pub(super) fn swift(project: &Project<'_>) -> Evidence {
    Evidence::first([
        Evidence::rerouted_if(leaves_github(project.name)),
        judge(project, |content| {
            let code = blank_comments(content, ScanSyntax::Swift);
            locations(&code).any(|location| location.is_elsewhere_for(project.name))
        }),
        unknown_if(project.manifests.iter().any(|manifest| {
            has_computed_address(&blank_comments(&manifest.content, ScanSyntax::Swift))
        })),
    ])
}

/// Whether a `.package(url:)` argument of `code` is put together at run time, so that the
/// repository it names cannot be read.
fn has_computed_address(code: &str) -> bool {
    code.match_indices(".package(")
        .filter_map(|(at, call)| code.get(at + call.len()..))
        .filter_map(|arguments| arguments.split_once("url:"))
        .filter(|(before, _)| !before.contains(')'))
        .any(|(_, value)| is_computed(value.trim_start()))
}

/// Whether the argument starting `value` is anything but a literal, one still being typed
/// included, or a literal whose host is fixed to GitHub.
fn is_computed(value: &str) -> bool {
    if value.is_empty() {
        return false;
    }
    let Some(literal) = value.strip_prefix('"') else {
        return true;
    };
    if starts_on_github(literal) {
        return false;
    }
    match literal.split_once('"') {
        Some((text, rest)) => {
            let rest = rest.trim_start();
            text.contains("\\(") || !(rest.is_empty() || rest.starts_with([',', ')']))
        }
        None => literal.contains("\\("),
    }
}

fn starts_on_github(address: &str) -> bool {
    let lower = address.to_ascii_lowercase();
    GITHUB_PREFIXES
        .iter()
        .any(|prefix| lower.starts_with(prefix))
}

/// Where the `repo:` entries of a pre-commit configuration point.
pub(super) fn pre_commit(project: &Project<'_>) -> Evidence {
    judge(project, |content| {
        content
            .lines()
            .filter(|line| !line.trim_start().starts_with('#'))
            .flat_map(locations)
            .any(|location| location.is_elsewhere_for(project.name))
    })
}

/// Where the `uses:` steps of a workflow point. Other lines are scripts and settings.
pub(super) fn workflow(project: &Project<'_>) -> Evidence {
    judge(project, |content| {
        content
            .lines()
            .filter(|line| !line.trim_start().starts_with('#'))
            .filter_map(|line| line.split_once("uses:"))
            .flat_map(|(_, value)| locations(value))
            .any(|location| location.is_elsewhere_for(project.name))
    })
}

fn judge(project: &Project<'_>, elsewhere: impl Fn(&str) -> bool) -> Evidence {
    let of = |manifest: &Manifest| elsewhere(&manifest.content);
    Evidence::rerouted_if(project.manifests.iter().any(of))
}

/// Whether the typed or requested `text` names something that is not on GitHub: a URL, an SSH
/// address or a path.
fn leaves_github(text: &str) -> bool {
    if starts_on_github(text) {
        return false;
    }
    let lower = text.to_ascii_lowercase();
    lower.contains([':', '@', '\\'])
        || lower.starts_with(['/', '.', '~'])
        // A GitHub owner has no dot, so a dotted first segment is a host.
        || lower
            .split_once('/')
            .is_some_and(|(first, _)| first.contains('.'))
}

/// A place a manifest fetches a repository from. A local path has no host.
struct Location<'a> {
    host: Option<&'a str>,
    path: &'a str,
}

impl<'a> Location<'a> {
    /// Reads a URL, an `[user@]host:path` address or a path; `None` for any other word.
    fn parse(word: &'a str) -> Option<Self> {
        if let Some((_, rest)) = word.split_once("://") {
            let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
            let host = without_user(authority);
            let host = host.split_once(':').map_or(host, |(host, _)| host);
            return Some(Self {
                host: Some(host),
                path,
            });
        }
        if word.starts_with(['/', '.', '~']) {
            return Some(Self {
                host: None,
                path: word,
            });
        }
        let (authority, path) = word.split_once(':')?;
        (!authority.is_empty() && !authority.contains('/') && path.contains('/')).then(|| Self {
            host: Some(without_user(authority)),
            path,
        })
    }

    /// Whether this is a repository called `name` (`owner/repo`) outside GitHub. The owner may
    /// sit above the repository in a longer path, as on servers with groups or projects.
    fn is_elsewhere_for(&self, name: &str) -> bool {
        if self.host.is_some_and(is_github_host) {
            return false;
        }
        let Some((owner, repo)) = name.split_once('/') else {
            return false;
        };
        let path = self
            .path
            .split_once(['?', '#'])
            .map_or(self.path, |(path, _)| path);
        let mut segments = path.split('/').filter(|segment| !segment.is_empty());
        segments.any(|segment| segment.eq_ignore_ascii_case(owner))
            && segments.any(|segment| repository(segment).eq_ignore_ascii_case(repo))
    }
}

fn without_user(authority: &str) -> &str {
    authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host)
}

/// A path segment without a `@ref` and a `.git` suffix.
fn repository(segment: &str) -> &str {
    let segment = segment.split_once('@').map_or(segment, |(name, _)| name);
    segment
        .len()
        .checked_sub(4)
        .and_then(|at| segment.split_at_checked(at))
        .filter(|(_, suffix)| suffix.eq_ignore_ascii_case(".git"))
        .map_or(segment, |(name, _)| name)
}

fn locations(text: &str) -> impl Iterator<Item = Location<'_>> {
    text.split(|c: char| c.is_whitespace() || DELIMITERS.contains(&c))
        .filter_map(Location::parse)
}

#[cfg(test)]
mod tests {
    use std::assert_matches;
    use std::path::PathBuf;
    use std::sync::Arc;

    use deps_core::net_policy::MapEnv;
    use deps_core::{EcosystemId, PackageName};

    use super::super::{Routing, RoutingOracle, RoutingScope};
    use super::*;

    fn project<'a>(name: &'a str, content: &str) -> Project<'a> {
        Project {
            dir: PathBuf::new(),
            manifest_named: true,
            manifests: vec![Manifest {
                path: PathBuf::from("manifest"),
                content: content.to_string(),
            }],
            name,
        }
    }

    #[test]
    fn a_repository_on_another_host_takes_the_name() {
        for url in [
            "https://git.corp.example/acme/widget.git",
            "https://git.corp.example/acme/widget",
            "https://git.corp.example/Acme/Widget.GIT/",
            "http://git.corp.example:8080/acme/widget",
            "https://user:token@git.corp.example/acme/widget",
            "ssh://git@git.corp.example:22/acme/widget.git",
            "git://git.corp.example/acme/widget",
            "git@git.corp.example:acme/widget.git",
            "corp-alias:acme/widget",
            "https://git.corp.example/scm/acme/widget.git",
            "https://git.corp.example/acme/group/widget.git",
            "file:///srv/git/acme/widget.git",
            "../acme/widget",
            r"\(base)/acme/widget.git",
        ] {
            let manifest = format!(".package(url: \"{url}\", from: \"1.0.0\")");
            assert_eq!(
                swift(&project("acme/widget", &manifest)),
                Evidence::Rerouted,
                "{url}"
            );
        }
    }

    #[test]
    fn github_and_unrelated_repositories_do_not() {
        for url in [
            "https://github.com/acme/widget.git",
            "git@github.com:acme/widget.git",
            "ssh://git@github.com/acme/widget",
            "https://git.corp.example/acme/other.git",
            "https://git.corp.example/other/widget.git",
        ] {
            let manifest = format!(".package(url: \"{url}\", from: \"1.0.0\")");
            assert_eq!(
                swift(&project("acme/widget", &manifest)),
                Evidence::Default,
                "{url}"
            );
        }
        let commented = "// see https://docs.example/acme/widget\nlet x = 1";
        assert_eq!(swift(&project("acme/widget", commented)), Evidence::Default);
    }

    #[test]
    fn typed_addresses_of_other_hosts_are_not_searched() {
        for text in [
            "https://git.corp.example/ac",
            "git@git.corp.example:ac",
            "git@git.co",
            "git.corp.example/ac",
            "../ac",
        ] {
            assert_eq!(swift(&project(text, "")), Evidence::Rerouted, "{text}");
        }
        for text in ["swift-nio", "apple/swift", "https://github.com/apple/swift"] {
            assert_eq!(swift(&project(text, "")), Evidence::Default, "{text}");
        }
    }

    #[test]
    fn pre_commit_and_workflows_read_their_repository_references() {
        let hooks = "repos:\n  - repo: https://git.corp.example/acme/widget\n    rev: v1\n";
        assert_eq!(
            pre_commit(&project("acme/widget", hooks)),
            Evidence::Rerouted
        );
        let public = "# https://pre-commit.ci/results/acme/widget\nrepos:\n  - repo: \
                      https://github.com/acme/widget\n    rev: v1\n";
        assert_eq!(
            pre_commit(&project("acme/widget", public)),
            Evidence::Default
        );

        let steps = "    - uses: https://forge.corp.example/acme/widget@v1\n";
        assert_eq!(workflow(&project("acme/widget", steps)), Evidence::Rerouted);
        let public = "    - uses: acme/widget@v1\n    - run: curl \
                      https://api.github.com/repos/acme/widget\n";
        assert_eq!(workflow(&project("acme/widget", public)), Evidence::Default);
    }

    #[test]
    fn a_swift_address_put_together_at_run_time_is_not_judged_public() {
        for url in [
            "base + \"acme/widget.git\"",
            "\"\\(base)acme/widget.git\"",
            "\"https://forge.corp.example/\" + name",
            "repository",
        ] {
            let manifest = format!(".package(url: {url}, from: \"1.0.0\")");
            assert_eq!(
                swift(&project("acme/widget", &manifest)),
                Evidence::Unknown,
                "{url}"
            );
        }
        for manifest in [
            ".package(url: \"https://github.com/apple/\\(name).git\", from: \"1.0.0\")",
            ".package(url: \"https://github.com/apple/\" + name, from: \"1.0.0\")",
            ".package(url: \"https://gitlab.com/other/lib.git\", from: \"1.0.0\")",
            ".package(url: \"apple/swift-ar",
            ".package(url: ",
            ".package(path: local), .binaryTarget(name: \"B\", url: base + \"b.zip\")",
        ] {
            assert_eq!(
                swift(&project("acme/widget", manifest)),
                Evidence::Default,
                "{manifest}"
            );
        }
    }

    #[test]
    fn the_oracle_keeps_such_a_name_private_without_a_manifest_in_hand() {
        let swift = ".package(url: \"https://git.corp.example/acme/widget.git\", from: \"1.0.0\")";
        let hooks = "repos:\n  - repo: https://git.corp.example/acme/widget\n";
        let steps = "    - uses: https://forge.corp.example/acme/widget@v1\n";
        for (ecosystem, file, content) in [
            (EcosystemId::Swift, "Package.swift", swift),
            (EcosystemId::Swift, "Package@swift-5.9.swift", swift),
            (EcosystemId::PreCommit, ".pre-commit-config.yaml", hooks),
            (
                EcosystemId::GithubActions,
                ".github/workflows/ci.yml",
                steps,
            ),
        ] {
            let workspace = tempfile::tempdir().unwrap();
            let path = workspace.path().join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, content).unwrap();
            let oracle = RoutingOracle::new(
                workspace.path().to_path_buf(),
                None,
                Arc::new(MapEnv::new()),
            );
            let name = PackageName::new("acme/widget");
            assert_matches!(
                oracle.route(ecosystem, &name, RoutingScope::WorkspaceRoot),
                Routing::Private,
                "{file}"
            );
        }
    }
}
