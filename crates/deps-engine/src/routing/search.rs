//! The [`SearchGate`] of package-name completion: what a user types is searched for publicly
//! only when the edited manifest and the operator's settings leave names on the public registry.
//!
//! A manifest is often unreadable while a name is typed into it, so the caller offers other
//! states of it to judge by.

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use deps_core::config_trust::OperatorPath;
use deps_core::fs_probe::{ConfigFile, config_ancestors, read_config};
use deps_core::net_policy::{EnvSource, NoEnv};
use deps_core::parser::DependencySource;
use deps_core::search_gate::{SearchGate, SearchRouting};
use deps_core::{Dependency, EcosystemId, PackageName};

use super::{Evidence, PublicUrlLogin, RoutingOracle, RoutingScope};

/// Most names starting with the typed text that are checked; with more, nothing is searched.
const MAX_MENTIONED_NAMES: usize = 256;

/// Longest word of a manifest read as a package name.
const MAX_NAME_BYTES: usize = 256;

/// Lowercase text that the syntax of a manifest uses to give a package another source.
const SOURCE_MARKERS: [&str; 26] = [
    "://",
    "apply",
    "feed",
    "file:",
    "find-links",
    "flatdir",
    "git",
    "hosted",
    "import",
    "includebuild",
    "index",
    "link:",
    "maven",
    "mirror",
    "packagist",
    "parent",
    "patch",
    "path",
    "portal:",
    "registr",
    "replace",
    "repositor",
    "restore",
    "source",
    "url",
    "workspace",
];

/// The operator settings completion searches are judged by.
///
/// # Examples
///
/// ```
/// use std::sync::Arc;
/// use deps_core::EcosystemId;
/// use deps_core::net_policy::MapEnv;
/// use deps_engine::routing::{ManifestText, SearchSettings};
///
/// # #[tokio::main(flavor = "current_thread")]
/// # async fn main() {
/// let settings = SearchSettings::new(None, Arc::new(MapEnv::new()));
/// let pom = ManifestText {
///     content: "<repositories><repository><url>https://r.example/</url></repository></repositories>",
///     dependencies: &[],
/// };
/// let gate = settings.gate(
///     "/nonexistent".into(),
///     EcosystemId::Maven,
///     "/nonexistent/pom.xml".into(),
///     pom,
///     &[],
/// );
/// assert!(gate.admit("widget").await.is_none());
/// # }
/// ```
#[derive(Clone)]
pub struct SearchSettings {
    home: Option<OperatorPath>,
    env: Arc<dyn EnvSource + Send + Sync>,
}

/// One state of the manifest being edited.
#[derive(Clone, Copy)]
pub struct ManifestText<'a> {
    /// The manifest's text.
    pub content: &'a str,
    /// The dependencies parsed from it, none when it does not parse.
    pub dependencies: &'a [&'a dyn Dependency],
}

impl std::fmt::Debug for ManifestText<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ManifestText").finish_non_exhaustive()
    }
}

impl SearchSettings {
    /// Reads operator settings from `env` and `home`.
    #[must_use]
    pub fn new(home: Option<OperatorPath>, env: Arc<dyn EnvSource + Send + Sync>) -> Self {
        Self { home, env }
    }

    /// Settings that read no operator environment or home, so that a search is judged by the
    /// project's own files.
    #[must_use]
    pub fn project_only() -> Self {
        Self::new(None, Arc::new(NoEnv))
    }

    /// The settings of this process: `env` and the invoking user's home directory.
    #[must_use]
    pub fn process(env: Arc<dyn EnvSource + Send + Sync>) -> Self {
        Self::new(OperatorPath::home(), env)
    }

    /// The gate for completions in the manifest at `manifest`, in the workspace at `root`.
    ///
    /// `current` is what the editor holds. `fallbacks` are other states of the same manifest,
    /// such as the last one that parsed, judged when `current` cannot be read. A fallback can
    /// admit a search only when no line of `current` that it lacks, the typed name aside, names
    /// a source. The start of a name any state takes from somewhere else than the public
    /// registry, or that a rule of a manifest reroutes, is not searched for.
    #[must_use]
    pub fn gate(
        &self,
        root: PathBuf,
        ecosystem: EcosystemId,
        manifest: PathBuf,
        current: ManifestText<'_>,
        fallbacks: &[ManifestText<'_>],
    ) -> SearchGate {
        let elsewhere = std::iter::once(&current)
            .chain(fallbacks)
            .flat_map(|text| text.dependencies)
            .filter(|dependency| !is_public_source(&dependency.source()))
            .map(|dependency| folded(dependency.name().as_str()))
            .collect();
        SearchGate::routed(Arc::new(ManifestSearch {
            settings: self.clone(),
            root,
            ecosystem,
            manifest,
            content: current.content.to_string(),
            fallbacks: fallbacks
                .iter()
                .map(|text| text.content.to_string())
                .collect(),
            elsewhere,
        }))
    }
}

impl std::fmt::Debug for SearchSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SearchSettings").finish_non_exhaustive()
    }
}

fn is_public_source(source: &DependencySource) -> bool {
    matches!(
        source,
        DependencySource::Registry
            | DependencySource::AlternateRegistry {
                mirrors_public_registry: true,
                ..
            }
    )
}

/// A name as compared with typed text: case and the separators registries fold are ignored.
fn folded(name: &str) -> String {
    name.to_lowercase().replace(['_', '.'], "-")
}

/// The words of `text` that can be package names, with the tails of dotted and scoped key
/// paths, so that `patch.crates-io.name` names `name`.
fn names_in(text: &str) -> impl Iterator<Item = &str> {
    let is_name = |c: char| c.is_ascii_alphanumeric() || "_.-@/:+".contains(c);
    text.split(move |c| !is_name(c))
        .filter(|word| word.len() <= MAX_NAME_BYTES)
        .flat_map(|word| {
            let tails = word
                .match_indices(['.', '/', ':'])
                .filter_map(|(at, _)| word.get(at + 1..));
            std::iter::once(word).chain(tails)
        })
        .map(|name| name.trim_matches(['.', '/', ':']))
}

/// Whether `fallback` lacks no line of `current` that could give a package another source,
/// apart from the name `typed` itself.
fn speaks_for(fallback: &str, current: &str, typed: &str) -> bool {
    fn line_key(line: &str) -> &str {
        line.trim().trim_end_matches(',')
    }
    let mut known: HashMap<&str, usize> = HashMap::new();
    for line in fallback.lines() {
        *known.entry(line_key(line)).or_default() += 1;
    }
    current
        .lines()
        .map(line_key)
        .all(|line| match known.get_mut(line) {
            Some(count) if *count > 0 => {
                *count -= 1;
                true
            }
            _ => !names_a_source(line, typed),
        })
}

fn names_a_source(line: &str, typed: &str) -> bool {
    // A command line option of a requirements file, which a YAML list item is not.
    if line.starts_with('-') && !line.starts_with("- ") {
        return true;
    }
    let is_name = |c: char| c.is_ascii_alphanumeric() || "_.-@/:+".contains(c);
    let rest: String = line
        .split_inclusive(|c| !is_name(c))
        .map(|piece| {
            let word = piece.trim_end_matches(|c| !is_name(c));
            let is_typed = word
                .strip_suffix(typed)
                .is_some_and(|head| head.is_empty() || head.ends_with([':', '/']));
            if is_typed {
                piece.strip_prefix(word).unwrap_or(piece)
            } else {
                piece
            }
        })
        .collect::<String>()
        .to_lowercase();
    SOURCE_MARKERS.iter().any(|marker| rest.contains(marker))
}

struct ManifestSearch {
    settings: SearchSettings,
    root: PathBuf,
    ecosystem: EcosystemId,
    manifest: PathBuf,
    content: String,
    fallbacks: Vec<String>,
    /// Folded names the manifest takes from somewhere else.
    elsewhere: Vec<String>,
}

impl ManifestSearch {
    fn judge(&self, oracle: &RoutingOracle, content: &str, name: &str) -> Evidence {
        let scope = RoutingScope::Manifest {
            path: Path::new(&self.manifest),
            content,
        };
        oracle.judge(self.ecosystem, &PackageName::new(name), scope)
    }

    /// Whether `name` stays on the public registry. When the current text cannot be read, only
    /// the fallbacks marked in `vouching` can say so, and any of them can say otherwise.
    fn allows(&self, oracle: &RoutingOracle, vouching: &[bool], name: &str) -> bool {
        match self.judge(oracle, &self.content, name) {
            Evidence::Default => true,
            Evidence::Rerouted => false,
            Evidence::Unknown => {
                let found: Vec<(Evidence, bool)> = self
                    .fallbacks
                    .iter()
                    .zip(vouching)
                    .map(|(content, &vouches)| (self.judge(oracle, content, name), vouches))
                    .collect();
                found
                    .iter()
                    .all(|(evidence, _)| *evidence != Evidence::Rerouted)
                    && found.contains(&(Evidence::Default, true))
            }
        }
    }

    /// The names the manifest, the ones of its kind above it and Cargo's configuration mention
    /// that start with `query`: a rule can reroute one of them and not what is typed so far.
    fn mentioned(&self, query: &str) -> BTreeSet<String> {
        let typed = folded(query);
        let file_name = self.manifest.file_name();
        let cargo = self.ecosystem == EcosystemId::Cargo;
        let above: Vec<String> = self
            .manifest
            .parent()
            .into_iter()
            .flat_map(config_ancestors)
            .flat_map(|dir| {
                let configs = cargo
                    .then(|| ["config.toml", "config"].map(|name| dir.join(".cargo").join(name)));
                let manifest = file_name.map(|name| dir.join(name));
                manifest.into_iter().chain(configs.into_iter().flatten())
            })
            .filter(|path| *path != self.manifest)
            .filter_map(|path| match read_config(&path) {
                ConfigFile::Text(text) => Some(text),
                ConfigFile::Missing | ConfigFile::Unreadable => None,
            })
            .collect();
        let candidates = std::iter::once(&self.content)
            .chain(&self.fallbacks)
            .chain(&above)
            .flat_map(|text| names_in(text))
            .filter(|name| *name != query && folded(name).starts_with(&typed));
        let mut mentioned = BTreeSet::new();
        for name in candidates {
            mentioned.insert(name.to_owned());
            if mentioned.len() > MAX_MENTIONED_NAMES {
                break;
            }
        }
        mentioned
    }
}

impl SearchRouting for ManifestSearch {
    fn is_public(&self, query: &str) -> bool {
        let typed = folded(query);
        if self.elsewhere.iter().any(|name| name.starts_with(&typed)) {
            return false;
        }
        let mut oracle = RoutingOracle::new(
            self.root.clone(),
            self.settings.home.clone(),
            Arc::clone(&self.settings.env),
        );
        // The one adapter that offers completions reads index logins, and sends none there.
        oracle.public_url_login = PublicUrlLogin::Dropped;
        let vouching: Vec<bool> = self
            .fallbacks
            .iter()
            .map(|fallback| speaks_for(fallback, &self.content, query))
            .collect();
        if !self.allows(&oracle, &vouching, query) {
            return false;
        }
        let mentioned = self.mentioned(query);
        if mentioned.len() > MAX_MENTIONED_NAMES {
            tracing::info!(
                ecosystem = self.ecosystem.id(),
                limit = MAX_MENTIONED_NAMES,
                "not searched: too many names start with the typed text"
            );
            return false;
        }
        mentioned
            .iter()
            .all(|name| self.allows(&oracle, &vouching, name))
    }
}

#[cfg(test)]
#[cfg(any(feature = "cargo", feature = "pypi", feature = "swift"))]
mod tests {
    use deps_core::net_policy::MapEnv;

    use super::*;

    fn settings(env: MapEnv) -> SearchSettings {
        SearchSettings::new(None, Arc::new(env))
    }

    fn text(content: &str) -> ManifestText<'_> {
        ManifestText {
            content,
            dependencies: &[],
        }
    }

    /// Whether a Cargo member at `workspace` holding `current` may search for `typed`, the
    /// workspace root holding `root`.
    #[cfg(feature = "cargo")]
    async fn cargo_admits(root: &str, current: &str, fallbacks: &[&str], typed: &str) -> bool {
        let workspace = tempfile::tempdir().unwrap();
        std::fs::write(workspace.path().join("Cargo.toml"), root).unwrap();
        let member = workspace.path().join("member");
        std::fs::create_dir(&member).unwrap();
        // What was last saved, half written: the editor's text stands for it.
        std::fs::write(member.join("Cargo.toml"), "[dependencies]\nse").unwrap();
        let fallbacks: Vec<_> = fallbacks.iter().copied().map(text).collect();
        settings(MapEnv::new())
            .gate(
                workspace.path().to_path_buf(),
                EcosystemId::Cargo,
                member.join("Cargo.toml"),
                text(current),
                &fallbacks,
            )
            .admit(typed)
            .await
            .is_some()
    }

    #[cfg(feature = "cargo")]
    const PATCHED: &str =
        "[patch.crates-io]\ncorp-lib = { git = \"https://git.corp.example/acme/corp-lib\" }\n";

    /// FR-034: a login in the public index's URL leaves it the public index.
    #[cfg(feature = "pypi")]
    #[tokio::test]
    async fn a_login_in_the_public_index_url_leaves_names_searchable() {
        for (url, searched) in [
            ("https://u:t@pypi.org/simple", true),
            ("https://u:t@pypi.corp.example/simple", false),
        ] {
            let workspace = tempfile::tempdir().unwrap();
            let admitted = settings(MapEnv::new().with_var("PIP_INDEX_URL", url))
                .gate(
                    workspace.path().to_path_buf(),
                    EcosystemId::Pypi,
                    workspace.path().join("requirements.txt"),
                    text("requ"),
                    &[],
                )
                .admit("requ")
                .await;
            assert_eq!(admitted.is_some(), searched, "{url}");
        }
    }

    #[cfg(feature = "cargo")]
    #[tokio::test]
    async fn an_unreadable_text_is_judged_by_its_other_states() {
        let typing = "[dependencies]\nserd";

        assert!(cargo_admits("", typing, &["[dependencies]\n"], "serd").await);
        assert!(!cargo_admits("", typing, &[], "serd").await);
        assert!(!cargo_admits("", typing, &["[dependencies"], "serd").await);
        let moved = "[dependencies]\n[patch.crates-io]\nserd = { path = \"../serd\" }\n";
        assert!(!cargo_admits("", typing, &[moved, "[dependencies]\n"], "serd").await);
    }

    #[cfg(feature = "cargo")]
    #[tokio::test]
    async fn a_state_without_a_rule_of_the_current_text_does_not_admit() {
        let earlier = ["[dependencies]\n"];
        for added in [PATCHED, "[dependencies.corp]\nregistry = \"corp\"\n"] {
            let current = format!("[dependencies]\nserd\n{added}");
            assert!(
                !cargo_admits("", &current, &earlier, "serd").await,
                "{added}"
            );
        }
        let typed_like_a_marker = "[dependencies]\nrand = \"1\"\ngit2";
        assert!(cargo_admits("", typed_like_a_marker, &earlier, "git2").await);
    }

    #[test]
    fn a_line_naming_a_source_is_not_left_to_another_state() {
        for line in [
            "[[tool.uv.index]]",
            "<repositories>",
            "<RestoreSources>corp</RestoreSources>",
            "maven(nexus)",
            "-f ./wheels",
            "\"packagist.org\": false",
            "corp-lib = { workspace = true }",
            "\"corp-lib\": \"workspace:*\"",
            "\"corp-lib\": \"portal:../corp-lib\"",
        ] {
            let current = format!("dependencies\n{line}\nserd");
            assert!(!speaks_for("dependencies", &current, "serd"), "{line}");
            assert!(speaks_for(&current, &current, "serd"), "{line}");
        }
        for line in [
            "<artifactId>source-map",
            "\"source-map",
            "implementation 'org.acme:source-map",
            "<PackageReference Include=\"source-map",
        ] {
            assert!(speaks_for("", line, "source-map"), "{line}");
        }
    }

    #[cfg(feature = "cargo")]
    #[tokio::test]
    async fn the_start_of_a_rerouted_name_is_not_searched_for() {
        let current = format!("[dependencies]\ncorp-l = \"1\"\n{PATCHED}");
        assert!(!cargo_admits("", &current, &[], "corp-l").await);
        assert!(!cargo_admits("", &current, &[], "Corp_L").await);
        assert!(cargo_admits("", &current, &[], "serd").await);

        let member = "[dependencies]\ncorp-l = \"1\"\n";
        assert!(!cargo_admits(PATCHED, member, &[], "corp-l").await);
        assert!(cargo_admits("", member, &[], "corp-l").await);
    }

    #[cfg(any(feature = "pypi", feature = "swift"))]
    async fn admits(
        env: MapEnv,
        ecosystem: EcosystemId,
        file: &str,
        content: &str,
        typed: &str,
    ) -> bool {
        let workspace = tempfile::tempdir().unwrap();
        let manifest = workspace.path().join(file);
        std::fs::write(&manifest, content).unwrap();
        settings(env)
            .gate(
                workspace.path().to_path_buf(),
                ecosystem,
                manifest,
                text(content),
                &[],
            )
            .admit(typed)
            .await
            .is_some()
    }

    #[cfg(feature = "pypi")]
    #[tokio::test]
    async fn operator_and_manifest_settings_close_the_gate() {
        let content = "flas\n";
        let ask = |env| admits(env, EcosystemId::Pypi, "requirements.txt", content, "flas");
        assert!(ask(MapEnv::new()).await);
        assert!(!ask(MapEnv::new().with_var("PIP_INDEX_URL", "https://pypi.corp.example/")).await);

        let private = "--index-url https://pypi.corp.example/simple\nflas\n";
        assert!(
            !admits(
                MapEnv::new(),
                EcosystemId::Pypi,
                "requirements.txt",
                private,
                "flas"
            )
            .await
        );
    }

    #[cfg(all(
        feature = "bundler",
        feature = "composer",
        feature = "dart",
        feature = "gradle",
        feature = "maven"
    ))]
    #[tokio::test]
    async fn operator_settings_close_the_gate_of_each_registry_with_a_name_search() {
        type Case<'a> = (
            EcosystemId,
            &'a str,
            &'a str,
            MapEnv,
            Option<(&'a str, &'a str)>,
        );
        let cases: [Case<'_>; 5] = [
            (
                EcosystemId::Dart,
                "pubspec.yaml",
                "dependencies:\n  zzcorp: \"1.0.0\"\n",
                MapEnv::new().with_var("PUB_HOSTED_URL", "https://mirror.corp.invalid"),
                None,
            ),
            (
                EcosystemId::Composer,
                "composer.json",
                "{\"require\": {\"corp/zzcorp\": \"1.0.0\"}}",
                MapEnv::new(),
                Some((
                    ".composer/config.json",
                    r#"{"repositories":{"packagist.org":false,"corp":{"type":"composer","url":"https://mirror.corp.invalid"}}}"#,
                )),
            ),
            (
                EcosystemId::Bundler,
                "Gemfile",
                "source \"https://rubygems.org\"\ngem \"zzcorp\", \"1.0.0\"\n",
                MapEnv::new().with_var(
                    "BUNDLE_MIRROR__HTTPS://RUBYGEMS__ORG/",
                    "https://mirror.corp.invalid/",
                ),
                None,
            ),
            (
                EcosystemId::Maven,
                "pom.xml",
                "<project></project>",
                MapEnv::new().with_var("MAVEN_REPO_CENTRAL", "https://mirror.corp.invalid/maven2"),
                None,
            ),
            (
                EcosystemId::Gradle,
                "build.gradle",
                "repositories {\n    mavenCentral()\n}\n",
                MapEnv::new(),
                Some((
                    ".gradle/init.d/mirror.gradle",
                    "allprojects { repositories { maven { url 'https://mirror.corp.invalid/maven2' } } }\n",
                )),
            ),
        ];
        for (ecosystem, file, content, env, home_file) in cases {
            for rerouted in [false, true] {
                let dir = tempfile::tempdir().unwrap();
                let home = dir.path().join("home");
                let project = dir.path().join("project");
                std::fs::create_dir_all(&home).unwrap();
                std::fs::create_dir_all(&project).unwrap();
                if let Some((path, settings)) = home_file.filter(|_| rerouted) {
                    let path = home.join(path);
                    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                    std::fs::write(path, settings).unwrap();
                }
                let env = if rerouted { env.clone() } else { MapEnv::new() };
                let manifest = project.join(file);
                std::fs::write(&manifest, content).unwrap();
                let admitted =
                    SearchSettings::new(Some(OperatorPath::for_test(home)), Arc::new(env))
                        .gate(project, ecosystem, manifest, text(content), &[])
                        .admit("zzcorp")
                        .await;
                assert_eq!(admitted.is_none(), rerouted, "{ecosystem:?}");
            }
        }
    }

    #[cfg(feature = "swift")]
    #[tokio::test]
    async fn a_typed_address_of_another_host_is_not_searched_for() {
        let ask = |typed| {
            admits(
                MapEnv::new(),
                EcosystemId::Swift,
                "Package.swift",
                "",
                typed,
            )
        };
        assert!(ask("https://github.com/apple/swi").await);
        assert!(!ask("https://git.corp.example/acme/wid").await);
    }

    #[cfg(feature = "cargo")]
    #[tokio::test]
    async fn the_start_of_a_private_name_is_not_searched_for() {
        let content = "[dependencies]\nCorp_Lib = { version = \"1\", registry = \"corp\" }\n";
        let workspace = tempfile::tempdir().unwrap();
        let uri = deps_core::test_util::test_uri("/project/Cargo.toml");
        let parsed = deps_cargo::parse_cargo_toml(content, &uri).unwrap();
        let dependencies: Vec<&dyn Dependency> = parsed
            .dependencies
            .iter()
            .map(|dependency| dependency as &dyn Dependency)
            .collect();
        let gate = settings(MapEnv::new()).gate(
            workspace.path().to_path_buf(),
            EcosystemId::Cargo,
            workspace.path().join("Cargo.toml"),
            ManifestText {
                content,
                dependencies: &dependencies,
            },
            &[],
        );

        assert!(gate.admit("corp-l").await.is_none());
        assert!(gate.admit("serd").await.is_some());
    }
}
