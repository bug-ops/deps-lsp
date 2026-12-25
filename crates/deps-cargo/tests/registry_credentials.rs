//! #2575: a parse under `RegistryCredentials::Withhold` asks the operator's registry without its
//! token, and only that registry.

#![expect(clippy::unwrap_used, reason = "test code")]
#![expect(clippy::indexing_slicing, reason = "test code")]

use std::assert_matches;
use std::sync::Arc;

use deps_cargo::CargoEcosystem;
use deps_cargo::config::{ConfigFileCache, RegistryCredentials};
use deps_cargo::parser::CargoParseContext;
use deps_core::net_policy::{MapEnv, RegistryAccessPolicy, WorkspaceRegistryAccess};
use deps_core::parser::DependencySource;
use deps_core::{
    EcosystemBase, FreshnessSettings, HttpCache, PackageName, PublishTimeDemand, TypedEcosystem,
    VersionQuery,
};
use mockito::{Matcher, Server, ServerGuard};
use tempfile::TempDir;
use url::Url;

const INDEX_PATH: &str = "/idx/zz/co/zzcorp";
const MANIFEST: &str = "[dependencies]\nzzcorp = { version = \"1\", registry = \"corp\" }\n";

fn entry(version: &str) -> String {
    format!(r#"{{"name":"zzcorp","vers":"{version}","yanked":false}}"#)
}

fn index_url(server: &ServerGuard) -> String {
    format!("{}/idx/", server.url())
}

fn declaring(url: &str) -> String {
    format!("[registries.corp]\nindex = \"{url}\"\n")
}

/// A project directory and the `CARGO_HOME` holding the user's config.
struct Project {
    root: TempDir,
    cargo_home: TempDir,
}

impl Project {
    fn new(user_config: &str) -> Self {
        let project = Self {
            root: TempDir::new().unwrap(),
            cargo_home: TempDir::new().unwrap(),
        };
        project.write_user_config(user_config);
        project
    }

    fn write_user_config(&self, content: &str) {
        std::fs::write(self.cargo_home.path().join("config.toml"), content).unwrap();
    }

    fn write_repository_config(&self, content: &str) {
        std::fs::create_dir_all(self.root.path().join(".cargo")).unwrap();
        std::fs::write(self.root.path().join(".cargo/config.toml"), content).unwrap();
    }

    fn withhold(&self) -> RegistryCredentials {
        RegistryCredentials::Withhold {
            workspace_root: self.root.path().to_path_buf(),
        }
    }

    fn ecosystem(
        &self,
        cache: &Arc<HttpCache>,
        credentials: RegistryCredentials,
        env: MapEnv,
    ) -> CargoEcosystem {
        let context = CargoParseContext::new(
            Arc::new(RegistryAccessPolicy::new(WorkspaceRegistryAccess::All)),
            Arc::new(ConfigFileCache::new()),
        )
        .with_env_for_test(env.with_var("CARGO_HOME", self.cargo_home.path().to_str().unwrap()))
        .with_registry_credentials(credentials);
        CargoEcosystem::with_context(Arc::clone(cache), context)
    }

    /// The source `manifest`'s only dependency gets from `ecosystem`'s parse.
    async fn source(&self, ecosystem: &CargoEcosystem, manifest: &str) -> DependencySource {
        let uri = Url::from_file_path(self.root.path().join("Cargo.toml")).unwrap();
        let parsed = ecosystem.parse(manifest, &uri).await.unwrap();
        parsed.dependencies[0].source.clone()
    }
}

async fn latest(
    ecosystem: &CargoEcosystem,
    source: &DependencySource,
) -> deps_core::Result<String> {
    let name = PackageName::new("zzcorp");
    let versions = ecosystem
        .registry()
        .fetch_versions(VersionQuery {
            name: &name,
            source,
            freshness: FreshnessSettings::default(),
            demand: PublishTimeDemand::NotRequired,
            deadline: None,
        })
        .await?;
    Ok(versions[0].version_string().as_str().to_string())
}

#[tokio::test]
async fn a_withheld_token_is_not_sent_and_the_authenticated_response_is_not_reused() {
    let mut server = Server::new_async().await;
    let url = index_url(&server);
    let authenticated = server
        .mock("GET", INDEX_PATH)
        .match_header("authorization", "zz-token")
        .with_body(entry("1.0.0"))
        .expect(2)
        .create_async()
        .await;
    let anonymous = server
        .mock("GET", INDEX_PATH)
        .match_header("authorization", Matcher::Missing)
        .with_body(entry("2.0.0"))
        .expect(2)
        .create_async()
        .await;

    let in_file = format!("{}token = \"zz-token\"\n", declaring(&url));
    let in_env = MapEnv::new().with_var("CARGO_REGISTRIES_CORP_TOKEN", "zz-token");
    for (user_config, env) in [(in_file, MapEnv::new()), (declaring(&url), in_env)] {
        let project = Project::new(&user_config);
        let cache = Arc::new(HttpCache::new());
        let attach = project.ecosystem(&cache, RegistryCredentials::Attach, env.clone());
        let withhold = project.ecosystem(&cache, project.withhold(), env);
        let attached = project.source(&attach, MANIFEST).await;
        let withheld = project.source(&withhold, MANIFEST).await;
        assert_eq!(attached, withheld);

        assert_eq!(latest(&attach, &attached).await.unwrap(), "1.0.0");
        assert_eq!(latest(&withhold, &withheld).await.unwrap(), "2.0.0");
        assert!(!attach.queries_operator_registry(&attached));
        assert!(withhold.queries_operator_registry(&withheld));
    }
    authenticated.assert_async().await;
    anonymous.assert_async().await;
}

#[tokio::test]
async fn only_an_operator_declared_registry_counts_as_the_operators() {
    let server = Server::new_async().await;
    let url = index_url(&server);
    let cache = Arc::new(HttpCache::new());

    let user = Project::new(&declaring(&url));
    let attach = user.ecosystem(&cache, RegistryCredentials::Attach, MapEnv::new());
    let source = user.source(&attach, MANIFEST).await;
    assert!(!attach.queries_operator_registry(&source));
    let withhold = user.ecosystem(&cache, user.withhold(), MapEnv::new());
    let source = user.source(&withhold, MANIFEST).await;
    assert!(withhold.queries_operator_registry(&source));
    assert!(!withhold.queries_operator_registry(&DependencySource::Registry));
    assert!(
        !withhold.queries_operator_registry(&DependencySource::AlternateRegistry {
            index: format!("{url}unregistered"),
            mirrors_public_registry: false,
        })
    );

    let repository = Project::new("");
    repository.write_repository_config(&declaring(&url));
    let withhold = repository.ecosystem(&cache, repository.withhold(), MapEnv::new());
    let source = repository.source(&withhold, MANIFEST).await;
    assert_matches!(source, DependencySource::AlternateRegistry { .. });
    assert!(!withhold.queries_operator_registry(&source));

    let mirror = Project::new(&format!(
        "[source.crates-io]\nreplace-with = \"m\"\n[source.m]\nregistry = \"sparse+{url}\"\n"
    ));
    let withhold = mirror.ecosystem(&cache, mirror.withhold(), MapEnv::new());
    let source = mirror
        .source(&withhold, "[dependencies]\nzzcorp = \"1\"\n")
        .await;
    assert_matches!(
        source,
        DependencySource::AlternateRegistry {
            mirrors_public_registry: true,
            ..
        }
    );
    assert!(!withhold.queries_operator_registry(&source));
}

#[tokio::test]
async fn an_index_the_user_stops_declaring_is_refused_after_the_next_parse() {
    let server = Server::new_async().await;
    let url = index_url(&server);
    let project = Project::new(&declaring(&url));
    project.write_repository_config(&declaring(&url));
    let cache = Arc::new(HttpCache::new());
    let withhold = project.ecosystem(&cache, project.withhold(), MapEnv::new());

    let source = project.source(&withhold, MANIFEST).await;
    assert!(withhold.queries_operator_registry(&source));

    project.write_user_config("");
    let source = project.source(&withhold, MANIFEST).await;
    assert!(!withhold.queries_operator_registry(&source));
}

/// The `Attach` instance of the same cache follows the redirect first: the one hit each target
/// gets is its request.
#[tokio::test]
async fn a_withheld_index_does_not_redirect_outside_its_own_prefix() {
    for same_origin in [false, true] {
        let mut server = Server::new_async().await;
        let mut other = Server::new_async().await;
        let target_server = if same_origin { &mut server } else { &mut other };
        let location = format!("{}/elsewhere", target_server.url());
        let target = target_server
            .mock("GET", "/elsewhere")
            .with_body(entry("9.0.0"))
            .expect(1)
            .create_async()
            .await;
        server
            .mock("GET", INDEX_PATH)
            .with_status(302)
            .with_header("location", &location)
            .create_async()
            .await;
        let project = Project::new(&declaring(&index_url(&server)));
        let cache = Arc::new(HttpCache::new());

        let attach = project.ecosystem(&cache, RegistryCredentials::Attach, MapEnv::new());
        let source = project.source(&attach, MANIFEST).await;
        assert_eq!(latest(&attach, &source).await.unwrap(), "9.0.0");

        let withhold = project.ecosystem(&cache, project.withhold(), MapEnv::new());
        let source = project.source(&withhold, MANIFEST).await;
        let error = latest(&withhold, &source).await.unwrap_err();
        assert_matches!(
            error,
            deps_core::DepsError::HttpStatus { status: 302, .. },
            "{location}: {error:?}"
        );
        target.assert_async().await;
    }
}
