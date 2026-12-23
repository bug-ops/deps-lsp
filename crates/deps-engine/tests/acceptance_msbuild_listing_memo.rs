//! Acceptance tests (tester-owned) for #2635: the `MSBuild` directory memo counts a directory
//! once however it is written.

#![cfg(all(feature = "nuget", feature = "test-util"))]
#![expect(clippy::expect_used, reason = "test code")]

use std::path::Path;
use std::sync::Arc;

use deps_core::config_trust::OperatorPath;
use deps_core::net_policy::MapEnv;
use deps_core::{EcosystemId, PackageName};
use deps_engine::routing::{Routing, RoutingOracle, RoutingScope};

const PLAIN: &str =
    "<Project><PropertyGroup><LangVersion>latest</LangVersion></PropertyGroup></Project>";
const MOVED: &str = "<Project><PropertyGroup><RestoreSources>https://n.corp.invalid/v3/index.json\
    </RestoreSources></PropertyGroup></Project>";

fn write(path: &Path, content: &str) {
    std::fs::create_dir_all(path.parent().expect("parent")).expect("dir");
    std::fs::write(path, content).expect("write");
}

fn importing(import: &str) -> String {
    format!(
        "<Project><PropertyGroup><Kind>lib</Kind></PropertyGroup>\
         <Import Project=\"{import}\" /></Project>"
    )
}

/// Whether a name-only lookup in `root` may go to nuget.org.
fn public(root: &Path) -> bool {
    let outside = tempfile::tempdir().expect("temp dir");
    let oracle = RoutingOracle::new(
        root.to_path_buf(),
        Some(OperatorPath::for_test(outside.path().join("home"))),
        Arc::new(MapEnv::new()),
    )
    .with_system_root(outside.path().join("system"));
    let verdict = oracle.route(
        EcosystemId::NuGet,
        &PackageName::new("Serilog"),
        RoutingScope::WorkspaceRoot,
    );
    matches!(verdict, Routing::Public(_))
}

/// `count` projects under `src/`, each importing the shared directory `eng`, plus a shared
/// manifest doing the same.
fn shared_directory_workspace(count: usize, shared: &str) -> tempfile::TempDir {
    let root = tempfile::tempdir().expect("temp dir");
    write(&root.path().join("eng/lib.props"), shared);
    write(
        &root.path().join("Directory.Build.props"),
        &importing("eng/$(Kind).props"),
    );
    for index in 0..count {
        write(
            &root.path().join(format!("src/p{index}/app.csproj")),
            &importing("../../eng/$(Kind).props"),
        );
    }
    root
}

#[test]
fn test_route_many_projects_sharing_one_import_directory_stay_public() {
    let workspace = shared_directory_workspace(70, PLAIN);

    assert!(public(workspace.path()));
}

/// Passes before implementation; the fix must keep judging the shared directory's files.
#[test]
fn test_route_feed_moving_file_in_shared_directory_stays_private() {
    let workspace = shared_directory_workspace(70, MOVED);

    assert!(!public(workspace.path()));
}

/// #2635 symlink guard: `p1/../../eng` is not `eng` when `p1` links elsewhere. Passes before
/// implementation; a purely lexical normalization breaks it.
#[cfg(unix)]
#[test]
fn test_route_symlinked_project_judges_the_physical_import_directory() {
    let root = tempfile::tempdir().expect("temp dir");
    let at = |path: &str| root.path().join(path);
    write(&at("eng/a.props"), PLAIN);
    write(&at("other/eng/b.props"), MOVED);
    let project = "<Project><PropertyGroup><Kind>b</Kind></PropertyGroup>\
                   <Import Project=\"../../eng/$(Kind).props\" /></Project>";
    write(&at("other/deep/p1/app.csproj"), project);
    std::fs::create_dir_all(at("src")).expect("src");
    std::os::unix::fs::symlink(at("other/deep/p1"), at("src/p1")).expect("symlink");
    let outside = tempfile::tempdir().expect("temp dir");
    let oracle = RoutingOracle::new(
        root.path().to_path_buf(),
        Some(OperatorPath::for_test(outside.path().join("home"))),
        Arc::new(MapEnv::new()),
    )
    .with_system_root(outside.path().join("system"));

    for manifest in ["src/p1/app.csproj", "other/deep/p1/app.csproj"] {
        let path = at(manifest);
        let scope = RoutingScope::Manifest {
            path: &path,
            content: project,
        };
        let verdict = oracle.route(EcosystemId::NuGet, &PackageName::new("Serilog"), scope);

        assert_eq!(verdict, Routing::Private, "{manifest}");
    }
}

/// The cap counts distinct directories, so 65 of them stay private. Passes before
/// implementation.
#[test]
fn test_route_sixty_five_distinct_import_directories_stay_private() {
    let root = tempfile::tempdir().expect("temp dir");
    write(
        &root.path().join("Directory.Build.props"),
        &importing("eng0/$(Kind).props"),
    );
    for index in 0..65 {
        write(&root.path().join(format!("eng{index}/lib.props")), PLAIN);
        write(
            &root.path().join(format!("src/p{index}/app.csproj")),
            &importing(&format!("../../eng{index}/$(Kind).props")),
        );
    }

    assert!(!public(root.path()));
}
