//! Holdout acceptance tests (tester-owned) for #2635.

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

/// A link on the way whose written and normalized directories are the same (macOS `/var`, a
/// linked checkout) does not make projects private.
#[cfg(unix)]
#[test]
fn test_route_workspace_reached_through_a_link_stays_public() {
    let root = tempfile::tempdir().expect("temp dir");
    let real = root.path().join("real");
    write(&real.join("eng/lib.props"), PLAIN);
    for index in 0..70 {
        write(
            &real.join(format!("src/p{index}/app.csproj")),
            &importing("../../eng/$(Kind).props"),
        );
    }
    let link = root.path().join("link");
    std::os::unix::fs::symlink(&real, &link).expect("symlink");

    assert!(public(&link));
}
