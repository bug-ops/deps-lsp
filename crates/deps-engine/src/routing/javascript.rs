//! npm and Deno: the registries the package managers are configured with.

use super::{Evidence, Project, RoutingOracle, is_public_url};

const JSR: [&str; 1] = ["https://jsr.io"];

/// The routes every package manager that installs from npm would read for `name`.
#[cfg(any(feature = "npm", feature = "deno"))]
pub(super) fn npm(oracle: &RoutingOracle, project: &Project<'_>, name: &str) -> Evidence {
    use deps_core::PackageName;
    use deps_core::parser::DependencySource;

    let config = deps_npm::config::resolve_for_routing(
        &project.dir,
        &oracle.npm_cache,
        oracle.home.clone(),
        &oracle.env,
    );
    let source = config.resolve_source_for(&PackageName::new(name));
    // A scope still being typed, which package-name completion asks about.
    let partial_scope = name.starts_with('@') && !name.contains('/');
    if config.is_undetermined() {
        Evidence::Unknown
    } else if partial_scope && config.routes_scope_starting(name) {
        Evidence::Rerouted
    } else if source == DependencySource::Registry {
        Evidence::Default
    } else {
        Evidence::Rerouted
    }
}

/// Without the npm configuration reader the routing cannot be determined.
#[cfg(not(any(feature = "npm", feature = "deno")))]
pub(super) fn npm(_: &RoutingOracle, _: &Project<'_>, _: &str) -> Evidence {
    Evidence::Unknown
}

pub(super) fn deno(oracle: &RoutingOracle, project: &Project<'_>) -> Evidence {
    if project.name.starts_with("jsr:") {
        return match oracle.var("JSR_URL") {
            Ok(url) => Evidence::rerouted_if(url.is_some_and(|url| !is_public_url(&url, &JSR))),
            Err(unknown) => unknown,
        };
    }
    let name = project.name.strip_prefix("npm:").unwrap_or(project.name);
    npm(oracle, project, name)
}
