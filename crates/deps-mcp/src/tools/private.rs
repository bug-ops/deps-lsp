//! Whether a name may be sent to a public registry on an agent's behalf (spec 110,
//! NFR-SEC-007).
//!
//! Every tool that names a package to a public host asks [`route`] first: the engine's
//! [`RoutingOracle`](deps_engine::routing::RoutingOracle) judges the project's and the
//! operator's configuration, and a call without a manifest is also judged by what the manifests
//! in the workspace root declare.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use deps_core::fs_probe::{EntryKind, read_dir_bounded};
use deps_core::{Ecosystem, PackageKey, PackageName};
use deps_engine::routing::{Routing, RoutingScope};

use super::docs::{Scan, parse, workspace_scan};
use crate::failure::{Failure, FailureKind};
use crate::server::State;
use crate::workspace::{LoadedManifest, load_manifest};

/// Most entries of the workspace root looked at for manifests.
const MAX_ROOT_ENTRIES: usize = 4096;

/// The routing of `name`, judged by `manifest` or, without one, by the workspace root.
pub(super) async fn route(
    state: &Arc<State>,
    ecosystem: &Arc<dyn Ecosystem>,
    name: &PackageName,
    manifest: Option<&LoadedManifest>,
) -> Result<Routing, Failure> {
    let id = ecosystem.ecosystem_id();
    let oracle = Arc::clone(&state.routing);
    let owned = name.clone();
    let scope = manifest.map(|m| (m.uri_path.clone(), m.content.clone()));
    let named_manifest = scope.is_some();
    let routing = blocking(move || {
        let scope = scope
            .as_ref()
            .map_or(RoutingScope::WorkspaceRoot, |(path, content)| {
                RoutingScope::Manifest { path, content }
            });
        oracle.route(id, &owned, scope)
    })
    .await?;
    let public = matches!(routing, Routing::Public(_));
    if public && !named_manifest && root_declares_privately(state, ecosystem, name).await? {
        return Ok(Routing::Private);
    }
    Ok(routing)
}

/// The routing of a package for the project the caller's `manifest` belongs to; `declared_name`
/// is its manifest spelling and `name` the registry's.
///
/// A private declaration of the package, in the manifest or in the workspace root it inherits
/// from, wins. A public declaration in the manifest decides. A manifest that does not declare
/// the package says nothing against the root, so the root is asked as well.
pub(super) async fn route_in_manifest(
    state: &Arc<State>,
    ecosystem: &Arc<dyn Ecosystem>,
    manifest: &LoadedManifest,
    (declared_name, name): (&PackageName, &PackageName),
) -> Result<Routing, Failure> {
    let Ok(uri) = url::Url::from_file_path(&manifest.uri_path) else {
        return Ok(Routing::Private);
    };
    let parsed = parse(ecosystem, manifest, &uri).await?;
    let wanted = PackageKey::new(declared_name, ecosystem.formatter());
    let locked = (&Default::default(), &Default::default());
    let mut scan = Scan::default();
    scan.read(parsed.as_ref(), ecosystem, &wanted, locked);
    if scan.private {
        return Ok(Routing::Private);
    }
    if scan.inherited {
        let Some(root) = parsed.workspace_root() else {
            return Ok(Routing::Private);
        };
        let inherited = workspace_scan(state, ecosystem, root, &wanted, locked).await;
        if inherited.is_none_or(|declaration| declaration.private) {
            return Ok(Routing::Private);
        }
    }
    let routing = route(state, ecosystem, name, Some(manifest)).await?;
    if scan.found || routing == Routing::Private {
        return Ok(routing);
    }
    route(state, ecosystem, name, None).await
}

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, Failure> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|_| Failure::new(FailureKind::ReadFailed, "reading the file failed"))
}

/// The manifests of `ecosystem` in the workspace root, or `None` when one of them, or the root
/// itself, cannot be read.
fn root_manifests(state: &State, ecosystem: &dyn Ecosystem) -> Option<Vec<LoadedManifest>> {
    let root: &Path = state.root.path();
    let (entries, gaps) = read_dir_bounded(root, MAX_ROOT_ENTRIES).split(root);
    if !gaps.is_empty() {
        return None;
    }
    let registry = state.handles.ecosystem_registry();
    let id = ecosystem.ecosystem_id();
    entries
        .into_iter()
        .filter(|entry| entry.kind != EntryKind::Directory)
        .map(|entry| entry.path)
        .filter(|path: &PathBuf| {
            url::Url::from_file_path(path)
                .ok()
                .and_then(|uri| registry.for_uri(&uri))
                .is_some_and(|found| found.ecosystem_id() == id)
        })
        .map(|path| load_manifest(&state.root, registry, path.to_str()?).ok())
        .collect()
}

/// Whether a manifest in the workspace root gets `name` from somewhere else than the public
/// registry, or may do so without it being readable.
async fn root_declares_privately(
    state: &Arc<State>,
    ecosystem: &Arc<dyn Ecosystem>,
    name: &PackageName,
) -> Result<bool, Failure> {
    let (shared, owned) = (Arc::clone(state), Arc::clone(ecosystem));
    let Some(manifests) = blocking(move || root_manifests(&shared, owned.as_ref())).await? else {
        return Ok(true);
    };
    let wanted = PackageKey::new(name, ecosystem.formatter());
    for manifest in manifests {
        let Ok(uri) = url::Url::from_file_path(&manifest.uri_path) else {
            return Ok(true);
        };
        let Ok(parsed) = parse(ecosystem, &manifest, &uri).await else {
            return Ok(true);
        };
        let mut scan = Scan::default();
        scan.read(
            parsed.as_ref(),
            ecosystem,
            &wanted,
            (&Default::default(), &Default::default()),
        );
        if scan.private {
            return Ok(true);
        }
    }
    Ok(false)
}
