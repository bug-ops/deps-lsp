//! The operator's own index for a name no public registry may be asked about (#2575).
//!
//! [`operator_registry`] answers only when one source is certain: the one every declaration of
//! the package has, in a registry that the operator configured. The request goes through the
//! server's second registry, so its clients hold no Cargo token.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use deps_core::parser::DependencySource;
use deps_core::{Ecosystem, EcosystemId, PackageKey, PackageName, ParsedManifest};
use deps_engine::routing::RoutingScope;

use super::docs::{load, parse};
use super::private::{blocking, root_manifests};
use crate::failure::Failure;
use crate::server::State;
use crate::workspace::LoadedManifest;

/// A registry of the operator's and the source that leads to the package in it.
pub(super) struct OperatorRegistry {
    pub(super) ecosystem: Arc<dyn Ecosystem>,
    pub(super) source: DependencySource,
}

/// The operator's registry that serves the package, or `None` when no one source can be told.
///
/// `declared_name` is its manifest spelling and `name` the registry's; `manifest` is the one the
/// caller named. Cargo's alternate registries are answered only for a crate that manifest
/// declares; an ecosystem with an index of the operator's is also answered by name alone.
pub(super) async fn operator_registry(
    state: &Arc<State>,
    id: EcosystemId,
    (declared_name, name): (&PackageName, &PackageName),
    manifest: Option<&LoadedManifest>,
) -> Result<Option<OperatorRegistry>, Failure> {
    let Some(ecosystem) = state.operator_ecosystems.get(id) else {
        return Ok(None);
    };
    let wanted = PackageKey::new(declared_name, ecosystem.formatter());
    let source = match id {
        EcosystemId::Cargo => match manifest {
            Some(manifest) => declared_registry(state, &ecosystem, manifest, &wanted).await,
            None => None,
        },
        EcosystemId::Pypi
        | EcosystemId::Dart
        | EcosystemId::Composer
        | EcosystemId::Bundler
        | EcosystemId::Maven => {
            operator_index(state, &ecosystem, manifest, (&wanted, name)).await?
        }
        EcosystemId::Npm
        | EcosystemId::Deno
        | EcosystemId::Go
        | EcosystemId::Gradle
        | EcosystemId::Swift
        | EcosystemId::NuGet
        | EcosystemId::GithubActions
        | EcosystemId::GitlabCi
        | EcosystemId::PreCommit => None,
    };
    Ok(source.map(|source| OperatorRegistry { ecosystem, source }))
}

/// The source of the operator's index, when the project leaves the package at its default and
/// every declaration of it goes there.
async fn operator_index(
    state: &Arc<State>,
    ecosystem: &Arc<dyn Ecosystem>,
    manifest: Option<&LoadedManifest>,
    (wanted, name): (&PackageKey, &PackageName),
) -> Result<Option<DependencySource>, Failure> {
    let dir = manifest
        .and_then(|manifest| manifest.uri_path.parent())
        .unwrap_or_else(|| state.root.path())
        .to_path_buf();
    let (owned_ecosystem, owned_name) = (Arc::clone(ecosystem), name.clone());
    let lookup = blocking(move || owned_ecosystem.operator_lookup(&owned_name, Some(&dir))).await?;
    let Some(source) = lookup.map(|lookup| lookup.source().clone()) else {
        return Ok(None);
    };

    let id = ecosystem.ecosystem_id();
    if let Some(manifest) = manifest {
        let scope = Some((manifest.uri_path.clone(), manifest.content.clone()));
        let Some(sources) = declared_sources(ecosystem, manifest, wanted).await else {
            return Ok(None);
        };
        if !keeps_default(state, id, name, scope).await?
            || sources.iter().any(|found| *found != source)
        {
            return Ok(None);
        }
        // A manifest that declares the package is answered by itself.
        if !sources.is_empty() {
            return Ok(Some(source));
        }
    }

    if !keeps_default(state, id, name, None).await? {
        return Ok(None);
    }
    let (shared, owned_ecosystem) = (Arc::clone(state), Arc::clone(ecosystem));
    let Some(manifests) =
        blocking(move || root_manifests(&shared, owned_ecosystem.as_ref())).await?
    else {
        return Ok(None);
    };
    for manifest in &manifests {
        let Some(sources) = declared_sources(ecosystem, manifest, wanted).await else {
            return Ok(None);
        };
        if sources.iter().any(|found| *found != source) {
            return Ok(None);
        }
    }
    Ok(Some(source))
}

/// The registry of the operator's that `manifest` declares the crate from, together with the
/// workspace root where the crate is inherited from it.
async fn declared_registry(
    state: &Arc<State>,
    ecosystem: &Arc<dyn Ecosystem>,
    manifest: &LoadedManifest,
    wanted: &PackageKey,
) -> Option<DependencySource> {
    let uri = url::Url::from_file_path(&manifest.uri_path).ok()?;
    let parsed = parse(ecosystem, manifest, &uri).await.ok()?;
    let mut declared = sources_of(parsed.as_ref(), wanted);
    if declared.is_empty() {
        return None;
    }
    // Only a crate that is itself inherited needs the root.
    if declared.contains(&DependencySource::Workspace) {
        // ASSUMPTION: the root's renames are not followed, so a crate inherited under an alias
        // is refused rather than matched to the root's entry.
        let mut root = root_sources(state, ecosystem, parsed.workspace_root()?, wanted).await?;
        root.retain(|source| *source != DependencySource::Workspace);
        if root.is_empty() {
            return None;
        }
        declared.retain(|source| *source != DependencySource::Workspace);
        declared.append(&mut root);
    }
    let mut declared = declared.into_iter();
    let source = declared.next()?;
    (declared.all(|other| other == source) && ecosystem.queries_operator_registry(&source))
        .then_some(source)
}

/// [`declared_sources`] of the workspace root manifest in `root`, `None` when it cannot be read.
async fn root_sources(
    state: &Arc<State>,
    ecosystem: &Arc<dyn Ecosystem>,
    root: &Path,
    wanted: &PackageKey,
) -> Option<Vec<DependencySource>> {
    let path: PathBuf = root.join("Cargo.toml");
    let manifest = load(state, path.to_str()?.to_string()).await.ok()?;
    declared_sources(ecosystem, &manifest, wanted).await
}

/// The source of every declaration of `wanted` in `manifest`, `None` when it cannot be parsed.
async fn declared_sources(
    ecosystem: &Arc<dyn Ecosystem>,
    manifest: &LoadedManifest,
    wanted: &PackageKey,
) -> Option<Vec<DependencySource>> {
    let uri = url::Url::from_file_path(&manifest.uri_path).ok()?;
    let parsed = parse(ecosystem, manifest, &uri).await.ok()?;
    Some(sources_of(parsed.as_ref(), wanted))
}

fn sources_of(parsed: &dyn ParsedManifest, wanted: &PackageKey) -> Vec<DependencySource> {
    let mut sources = Vec::new();
    parsed.for_each_formatted_dependency(&mut |bound| {
        let dependency = bound.dependency();
        if PackageKey::new(dependency.name(), bound.formatter()).normalized() == wanted.normalized()
        {
            sources.push(dependency.source());
        }
    });
    sources
}

/// Whether the project's own files, those of `manifest` (its path and text) or else of the
/// workspace root, leave the package at its default source.
async fn keeps_default(
    state: &Arc<State>,
    id: EcosystemId,
    name: &PackageName,
    manifest: Option<(PathBuf, String)>,
) -> Result<bool, Failure> {
    let oracle = Arc::clone(&state.routing);
    let name = name.clone();
    blocking(move || {
        let scope = manifest
            .as_ref()
            .map_or(RoutingScope::WorkspaceRoot, |(path, content)| {
                RoutingScope::Manifest { path, content }
            });
        oracle.project_keeps_default(id, &name, scope)
    })
    .await
}
