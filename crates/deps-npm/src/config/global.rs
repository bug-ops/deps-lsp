//! Locating npm's global config files (#2545).
//!
//! npm reads `<prefix>/etc/npmrc` as its global file, where the prefix is `PREFIX` when set and
//! otherwise derived from the `node` executable. A builtin `<npm root>/npmrc` is read before it
//! and can move the prefix (`prefix=`, Homebrew) or the file (`globalconfig=`, Debian). Every
//! candidate is read, never a subset: each one only adds routes, and a private route beats a
//! public one.
//!
//! Files located through `PATH` are **project tier**: npm scripts put `node_modules/.bin` first
//! on `PATH`, so a `PATH` hit may be a workspace file. Host policy applies to their routes and no
//! trust is minted. Files named by the operator's own environment or user files are operator
//! owned and handled by the caller.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

use deps_core::config_trust::{EnvPath, OperatorEnvVar, OperatorPath, PathExecutable};
use deps_core::net_policy::{EnvSource, ProcessEnv};

use super::{NpmConfigCache, RawNpmrc};

/// The canonical file name of npm's entry point; anything else named `npm` on `PATH` is a shim.
const NPM_CLI: &str = "npm-cli.js";

/// Whether global files follow the Unix or the Windows installation layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum HostOs {
    Unix,
    Windows,
}

impl HostOs {
    pub(super) const fn current() -> Self {
        if cfg!(windows) {
            Self::Windows
        } else {
            Self::Unix
        }
    }

    fn node_names(self) -> &'static [&'static str] {
        match self {
            Self::Unix => &["node"],
            Self::Windows => &["node.exe"],
        }
    }

    /// The prefix npm derives from the `node` executable.
    fn default_prefix(self, node: &Path) -> Option<&Path> {
        let bin = node.parent()?;
        match self {
            Self::Unix => bin.parent(),
            Self::Windows => Some(bin),
        }
    }

    /// The npm package directory that ships beside `node`.
    fn npm_root_beside(self, node: &Path) -> Option<PathBuf> {
        let prefix = self.default_prefix(node)?;
        Some(match self {
            Self::Unix => prefix.join("lib").join("node_modules").join("npm"),
            Self::Windows => prefix.join("node_modules").join("npm"),
        })
    }
}

/// Whether `PATH` was scanned for a [`PathResolution`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum PathScan {
    /// Nothing was scanned: an empty resolution says nothing about where npm is.
    #[default]
    NotScanned,
    /// `PATH` was scanned; an empty resolution means nothing was found.
    Scanned,
}

/// The `npm` and `node` executables found on `PATH`, with version manager shims removed.
///
/// A shim (mise, asdf, volta, scoop) resolves to the manager's own binary, whose location says
/// nothing about npm, so it is skipped and the `PATH` scan goes on to the next hit.
#[derive(Debug, Default, Clone)]
pub(super) struct PathResolution {
    scan: PathScan,
    npm_cli: Vec<PathExecutable>,
    node: Vec<PathExecutable>,
}

impl PathResolution {
    /// Scans `PATH` of `env` and keeps the hits whose canonical file name is genuine.
    pub(super) fn locate(env: &impl EnvSource, os: HostOs) -> Self {
        Self {
            scan: PathScan::Scanned,
            npm_cli: Self::genuine(PathExecutable::find_all(env, "npm"), &[NPM_CLI]),
            node: Self::genuine(PathExecutable::find_all(env, "node"), os.node_names()),
        }
    }

    fn genuine(found: Vec<PathExecutable>, names: &[&str]) -> Vec<PathExecutable> {
        found
            .into_iter()
            .filter(|exe| {
                let genuine = exe
                    .as_path()
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| names.contains(&name));
                if !genuine {
                    tracing::debug!(
                        path = %exe.as_path().display(),
                        "ignoring a PATH hit that is not the genuine npm or node binary"
                    );
                }
                genuine
            })
            .collect()
    }

    /// The npm package directories, from the `npm` hits first and the `node` hits second.
    fn npm_roots(&self, os: HostOs) -> Vec<PathBuf> {
        let from_npm = self
            .npm_cli
            .iter()
            .filter_map(|cli| Some(cli.as_path().parent()?.parent()?.to_path_buf()));
        let from_node = self
            .node
            .iter()
            .filter_map(|node| os.npm_root_beside(node.as_path()));
        dedup(from_npm.chain(from_node).collect())
    }

    /// The default global files: `<prefix>/etc/npmrc` for the prefix of each `node` hit.
    pub(super) fn default_global_files(&self, os: HostOs) -> Vec<PathBuf> {
        dedup(
            self.node
                .iter()
                .filter_map(|node| os.default_prefix(node.as_path()))
                .map(etc_npmrc)
                .collect(),
        )
    }

    /// Whether npm itself was found: an npm package directory exists. A shim that passes the name
    /// check (asdf, nodenv, scoop) yields roots that do not exist, so it never counts.
    ///
    /// A default global file that exists also counts: a standalone `node` or Debian's `nodejs`
    /// has a global file under its prefix without an npm package directory beside it.
    pub(super) fn is_located(&self, os: HostOs) -> bool {
        self.npm_roots(os).iter().any(|root| root.is_dir())
            || self
                .default_global_files(os)
                .iter()
                .any(|file| file.is_file())
    }

    #[cfg(test)]
    pub(super) fn for_node_test(node: PathBuf) -> Self {
        Self {
            scan: PathScan::Scanned,
            npm_cli: Vec::new(),
            node: vec![PathExecutable::for_test(node)],
        }
    }

    /// Whether `PATH` was scanned at all; a default resolution scanned nothing.
    pub(super) fn is_probed(&self) -> bool {
        self.scan == PathScan::Scanned
    }
}

/// The global files and builtin files that `PATH` leads to, read at project tier, in npm's
/// precedence: files named by a builtin `globalconfig=`/`prefix=`, the default-prefix file, and
/// the builtin files themselves last (their own routes rank below the effective global file).
pub(super) fn project_tier_files(
    path: &PathResolution,
    os: HostOs,
    cache: &NpmConfigCache,
) -> Vec<PathBuf> {
    let builtin: Vec<PathBuf> = path
        .npm_roots(os)
        .into_iter()
        .map(|root| root.join("npmrc"))
        .collect();
    let named = builtin
        .iter()
        .filter_map(|file| cache.get_or_parse(file))
        .flat_map(|parsed| named_global_files(&parsed));
    dedup(
        named
            .chain(path.default_global_files(os))
            .chain(builtin.iter().cloned())
            .collect(),
    )
}

/// The global files a builtin npmrc names. A relative value or a `${` placeholder is skipped: the
/// file was located through `PATH` and nothing may expand against the environment.
fn named_global_files(builtin: &RawNpmrc) -> Vec<PathBuf> {
    let literal_absolute = |value: &String| {
        (!value.contains("${") && Path::new(value).is_absolute()).then(|| PathBuf::from(value))
    };
    let globalconfig = builtin.globalconfig.as_ref().and_then(literal_absolute);
    let prefix = builtin
        .prefix
        .as_ref()
        .and_then(literal_absolute)
        .map(|prefix| etc_npmrc(&prefix));
    globalconfig.into_iter().chain(prefix).collect()
}

fn etc_npmrc(prefix: &Path) -> PathBuf {
    prefix.join("etc").join("npmrc")
}

fn dedup(files: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut seen = Vec::with_capacity(files.len());
    for file in files {
        if !seen.contains(&file) {
            seen.push(file);
        }
    }
    seen
}

/// `%APPDATA%\npm\etc\npmrc`, the global file of the Windows installer's default prefix.
pub(super) fn appdata_global_file(env: &impl EnvSource) -> Option<OperatorPath> {
    match OperatorPath::from_env(env, OperatorEnvVar::AppData) {
        EnvPath::Path(appdata) => Some(appdata.join("npm").join("etc").join("npmrc")),
        EnvPath::Unset | EnvPath::Ignored => None,
    }
}

/// The `PATH` resolution of the real process environment, computed once: `PATH` scanning
/// canonicalizes every hit and should not repeat per parse. Only the executable locations are
/// cached; the contents of the files they lead to go through [`NpmConfigCache`], so an edit or an
/// upgrade of npm is seen without a restart.
pub(super) fn process_path_resolution() -> &'static PathResolution {
    static RESOLUTION: OnceLock<PathResolution> = OnceLock::new();
    RESOLUTION.get_or_init(|| PathResolution::locate(&ProcessEnv, HostOs::current()))
}

/// Claims the one warning of a process: `true` for the first caller of `flag` only.
pub(super) fn claim_warning(flag: &AtomicBool) -> bool {
    !flag.swap(true, Ordering::Relaxed)
}

/// Logs, once per process, that no global npm config could be located.
pub(super) fn warn_not_located_once() {
    static WARNED: AtomicBool = AtomicBool::new(false);
    if claim_warning(&WARNED) {
        tracing::warn!(
            "global npm config not located; set NPM_CONFIG_GLOBALCONFIG to have it read"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_claim_warning_fires_once() {
        let flag = AtomicBool::new(false);
        assert!(claim_warning(&flag));
        assert!(!claim_warning(&flag));
        assert!(!claim_warning(&flag));
    }
}
