//! Locating npm's global config files (#2545, #2549).
//!
//! npm reads `<prefix>/etc/npmrc` as its global file, where the prefix is `PREFIX` when set and
//! otherwise derived from the `node` executable. A builtin `<npm root>/npmrc` is read before it
//! and can move the prefix (`prefix=`, Homebrew) or the file (`globalconfig=`, Debian). Every
//! candidate is read, never a subset: each one only adds routes, and a private route beats a
//! public one.
//!
//! Files located through `PATH`, static version-manager shim unwrapping (Volta, mise, asdf, fnm,
//! nvm, n, Scoop), or host prefix fallbacks are **project tier**: npm scripts put
//! `node_modules/.bin` first on `PATH`, so a `PATH` hit may be a workspace file. Host policy
//! applies to their routes and no trust is minted. Files named by the operator's own environment
//! or user files are operator owned and handled by the caller.

use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

use deps_core::config_trust::{EnvPath, OperatorEnvVar, OperatorPath, PathExecutable};
use deps_core::fs_probe;
use deps_core::net_policy::{EnvSource, ProcessEnv};

use super::{NpmConfigCache, RawNpmrc};

/// The canonical file name of npm's entry point; anything else named `npm` on `PATH` is a shim.
const NPM_CLI: &str = "npm-cli.js";

/// Upper bound on bytes read from any version-manager config, alias, or shim file (#2549).
const MAX_SHIM_FILE_BYTES: u64 = 64 * 1024;

/// Maximum alias indirections followed for `nvm`/`fnm` aliases before failing closed (#2549).
const MAX_ALIAS_HOPS: usize = 16;

/// Well-known Unix installation prefixes consulted only in production when `PATH` and user
/// version managers locate no `node`/`npm` (e.g. GUI-launched editors).
const UNIX_HOST_PREFIXES: &[&str] = &[
    "/opt/homebrew",
    "/usr/local",
    "/home/linuxbrew/.linuxbrew",
    "/usr",
];

/// Whether OS-wide installation prefixes (`/opt/homebrew`, `/usr/local`, `/usr`, `%ProgramFiles%`)
/// may be probed when `PATH` and user-level managers find no installation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum HostPrefixFallback {
    /// Hermetic mode for `MapEnv` unit tests: never probe host OS prefixes.
    #[cfg(test)]
    Disabled,
    /// Production mode: fall back to standard OS installation prefixes.
    Enabled,
}

impl HostPrefixFallback {
    const fn is_enabled(self) -> bool {
        matches!(self, Self::Enabled)
    }
}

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

    fn host_fallback_node_names(self) -> &'static [&'static str] {
        match self {
            Self::Unix => &["node", "nodejs"],
            Self::Windows => &["node.exe"],
        }
    }

    fn shim_probe_files(self) -> &'static [&'static str] {
        match self {
            Self::Unix => &["node", "npm"],
            Self::Windows => &[
                "node.exe",
                "node.shim",
                "node.cmd",
                "npm.exe",
                "npm.shim",
                "npm.cmd",
            ],
        }
    }

    fn has_shim_candidate(self, dir: &Path) -> bool {
        self.shim_probe_files()
            .iter()
            .any(|name| dir.join(name).is_file())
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

    fn node_paths_in_prefix(self, prefix: &Path) -> [Option<PathBuf>; 2] {
        match self {
            Self::Unix => [Some(prefix.join("bin").join("node")), None],
            Self::Windows => [
                Some(prefix.join("node.exe")),
                Some(prefix.join("bin").join("node.exe")),
            ],
        }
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

/// The `npm` and `node` executables found on `PATH` or unwrapped statically from version
/// managers, with unresolvable shims ignored.
///
/// Shims (Volta, mise, asdf, Scoop) and nodeless manager layouts (fnm, nvm, n) are resolved
/// statically without spawning subprocesses, and any located files remain strictly project tier.
#[derive(Debug, Default, Clone)]
pub(super) struct PathResolution {
    scan: PathScan,
    npm_cli: Vec<PathBuf>,
    node: Vec<PathBuf>,
}

impl PathResolution {
    /// Scans `PATH` of `env`, unwraps version-manager shims statically, and falls back to
    /// nodeless managers (plus host OS prefixes when `host_fallbacks` is enabled).
    pub(super) fn locate(
        env: &impl EnvSource,
        os: HostOs,
        host_fallbacks: HostPrefixFallback,
    ) -> Self {
        let mut npm_cli = Self::genuine(PathExecutable::find_all(env, "npm"), &[NPM_CLI]);
        let mut node = Self::genuine(PathExecutable::find_all(env, "node"), os.node_names());

        unwrap_raw_path_shims(env, os, &mut npm_cli, &mut node);

        if !has_located(&npm_cli, &node, os) {
            locate_manager_fallbacks(env, os, &mut npm_cli, &mut node);
        }

        if host_fallbacks.is_enabled() && !has_located(&npm_cli, &node, os) {
            locate_host_prefix_fallbacks(env, os, &mut npm_cli, &mut node);
        }

        Self {
            scan: PathScan::Scanned,
            npm_cli: dedup(npm_cli),
            node: dedup(node),
        }
    }

    fn genuine(found: Vec<PathExecutable>, names: &[&str]) -> Vec<PathBuf> {
        found
            .into_iter()
            .filter_map(|exe| {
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
                genuine.then(|| exe.as_path().to_path_buf())
            })
            .collect()
    }

    /// The npm package directories, from the `npm` hits first and the `node` hits second.
    fn npm_roots(&self, os: HostOs) -> Vec<PathBuf> {
        npm_roots_for(&self.npm_cli, &self.node, os)
    }

    /// The default global files: `<prefix>/etc/npmrc` for the prefix of each `node` hit.
    pub(super) fn default_global_files(&self, os: HostOs) -> Vec<PathBuf> {
        default_global_files_for(&self.node, os)
    }

    /// Whether npm itself was found: an npm package directory exists. A shim that passes the name
    /// check (asdf, nodenv, scoop) yields roots that do not exist, so it never counts.
    ///
    /// A default global file that exists also counts: a standalone `node` or Debian's `nodejs`
    /// has a global file under its prefix without an npm package directory beside it.
    pub(super) fn is_located(&self, os: HostOs) -> bool {
        has_located(&self.npm_cli, &self.node, os)
    }

    #[cfg(test)]
    pub(super) fn for_node_test(node: PathBuf) -> Self {
        Self {
            scan: PathScan::Scanned,
            npm_cli: Vec::new(),
            node: vec![node],
        }
    }

    /// Whether `PATH` was scanned at all; a default resolution scanned nothing.
    pub(super) fn is_probed(&self) -> bool {
        self.scan == PathScan::Scanned
    }
}

fn npm_roots_for(npm_cli: &[PathBuf], node: &[PathBuf], os: HostOs) -> Vec<PathBuf> {
    let from_npm = npm_cli
        .iter()
        .filter_map(|cli| Some(cli.parent()?.parent()?.to_path_buf()));
    let from_node = node.iter().filter_map(|n| os.npm_root_beside(n));
    dedup(from_npm.chain(from_node).collect())
}

fn default_global_files_for(node: &[PathBuf], os: HostOs) -> Vec<PathBuf> {
    dedup(
        node.iter()
            .filter_map(|n| os.default_prefix(n))
            .map(etc_npmrc)
            .collect(),
    )
}

fn has_located(npm_cli: &[PathBuf], node: &[PathBuf], os: HostOs) -> bool {
    npm_roots_for(npm_cli, node, os)
        .iter()
        .any(|root| root.is_dir())
        || default_global_files_for(node, os)
            .iter()
            .any(|file| file.is_file())
}

fn raw_path_dirs(env: &impl EnvSource) -> Vec<PathBuf> {
    env.var_os("PATH")
        .map(|path| {
            std::env::split_paths(&path)
                .filter(|dir| dir.is_absolute())
                .collect()
        })
        .unwrap_or_default()
}

fn env_abs_path(env: &impl EnvSource, name: &str) -> Option<PathBuf> {
    let value = env.var_os(name)?;
    if value.is_empty() {
        return None;
    }
    let path = PathBuf::from(value);
    path.is_absolute().then_some(path)
}

fn home_dir(env: &impl EnvSource, os: HostOs) -> Option<PathBuf> {
    match os {
        HostOs::Unix => env_abs_path(env, "HOME"),
        HostOs::Windows => env_abs_path(env, "USERPROFILE").or_else(|| env_abs_path(env, "HOME")),
    }
}

fn read_capped_trimmed(path: &Path) -> Option<String> {
    let content = fs_probe::read_to_string_capped(path, MAX_SHIM_FILE_BYTES)
        .ok()
        .flatten()?;
    let trimmed = content.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

/// Validates that `raw` is a single safe normal path component with no traversal, separators,
/// drive prefixes, or NUL bytes.
fn is_safe_single_component(raw: &str) -> bool {
    if raw.is_empty() || raw == "." || raw == ".." || raw.contains(['/', '\\', '\0', ':']) {
        return false;
    }
    let mut components = Path::new(raw).components();
    matches!(components.next(), Some(Component::Normal(_))) && components.next().is_none()
}

fn canonicalize_genuine_file(path: &Path, expected_names: &[&str]) -> Option<PathBuf> {
    if !path.is_file() {
        return None;
    }
    let canonical = fs_probe::canonicalize(path).ok()?;
    let name = canonical.file_name()?.to_str()?;
    expected_names.contains(&name).then_some(canonical)
}

fn find_node_in_prefix(prefix: &Path, os: HostOs) -> Option<PathBuf> {
    os.node_paths_in_prefix(prefix)
        .into_iter()
        .flatten()
        .find_map(|candidate| canonicalize_genuine_file(&candidate, os.node_names()))
}

fn version_dir_candidates(version: &str) -> impl Iterator<Item = String> {
    let trimmed = version.trim();
    let v_prefixed = (!trimmed.starts_with('v')).then(|| format!("v{trimmed}"));
    let v_stripped = trimmed.strip_prefix('v').map(str::to_owned);
    std::iter::once(trimmed.to_owned())
        .chain(v_prefixed)
        .chain(v_stripped)
        .filter(|candidate| is_safe_single_component(candidate))
}

fn find_node_in_versions_dir(versions_dir: &Path, version: &str, os: HostOs) -> Option<PathBuf> {
    version_dir_candidates(version)
        .find_map(|candidate| find_node_in_prefix(&versions_dir.join(candidate), os))
}

fn resolve_alias_chain<F, G>(
    initial: &str,
    mut read_alias: F,
    mut resolve_version: G,
) -> Option<PathBuf>
where
    F: FnMut(&str) -> Option<String>,
    G: FnMut(&str) -> Option<PathBuf>,
{
    let mut current = initial.to_owned();
    let mut visited = HashSet::new();
    for _ in 0..MAX_ALIAS_HOPS {
        if !visited.insert(current.clone()) {
            return None;
        }
        let next = read_alias(&current)?;
        if let Some(found) = resolve_version(&next) {
            return Some(found);
        }
        current = next;
    }
    None
}

fn symlink_target_matches(dir: &Path, candidates: &[&str], targets: &[&str]) -> Option<PathBuf> {
    for candidate in candidates {
        let path = dir.join(candidate);
        if let Ok(resolved) = fs_probe::canonicalize(&path)
            && resolved
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| targets.contains(&name))
        {
            return Some(resolved);
        }
    }
    None
}

/// Inspects raw `PATH` entries *before* canonicalization to unwrap Volta, mise, asdf, and Scoop
/// shims statically.
fn unwrap_raw_path_shims(
    env: &impl EnvSource,
    os: HostOs,
    npm_cli: &mut Vec<PathBuf>,
    node: &mut Vec<PathBuf>,
) {
    let env_volta = volta_home_from_env(env, os);
    let env_mise = mise_data_dir(env, os);
    let env_asdf = asdf_data_dir(env, os);

    for dir in raw_path_dirs(env) {
        if !os.has_shim_candidate(&dir) {
            continue;
        }
        if let Some(volta_home) = detect_volta_dir(&dir, env_volta.as_deref()) {
            resolve_volta(&volta_home, os, npm_cli, node);
        }
        if let Some(mise_data) = detect_mise_dir(&dir, env_mise.as_deref()) {
            resolve_mise(&mise_data, env, os, node);
        }
        if let Some(asdf_data) = detect_asdf_dir(&dir, env_asdf.as_deref()) {
            resolve_asdf(&asdf_data, env, os, node);
        }
        if os == HostOs::Windows {
            resolve_scoop_shim_dir(&dir, npm_cli, node);
        }
    }
}

fn detect_volta_dir(dir: &Path, env_volta: Option<&Path>) -> Option<PathBuf> {
    if let Some(volta) = env_volta
        && dir == volta.join("bin")
    {
        return Some(volta.to_path_buf());
    }
    if let Some(target) =
        symlink_target_matches(dir, &["node", "npm"], &["volta-shim", "volta-shim.exe"])
        && target.parent() == Some(dir)
    {
        return dir.parent().map(Path::to_path_buf);
    }
    if dir.file_name().and_then(|n| n.to_str()) == Some("bin")
        && let Some(parent) = dir.parent()
        && (parent
            .join("tools")
            .join("user")
            .join("platform.json")
            .is_file()
            || parent.file_name().and_then(|n| n.to_str()) == Some(".volta"))
    {
        return Some(parent.to_path_buf());
    }
    None
}

fn detect_mise_dir(dir: &Path, env_mise: Option<&Path>) -> Option<PathBuf> {
    if let Some(mise) = env_mise
        && dir == mise.join("shims")
    {
        return Some(mise.to_path_buf());
    }
    if dir.file_name().and_then(|n| n.to_str()) == Some("shims")
        && let Some(parent) = dir.parent()
        && (parent.file_name().and_then(|n| n.to_str()) == Some("mise")
            || parent.join("installs").join("node").is_dir())
    {
        return Some(parent.to_path_buf());
    }
    None
}

fn detect_asdf_dir(dir: &Path, env_asdf: Option<&Path>) -> Option<PathBuf> {
    if let Some(asdf) = env_asdf
        && dir == asdf.join("shims")
    {
        return Some(asdf.to_path_buf());
    }
    if dir.file_name().and_then(|n| n.to_str()) == Some("shims")
        && let Some(parent) = dir.parent()
        && (matches!(
            parent.file_name().and_then(|n| n.to_str()),
            Some(".asdf" | "asdf")
        ) || parent.join("installs").join("nodejs").is_dir())
    {
        return Some(parent.to_path_buf());
    }
    None
}

/// Falls back to version-manager installations configured via `env` when `PATH` has no usable
/// `node` or `npm`.
fn locate_manager_fallbacks(
    env: &impl EnvSource,
    os: HostOs,
    npm_cli: &mut Vec<PathBuf>,
    node: &mut Vec<PathBuf>,
) {
    if let Some(volta) = volta_home_from_env(env, os) {
        resolve_volta(&volta, os, npm_cli, node);
    }
    if let Some(mise_data) = mise_data_dir(env, os) {
        resolve_mise(&mise_data, env, os, node);
    }
    if let Some(asdf_data) = asdf_data_dir(env, os) {
        resolve_asdf(&asdf_data, env, os, node);
    }
    resolve_fnm(env, os, node);
    resolve_nvm(env, os, node);
    resolve_n(env, os, node);
    if os == HostOs::Windows {
        resolve_scoop_fallback(env, node);
    }
}

fn locate_host_prefix_fallbacks(
    env: &impl EnvSource,
    os: HostOs,
    npm_cli: &mut Vec<PathBuf>,
    node: &mut Vec<PathBuf>,
) {
    match os {
        HostOs::Unix => {
            for prefix in UNIX_HOST_PREFIXES.iter().map(Path::new) {
                if let Some(cli) = canonicalize_genuine_file(&prefix.join("bin/npm"), &[NPM_CLI]) {
                    npm_cli.push(cli);
                }
                if let Some(n) = canonicalize_genuine_file(
                    &prefix.join("bin/node"),
                    os.host_fallback_node_names(),
                ) {
                    node.push(n);
                }
            }
        }
        HostOs::Windows => {
            let program_files = env_abs_path(env, "ProgramFiles")
                .unwrap_or_else(|| PathBuf::from(r"C:\Program Files"));
            let nodejs = program_files.join("nodejs");
            if let Some(n) =
                canonicalize_genuine_file(&nodejs.join("node.exe"), os.host_fallback_node_names())
            {
                node.push(n);
            }
            if let Some(cli) = canonicalize_genuine_file(
                &nodejs.join("node_modules/npm/bin/npm-cli.js"),
                &[NPM_CLI],
            ) {
                npm_cli.push(cli);
            }
        }
    }
}

// --- Volta ---

#[derive(serde::Deserialize)]
struct VoltaPlatform {
    node: Option<VoltaNode>,
}

#[derive(serde::Deserialize)]
struct VoltaNode {
    runtime: Option<String>,
    npm: Option<String>,
}

fn volta_home_from_env(env: &impl EnvSource, os: HostOs) -> Option<PathBuf> {
    if let Some(volta) = env_abs_path(env, "VOLTA_HOME") {
        return Some(volta);
    }
    match os {
        HostOs::Unix => home_dir(env, os).map(|h| h.join(".volta")),
        HostOs::Windows => env_abs_path(env, "LOCALAPPDATA")
            .map(|local| local.join("Volta"))
            .filter(|p| p.is_dir())
            .or_else(|| home_dir(env, os).map(|h| h.join(".volta"))),
    }
}

fn resolve_volta(
    volta_home: &Path,
    os: HostOs,
    npm_cli: &mut Vec<PathBuf>,
    node: &mut Vec<PathBuf>,
) {
    let platform_path = volta_home.join("tools").join("user").join("platform.json");
    let Some(content) = read_capped_trimmed(&platform_path) else {
        return;
    };
    let Ok(parsed) = serde_json::from_str::<VoltaPlatform>(&content) else {
        return;
    };
    let Some(volta_node) = parsed.node else {
        return;
    };
    if let Some(runtime) = volta_node.runtime.as_deref() {
        let versions_dir = volta_home.join("tools").join("image").join("node");
        if let Some(resolved) = find_node_in_versions_dir(&versions_dir, runtime, os) {
            node.push(resolved);
        }
    }
    if let Some(npm_ver) = volta_node.npm.as_deref().map(str::trim)
        && is_safe_single_component(npm_ver)
    {
        let npm_root = volta_home
            .join("tools")
            .join("image")
            .join("npm")
            .join(npm_ver);
        let cli_candidates = [
            npm_root.join("lib/node_modules/npm/bin/npm-cli.js"),
            npm_root.join("node_modules/npm/bin/npm-cli.js"),
        ];
        if let Some(cli) = cli_candidates
            .iter()
            .find_map(|p| canonicalize_genuine_file(p, &[NPM_CLI]))
        {
            npm_cli.push(cli);
        }
    }
}

// --- mise ---

fn mise_data_dir(env: &impl EnvSource, os: HostOs) -> Option<PathBuf> {
    if let Some(dir) = env_abs_path(env, "MISE_DATA_DIR") {
        return Some(dir);
    }
    if let Some(xdg) = env_abs_path(env, "XDG_DATA_HOME") {
        return Some(xdg.join("mise"));
    }
    match os {
        HostOs::Unix => home_dir(env, os).map(|h| h.join(".local").join("share").join("mise")),
        HostOs::Windows => env_abs_path(env, "LOCALAPPDATA")
            .map(|local| local.join("mise"))
            .or_else(|| home_dir(env, os).map(|h| h.join(".local").join("share").join("mise"))),
    }
}

fn mise_config_files(env: &impl EnvSource, os: HostOs) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(cfg) = env_abs_path(env, "MISE_CONFIG_DIR") {
        dirs.push(cfg);
    }
    if let Some(xdg) = env_abs_path(env, "XDG_CONFIG_HOME") {
        dirs.push(xdg.join("mise"));
    }
    if let Some(home) = home_dir(env, os) {
        dirs.push(home.join(".config").join("mise"));
    }
    if os == HostOs::Windows
        && let Some(appdata) = env_abs_path(env, "APPDATA")
    {
        dirs.push(appdata.join("mise"));
    }
    dedup(dirs)
        .into_iter()
        .map(|dir| dir.join("config.toml"))
        .collect()
}

fn parse_mise_node_version(content: &str) -> Option<String> {
    let document = deps_core::parse_toml_checked(content).ok()?;
    let tools = document.as_table()?.get("tools")?.as_table()?;
    let node_val = tools.get("node").or_else(|| tools.get("nodejs"))?;
    node_val
        .as_str()
        .or_else(|| node_val.as_table()?.get("version")?.as_str())
        .or_else(|| node_val.as_array()?.first()?.as_str())
        .map(str::to_owned)
}

fn resolve_mise(mise_data: &Path, env: &impl EnvSource, os: HostOs, node: &mut Vec<PathBuf>) {
    let installs = mise_data.join("installs").join("node");
    for config_path in mise_config_files(env, os) {
        let Some(content) = read_capped_trimmed(&config_path) else {
            continue;
        };
        if let Some(version) = parse_mise_node_version(&content)
            && let Some(resolved) = find_node_in_versions_dir(&installs, &version, os)
        {
            node.push(resolved);
            return;
        }
    }
}

// --- asdf ---

fn asdf_data_dir(env: &impl EnvSource, os: HostOs) -> Option<PathBuf> {
    env_abs_path(env, "ASDF_DATA_DIR").or_else(|| home_dir(env, os).map(|h| h.join(".asdf")))
}

fn parse_asdf_tool_versions(content: &str) -> Option<String> {
    for line in content.lines().rev() {
        let without_comment = line.split('#').next().unwrap_or("");
        let mut parts = without_comment.split_whitespace();
        let Some(tool) = parts.next() else {
            continue;
        };
        if matches!(tool, "nodejs" | "node")
            && let Some(version) = parts.next()
            && version != "system"
        {
            return Some(version.to_owned());
        }
    }
    None
}

fn resolve_asdf(asdf_data: &Path, env: &impl EnvSource, os: HostOs, node: &mut Vec<PathBuf>) {
    let Some(home) = home_dir(env, os) else {
        return;
    };
    let Some(content) = read_capped_trimmed(&home.join(".tool-versions")) else {
        return;
    };
    let Some(version) = parse_asdf_tool_versions(&content) else {
        return;
    };
    for plugin in ["nodejs", "node"] {
        let installs = asdf_data.join("installs").join(plugin);
        if let Some(resolved) = find_node_in_versions_dir(&installs, &version, os) {
            node.push(resolved);
            return;
        }
    }
}

// --- fnm ---

fn fnm_dirs(env: &impl EnvSource, os: HostOs) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(dir) = env_abs_path(env, "FNM_DIR") {
        dirs.push(dir);
    }
    if let Some(xdg) = env_abs_path(env, "XDG_DATA_HOME") {
        dirs.push(xdg.join("fnm"));
    }
    if let Some(home) = home_dir(env, os) {
        match os {
            HostOs::Unix => {
                dirs.push(home.join(".local").join("share").join("fnm"));
                dirs.push(home.join("Library").join("Application Support").join("fnm"));
                dirs.push(home.join(".fnm"));
            }
            HostOs::Windows => {
                if let Some(local) = env_abs_path(env, "LOCALAPPDATA") {
                    dirs.push(local.join("fnm"));
                }
                if let Some(appdata) = env_abs_path(env, "APPDATA") {
                    dirs.push(appdata.join("fnm"));
                }
                dirs.push(home.join(".fnm"));
            }
        }
    }
    dedup(dirs)
}

fn resolve_fnm_version(fnm_dir: &Path, version: &str, os: HostOs) -> Option<PathBuf> {
    let versions_dir = fnm_dir.join("node-versions");
    version_dir_candidates(version).find_map(|candidate| {
        find_node_in_prefix(&versions_dir.join(candidate).join("installation"), os)
    })
}

fn resolve_fnm(env: &impl EnvSource, os: HostOs, node: &mut Vec<PathBuf>) {
    if let Some(multishell) = env_abs_path(env, "FNM_MULTISHELL_PATH")
        && let Some(resolved) = find_node_in_prefix(&multishell, os)
    {
        node.push(resolved);
        return;
    }
    for fnm_dir in fnm_dirs(env, os) {
        let aliases_dir = fnm_dir.join("aliases");
        let default_alias = aliases_dir.join("default");
        if default_alias.is_dir()
            && let Some(resolved) = find_node_in_prefix(&default_alias, os)
        {
            node.push(resolved);
            return;
        }
        if let Some(resolved) = resolve_alias_chain(
            "default",
            |name| {
                is_safe_single_component(name)
                    .then(|| aliases_dir.join(name))
                    .and_then(|path| read_capped_trimmed(&path))
            },
            |target| resolve_fnm_version(&fnm_dir, target, os),
        ) {
            node.push(resolved);
            return;
        }
    }
}

// --- nvm ---

fn nvm_dirs(env: &impl EnvSource, os: HostOs) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(dir) = env_abs_path(env, "NVM_DIR") {
        dirs.push(dir);
    }
    if let Some(home) = home_dir(env, os) {
        dirs.push(home.join(".nvm"));
    }
    if let Some(xdg) = env_abs_path(env, "XDG_CONFIG_HOME") {
        dirs.push(xdg.join("nvm"));
    }
    if let Some(home) = home_dir(env, os) {
        dirs.push(home.join(".config").join("nvm"));
    }
    dedup(dirs)
}

fn resolve_nvm_alias_in_dir(nvm_dir: &Path, os: HostOs) -> Option<PathBuf> {
    let versions_dir = nvm_dir.join("versions").join("node");
    let alias_dir = nvm_dir.join("alias");
    resolve_alias_chain(
        "default",
        |name| {
            let path = if let Some(lts) = name.strip_prefix("lts/") {
                is_safe_single_component(lts).then(|| alias_dir.join("lts").join(lts))?
            } else {
                is_safe_single_component(name).then(|| alias_dir.join(name))?
            };
            read_capped_trimmed(&path)
        },
        |target| find_node_in_versions_dir(&versions_dir, target, os),
    )
}

fn resolve_nvm(env: &impl EnvSource, os: HostOs, node: &mut Vec<PathBuf>) {
    for nvm_dir in nvm_dirs(env, os) {
        if let Some(resolved) = resolve_nvm_alias_in_dir(&nvm_dir, os) {
            node.push(resolved);
            return;
        }
    }
    if os == HostOs::Windows
        && let Some(symlink) = env_abs_path(env, "NVM_SYMLINK")
        && let Some(resolved) = find_node_in_prefix(&symlink, os)
    {
        node.push(resolved);
    }
}

// --- n ---

fn resolve_n(env: &impl EnvSource, os: HostOs, node: &mut Vec<PathBuf>) {
    if let Some(prefix) = env_abs_path(env, "N_PREFIX")
        && let Some(resolved) = find_node_in_prefix(&prefix, os)
    {
        node.push(resolved);
    }
}

// --- Scoop (Windows) ---

fn parse_scoop_shim_target(content: &str) -> Option<PathBuf> {
    for line in content.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("path") else {
            continue;
        };
        let rest = rest.trim_start();
        let Some(val) = rest.strip_prefix('=') else {
            continue;
        };
        let val = val.trim();
        let unquoted = val.strip_circumfix('"', '"').unwrap_or(val);
        if !unquoted.is_empty() {
            let path = PathBuf::from(unquoted);
            if path.is_absolute() {
                return Some(path);
            }
        }
    }
    None
}

fn resolve_scoop_shim_dir(dir: &Path, npm_cli: &mut Vec<PathBuf>, node: &mut Vec<PathBuf>) {
    if let Some(content) = read_capped_trimmed(&dir.join("node.shim"))
        && let Some(target) = parse_scoop_shim_target(&content)
        && let Some(resolved) = canonicalize_genuine_file(&target, HostOs::Windows.node_names())
    {
        node.push(resolved);
    }
    if let Some(content) = read_capped_trimmed(&dir.join("npm.shim"))
        && let Some(target) = parse_scoop_shim_target(&content)
        && let Some(parent) = target.parent()
        && let Some(cli) =
            canonicalize_genuine_file(&parent.join("node_modules/npm/bin/npm-cli.js"), &[NPM_CLI])
    {
        npm_cli.push(cli);
    }
}

fn resolve_scoop_fallback(env: &impl EnvSource, node: &mut Vec<PathBuf>) {
    let mut roots = Vec::new();
    if let Some(scoop) = env_abs_path(env, "SCOOP") {
        roots.push(scoop);
    }
    if let Some(home) = home_dir(env, HostOs::Windows) {
        roots.push(home.join("scoop"));
    }
    if let Some(global) = env_abs_path(env, "SCOOP_GLOBAL") {
        roots.push(global);
    }
    for root in dedup(roots) {
        for app in ["nodejs", "nodejs-lts"] {
            let prefix = root.join("apps").join(app).join("current");
            if let Some(resolved) = find_node_in_prefix(&prefix, HostOs::Windows) {
                node.push(resolved);
                return;
            }
        }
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
    RESOLUTION.get_or_init(|| {
        PathResolution::locate(&ProcessEnv, HostOs::current(), HostPrefixFallback::Enabled)
    })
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
    use deps_core::net_policy::MapEnv;

    fn write_file(path: &Path, content: &str) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }

    #[test]
    fn test_claim_warning_fires_once() {
        let flag = AtomicBool::new(false);
        assert!(claim_warning(&flag));
        assert!(!claim_warning(&flag));
        assert!(!claim_warning(&flag));
    }

    #[test]
    fn test_is_safe_single_component_rejects_traversal_and_separators() {
        assert!(is_safe_single_component("20.11.0"));
        assert!(is_safe_single_component("v20.11.0"));
        assert!(is_safe_single_component("*"));
        assert!(!is_safe_single_component(""));
        assert!(!is_safe_single_component("."));
        assert!(!is_safe_single_component(".."));
        assert!(!is_safe_single_component("../20.11.0"));
        assert!(!is_safe_single_component("..\\20.11.0"));
        assert!(!is_safe_single_component("/etc/passwd"));
        assert!(!is_safe_single_component("20.11.0/bin"));
        assert!(!is_safe_single_component("C:foo"));
        assert!(!is_safe_single_component("20.11.0\0"));
    }

    #[test]
    fn test_nvm_alias_cycle_and_max_hops_guards() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let nvm = root.join(".nvm");
        write_file(&nvm.join("versions/node/v20.11.0/bin/node"), "");
        write_file(&nvm.join("versions/node/v20.11.0/etc/npmrc"), "");

        // Cycle: default -> a -> b -> a
        write_file(&nvm.join("alias/default"), "a\n");
        write_file(&nvm.join("alias/a"), "b\n");
        write_file(&nvm.join("alias/b"), "a\n");
        assert!(resolve_nvm_alias_in_dir(&nvm, HostOs::Unix).is_none());

        // Traversal attempt in alias target
        write_file(&nvm.join("alias/default"), "../../versions/node/v20.11.0\n");
        assert!(resolve_nvm_alias_in_dir(&nvm, HostOs::Unix).is_none());

        // Exceeds MAX_ALIAS_HOPS (16): 17 hops from default -> h1..h16 -> v20.11.0
        write_file(&nvm.join("alias/default"), "h1\n");
        for i in 1..MAX_ALIAS_HOPS {
            write_file(&nvm.join(format!("alias/h{i}")), &format!("h{}\n", i + 1));
        }
        write_file(&nvm.join(format!("alias/h{MAX_ALIAS_HOPS}")), "v20.11.0\n");
        assert!(resolve_nvm_alias_in_dir(&nvm, HostOs::Unix).is_none());

        // Within MAX_ALIAS_HOPS: default -> lts/stable -> lts/iron -> v20.11.0
        write_file(&nvm.join("alias/default"), "lts/stable\n");
        write_file(&nvm.join("alias/lts/stable"), "lts/iron\n");
        write_file(&nvm.join("alias/lts/iron"), "v20.11.0\n");
        let resolved = resolve_nvm_alias_in_dir(&nvm, HostOs::Unix).unwrap();
        assert_eq!(resolved, nvm.join("versions/node/v20.11.0/bin/node"));

        // Windows NTFS forbids `*` in file names, so `lts/*` alias files are Unix-only.
        #[cfg(unix)]
        {
            write_file(&nvm.join("alias/default"), "lts/*\n");
            write_file(&nvm.join("alias/lts/*"), "lts/iron\n");
            let resolved = resolve_nvm_alias_in_dir(&nvm, HostOs::Unix).unwrap();
            assert_eq!(resolved, nvm.join("versions/node/v20.11.0/bin/node"));
        }
    }

    #[test]
    fn test_fnm_nodeless_alias_fallback_and_cycle_guard() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let fnm = root.join("fnm");
        write_file(
            &fnm.join("node-versions/v20.11.0/installation/bin/node"),
            "",
        );
        write_file(
            &fnm.join("node-versions/v20.11.0/installation/etc/npmrc"),
            "@corp:registry=https://npm.corp.invalid/\n",
        );
        write_file(&fnm.join("aliases/default"), "lts-iron\n");
        write_file(&fnm.join("aliases/lts-iron"), "20.11.0\n");

        let env = MapEnv::new().with_var("FNM_DIR", fnm.to_str().unwrap());
        let path = PathResolution::locate(&env, HostOs::Unix, HostPrefixFallback::Disabled);
        assert!(path.is_located(HostOs::Unix));
        assert_eq!(
            path.default_global_files(HostOs::Unix),
            vec![fnm.join("node-versions/v20.11.0/installation/etc/npmrc")]
        );

        // Cyclic alias: default -> lts-iron -> default fails closed without looping.
        write_file(&fnm.join("aliases/lts-iron"), "default\n");
        let mut nodes = Vec::new();
        resolve_fnm(&env, HostOs::Unix, &mut nodes);
        assert!(nodes.is_empty());
    }

    #[test]
    fn test_n_prefix_fallback() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let n_prefix = root.join("n-prefix");
        write_file(&n_prefix.join("bin/node"), "");
        write_file(
            &n_prefix.join("etc/npmrc"),
            "@corp:registry=https://npm.corp.invalid/\n",
        );
        let env = MapEnv::new().with_var("N_PREFIX", n_prefix.to_str().unwrap());
        let path = PathResolution::locate(&env, HostOs::Unix, HostPrefixFallback::Disabled);
        assert!(path.is_located(HostOs::Unix));
        assert_eq!(
            path.default_global_files(HostOs::Unix),
            vec![n_prefix.join("etc/npmrc")]
        );
    }

    #[test]
    fn test_scoop_shim_unwrapping_and_fallback() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let scoop = root.join("scoop");
        let real_node = scoop.join("apps/nodejs/current/node.exe");
        let global_rc = scoop.join("apps/nodejs/current/etc/npmrc");
        write_file(&real_node, "");
        write_file(&global_rc, "@corp:registry=https://npm.corp.invalid/\n");
        let shims = scoop.join("shims");
        write_file(&shims.join("node.exe"), "");
        write_file(
            &shims.join("node.shim"),
            &format!("path = \"{}\"\n", real_node.display()),
        );

        let path_val = std::env::join_paths([&shims]).unwrap();
        let env = MapEnv::new().with_var("PATH", path_val.to_str().unwrap());
        let path = PathResolution::locate(&env, HostOs::Windows, HostPrefixFallback::Disabled);
        assert!(path.is_located(HostOs::Windows));
        assert!(
            path.default_global_files(HostOs::Windows)
                .contains(&global_rc)
        );

        // Nodeless fallback via SCOOP env var
        let env_nodeless = MapEnv::new().with_var("SCOOP", scoop.to_str().unwrap());
        let path_nodeless =
            PathResolution::locate(&env_nodeless, HostOs::Windows, HostPrefixFallback::Disabled);
        assert!(path_nodeless.is_located(HostOs::Windows));
        assert_eq!(
            path_nodeless.default_global_files(HostOs::Windows),
            vec![global_rc]
        );
    }

    #[test]
    fn test_read_to_string_capped_rejects_oversized_shim_config() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let home = root.join("home");
        let big = "a".repeat((MAX_SHIM_FILE_BYTES as usize) + 128);
        write_file(&home.join(".nvm/alias/default"), &big);
        write_file(&home.join(".nvm/versions/node/v20.11.0/bin/node"), "");
        write_file(&home.join(".nvm/versions/node/v20.11.0/etc/npmrc"), "");

        let env = MapEnv::new().with_var("HOME", home.to_str().unwrap());
        let path = PathResolution::locate(&env, HostOs::Unix, HostPrefixFallback::Disabled);
        assert!(!path.is_located(HostOs::Unix));
    }
}
