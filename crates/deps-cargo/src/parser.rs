//! Cargo.toml parser with position tracking.
//!
//! Parses Cargo.toml files using toml-span to preserve formatting and extract
//! precise LSP positions for every dependency field. Critical for features like
//! hover, completion, and inlay hints.
//!
//! # Key Features
//!
//! - Position-preserving parsing via toml-span spans
//! - Handles all dependency formats: inline, table, workspace inheritance
//! - Extracts dependencies from all sections: dependencies, dev-dependencies, build-dependencies,
//!   including their `[target.<cfg-expr-or-triple>]` variants
//! - Converts byte offsets to LSP Position (line, UTF-16 character)
//!
//! # Examples
//!
//! ```no_run
//! use deps_cargo::parse_cargo_toml;
//! use url::Url;
//!
//! let toml = r#"
//! [dependencies]
//! serde = "1.0"
//! "#;
//!
//! let url = Url::from_file_path("/test/Cargo.toml").unwrap();
//! let result = parse_cargo_toml(toml, &url).unwrap();
//! assert_eq!(result.dependencies.len(), 1);
//! assert_eq!(result.dependencies[0].name, "serde");
//! ```

use crate::config::{
    ConfigFileCache, NativeScope, RegistryIndex, RegistryIndexError, SourceReplacement,
    strip_sparse_prefix,
};
use crate::types::{
    CargoDependency, CargoDependencySection, CustomRegistryOrigin, DependencySource,
};
use deps_core::native_cooldown::{NativeCooldown, RepositoryScope};
use deps_core::net_policy::{
    EnvSource, ProcessEnv, RegistryAccessPolicy, RegistryRejectionClassifier,
};
use deps_core::policy_config::{AtomicToggle, NativeCooldownMode};
use deps_core::position::Range;
use deps_core::{DepsError, Result, UserHome};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use toml_span::value::{Table, Value};
use url::Url;

pub use deps_core::lsp_helpers::LineOffsetTable;

/// Result of parsing a Cargo.toml file.
///
/// Contains all extracted dependencies with their positions, plus optional
/// workspace root information for resolving inherited dependencies.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct CargoParseResult {
    /// All dependencies found in the file
    pub dependencies: Vec<CargoDependency>,
    /// Workspace root path if this is a workspace member
    pub workspace_root: Option<PathBuf>,
    /// Document URI
    pub uri: Url,
    /// Every alternate-registry index this parse resolved (spec FR-002). An index carries its
    /// own credential, if it has one.
    ///
    /// `crate::ecosystem::CargoEcosystem::parse` registers each of these into the
    /// shared `CargoRegistry` router immediately after parsing, so a later
    /// `Registry::fetch_versions` call for the matching
    /// `DependencySource::AlternateRegistry` source can find its (possibly authenticated)
    /// client. Empty when [`Self::dependencies`] contains no `CustomRegistry` source *and*
    /// no `[source.crates-io] replace-with` chain resolves to a sparse mirror — 1a's
    /// zero-extra-work lazy trigger (spec NFR-004) no longer holds unconditionally once 1b's
    /// `[source]` support is in play, since a mirror can rewrite every plain dependency (spec
    /// NFR-005's corrected premise).
    pub resolved_registries: Vec<RegistryIndex>,
    /// Dependency lines whose `registry`/`registry-index` resolution was blocked by the
    /// current `registries.workspace_registries` policy (spec #443, plan-1b §1.7). The
    /// declaration key is the same as the raw declared value here: an alias name or a
    /// literal URL, both written verbatim by the dependency itself, are already a safe
    /// dedup key for
    /// [`deps_core::lsp_helpers::generate_diagnostics_from_cache`]'s declaration-identity
    /// dedup — two different aliases never share a name, and two dependencies writing the
    /// identical literal URL are, for diagnostic purposes, indistinguishable anyway. Surfaced
    /// via [`Self::blocked_registries`]'s trait override as an informational diagnostic, so
    /// the block never degrades silently.
    pub blocked_registries: Vec<deps_core::BlockedRegistryOccurrence>,
    /// Dependency lines whose `registry`/`registry-index` resolution was rejected for a
    /// reason other than a policy-blocked host (#1453, mirrors [`Self::blocked_registries`])
    /// — an invalid URL, a non-https scheme, or embedded userinfo, for a literal
    /// `registry-index` value or a `registry = "<alias>"` resolving via `.cargo/config.toml`,
    /// `$CARGO_HOME/config.toml`, or a `CARGO_REGISTRIES_<NAME>_INDEX` override. Surfaced via
    /// [`Self::rejected_registries`]'s trait override as a `WARNING`-severity diagnostic
    /// (unlike [`Self::blocked_registries`]'s `INFORMATION` — a rejection, not merely a
    /// block), so it never degrades silently to only a `tracing::warn!`.
    pub rejected_registries: Vec<deps_core::RejectedRegistryOccurrence>,
    /// Dependency entries whose value is neither a version string nor a table (#2181), and
    /// dependency sections that are not a table (#2204), read by
    /// [`deps_core::ParseResult::invalid_declarations`].
    pub invalid_declarations: Vec<deps_core::InvalidDeclarationOccurrence>,
    /// `Some((kept, total))` once the manifest declared more dependencies than
    /// `deps_core::MAX_DEPENDENCIES_PER_DOCUMENT` (#796), read by
    /// [`deps_core::ParseResult::dependency_truncation`]'s override below.
    pub dependency_truncation: Option<deps_core::DependencyTruncation>,
}

/// Parses a Cargo.toml file and extracts all dependencies with positions.
///
/// # Errors
///
/// Returns an error if:
/// - TOML syntax is invalid
/// - File path cannot be converted from URL
///
/// # Examples
///
/// ```no_run
/// use deps_cargo::parse_cargo_toml;
/// use url::Url;
///
/// let toml = r#"
/// [dependencies]
/// serde = "1.0"
/// tokio = { version = "1.0", features = ["full"] }
/// "#;
///
/// let url = Url::from_file_path("/test/Cargo.toml").unwrap();
/// let result = parse_cargo_toml(toml, &url).unwrap();
/// assert_eq!(result.dependencies.len(), 2);
/// ```
pub fn parse_cargo_toml(content: &str, doc_uri: &Url) -> Result<CargoParseResult> {
    parse_cargo_toml_with_context(content, doc_uri, &CargoParseContext::default())
}

/// Carries the two pieces of process-wide state a Cargo parse needs beyond its own manifest
/// content.
///
/// The live workspace-registry reachability policy (spec #443, `registries.workspace_registries`)
/// and the `.cargo/config.toml` memoization cache (spec NFR-005, plan-1b §1.5) — plumbed
/// together so [`crate::ecosystem::CargoEcosystem::with_context`] has one thing to hold and
/// pass through the sync parser (plan-1b §1.6), shared across every document this ecosystem
/// parses.
#[non_exhaustive]
#[derive(Clone)]
pub struct CargoParseContext {
    /// Gates every `RegistryTrust::WorkspaceDeclared` [`RegistryIndex`] this parse constructs.
    pub policy: Arc<RegistryAccessPolicy>,
    /// Memoizes each distinct `.cargo/config.toml`/`$CARGO_HOME/config.toml` file's raw,
    /// unvalidated contents across every parse that reads it.
    pub config_cache: Arc<ConfigFileCache>,
    /// The environment `CARGO_HOME` and `CARGO_REGISTRIES_*` are read from: the process
    /// environment in production.
    env: Arc<dyn EnvSource + Send + Sync>,
    /// Whether the package manager's own publish-age window is read at all; live-updatable so
    /// a configuration change applies to the next parse without rebuilding the ecosystem.
    native_cooldown: Arc<AtomicToggle<NativeCooldownMode>>,
    /// The user's home directory, whose `.cargo/config.toml` is never read for a publish-age
    /// window: it is not part of the repository.
    user_home: Option<UserHome>,
}

impl Default for CargoParseContext {
    fn default() -> Self {
        Self::new(
            Arc::new(RegistryAccessPolicy::default()),
            Arc::new(ConfigFileCache::new()),
        )
    }
}

impl CargoParseContext {
    /// Constructs a `CargoParseContext` from its two required fields.
    ///
    /// Needed because [`Self`] is `#[non_exhaustive]`: a struct literal only works inside
    /// this crate, so every other crate (including integration tests) must go through this
    /// constructor instead.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_cargo::config::ConfigFileCache;
    /// use deps_cargo::parser::CargoParseContext;
    /// use deps_core::net_policy::RegistryAccessPolicy;
    /// use std::sync::Arc;
    ///
    /// let ctx = CargoParseContext::new(
    ///     Arc::new(RegistryAccessPolicy::default()),
    ///     Arc::new(ConfigFileCache::new()),
    /// );
    /// assert!(Arc::strong_count(&ctx.policy) >= 1);
    /// ```
    #[must_use]
    pub fn new(policy: Arc<RegistryAccessPolicy>, config_cache: Arc<ConfigFileCache>) -> Self {
        Self {
            policy,
            config_cache,
            env: Arc::new(ProcessEnv),
            native_cooldown: Arc::new(AtomicToggle::new(NativeCooldownMode::default())),
            user_home: UserHome::current().cloned(),
        }
    }

    /// Test-only: reads `CARGO_HOME` and `CARGO_REGISTRIES_*` from `env` instead of the process
    /// environment, which a test cannot mutate.
    #[cfg(any(test, feature = "test-util"))]
    #[must_use]
    pub fn with_env_for_test(mut self, env: deps_core::net_policy::MapEnv) -> Self {
        self.env = Arc::new(env);
        self
    }

    /// Selects whether Cargo's `min-publish-age` window is read ([`NativeCooldownMode::Honor`],
    /// the default) or ignored entirely.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_cargo::parser::CargoParseContext;
    /// use deps_core::policy_config::NativeCooldownMode;
    ///
    /// let _ctx = CargoParseContext::default().with_native_cooldown(NativeCooldownMode::Ignore);
    /// ```
    #[must_use]
    pub fn with_native_cooldown(mut self, mode: NativeCooldownMode) -> Self {
        self.native_cooldown = Arc::new(AtomicToggle::new(mode));
        self
    }

    /// Shares a live [`NativeCooldownMode`] toggle with the caller, so flipping it applies to
    /// the next parse of every document.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_cargo::parser::CargoParseContext;
    /// use deps_core::policy_config::{AtomicToggle, NativeCooldownMode};
    /// use std::sync::Arc;
    ///
    /// let toggle = Arc::new(AtomicToggle::new(NativeCooldownMode::Honor));
    /// let _ctx = CargoParseContext::default().with_native_cooldown_toggle(Arc::clone(&toggle));
    /// toggle.set(NativeCooldownMode::Ignore);
    /// ```
    #[must_use]
    pub fn with_native_cooldown_toggle(
        mut self,
        toggle: Arc<AtomicToggle<NativeCooldownMode>>,
    ) -> Self {
        self.native_cooldown = toggle;
        self
    }

    /// Test-only: treats `home` as the user home directory whose config is never read for a
    /// publish-age window, instead of the process's real one.
    #[cfg(any(test, feature = "test-util"))]
    #[must_use]
    pub fn with_user_home_for_test(mut self, home: UserHome) -> Self {
        self.user_home = Some(home);
        self
    }
}

/// [`parse_cargo_toml`], but threading `ctx` through to alternate-registry resolution.
///
/// The real entry point; [`parse_cargo_toml`] delegates here with a fresh, default context
/// (mirrors this module's own `resolve`/`resolve_with_env` and
/// `cargo_home_config_path`/`_with_env` pattern), so every pre-existing test/doctest call
/// site keeps compiling unchanged.
///
/// # Errors
///
/// Returns an error if:
/// - TOML syntax is invalid
/// - File path cannot be converted from URL
pub fn parse_cargo_toml_with_context(
    content: &str,
    doc_uri: &Url,
    ctx: &CargoParseContext,
) -> Result<CargoParseResult> {
    let doc = deps_core::parse_toml_checked(content)
        .map_err(|e| DepsError::parse_error_of_kind("Cargo.toml", e.kind(), &e))?;

    let line_table = LineOffsetTable::new(content);
    let mut dependencies = Vec::new();
    let mut invalid_declarations = Vec::new();
    // Shared across every section/target/workspace-deps table below (#796) — per-document,
    // not per-section.
    let mut budget = deps_core::DependencyBudget::new(deps_core::MAX_DEPENDENCIES_PER_DOCUMENT);
    // Wrong-typed section notices are not dependencies, so they never displace one (#2222).
    let mut invalid_budget =
        deps_core::InvalidDeclarationBudget::new(deps_core::MAX_DEPENDENCIES_PER_DOCUMENT);

    let root_table = doc
        .as_table()
        .ok_or_else(|| DepsError::parse_error("Cargo.toml", &"root is not a table"))?;

    parse_dependency_kind_tables(
        root_table,
        content,
        &line_table,
        &mut dependencies,
        &mut invalid_declarations,
        &mut budget,
        &mut invalid_budget,
    );

    // [target.<cfg-expr-or-triple>.dependencies/.dev-/.build-dependencies] (#392): each
    // [target] entry, keyed by a cfg expression or triple, can carry the same three kinds.
    if let Some(target_table) = section_table(
        root_table,
        "target",
        content,
        &line_table,
        &mut invalid_declarations,
        &mut invalid_budget,
    ) {
        for target_spec in target_table.keys() {
            if let Some(target_spec_table) = section_table(
                target_table,
                &target_spec.name,
                content,
                &line_table,
                &mut invalid_declarations,
                &mut invalid_budget,
            ) {
                parse_dependency_kind_tables(
                    target_spec_table,
                    content,
                    &line_table,
                    &mut dependencies,
                    &mut invalid_declarations,
                    &mut budget,
                    &mut invalid_budget,
                );
            }
        }
    }

    // [workspace.dependencies], for a workspace root Cargo.toml.
    if let Some(workspace_table) = section_table(
        root_table,
        "workspace",
        content,
        &line_table,
        &mut invalid_declarations,
        &mut invalid_budget,
    ) && let Some(workspace_deps) = section_table(
        workspace_table,
        "dependencies",
        content,
        &line_table,
        &mut invalid_declarations,
        &mut invalid_budget,
    ) {
        dependencies.extend(parse_dependencies_section(
            workspace_deps,
            content,
            &line_table,
            CargoDependencySection::WorkspaceDependencies,
            &mut invalid_declarations,
            &mut budget,
            &mut invalid_budget,
        ));
    }

    let discovery = discover_workspace(doc_uri)?;

    let native_cooldowns = resolve_native_cooldowns(&dependencies, &discovery, ctx);

    let (resolved_registries, blocked_registries, rejected_registries) =
        resolve_alternate_registries(&mut dependencies, &discovery.config_paths, ctx);

    for (dep, cooldown) in dependencies.iter_mut().zip(native_cooldowns) {
        dep.native_cooldown = cooldown;
    }

    Ok(CargoParseResult {
        dependencies,
        workspace_root: discovery.workspace_root,
        uri: doc_uri.clone(),
        blocked_registries,
        rejected_registries,
        resolved_registries,
        dependency_truncation: budget.truncation(),
        invalid_declarations,
    })
}

fn get_val<'a>(table: &'a Table<'a>, key: &str) -> Option<&'a Value<'a>> {
    table.get(key)
}

/// The table under `key`; a present value of another type is reported once, at the key.
fn section_table<'a>(
    table: &'a Table<'a>,
    key: &str,
    content: &str,
    line_table: &LineOffsetTable,
    invalid: &mut Vec<deps_core::InvalidDeclarationOccurrence>,
    invalid_budget: &mut deps_core::InvalidDeclarationBudget,
) -> Option<&'a Table<'a>> {
    let (found, value) = table.get_key_value(key)?;
    let section = value.as_table();
    if section.is_none() {
        invalid_budget.record_with(invalid, || deps_core::InvalidDeclarationOccurrence {
            range: span_to_range(content, line_table, found.span),
            key: key.to_owned(),
            reason: deps_core::InvalidDeclarationReason::UnsupportedValue,
        });
    }
    section
}

/// Return type of [`resolve_alternate_registries`]: the newly-resolved indexes to register
/// into the shared `CargoRegistry` router, alongside every dependency
/// line whose registry-index resolution was blocked by policy (spec #443, plan-1b §1.7) and
/// every dependency line whose registry-index resolution was rejected for any other reason
/// (#1453).
type AlternateRegistryResolution = (
    Vec<RegistryIndex>,
    Vec<deps_core::BlockedRegistryOccurrence>,
    Vec<deps_core::RejectedRegistryOccurrence>,
);

/// Rewrites every `DependencySource::CustomRegistry` entry in `dependencies` into a
/// resolved `DependencySource::AlternateRegistry` when possible (spec FR-002), and every
/// plain `DependencySource::Registry` entry into a resolved `AlternateRegistry {
/// mirrors_public_registry: true, .. }` when a `[source.crates-io] replace-with` chain resolves to
/// a sparse mirror (spec FR-005/006/007, plan-1b §1.4). Returns the newly-resolved indexes
/// for `crate::ecosystem::CargoEcosystem::parse` to register into the shared
/// `CargoRegistry` router.
///
/// Two distinct forms of `CustomRegistry` reach the alias-resolution half of this function:
/// - `registry-index = "sparse+https://..."` — `url` is already a concrete index URL, so it
///   resolves directly via `RegistryIndex::declared_bound` against what the operator declared,
///   with no `.cargo/config.toml` alias lookup: it is Trusted, and carries the operator's
///   credential, exactly when the URL equals one the operator declared.
/// - `registry = "<alias>"` — `url` is an alias name, which does not parse as a URL, so it
///   falls through to alias resolution via `crate::config::resolve` against the
///   `.cargo/config.toml` hierarchy plus `$CARGO_HOME/config.toml` (spec FR-003: an alias
///   with no matching entry stays `CustomRegistry`, unchanged, with a `tracing::warn!`).
///
/// Unlike 1a, this is **not** skipped when `dependencies` contains no `CustomRegistry`
/// source: a `[source]` replace-with chain can rewrite *every* plain dependency, so
/// `crate::config::resolve` always runs (spec NFR-005's corrected premise — the zero-cost
/// lazy trigger from 1a no longer holds once 1b's `[source]` support lands). The merged
/// ancestor walk ([`discover_workspace`]) this function's `workspace_config_paths` comes
/// from is unconditional regardless, so the only new unconditional cost here is the (cheap,
/// memoized) config resolution itself.
fn resolve_alternate_registries(
    dependencies: &mut [CargoDependency],
    workspace_config_paths: &[PathBuf],
    ctx: &CargoParseContext,
) -> AlternateRegistryResolution {
    let raw_values: HashSet<String> = dependencies
        .iter()
        .filter_map(|dep| match &dep.source {
            DependencySource::CustomRegistry { url } => Some(url.clone()),
            _ => None,
        })
        .collect();
    // Raw values at least one dependency declared via a literal `registry-index` field, and
    // (separately) via a `registry = "<alias>"` field (#1453 impl-critic M3/code-review
    // finding 2) — used only to decide whether the alias loop's generic "stays unresolved"
    // WARN below would be genuinely redundant for that string, never to attribute a
    // rejection reason itself (that stays strictly per-dependency via
    // `dep.custom_registry_origin`, see M1's note above). Both sets are needed, not just
    // `literal_declared_values` alone: the WARN is only truly redundant when *every*
    // dependency sharing that raw string is `LiteralIndex`-origin — if even one dependency
    // declared the identical string via the `registry` alias field, suppressing the WARN
    // would silently drop that dependency's own, independent alias-resolution failure with
    // no trace at all (worse than the pre-#1453 baseline for that dependency).
    let literal_declared_values: HashSet<&str> = dependencies
        .iter()
        .filter_map(|dep| match (&dep.source, dep.custom_registry_origin) {
            (
                DependencySource::CustomRegistry { url },
                Some(CustomRegistryOrigin::LiteralIndex),
            ) => Some(url.as_str()),
            _ => None,
        })
        .collect();
    let alias_declared_values: HashSet<&str> = dependencies
        .iter()
        .filter_map(|dep| match (&dep.source, dep.custom_registry_origin) {
            (DependencySource::CustomRegistry { url }, Some(CustomRegistryOrigin::Alias)) => {
                Some(url.as_str())
            }
            _ => None,
        })
        .collect();

    let mut aliases: HashSet<String> = HashSet::new();
    // Maps each raw `CustomRegistry.url` value that resolved to its concrete index, so the
    // rewrite pass below can look a dependency's exact declared value back up.
    let mut resolved_by_raw_value: HashMap<String, RegistryIndex> = HashMap::new();
    // Raw values blocked specifically by policy (spec #443/plan-1b §1.7), so the rewrite
    // pass below can surface an informational diagnostic on the exact dependency line.
    let mut blocked_by_raw_value: HashMap<String, deps_core::net_policy::BlockedHost> =
        HashMap::new();
    // Raw values that failed the literal-`registry-index`-URL parse attempt for a reason
    // other than a blocked host (#1453) — an invalid URL, a non-https scheme, or embedded
    // userinfo. Deliberately kept separate from `rejected_by_alias` below (#1453 impl-critic
    // M1): the *same* raw string can be declared as a literal `registry-index` by one
    // dependency and as a `registry = "<alias>"` by a different one, and only a dependency
    // whose own `custom_registry_origin` is `LiteralIndex` may ever be reported from this
    // map — the rewrite pass below enforces that per-dependency, not by value alone.
    let mut rejected_by_literal_value: HashMap<
        String,
        deps_core::net_policy::RegistryRejectionReason,
    > = HashMap::new();
    let mut newly_resolved: Vec<RegistryIndex> = Vec::new();
    // A literal `registry-index` URL is classified like any other: against what the operator
    // declared, so a URL equal to a `$CARGO_HOME` registry is Trusted and gets its credential.
    let env = &*ctx.env;
    let cargo_home_path = crate::config::cargo_home_config_path_with_env(env);
    let operator =
        crate::config::cargo_operator_with_env(cargo_home_path.as_ref(), &ctx.config_cache, env);

    for value in &raw_values {
        // A literal `registry-index` URL is workspace-declared by construction. Any
        // validation error (not a URL at all — the common case where `value` is actually an
        // alias — or a genuinely invalid URL) falls through to alias resolution below
        // safely: a URL-shaped alias lookup simply won't match any `[registries.*]` entry.
        match RegistryIndex::declared_bound(strip_sparse_prefix(value), &operator, &ctx.policy) {
            Ok(index) => {
                resolved_by_raw_value.insert(value.clone(), index.clone());
                newly_resolved.push(index);
            }
            Err(RegistryIndexError::BlockedHost { block }) => {
                blocked_by_raw_value.insert(value.clone(), block);
            }
            Err(error) => {
                // `value` may just as well be a genuine alias (e.g. "my-corp"), which never
                // parses as a URL and so always reaches this arm too — recorded
                // unconditionally here, but only ever looked up below for a dependency whose
                // own field was actually `registry-index` (see `rejected_by_literal_value`'s
                // own doc).
                if let Some(reason) = error.rejection_reason().into_reason() {
                    rejected_by_literal_value.insert(value.clone(), reason);
                }
                aliases.insert(value.clone());
            }
        }
    }

    let (config, source_replacement) = crate::config::resolve_with_env(
        &aliases,
        workspace_config_paths,
        cargo_home_path.as_ref(),
        &ctx.config_cache,
        &ctx.policy,
        env,
    );

    // A `.cargo/config.toml`/`$CARGO_HOME` alias resolution's own rejection (#1453) — kept
    // separate from `rejected_by_literal_value` for the same M1 reason: this map is only
    // ever looked up for an `Alias`-origin dependency below.
    let mut rejected_by_alias: HashMap<String, deps_core::net_policy::RegistryRejectionReason> =
        HashMap::new();
    for alias in &aliases {
        if let Some(entry) = config.get(alias) {
            resolved_by_raw_value.insert(alias.clone(), entry.index.clone());
            newly_resolved.push(entry.index.clone());
        } else if let Some(host) = config.blocked_class(alias) {
            blocked_by_raw_value.insert(alias.clone(), host);
        } else if let Some(reason) = config.rejected_reason(alias) {
            // The alias matched a `.cargo/config.toml`/`$CARGO_HOME` `[registries.<name>]
            // index = ...` entry, but that entry's own index value failed validation
            // (#1453) — unlike the literal-`registry-index` case above, there is no
            // alias-vs-literal ambiguity here: an alias that resolves to a config entry at
            // all is never "just unconfigured", so this can always surface as a diagnostic.
            rejected_by_alias.insert(alias.clone(), reason);
        } else if !(rejected_by_literal_value.contains_key(alias)
            && literal_declared_values.contains(alias.as_str())
            && !alias_declared_values.contains(alias.as_str()))
        {
            // #1453 impl-critic M3 / code-review finding 2: skip this generic "stays
            // unresolved" WARN only when `alias` (a) already has a recorded rejection
            // reason, (b) is declared via a literal `registry-index` field by at least one
            // dependency, AND (c) is declared via the `registry` alias field by *no*
            // dependency — i.e. only when every dependency sharing this exact raw string
            // already gets the structured diagnostic instead, so this WARN would be pure
            // redundant noise. Both (b) and (c) are required: gating on (a) alone would
            // suppress this WARN for ordinary unconfigured aliases too (a bare alias name
            // fails the literal-URL parse attempt the same way a malformed `registry-index`
            // does, spec FR-003's silent case); gating on (a)+(b) alone (dropping (c)) would
            // silently drop this WARN for an `Alias`-origin dependency that happens to share
            // its unconfigured value with a different, literal-origin dependency's own
            // diagnostic — that dependency's own fallback failure must still be observable.
            //
            // `alias` is the raw manifest value, which may itself carry `user:pass@` or a
            // query-string credential — redact with `RedactedUrl`, not `redact_userinfo`
            // alone, which keeps the query string (#767).
            let redacted = deps_core::net_policy::RedactedUrl::new(alias);
            tracing::warn!(
                alias = %redacted,
                "registry alias did not resolve via the .cargo/config.toml \
                 hierarchy or $CARGO_HOME/config.toml; dependency stays unresolved"
            );
        }
    }

    // [source] replace-with mirror rewrite (FR-005/006/007): every plain `Registry`
    // dependency reroutes to the resolved mirror. An alias-based `AlternateRegistry` from the
    // loop above is left untouched — a `[registries]` alias is not crates.io.
    if let SourceReplacement::SparseMirror { index } = source_replacement {
        newly_resolved.push(index.clone());
        for dep in dependencies.iter_mut() {
            if dep.source == DependencySource::Registry {
                dep.source = DependencySource::AlternateRegistry {
                    index: index.as_str().to_string(),
                    mirrors_public_registry: true,
                };
            }
        }
    }

    let mut blocked_registries = Vec::new();
    let mut rejected_registries = Vec::new();
    for dep in dependencies.iter_mut() {
        if let DependencySource::CustomRegistry { url } = &dep.source {
            if let Some(index) = resolved_by_raw_value.get(url) {
                dep.source = DependencySource::AlternateRegistry {
                    index: index.as_str().to_string(),
                    mirrors_public_registry: false,
                };
            } else if let Some(host) = blocked_by_raw_value.get(url) {
                blocked_registries.push(deps_core::BlockedRegistryOccurrence {
                    range: dep.name_range,
                    block: *host,
                    raw_value: url.clone(),
                    declaration_key: url.clone(),
                });
            } else {
                // #1453 impl-critic M1: which map (if either) may report a rejection for
                // `url` depends on *this dependency's own* declared field, not on `url`
                // alone — a different dependency may share the identical raw string through
                // the other field.
                let reason = match dep.custom_registry_origin {
                    Some(CustomRegistryOrigin::LiteralIndex) => rejected_by_literal_value.get(url),
                    Some(CustomRegistryOrigin::Alias) => rejected_by_alias.get(url),
                    None => None,
                };
                if let Some(reason) = reason {
                    rejected_registries.push(deps_core::RejectedRegistryOccurrence {
                        range: dep.name_range,
                        reason: *reason,
                        raw_value: url.clone(),
                        declaration_key: url.clone(),
                    });
                }
            }
        }
    }

    (newly_resolved, blocked_registries, rejected_registries)
}

/// Parses the `dependencies`, `dev-dependencies`, and `build-dependencies` tables
/// nested under `table`, extending `dependencies` with what is found.
///
/// Shared by the manifest root and by each `[target.<spec>]` table, since both
/// carry the same three dependency kinds.
fn parse_dependency_kind_tables(
    table: &Table<'_>,
    content: &str,
    line_table: &LineOffsetTable,
    dependencies: &mut Vec<CargoDependency>,
    invalid: &mut Vec<deps_core::InvalidDeclarationOccurrence>,
    budget: &mut deps_core::DependencyBudget,
    invalid_budget: &mut deps_core::InvalidDeclarationBudget,
) {
    for (key, section) in [
        ("dependencies", CargoDependencySection::Dependencies),
        ("dev-dependencies", CargoDependencySection::DevDependencies),
        (
            "build-dependencies",
            CargoDependencySection::BuildDependencies,
        ),
    ] {
        if let Some(deps) = section_table(table, key, content, line_table, invalid, invalid_budget)
        {
            dependencies.extend(parse_dependencies_section(
                deps,
                content,
                line_table,
                section,
                invalid,
                budget,
                invalid_budget,
            ));
        }
    }
}

/// Parses a single dependency section (dependencies, dev-dependencies, or build-dependencies).
///
/// `budget` is checked right after invalid declarations are diverted to `invalid_budget`
/// (#2283), before any per-entry work (#796): once
/// exhausted, an entry beyond the cap is neither range-computed nor allocated into a
/// `CargoDependency`, not merely dropped after being built.
fn parse_dependencies_section(
    table: &Table<'_>,
    content: &str,
    line_table: &LineOffsetTable,
    section: CargoDependencySection,
    invalid: &mut Vec<deps_core::InvalidDeclarationOccurrence>,
    budget: &mut deps_core::DependencyBudget,
    invalid_budget: &mut deps_core::InvalidDeclarationBudget,
) -> Vec<CargoDependency> {
    let mut deps = Vec::new();

    for (key, value) in table {
        if value.as_str().is_none() && value.as_table().is_none() {
            // Invalid declarations are not dependencies: own cap, no dependency slot (#2283).
            invalid_budget.record_with(invalid, || deps_core::InvalidDeclarationOccurrence {
                range: span_to_range(content, line_table, key.span),
                key: key.name.to_string(),
                reason: deps_core::InvalidDeclarationReason::UnsupportedValue,
            });
            continue;
        }

        if budget.reject_if_exhausted() {
            continue;
        }

        let name = key.name.to_string();
        let name_range = span_to_range(content, line_table, key.span);

        let mut dep = CargoDependency {
            name: name.into(),
            name_range,
            version_req: None,
            version_range: None,
            features: Vec::new(),
            features_range: None,
            source: DependencySource::Registry,
            section,
            package: None,
            custom_registry_origin: None,
            native_cooldown: None,
        };

        if let Some(s) = value.as_str() {
            dep.version_req = Some(s.into());
            dep.version_range = Some(span_to_range(content, line_table, value.span));
        } else if let Some(t) = value.as_table() {
            parse_table_dependency(&mut dep, t, content, line_table);
        }

        deps.extend(budget.admit(dep));
    }

    deps
}

/// Parses a table (inline or full) dependency entry.
fn parse_table_dependency(
    dep: &mut CargoDependency,
    table: &Table<'_>,
    content: &str,
    line_table: &LineOffsetTable,
) {
    // `Table` is a `BTreeMap`, so it iterates alphabetically, not in TOML source order —
    // `git` isn't reliably before/after `tag`/`branch`/`rev`. Collected here, applied to
    // `dep.source` after the whole table is walked, so the result doesn't depend on
    // iteration order (#393).
    let mut git_rev: Option<String> = None;
    // Same reasoning: alphabetically "package" sorts before "workspace", so it may be
    // visited before `workspace = true` is seen.
    let mut package_rename: Option<String> = None;

    for (key, value) in table {
        match key.name.as_ref() {
            "version" => {
                if let Some(s) = value.as_str() {
                    dep.version_req = Some(s.into());
                    dep.version_range = Some(span_to_range(content, line_table, value.span));
                }
            }
            "features" => {
                if let Some(arr) = value.as_array() {
                    dep.features = arr
                        .iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect();
                    dep.features_range = Some(span_to_range(content, line_table, value.span));
                }
            }
            "workspace" if value.as_bool() == Some(true) => {
                dep.source = DependencySource::Workspace;
            }
            "workspace" => {}
            "git" => {
                if let Some(url) = value.as_str() {
                    dep.source = DependencySource::Git {
                        url: url.to_string(),
                        rev: None,
                    };
                }
            }
            // Cargo allows at most one of these per git dependency; take
            // whichever is present rather than duplicating Cargo's own
            // validation of that constraint.
            "tag" | "branch" | "rev" => {
                if let Some(rev) = value.as_str() {
                    git_rev = Some(rev.to_string());
                }
            }
            "path" => {
                if let Some(path) = value.as_str() {
                    dep.source = DependencySource::Path {
                        path: path.to_string(),
                    };
                }
            }
            // `package = "..."` renames the dependency: the TOML key becomes a local alias,
            // `package` the real registry lookup name (via `Dependency::name()`). Applied
            // after the loop: combined with `workspace = true`, Cargo silently discards
            // `package` and resolves by the table key alone (verified via `cargo metadata`).
            "package" => {
                if let Some(name) = value.as_str() {
                    package_rename = Some(name.to_string());
                }
            }
            // `registry = "my-corp"` names an alternative registry in `.cargo/config.toml`,
            // not crates.io — `CustomRegistry` opts it out of version-resolution diagnostics
            // that would otherwise check it against crates.io's unrelated same-named package
            // (#248). `"crates-io"` is Cargo's reserved public-registry alias, stays `Registry`.
            "registry" => {
                if let Some(name) = value.as_str()
                    && name != "crates-io"
                {
                    dep.source = DependencySource::CustomRegistry {
                        url: name.to_string(),
                    };
                    dep.custom_registry_origin = Some(CustomRegistryOrigin::Alias);
                }
            }
            // Direct-URL spelling of `registry` above — Cargo's built-in public index URLs
            // stay `Registry`; any other URL is a private index with no client here.
            "registry-index" => {
                if let Some(url) = value.as_str()
                    && !is_public_crates_io_index(url)
                {
                    dep.source = DependencySource::CustomRegistry {
                        url: url.to_string(),
                    };
                    dep.custom_registry_origin = Some(CustomRegistryOrigin::LiteralIndex);
                }
            }
            _ => {}
        }
    }

    if let DependencySource::Git { rev, .. } = &mut dep.source {
        *rev = git_rev;
    }

    // An empty `package = ""` is rejected by Cargo itself ("package name cannot be
    // empty"), so it must not silently become a lookup key that clears every other
    // consumer's diagnostic anchor.
    if !matches!(dep.source, DependencySource::Workspace)
        && let Some(name) = package_rename.filter(|s| !s.is_empty())
    {
        dep.package = Some(name.into());
    }
}

/// Returns true if `url` is one of Cargo's built-in public crates.io index URLs
/// (the git index or the sparse index), as opposed to a private registry index.
fn is_public_crates_io_index(url: &str) -> bool {
    matches!(
        url,
        "https://github.com/rust-lang/crates.io-index" | "sparse+https://index.crates.io/"
    )
}

/// Adapts a `toml_span::Span` to [`deps_core::lsp_helpers::byte_span_to_range`].
fn span_to_range(content: &str, line_table: &LineOffsetTable, span: toml_span::Span) -> Range {
    deps_core::lsp_helpers::byte_span_to_range(content, line_table, span.start, span.end)
}

/// Result of [`discover_workspace`]'s merged ancestor walk.
struct WorkspaceDiscovery {
    /// The workspace root, if any `[workspace]`-carrying `Cargo.toml` was found within
    /// [`deps_core::fs_probe::MAX_CONFIG_ANCESTOR_DEPTH`] — unchanged in meaning from the pre-1b
    /// `find_workspace_root`, just capped.
    workspace_root: Option<PathBuf>,
    /// Every ancestor `.cargo/config.toml` found along the way, closest-first — independent
    /// of the workspace-root search's own short-circuit (plan-1b §1.5: "only the
    /// `[workspace]` search short-circuits; config discovery does not").
    config_paths: Vec<PathBuf>,
    /// The directory holding the parsed manifest: the innermost directory of the walk.
    manifest_dir: PathBuf,
}

/// Finds the workspace root by walking up the directory tree from `doc_uri`'s manifest,
/// merged with collecting every ancestor `.cargo/config.toml` along the same walk (spec
/// NFR-005, plan-1b §1.5) — one pass instead of two separate ancestor walks per parse.
///
/// The workspace-root search still stops at the first ancestor `Cargo.toml` carrying a
/// `[workspace]` table (unchanged), but **config-path collection does not stop there**: a
/// `.cargo/config.toml` above the workspace root (e.g. `~/projects/.cargo/config.toml` over
/// `~/projects/myrepo/`) is exactly what Cargo itself still consults, and #440 already
/// shipped that behavior for the alias-resolution path — a naive merge that stopped both
/// searches at the workspace root would silently regress it (critic N1). Both searches share
/// [`deps_core::fs_probe::MAX_CONFIG_ANCESTOR_DEPTH`] as their only stopping bound beyond the
/// filesystem root.
///
/// At most two `stat`s per ancestor directory: one for `.cargo/config.toml`'s existence,
/// and — only while the workspace root is still unresolved — one for `Cargo.toml`'s
/// existence (plus a read+parse on a hit). Once the workspace root is found, every further
/// ancestor costs exactly one stat.
fn discover_workspace(doc_uri: &Url) -> Result<WorkspaceDiscovery> {
    let path = deps_core::lockfile::resolve_manifest_file_path(doc_uri)
        .ok_or_else(|| DepsError::InvalidUri(format!("{doc_uri:?}")))?;

    let mut workspace_root = None;
    let mut config_paths = Vec::new();

    let Some(start_dir) = path.parent() else {
        return Ok(WorkspaceDiscovery {
            workspace_root,
            config_paths,
            manifest_dir: PathBuf::new(),
        });
    };

    for dir in deps_core::fs_probe::config_ancestors(start_dir) {
        let config_candidate = dir.join(".cargo").join("config.toml");
        if deps_core::fs_probe::is_file(&config_candidate) {
            config_paths.push(config_candidate);
        }

        if workspace_root.is_none() {
            let workspace_toml = dir.join("Cargo.toml");

            if let Ok(metadata) = deps_core::fs_probe::metadata(&workspace_toml)
                && metadata.is_file()
            {
                if metadata.len() > deps_core::MAX_CACHED_FILE_BYTES {
                    tracing::warn!(
                        path = %workspace_toml.display(),
                        len = metadata.len(),
                        cap = deps_core::MAX_CACHED_FILE_BYTES,
                        "skipping ancestor Cargo.toml during workspace root discovery: exceeds size cap"
                    );
                } else {
                    match deps_core::fs_probe::read_to_string_capped(
                        &workspace_toml,
                        deps_core::MAX_CACHED_FILE_BYTES,
                    ) {
                        Ok(Some(content)) => match deps_core::parse_toml_checked(&content) {
                            Ok(doc) => {
                                if doc
                                    .as_table()
                                    .and_then(|t| get_val(t, "workspace"))
                                    .is_some()
                                {
                                    workspace_root = Some(dir.to_path_buf());
                                }
                            }
                            Err(deps_core::CheckedTomlError::NestingTooDeep { .. }) => {
                                tracing::warn!(
                                    path = %workspace_toml.display(),
                                    "skipping ancestor Cargo.toml during workspace root discovery: nesting depth exceeds maximum"
                                );
                            }
                            Err(deps_core::CheckedTomlError::Syntax(e)) => {
                                tracing::warn!(
                                    path = %workspace_toml.display(),
                                    error = %deps_core::net_policy::redact_parse_error_for_log(&e.to_string()),
                                    "skipping ancestor Cargo.toml during workspace root discovery: TOML parse failed"
                                );
                            }
                        },
                        Ok(None) => {
                            // The stat pre-filter above passed, but the read itself still
                            // hit the cap — a symlink swap or concurrent growth between the
                            // two calls (CWE-367). Same outward behavior as the stat-based
                            // rejection above, just observed later: warn, then skip.
                            tracing::warn!(
                                path = %workspace_toml.display(),
                                cap = deps_core::MAX_CACHED_FILE_BYTES,
                                "skipping ancestor Cargo.toml during workspace root discovery: exceeds size cap on read"
                            );
                        }
                        Err(e) => {
                            tracing::warn!(
                                path = %workspace_toml.display(),
                                error = %e,
                                "skipping ancestor Cargo.toml during workspace root discovery: read failed"
                            );
                        }
                    }
                }
            }
        }
    }

    Ok(WorkspaceDiscovery {
        workspace_root,
        config_paths,
        manifest_dir: start_dir.to_path_buf(),
    })
}

/// The `.cargo/config.toml` files whose publish-age keys apply to this manifest, closest-first.
///
/// Narrower than the ancestor walk the registry resolution uses: a publish-age window is read
/// only from inside the repository, so a config planted in a parent directory, or the user's
/// own home config, never changes what an opened repository's versions are held back by. The
/// boundary is the workspace root (inclusive), or the manifest directory alone when there is
/// none; the user's home directory is excluded wherever it falls in that range.
fn native_config_paths(discovery: &WorkspaceDiscovery, ctx: &CargoParseContext) -> Vec<PathBuf> {
    let root = discovery
        .workspace_root
        .as_deref()
        .unwrap_or(&discovery.manifest_dir);
    let scope =
        RepositoryScope::with_user_home(&discovery.manifest_dir, root, ctx.user_home.as_ref());
    discovery
        .config_paths
        .iter()
        .filter(|config| scope.admits(config, std::path::Path::new(".cargo/config.toml")))
        .cloned()
        .collect()
}

/// The publish-age window of each dependency, positionally parallel to `dependencies`.
///
/// Resolved against the registry scope the dependency declares *before* alternate-registry
/// resolution rewrites its source, so a source-replaced crates.io dependency still reads the
/// `crates-io` key. Each distinct scope is resolved once.
fn resolve_native_cooldowns(
    dependencies: &[CargoDependency],
    discovery: &WorkspaceDiscovery,
    ctx: &CargoParseContext,
) -> Vec<Option<NativeCooldown>> {
    if ctx.native_cooldown.get() == NativeCooldownMode::Ignore {
        return vec![None; dependencies.len()];
    }
    let config_paths = native_config_paths(discovery, ctx);
    let mut by_scope: HashMap<NativeScope, Option<NativeCooldown>> = HashMap::new();
    dependencies
        .iter()
        .map(|dep| {
            let scope = match (&dep.source, dep.custom_registry_origin) {
                (DependencySource::Registry, _) => NativeScope::CratesIo,
                (DependencySource::CustomRegistry { url }, Some(CustomRegistryOrigin::Alias)) => {
                    NativeScope::Alias(url.clone())
                }
                (
                    DependencySource::CustomRegistry { .. },
                    Some(CustomRegistryOrigin::LiteralIndex),
                ) => NativeScope::LiteralIndex,
                _ => return None,
            };
            by_scope
                .entry(scope)
                .or_insert_with_key(|scope| {
                    crate::config::resolve_native_cooldown(scope, &config_paths, &ctx.config_cache)
                })
                .clone()
        })
        .collect()
}

/// Parser for Cargo.toml manifests implementing the deps-core traits.
pub struct CargoParser;

deps_core::impl_parse_result!(
    CargoParseResult,
    CargoDependency {
        dependencies: dependencies,
        uri: uri,
        workspace_root: workspace_root,
        dependency_truncation: dependency_truncation,
        blocked_registries: blocked_registries,
        rejected_registries: rejected_registries,
        invalid_declarations: invalid_declarations,
    }
);

#[cfg(test)]
mod tests {
    use super::*;
    use deps_core::fs_probe::MAX_CONFIG_ANCESTOR_DEPTH;

    use std::assert_matches;

    fn test_url() -> Url {
        #[cfg(windows)]
        let path = "C:/test/Cargo.toml";
        #[cfg(not(windows))]
        let path = "/test/Cargo.toml";
        Url::from_file_path(path).unwrap()
    }

    /// Builds a URI whose path component is `manifest_path`'s real, absolute path, with the
    /// `file://` prefix `Url::from_file_path` would produce replaced by `prefix` (e.g.
    /// `"https://attacker.example"` or `"file://attacker.example"`).
    ///
    /// Mirrors `deps_core::lockfile`'s test helper of the same name/purpose.
    fn non_file_uri(prefix: &str, manifest_path: &std::path::Path) -> Url {
        let file_uri = Url::from_file_path(manifest_path).unwrap();
        let path_part = file_uri.as_str().strip_prefix("file://").unwrap();
        format!("{prefix}{path_part}").parse().unwrap()
    }

    /// #2204: a section that is not a table is reported once, at its bare key.
    #[test]
    fn test_wrong_typed_sections_are_reported() {
        let cases: [(&str, &[&str]); 5] = [
            (
                "dependencies = 5\ndev-dependencies = []\n",
                &["dependencies", "dev-dependencies"],
            ),
            (
                "[target.'cfg(unix)']\nbuild-dependencies = \"x\"\n",
                &["build-dependencies"],
            ),
            ("[workspace]\ndependencies = 1\n", &["dependencies"]),
            ("target = 1\nworkspace = \"x\"\n", &["target", "workspace"]),
            ("[target]\n\"cfg(unix)\" = \"oops\"\n", &["cfg(unix)"]),
        ];
        for (content, keys) in cases {
            let result = parse_cargo_toml(content, &test_url()).unwrap();
            let reported: Vec<&str> = result
                .invalid_declarations
                .iter()
                .map(|occurrence| occurrence.key.as_str())
                .collect();
            assert_eq!(reported, keys, "{content}");
            assert!(result.dependencies.is_empty());
        }
    }

    /// #1240: a duplicate table whose name is credential-shaped must not leak the credential
    /// into the parse error's `Display` text, which reaches `tracing::debug!`/`error!`.
    #[test]
    fn test_parse_cargo_toml_duplicate_table_error_redacts_credential() {
        let content = r#"
["https://svcacct:ghp_SUPERSECRETTOKEN123@pkg.internal.corp/x"]
a = 1
["https://svcacct:ghp_SUPERSECRETTOKEN123@pkg.internal.corp/x"]
b = 2
"#;

        let message = parse_cargo_toml(content, &test_url())
            .unwrap_err()
            .to_string();
        assert!(!message.contains("ghp_SUPERSECRETTOKEN123"));
        assert!(!message.contains("svcacct"));
        assert!(message.contains("pkg.internal.corp"));
    }

    #[test]
    fn test_parse_cargo_toml_duplicate_table_error_benign_name_unchanged() {
        let content = r"
[serde]
a = 1
[serde]
b = 2
";

        // Derived from the raw parse, not hardcoded, so assert_eq! gates a redaction regression (#1240 M5).
        let raw_err = toml_span::parse(content).unwrap_err();
        let expected = format!("failed to parse Cargo.toml: {raw_err}");

        let message = parse_cargo_toml(content, &test_url())
            .unwrap_err()
            .to_string();
        assert_eq!(message, expected);
    }

    #[test]
    fn test_parse_cargo_toml_rejects_excessive_nesting() {
        // Per `fs_probe::snapshot_guard`'s doc: every fs_probe-touching test here must hold it.
        let _guard = deps_core::fs_probe::snapshot_guard();
        // Well past MAX_TOML_NESTING_DEPTH (64) and toml-span's native limit (128);
        // the pre-scan rejects it first, so it is what's exercised here.
        let content = format!("a = {}1{}", "[".repeat(300), "]".repeat(300));
        let result = parse_cargo_toml(&content, &test_url());
        assert_matches!(
            result,
            Err(DepsError::ParseError { file_type, .. }) if file_type == "Cargo.toml"
        );
    }

    /// #1090: a non-`file:`-scheme URI whose path component is non-empty and names a real,
    /// existing manifest must still be rejected — `https://example.com`'s empty path is the
    /// one case `Url::to_file_path` already refuses regardless of any scheme guard, so it
    /// doesn't prove `discover_workspace` checks the scheme at all. This uses a real on-disk
    /// `Cargo.toml` so a pre-fix (unguarded) `to_file_path` would have resolved it fine.
    #[test]
    fn test_find_workspace_root_rejects_non_file_uri() {
        // Per `fs_probe::snapshot_guard`'s doc: every fs_probe-touching test here must hold it.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let temp_dir = tempfile::tempdir().unwrap();
        let manifest_path = temp_dir.path().join("Cargo.toml");
        std::fs::write(&manifest_path, "[package]\nname = \"test\"").unwrap();

        let uri = non_file_uri("https://attacker.example", &manifest_path);
        let result = parse_cargo_toml("[dependencies]\nserde = \"1.0\"", &uri);
        assert_matches!(
            result,
            Err(DepsError::InvalidUri(_)),
            "expected InvalidUri, got {result:?}"
        );
    }

    /// #1090: `url::Url::to_file_path` already refuses a non-empty, non-`localhost` host on
    /// its own, but `resolve_manifest_file_path`'s explicit host check is kept as
    /// defense-in-depth — this exercises it against a real on-disk manifest so a regression
    /// in either layer is caught.
    ///
    /// `#[cfg(unix)]` (guard-gap follow-up): when the manifest's real absolute path is
    /// Windows-drive-letter-shaped (`C:\...`, as `tempfile::tempdir()` produces on a real
    /// Windows machine), a `file:` URI with a non-empty host and that path cannot be
    /// represented by a parsed `url::Url` at all — the WHATWG URL Standard's file-host
    /// parsing rule (`SyntaxViolation::FileWithHostAndWindowsDrive`) strips the host before
    /// `resolve_manifest_file_path` (or any code holding only a `&Url`) can see it, so this
    /// exact fixture asserted an unreachable invariant and failed on `windows-latest` CI. On
    /// Unix the path is never drive-letter-shaped, so the host survives parsing and this test
    /// still protects `resolve_manifest_file_path`'s host check from silently regressing
    /// (wiring-drift coverage). The drive-letter bypass itself is guarded and tested
    /// platform-independently at the point where untrusted URIs are first parsed:
    /// `deps_lsp::lsp_types_interop::from_lsp_uri`, see its test
    /// `test_from_lsp_uri_rejects_windows_drive_host_bypass`.
    #[cfg(unix)]
    #[test]
    fn test_find_workspace_root_rejects_remote_host_file_uri() {
        // See the comment in `test_find_workspace_root_rejects_non_file_uri` on why this
        // guard is needed here.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let temp_dir = tempfile::tempdir().unwrap();
        let manifest_path = temp_dir.path().join("Cargo.toml");
        std::fs::write(&manifest_path, "[package]\nname = \"test\"").unwrap();

        let uri = non_file_uri("file://attacker.example", &manifest_path);
        let result = parse_cargo_toml("[dependencies]\nserde = \"1.0\"", &uri);
        assert_matches!(
            result,
            Err(DepsError::InvalidUri(_)),
            "expected InvalidUri, got {result:?}"
        );
    }

    #[test]
    fn test_parse_inline_dependency() {
        // Per `fs_probe::snapshot_guard`'s doc: every fs_probe-touching test here must hold it.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let toml = r#"[dependencies]
serde = "1.0""#;
        let result = parse_cargo_toml(toml, &test_url()).unwrap();
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name, "serde");
        assert_eq!(result.dependencies[0].version_req, Some("1.0".into()));
        assert_matches!(result.dependencies[0].source, DependencySource::Registry);
    }

    #[test]
    fn test_parse_table_dependency() {
        // Per `fs_probe::snapshot_guard`'s doc: every fs_probe-touching test here must hold it.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let toml = r#"[dependencies]
serde = { version = "1.0", features = ["derive"] }"#;
        let result = parse_cargo_toml(toml, &test_url()).unwrap();
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].version_req, Some("1.0".into()));
        assert_eq!(result.dependencies[0].features, vec!["derive"]);
    }

    /// Issue #648's exact repro: `package = "..."` renames the dependency. The TOML table
    /// key (`totally-nonexistent-alias-xyz123`) stays the alias, anchoring `name_range`, while
    /// `Dependency::name()` resolves to the real registry name (`serde`) so hover/diagnostics/
    /// completion/code-actions key off the crate that actually exists on crates.io.
    #[test]
    fn test_parse_table_dependency_with_package_rename_resolves_registry_name() {
        // Per `fs_probe::snapshot_guard`'s doc: every fs_probe-touching test here must hold it.
        let _guard = deps_core::fs_probe::snapshot_guard();
        use deps_core::Dependency as _;

        let toml = r#"[dependencies]
totally-nonexistent-alias-xyz123 = { package = "serde", version = "1" }"#;
        let result = parse_cargo_toml(toml, &test_url()).unwrap();
        assert_eq!(result.dependencies.len(), 1);

        let dep = &result.dependencies[0];
        assert_eq!(dep.name, "totally-nonexistent-alias-xyz123");
        assert_eq!(dep.package, Some("serde".into()));
        assert_eq!(dep.name(), "serde");
        assert_eq!(dep.version_req, Some("1".into()));

        // The alias's own source position, not serde's (nonexistent) one.
        assert_eq!(dep.name_range.start.character, 0);
        assert_eq!(
            dep.name_range.end.character,
            "totally-nonexistent-alias-xyz123".len() as u32
        );
    }

    /// `package = ""`: Cargo itself rejects an empty package name at the manifest
    /// level, so this LSP must not treat it as a valid rename target either — the
    /// alias stays authoritative rather than resolving `Dependency::name()` to an
    /// empty `PackageName` (which would otherwise surface a confusing "name cannot
    /// be empty" diagnostic anchored on an otherwise-valid alias).
    #[test]
    fn test_parse_table_dependency_with_empty_package_string_is_ignored() {
        // Per `fs_probe::snapshot_guard`'s doc: every fs_probe-touching test here must hold it.
        let _guard = deps_core::fs_probe::snapshot_guard();
        use deps_core::Dependency as _;

        let toml = r#"[dependencies]
foo = { package = "", version = "1.0" }"#;
        let result = parse_cargo_toml(toml, &test_url()).unwrap();
        assert_eq!(result.dependencies.len(), 1);

        let dep = &result.dependencies[0];
        assert_eq!(dep.package, None);
        assert_eq!(dep.name(), "foo");
    }

    /// No-regression check: a dependency without `package = "..."` still resolves
    /// `Dependency::name()` to the TOML table key, exactly as before this fix.
    #[test]
    fn test_parse_table_dependency_without_package_resolves_table_key() {
        // Per `fs_probe::snapshot_guard`'s doc: every fs_probe-touching test here must hold it.
        let _guard = deps_core::fs_probe::snapshot_guard();
        use deps_core::Dependency as _;

        let toml = r#"[dependencies]
serde = { version = "1.0", features = ["derive"] }"#;
        let result = parse_cargo_toml(toml, &test_url()).unwrap();
        assert_eq!(result.dependencies.len(), 1);

        let dep = &result.dependencies[0];
        assert_eq!(dep.package, None);
        assert_eq!(dep.name(), "serde");
    }

    /// `package = "..."` combined with `git`: the source classification is independent of
    /// the rename, but the registry-lookup name must still resolve to the real crate.
    #[test]
    fn test_parse_git_dependency_with_package_rename() {
        // Per `fs_probe::snapshot_guard`'s doc: every fs_probe-touching test here must hold it.
        let _guard = deps_core::fs_probe::snapshot_guard();
        use deps_core::Dependency as _;

        let toml = r#"[dependencies]
my-fork = { package = "tower-lsp", git = "https://github.com/ebkalderon/tower-lsp" }"#;
        let result = parse_cargo_toml(toml, &test_url()).unwrap();
        assert_eq!(result.dependencies.len(), 1);

        let dep = &result.dependencies[0];
        assert_eq!(dep.name, "my-fork");
        assert_eq!(dep.name(), "tower-lsp");
        assert_matches!(dep.source, DependencySource::Git { .. });
    }

    /// `package = "..."` combined with `path`.
    #[test]
    fn test_parse_path_dependency_with_package_rename() {
        // Per `fs_probe::snapshot_guard`'s doc: every fs_probe-touching test here must hold it.
        let _guard = deps_core::fs_probe::snapshot_guard();
        use deps_core::Dependency as _;

        let toml = r#"[dependencies]
local-alias = { package = "local-crate", path = "../local" }"#;
        let result = parse_cargo_toml(toml, &test_url()).unwrap();
        assert_eq!(result.dependencies.len(), 1);

        let dep = &result.dependencies[0];
        assert_eq!(dep.name, "local-alias");
        assert_eq!(dep.name(), "local-crate");
        assert_matches!(dep.source, DependencySource::Path { .. });
    }

    /// `package = "..."` combined with `workspace = true`: verified via `cargo metadata`
    /// that Cargo silently discards `package` in this combination — the TOML table key
    /// is the only lookup key workspace-inheritance resolution ever uses, and a member's
    /// `package` naming a *different* crate than the workspace's own dependency entry is
    /// simply ignored, not an error. `Dependency::name()` must therefore stay the alias
    /// here rather than resolve to a value Cargo itself never looks up.
    #[test]
    fn test_parse_workspace_dependency_with_package_rename_is_ignored() {
        // Per `fs_probe::snapshot_guard`'s doc: every fs_probe-touching test here must hold it.
        let _guard = deps_core::fs_probe::snapshot_guard();
        use deps_core::Dependency as _;

        let toml = r#"[dependencies]
ws-alias = { package = "ws-crate", workspace = true }"#;
        let result = parse_cargo_toml(toml, &test_url()).unwrap();
        assert_eq!(result.dependencies.len(), 1);

        let dep = &result.dependencies[0];
        assert_eq!(dep.name, "ws-alias");
        assert_eq!(dep.package, None);
        assert_eq!(dep.name(), "ws-alias");
        assert_matches!(dep.source, DependencySource::Workspace);
    }

    #[test]
    fn test_parse_workspace_inheritance() {
        // Per `fs_probe::snapshot_guard`'s doc: every fs_probe-touching test here must hold it.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let toml = r"[dependencies]
serde = { workspace = true }";
        let result = parse_cargo_toml(toml, &test_url()).unwrap();
        assert_eq!(result.dependencies.len(), 1);
        assert_matches!(result.dependencies[0].source, DependencySource::Workspace);
    }

    #[test]
    fn test_parse_git_dependency() {
        // Per `fs_probe::snapshot_guard`'s doc: every fs_probe-touching test here must hold it.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let toml = r#"[dependencies]
tower-lsp = { git = "https://github.com/ebkalderon/tower-lsp", branch = "main" }"#;
        let result = parse_cargo_toml(toml, &test_url()).unwrap();
        assert_eq!(result.dependencies.len(), 1);
        match &result.dependencies[0].source {
            DependencySource::Git { rev, .. } => assert_eq!(rev.as_deref(), Some("main")),
            other => panic!("expected Git, got {other:?}"),
        }
    }

    #[test]
    fn test_parse_git_dependency_with_tag() {
        // Per `fs_probe::snapshot_guard`'s doc: every fs_probe-touching test here must hold it.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let toml = r#"[dependencies]
helix-core = { git = "https://github.com/helix-editor/helix", tag = "25.07.1" }"#;
        let result = parse_cargo_toml(toml, &test_url()).unwrap();
        assert_eq!(result.dependencies.len(), 1);
        match &result.dependencies[0].source {
            DependencySource::Git { rev, .. } => assert_eq!(rev.as_deref(), Some("25.07.1")),
            other => panic!("expected Git, got {other:?}"),
        }
    }

    #[test]
    fn test_parse_git_dependency_with_rev() {
        // Per `fs_probe::snapshot_guard`'s doc: every fs_probe-touching test here must hold it.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let toml = r#"[dependencies]
example = { git = "https://github.com/example/example", rev = "abc123" }"#;
        let result = parse_cargo_toml(toml, &test_url()).unwrap();
        assert_eq!(result.dependencies.len(), 1);
        match &result.dependencies[0].source {
            DependencySource::Git { rev, .. } => assert_eq!(rev.as_deref(), Some("abc123")),
            other => panic!("expected Git, got {other:?}"),
        }
    }

    #[test]
    fn test_parse_git_dependency_without_rev_stays_none() {
        // Per `fs_probe::snapshot_guard`'s doc: every fs_probe-touching test here must hold it.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let toml = r#"[dependencies]
example = { git = "https://github.com/example/example" }"#;
        let result = parse_cargo_toml(toml, &test_url()).unwrap();
        assert_eq!(result.dependencies.len(), 1);
        match &result.dependencies[0].source {
            DependencySource::Git { rev, .. } => assert!(rev.is_none()),
            other => panic!("expected Git, got {other:?}"),
        }
    }

    #[test]
    fn test_parse_path_dependency() {
        // Per `fs_probe::snapshot_guard`'s doc: every fs_probe-touching test here must hold it.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let toml = r#"[dependencies]
local = { path = "../local" }"#;
        let result = parse_cargo_toml(toml, &test_url()).unwrap();
        assert_eq!(result.dependencies.len(), 1);
        assert_matches!(result.dependencies[0].source, DependencySource::Path { .. });
    }

    #[test]
    fn test_parse_custom_registry_dependency() {
        // Per `fs_probe::snapshot_guard`'s doc: every fs_probe-touching test here must hold it.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let toml = r#"[dependencies]
internal-crate = { version = "1.0", registry = "my-corp" }"#;
        let result = parse_cargo_toml(toml, &test_url()).unwrap();
        assert_eq!(result.dependencies.len(), 1);
        match &result.dependencies[0].source {
            DependencySource::CustomRegistry { url } => assert_eq!(url, "my-corp"),
            other => panic!("expected CustomRegistry, got {other:?}"),
        }
        assert!(!result.dependencies[0].source.is_version_resolvable());
    }

    #[test]
    fn test_parse_registry_crates_io_alias_stays_registry() {
        // Per `fs_probe::snapshot_guard`'s doc: every fs_probe-touching test here must hold it.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let toml = r#"[dependencies]
serde = { version = "1.0", registry = "crates-io" }"#;
        let result = parse_cargo_toml(toml, &test_url()).unwrap();
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].source, DependencySource::Registry);
        assert!(result.dependencies[0].source.is_version_resolvable());
    }

    #[test]
    fn test_parse_registry_index_custom_url() {
        // Per `fs_probe::snapshot_guard`'s doc: every fs_probe-touching test here must hold it.
        let _guard = deps_core::fs_probe::snapshot_guard();
        // A literal `registry-index` URL is already a concrete, fetchable index — it
        // resolves to `AlternateRegistry` directly, with no `.cargo/config.toml` lookup
        // needed (spec FR-002).
        let toml = r#"[dependencies]
internal-crate = { version = "1.0", registry-index = "https://gitlab.mycorp.com/registry-index" }"#;
        let result = parse_cargo_toml(toml, &test_url()).unwrap();
        assert_eq!(result.dependencies.len(), 1);
        match &result.dependencies[0].source {
            DependencySource::AlternateRegistry { index, .. } => {
                assert_eq!(index, "https://gitlab.mycorp.com/registry-index");
            }
            other => panic!("expected AlternateRegistry, got {other:?}"),
        }
        assert_eq!(result.resolved_registries.len(), 1);
        assert!(!result.resolved_registries[0].has_credential());
    }

    #[test]
    fn test_parse_registry_index_invalid_url_stays_custom_registry() {
        // Per `fs_probe::snapshot_guard`'s doc: every fs_probe-touching test here must hold it.
        let _guard = deps_core::fs_probe::snapshot_guard();
        // An http:// registry-index URL fails `RegistryIndex` validation, so it must stay
        // unresolved rather than silently downgrading to an insecure fetch.
        let toml = r#"[dependencies]
internal-crate = { version = "1.0", registry-index = "http://insecure.mycorp.com/index" }"#;
        let result = parse_cargo_toml(toml, &test_url()).unwrap();
        assert_eq!(result.dependencies.len(), 1);
        match &result.dependencies[0].source {
            DependencySource::CustomRegistry { url } => {
                assert_eq!(url, "http://insecure.mycorp.com/index");
            }
            other => panic!("expected CustomRegistry, got {other:?}"),
        }
        assert!(result.resolved_registries.is_empty());
    }

    /// S3 (impl-critic): `CargoParseResult::blocked_registries` must actually be populated — for a
    /// literal `registry-index` URL blocked by the default `public_only` policy — carrying
    /// the dependency's own `name_range` and the raw declared value (so a diagnostic message
    /// can name it), not just leaving the dependency unresolved with no trace.
    #[test]
    fn test_parse_registry_index_literal_blocked_by_policy_populates_blocked_registries() {
        // Per `fs_probe::snapshot_guard`'s doc: every fs_probe-touching test here must hold it.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let toml = r#"[dependencies]
internal-crate = { version = "1.0", registry-index = "https://169.254.169.254/index" }"#;
        let ctx = CargoParseContext::default(); // default policy is PublicOnly
        let result = parse_cargo_toml_with_context(toml, &test_url(), &ctx).unwrap();

        assert_eq!(result.dependencies.len(), 1);
        assert_matches!(
                &result.dependencies[0].source,
                DependencySource::CustomRegistry { url } if url == "https://169.254.169.254/index"
            ,
            "a blocked index must stay unresolved, not silently become AlternateRegistry"
        );
        assert_eq!(result.blocked_registries.len(), 1);
        let occurrence = &result.blocked_registries[0];
        assert_eq!(occurrence.range, result.dependencies[0].name_range);
        assert_eq!(
            occurrence.block.class(),
            deps_core::net_policy::HostClass::CloudMetadata
        );
        assert_eq!(occurrence.raw_value, "https://169.254.169.254/index");
        assert_eq!(occurrence.declaration_key, occurrence.raw_value);

        // #969 (impl-critic S2): assert through the trait method, not just the struct field —
        // `deps_core::impl_parse_result!` generates this override; a regression that silently
        // dropped the `blocked_registries:` arm would fall back to the trait's empty-`Vec`
        // default while leaving the struct field (asserted above) untouched, so a field-only
        // assertion would not catch it.
        let via_trait = deps_core::ParseResult::blocked_registries(&result);
        assert_eq!(via_trait.len(), 1);
        assert_eq!(via_trait[0].raw_value, "https://169.254.169.254/index");
    }

    /// The alias path's `blocked_registries` counterpart: an alias resolving via
    /// `.cargo/config.toml` to a blocked host must populate the same channel, keyed by the
    /// alias name (not the resolved URL) since that is what the dependency itself declared.
    #[test]
    fn test_parse_custom_registry_alias_blocked_by_policy_populates_blocked_registries() {
        // Per `fs_probe::snapshot_guard`'s doc: every fs_probe-touching test here must hold it.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join(".cargo")).unwrap();
        std::fs::write(
            root.path().join(".cargo/config.toml"),
            "[registries.my-corp]\nindex = \"https://169.254.169.254\"\n",
        )
        .unwrap();

        let manifest_path = root.path().join("Cargo.toml");
        let manifest_content =
            "[dependencies]\ninternal-crate = { version = \"1.0\", registry = \"my-corp\" }\n";
        std::fs::write(&manifest_path, manifest_content).unwrap();
        let uri = Url::from_file_path(&manifest_path).unwrap();

        let ctx = CargoParseContext::default();
        let result = parse_cargo_toml_with_context(manifest_content, &uri, &ctx).unwrap();

        assert_eq!(result.blocked_registries.len(), 1);
        let occurrence = &result.blocked_registries[0];
        assert_eq!(occurrence.range, result.dependencies[0].name_range);
        assert_eq!(
            occurrence.block.class(),
            deps_core::net_policy::HostClass::CloudMetadata
        );
        assert_eq!(occurrence.raw_value, "my-corp");
        assert_eq!(occurrence.declaration_key, occurrence.raw_value);
    }

    /// #1453: a literal `registry-index` URL carrying userinfo fails `RegistryIndex::declared`
    /// with `UserInfoPresent`. Unlike a bare alias name, a userinfo-bearing value can only
    /// be a malformed literal index — so it must populate `rejected_registries`, not just
    /// the `tracing::warn!` the alias-fallback path also emits (see
    /// `test_parse_registry_index_userinfo_alias_fallback_redacts_credential_in_log` below).
    #[test]
    fn test_parse_registry_index_userinfo_populates_rejected_registries() {
        // Per `fs_probe::snapshot_guard`'s doc: every fs_probe-touching test here must hold it.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let toml = r#"[dependencies]
tokio = { version = "1", registry-index = "sparse+https://user:pass@index.crates.io/" }"#;
        let result = parse_cargo_toml(toml, &test_url()).unwrap();

        assert_eq!(result.rejected_registries.len(), 1);
        let occurrence = &result.rejected_registries[0];
        assert_eq!(occurrence.range, result.dependencies[0].name_range);
        assert_eq!(
            occurrence.reason,
            deps_core::net_policy::RegistryRejectionReason::UserInfoPresent
        );
        assert_eq!(
            occurrence.raw_value,
            "sparse+https://user:pass@index.crates.io/"
        );
        assert_eq!(occurrence.declaration_key, occurrence.raw_value);
        assert!(result.blocked_registries.is_empty());

        // #969-style trait-method assertion: `deps_core::impl_parse_result!` generates this
        // override; a regression that silently dropped the `rejected_registries:` arm would
        // fall back to the trait's empty-`Vec` default while the struct field (asserted
        // above) stayed populated, so a field-only assertion would not catch it.
        let via_trait = deps_core::ParseResult::rejected_registries(&result);
        assert_eq!(via_trait.len(), 1);
        assert_eq!(via_trait[0].raw_value, occurrence.raw_value);
    }

    /// #1453's exact reproduction (cycle-086 fixture): a literal `registry-index` value that
    /// doesn't parse as a URL at all must also surface, not silently drop to only a
    /// `tracing::warn!` because it also looks like an alias attempt.
    #[test]
    fn test_parse_registry_index_malformed_url_populates_rejected_registries() {
        // Per `fs_probe::snapshot_guard`'s doc: every fs_probe-touching test here must hold it.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let toml = r#"[dependencies]
anyhow = { version = "1", registry-index = "not-a-valid-url" }"#;
        let result = parse_cargo_toml(toml, &test_url()).unwrap();

        assert_eq!(result.rejected_registries.len(), 1);
        let occurrence = &result.rejected_registries[0];
        assert_eq!(
            occurrence.reason,
            deps_core::net_policy::RegistryRejectionReason::InvalidUrl
        );
        assert_eq!(occurrence.raw_value, "not-a-valid-url");
    }

    /// #1453: a non-https literal `registry-index` URL — the `NotHttps` counterpart to
    /// `test_parse_registry_index_invalid_url_stays_custom_registry`, additionally asserting
    /// the rejection now surfaces as a diagnostic rather than only leaving the dependency
    /// unresolved.
    #[test]
    fn test_parse_registry_index_non_https_populates_rejected_registries() {
        // Per `fs_probe::snapshot_guard`'s doc: every fs_probe-touching test here must hold it.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let toml = r#"[dependencies]
internal-crate = { version = "1.0", registry-index = "http://insecure.mycorp.com/index" }"#;
        let result = parse_cargo_toml(toml, &test_url()).unwrap();

        assert_eq!(result.rejected_registries.len(), 1);
        let occurrence = &result.rejected_registries[0];
        assert_eq!(
            occurrence.reason,
            deps_core::net_policy::RegistryRejectionReason::NotHttps
        );
        assert_eq!(occurrence.raw_value, "http://insecure.mycorp.com/index");
    }

    /// #1453: the alias path's `rejected_registries` counterpart to
    /// `test_parse_custom_registry_alias_blocked_by_policy_populates_blocked_registries` — a
    /// `registry = "<alias>"` reference whose `.cargo/config.toml` `[registries.<name>]
    /// index = ...` entry itself fails validation for a non-blocked-host reason. Unlike an
    /// unconfigured alias (no matching entry at all), a matching-but-invalid entry is never
    /// ambiguous with "just not configured yet", so it always surfaces.
    #[test]
    fn test_parse_custom_registry_alias_rejected_by_config_index_populates_rejected_registries() {
        // Per `fs_probe::snapshot_guard`'s doc: every fs_probe-touching test here must hold it.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join(".cargo")).unwrap();
        std::fs::write(
            root.path().join(".cargo/config.toml"),
            "[registries.my-corp]\nindex = \"http://insecure.mycorp.com/index\"\n",
        )
        .unwrap();

        let manifest_path = root.path().join("Cargo.toml");
        let manifest_content =
            "[dependencies]\ninternal-crate = { version = \"1.0\", registry = \"my-corp\" }\n";
        std::fs::write(&manifest_path, manifest_content).unwrap();
        let uri = Url::from_file_path(&manifest_path).unwrap();

        let ctx = CargoParseContext::default();
        let result = parse_cargo_toml_with_context(manifest_content, &uri, &ctx).unwrap();

        assert_eq!(result.rejected_registries.len(), 1);
        let occurrence = &result.rejected_registries[0];
        assert_eq!(occurrence.range, result.dependencies[0].name_range);
        assert_eq!(
            occurrence.reason,
            deps_core::net_policy::RegistryRejectionReason::NotHttps
        );
        assert_eq!(occurrence.raw_value, "my-corp");
        assert_eq!(occurrence.declaration_key, occurrence.raw_value);
        assert!(result.blocked_registries.is_empty());
    }

    /// #1453 regression guard: an unconfigured `registry = "<alias>"` reference — no
    /// `.cargo/config.toml` entry matches it anywhere — must stay silent (spec FR-003's
    /// pre-existing behavior), never misreported as a rejected registry-index. Every bare
    /// alias fails `RegistryIndex::declared`'s literal-URL attempt the same way a genuinely
    /// malformed `registry-index` value would (both classify as `InvalidUrl`), so this test
    /// guards specifically against conflating the two.
    #[test]
    fn test_parse_custom_registry_alias_unresolved_without_config_does_not_populate_rejected_registries()
     {
        // Per `fs_probe::snapshot_guard`'s doc: every fs_probe-touching test here must hold it.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let toml = r#"[dependencies]
internal-crate = { version = "1.0", registry = "my-corp" }"#;
        let result = parse_cargo_toml(toml, &test_url()).unwrap();
        assert!(result.rejected_registries.is_empty());
        assert!(result.blocked_registries.is_empty());
    }

    /// #1453 code-review: a bare, alias-shaped `registry-index` value (not URL-shaped at all)
    /// must still fall through to `.cargo/config.toml` alias resolution and resolve silently
    /// when it actually matches an entry there — this deliberately mirrors an alias name
    /// coinciding with a value someone typed into `registry-index` by mistake. Confirms the
    /// literal-vs-alias origin split (#1453 impl-critic M1) never blocks the pre-existing
    /// alias-fallback safety net from succeeding when a real match exists.
    #[test]
    fn test_parse_registry_index_alias_shaped_value_still_resolves_via_matching_config() {
        // Per `fs_probe::snapshot_guard`'s doc: every fs_probe-touching test here must hold it.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join(".cargo")).unwrap();
        std::fs::write(
            root.path().join(".cargo/config.toml"),
            "[registries.my-corp]\nindex = \"sparse+https://real.example\"\n",
        )
        .unwrap();
        let manifest_path = root.path().join("Cargo.toml");
        let manifest_content = "[dependencies]\ninternal-crate = { version = \"1.0\", registry-index = \"my-corp\" }\n";
        std::fs::write(&manifest_path, manifest_content).unwrap();
        let uri = Url::from_file_path(&manifest_path).unwrap();
        let ctx = CargoParseContext::default();
        let result = parse_cargo_toml_with_context(manifest_content, &uri, &ctx).unwrap();

        assert!(result.rejected_registries.is_empty());
        match &result.dependencies[0].source {
            DependencySource::AlternateRegistry { index, .. } => {
                assert_eq!(index, "https://real.example");
            }
            other => panic!("expected AlternateRegistry, got {other:?}"),
        }
    }

    /// #1453 code-review finding 2: when two dependencies happen to declare the *identical*
    /// raw string — one via a literal `registry-index` (which gets its own
    /// `rejected_registries` diagnostic), the other via `registry = "<alias>"` (which finds
    /// no matching `.cargo/config.toml` entry at all) — the second dependency's silent
    /// fallback failure must still be observable via the "stays unresolved" WARN. The WARN
    /// classification is deduplicated per raw *value* (not per dependency, since
    /// `.cargo/config.toml` resolution itself is per-value), so suppressing it just because
    /// *some* dependency sharing that value already has a diagnostic would silently drop the
    /// alias-origin dependency's own, independent trace — this asserts it does not.
    #[test]
    fn test_parse_shared_raw_value_across_origins_keeps_alias_fallback_warn() {
        // Per `fs_probe::snapshot_guard`'s doc: every fs_probe-touching test here must hold it.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let toml = r#"[dependencies]
a = { version = "1.0", registry-index = "my-corp" }
b = { version = "1.0", registry = "my-corp" }"#;

        let log = deps_core::test_util::capture_tracing_output(|| {
            let result = parse_cargo_toml(toml, &test_url()).unwrap();
            assert_eq!(result.dependencies.len(), 2);
            // Only the literal-`registry-index` dependency (`a`) gets a diagnostic — `b`'s
            // alias lookup found no matching entry at all, which stays silent per FR-003.
            assert_eq!(result.rejected_registries.len(), 1);
            assert_eq!(result.rejected_registries[0].raw_value, "my-corp");
        });

        assert!(
            log.contains("stays unresolved"),
            "the alias-origin dependency's own fallback failure must still be logged even \
             though a different, literal-origin dependency sharing the same raw value already \
             got a diagnostic: {log:?}"
        );
    }

    /// #536/#767/#1453: a `registry-index` value carrying literal `user:pass@` userinfo
    /// fails `RegistryIndex::declared` with `UserInfoPresent`, so it now surfaces as a structured
    /// `rejected_registries` diagnostic rather than falling through to a bare
    /// `tracing::warn!` — redaction of the diagnostic's own `raw_value`/`declaration_key`
    /// fields is covered separately by `#[redact(url)]`/`#[redact(key)]` on
    /// `RejectedRegistryOccurrence` (see `deps_core::ecosystem`'s doc), so this test's
    /// concern is whether the raw credential still reaches tracing output at all — it must
    /// not, and (#1453 impl-critic M3) it no longer does: the alias-fallback lookup for this
    /// exact value never gets far enough to log anything, since the literal-index rejection
    /// already explains it.
    #[test]
    fn test_parse_registry_index_userinfo_rejection_never_logs_credential() {
        // Per `fs_probe::snapshot_guard`'s doc: every fs_probe-touching test here must hold it.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let toml = r#"[dependencies]
internal-crate = { version = "1.0", registry-index = "sparse+https://user:hunter2@index.crates.io/?token=super-secret-value" }"#;

        let log = deps_core::test_util::capture_tracing_output(|| {
            let result = parse_cargo_toml(toml, &test_url()).unwrap();
            assert_eq!(result.dependencies.len(), 1);
            assert_matches!(
                    &result.dependencies[0].source,
                    DependencySource::CustomRegistry { url }
                        if url == "sparse+https://user:hunter2@index.crates.io/?token=super-secret-value"
                ,
                "a userinfo-bearing index must stay unresolved"
            );
            assert_eq!(result.rejected_registries.len(), 1);
        });

        assert!(
            !log.contains("hunter2"),
            "tracing output leaked the credential: {log:?}"
        );
        assert!(
            !log.contains("user:"),
            "tracing output leaked the username: {log:?}"
        );
        assert!(
            !log.contains("super-secret-value"),
            "tracing output leaked the query-string credential: {log:?}"
        );
    }

    /// #536/#767's original alias-fallback-WARN-redaction concern, kept alive against a
    /// `registry = "<alias>"` value that is itself credential-shaped and has no matching
    /// `.cargo/config.toml` entry — unlike the literal-`registry-index` shape above (#1453
    /// impl-critic M3), a genuinely unconfigured alias still reaches the unresolved-alias
    /// `tracing::warn!`, so that log line's redaction must still be exercised.
    #[test]
    fn test_parse_custom_registry_alias_credential_shaped_name_redacts_in_log() {
        // Per `fs_probe::snapshot_guard`'s doc: every fs_probe-touching test here must hold it.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let toml = r#"[dependencies]
internal-crate = { version = "1.0", registry = "sparse+https://user:hunter2@index.crates.io/?token=super-secret-value" }"#;

        let log = deps_core::test_util::capture_tracing_output(|| {
            let result = parse_cargo_toml(toml, &test_url()).unwrap();
            assert_eq!(result.dependencies.len(), 1);
            assert_matches!(
                    &result.dependencies[0].source,
                    DependencySource::CustomRegistry { url }
                        if url == "sparse+https://user:hunter2@index.crates.io/?token=super-secret-value"
                ,
                "an unconfigured alias must stay unresolved"
            );
            assert!(result.rejected_registries.is_empty());
        });

        assert!(
            !log.contains("hunter2"),
            "tracing output leaked the credential: {log:?}"
        );
        assert!(
            !log.contains("user:"),
            "tracing output leaked the username: {log:?}"
        );
        assert!(
            !log.contains("super-secret-value"),
            "tracing output leaked the query-string credential: {log:?}"
        );
        assert!(
            log.contains("index.crates.io"),
            "host should survive redaction: {log:?}"
        );
    }

    /// #536 C1: two `registry-index` userinfo literals differing only by case (Cargo's
    /// env-var naming uppercases the whole alias, so `user:...` and `USER:...` collide on
    /// the same `CARGO_REGISTRIES_*_INDEX` name — spec FR-015) fall through to alias
    /// resolution and trip `resolve_registries`' env-collision `tracing::warn!`
    /// (`config.rs`), which logs the full raw value list. That WARN is a second call site
    /// (distinct from the unresolved-alias WARN covered above) that must also redact each
    /// entry before logging — a query-string credential included, not just userinfo (a
    /// code-review follow-up on #767: `redact_userinfo` alone preserves the query string).
    #[test]
    fn test_parse_registry_index_env_collision_redacts_credential_in_log() {
        // Per `fs_probe::snapshot_guard`'s doc: every fs_probe-touching test here must hold it.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let toml = r#"[dependencies]
a = { version = "1.0", registry-index = "sparse+https://user:hunter2@index.mycorp.dev/?token=super-secret-value" }
b = { version = "1.0", registry-index = "sparse+https://USER:hunter2@index.mycorp.dev/?token=super-secret-value" }"#;

        let log = deps_core::test_util::capture_tracing_output(|| {
            let result = parse_cargo_toml(toml, &test_url()).unwrap();
            assert_eq!(result.dependencies.len(), 2);
        });

        assert!(
            log.contains("two aliases derive the same"),
            "expected the env-collision WARN to fire: {log:?}"
        );
        assert!(
            !log.contains("hunter2"),
            "tracing output leaked the credential: {log:?}"
        );
        assert!(
            !log.to_lowercase().contains("user:"),
            "tracing output leaked the username: {log:?}"
        );
        assert!(
            !log.contains("super-secret-value"),
            "tracing output leaked the query-string credential: {log:?}"
        );
        assert!(
            log.contains("index.mycorp.dev"),
            "host should survive redaction: {log:?}"
        );
    }

    #[test]
    fn test_parse_custom_registry_alias_unresolved_without_config() {
        // Per `fs_probe::snapshot_guard`'s doc: every fs_probe-touching test here must hold it.
        let _guard = deps_core::fs_probe::snapshot_guard();
        // No `.cargo/config.toml` exists anywhere above the test fixture path, so the
        // alias stays unresolved (spec FR-003) — this is the pre-existing
        // `test_parse_custom_registry_dependency` scenario, additionally asserting the
        // resolution attempt itself doesn't panic or resolve anything.
        let toml = r#"[dependencies]
internal-crate = { version = "1.0", registry = "my-corp" }"#;
        let result = parse_cargo_toml(toml, &test_url()).unwrap();
        assert_eq!(result.dependencies.len(), 1);
        match &result.dependencies[0].source {
            DependencySource::CustomRegistry { url } => assert_eq!(url, "my-corp"),
            other => panic!("expected CustomRegistry, got {other:?}"),
        }
        assert!(result.resolved_registries.is_empty());
    }

    #[test]
    fn test_parse_custom_registry_alias_resolves_via_workspace_config() {
        // Per `fs_probe::snapshot_guard`'s doc: every fs_probe-touching test here must hold it.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join(".cargo")).unwrap();
        std::fs::write(
            root.path().join(".cargo/config.toml"),
            "[registries.my-corp]\nindex = \"sparse+https://index.mycorp.dev\"\n",
        )
        .unwrap();

        let manifest_path = root.path().join("Cargo.toml");
        std::fs::write(&manifest_path, "").unwrap();
        let uri = Url::from_file_path(&manifest_path).unwrap();

        let toml = r#"[dependencies]
internal-crate = { version = "1.0", registry = "my-corp" }"#;
        let result = parse_cargo_toml(toml, &uri).unwrap();
        assert_eq!(result.dependencies.len(), 1);
        match &result.dependencies[0].source {
            DependencySource::AlternateRegistry { index, .. } => {
                assert_eq!(index, "https://index.mycorp.dev");
            }
            other => panic!("expected AlternateRegistry, got {other:?}"),
        }
        assert_eq!(result.resolved_registries.len(), 1);
        assert!(
            !result.resolved_registries[0].has_credential(),
            "workspace-sourced entry must never carry a token"
        );
    }

    #[test]
    fn test_parse_no_custom_registry_dependency_resolves_nothing() {
        // Per `fs_probe::snapshot_guard`'s doc: every fs_probe-touching test here must hold it.
        let _guard = deps_core::fs_probe::snapshot_guard();
        // With no CustomRegistry source and no `[source.crates-io] replace-with` chain
        // anywhere in scope (no `.cargo/config.toml` exists above the fixture path, and
        // `$CARGO_HOME` is either unset or has no such override), nothing resolves. Unlike
        // 1a, this is no longer a zero-cost lazy trigger (spec NFR-005's corrected premise
        // — `[source]` can affect every plain dependency) — `crate::config::resolve` still
        // runs, it just finds nothing to resolve.
        let toml = r#"[dependencies]
serde = "1.0""#;
        let result = parse_cargo_toml(toml, &test_url()).unwrap();
        assert!(result.resolved_registries.is_empty());
    }

    /// FR-005/plan-1b §1.4: a `[source.crates-io] replace-with` chain resolving to a sparse
    /// mirror rewrites every plain `Registry` dependency into a resolved, `mirrors_public_registry:
    /// true` `AlternateRegistry` — no `registry`/`registry-index` needed on the dependency
    /// itself.
    #[test]
    fn test_parse_plain_dependency_rewritten_via_source_replace_with_mirror() {
        // Per `fs_probe::snapshot_guard`'s doc: every fs_probe-touching test here must hold it.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join(".cargo")).unwrap();
        std::fs::write(
            root.path().join(".cargo/config.toml"),
            "[source.crates-io]\nreplace-with = \"my-mirror\"\n\
             [source.my-mirror]\nregistry = \"sparse+https://mirror.corp.example\"\n",
        )
        .unwrap();

        let manifest_content = "[dependencies]\nserde = \"1.0\"\n";
        let manifest_path = root.path().join("Cargo.toml");
        std::fs::write(&manifest_path, manifest_content).unwrap();
        let uri = Url::from_file_path(&manifest_path).unwrap();

        let result = parse_cargo_toml(manifest_content, &uri).unwrap();
        assert_eq!(result.dependencies.len(), 1);
        match &result.dependencies[0].source {
            DependencySource::AlternateRegistry {
                index,
                mirrors_public_registry,
            } => {
                assert_eq!(index, "https://mirror.corp.example");
                assert!(*mirrors_public_registry);
            }
            other => panic!("expected a resolved crates.io mirror, got {other:?}"),
        }
        assert_eq!(result.resolved_registries.len(), 1);
    }

    /// FR-006/US-003: a `[source]` replace-with chain terminating at a `directory`
    /// (vendored) source must leave plain dependencies unchanged — the pre-1b, crates.io
    /// fallback behavior, byte-identical.
    #[test]
    fn test_parse_plain_dependency_unchanged_when_source_replace_with_is_vendored() {
        // Per `fs_probe::snapshot_guard`'s doc: every fs_probe-touching test here must hold it.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join(".cargo")).unwrap();
        std::fs::write(
            root.path().join(".cargo/config.toml"),
            "[source.crates-io]\nreplace-with = \"vendored\"\n\
             [source.vendored]\ndirectory = \"vendor\"\n",
        )
        .unwrap();

        let manifest_content = "[dependencies]\nserde = \"1.0\"\n";
        let manifest_path = root.path().join("Cargo.toml");
        std::fs::write(&manifest_path, manifest_content).unwrap();
        let uri = Url::from_file_path(&manifest_path).unwrap();

        let result = parse_cargo_toml(manifest_content, &uri).unwrap();
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].source, DependencySource::Registry);
        assert!(result.resolved_registries.is_empty());
    }

    #[test]
    fn test_parse_registry_index_public_crates_io_stays_registry() {
        // Per `fs_probe::snapshot_guard`'s doc: every fs_probe-touching test here must hold it.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let toml = r#"[dependencies]
serde = { version = "1.0", registry-index = "https://github.com/rust-lang/crates.io-index" }
serde_json = { version = "1.0", registry-index = "sparse+https://index.crates.io/" }"#;
        let result = parse_cargo_toml(toml, &test_url()).unwrap();
        assert_eq!(result.dependencies.len(), 2);
        for dep in &result.dependencies {
            assert_eq!(dep.source, DependencySource::Registry);
        }
    }

    #[test]
    fn test_parse_multiple_sections() {
        // Per `fs_probe::snapshot_guard`'s doc: every fs_probe-touching test here must hold it.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let toml = r#"
[dependencies]
serde = "1.0"

[dev-dependencies]
insta = "1.0"

[build-dependencies]
cc = "1.0"
"#;
        let result = parse_cargo_toml(toml, &test_url()).unwrap();
        assert_eq!(result.dependencies.len(), 3);

        assert_matches!(
            result.dependencies[0].section,
            CargoDependencySection::Dependencies
        );
        assert_matches!(
            result.dependencies[1].section,
            CargoDependencySection::DevDependencies
        );
        assert_matches!(
            result.dependencies[2].section,
            CargoDependencySection::BuildDependencies
        );
    }

    #[test]
    fn test_parse_target_cfg_dependencies() {
        // Per `fs_probe::snapshot_guard`'s doc: every fs_probe-touching test here must hold it.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let toml = "[target.'cfg(unix)'.dependencies]\nlibc = \"0.2\"";
        let result = parse_cargo_toml(toml, &test_url()).unwrap();
        assert_eq!(result.dependencies.len(), 1);

        let dep = &result.dependencies[0];
        assert_eq!(dep.name, "libc");
        assert_eq!(dep.version_req, Some("0.2".into()));
        assert_eq!(dep.source, DependencySource::Registry);
        assert_matches!(dep.section, CargoDependencySection::Dependencies);

        // Position must point into the target table, not the (nonexistent) top-level one.
        assert_eq!(dep.name_range.start.line, 1);
        assert_eq!(dep.name_range.start.character, 0);
        assert_eq!(dep.name_range.end.character, 4);
    }

    #[test]
    fn test_parse_target_cfg_dev_dependencies() {
        // Per `fs_probe::snapshot_guard`'s doc: every fs_probe-touching test here must hold it.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let toml = "[target.'cfg(windows)'.dev-dependencies]\nwinapi = \"0.3\"";
        let result = parse_cargo_toml(toml, &test_url()).unwrap();
        assert_eq!(result.dependencies.len(), 1);

        let dep = &result.dependencies[0];
        assert_eq!(dep.name, "winapi");
        assert_eq!(dep.version_req, Some("0.3".into()));
        assert_matches!(dep.section, CargoDependencySection::DevDependencies);
    }

    #[test]
    fn test_parse_target_triple_build_dependencies() {
        // Per `fs_probe::snapshot_guard`'s doc: every fs_probe-touching test here must hold it.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let toml = "[target.x86_64-unknown-linux-gnu.build-dependencies]\ncc = \"1.0\"";
        let result = parse_cargo_toml(toml, &test_url()).unwrap();
        assert_eq!(result.dependencies.len(), 1);

        let dep = &result.dependencies[0];
        assert_eq!(dep.name, "cc");
        assert_eq!(dep.version_req, Some("1.0".into()));
        assert_matches!(dep.section, CargoDependencySection::BuildDependencies);
    }

    #[test]
    fn test_parse_target_dependencies_alongside_top_level() {
        // Per `fs_probe::snapshot_guard`'s doc: every fs_probe-touching test here must hold it.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let toml = r#"
[dependencies]
serde = "1.0"

[target.'cfg(unix)'.dependencies]
libc = { version = "0.2", features = ["extra_traits"] }

[target.'cfg(windows)'.dev-dependencies]
winapi = "0.3"

[target.x86_64-unknown-linux-gnu.build-dependencies]
cc = "1.0"
"#;
        let result = parse_cargo_toml(toml, &test_url()).unwrap();
        assert_eq!(result.dependencies.len(), 4);

        let serde = result
            .dependencies
            .iter()
            .find(|d| d.name == "serde")
            .unwrap();
        assert_matches!(serde.section, CargoDependencySection::Dependencies);

        let libc = result
            .dependencies
            .iter()
            .find(|d| d.name == "libc")
            .unwrap();
        assert_eq!(libc.version_req, Some("0.2".into()));
        assert_eq!(libc.features, vec!["extra_traits"]);
        assert_matches!(libc.section, CargoDependencySection::Dependencies);

        let winapi = result
            .dependencies
            .iter()
            .find(|d| d.name == "winapi")
            .unwrap();
        assert_matches!(winapi.section, CargoDependencySection::DevDependencies);

        let cc = result.dependencies.iter().find(|d| d.name == "cc").unwrap();
        assert_matches!(cc.section, CargoDependencySection::BuildDependencies);
    }

    #[test]
    fn test_malformed_toml() {
        // Per `fs_probe::snapshot_guard`'s doc: every fs_probe-touching test here must hold it.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let toml = r#"[dependencies
serde = "1.0"#;
        let result = parse_cargo_toml(toml, &test_url());
        assert!(result.is_err());
    }

    #[test]
    fn test_empty_dependencies() {
        // Per `fs_probe::snapshot_guard`'s doc: every fs_probe-touching test here must hold it.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let toml = r"[dependencies]";
        let result = parse_cargo_toml(toml, &test_url()).unwrap();
        assert_eq!(result.dependencies.len(), 0);
    }

    #[test]
    fn test_position_tracking() {
        // Per `fs_probe::snapshot_guard`'s doc: every fs_probe-touching test here must hold it.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let toml = r#"[dependencies]
serde = "1.0""#;
        let result = parse_cargo_toml(toml, &test_url()).unwrap();
        let dep = &result.dependencies[0];

        assert_eq!(dep.name, "serde");
        assert_eq!(dep.version_req, Some("1.0".into()));

        assert_eq!(dep.name_range.start.line, 1);
        assert_eq!(dep.name_range.start.character, 0);
        assert_eq!(dep.name_range.end.character, 5);
    }

    #[test]
    fn test_name_range_tracking() {
        // Per `fs_probe::snapshot_guard`'s doc: every fs_probe-touching test here must hold it.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let toml = r#"[dependencies]
serde = "1.0"
tokio = { version = "1.0", features = ["full"] }"#;
        let result = parse_cargo_toml(toml, &test_url()).unwrap();

        for dep in &result.dependencies {
            let is_default = dep.name_range.start.line == 0
                && dep.name_range.start.character == 0
                && dep.name_range.end.line == 0
                && dep.name_range.end.character == 0;
            assert!(
                !is_default,
                "name_range should not be default for {}",
                dep.name.as_str()
            );
        }
    }

    #[test]
    fn test_parse_workspace_dependencies() {
        // Per `fs_probe::snapshot_guard`'s doc: every fs_probe-touching test here must hold it.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let toml = r#"
[workspace]
members = ["crates/*"]

[workspace.dependencies]
serde = "1.0"
tokio = { version = "1.0", features = ["full"] }
"#;
        let result = parse_cargo_toml(toml, &test_url()).unwrap();
        assert_eq!(result.dependencies.len(), 2);

        for dep in &result.dependencies {
            assert_matches!(dep.section, CargoDependencySection::WorkspaceDependencies);
        }

        let serde = result.dependencies.iter().find(|d| d.name == "serde");
        assert!(serde.is_some());
        let serde = serde.unwrap();
        assert_eq!(serde.version_req, Some("1.0".into()));
        assert!(
            serde.version_range.is_some(),
            "version_range should be set for serde"
        );

        let tokio = result.dependencies.iter().find(|d| d.name == "tokio");
        assert!(tokio.is_some());
        let tokio = tokio.unwrap();
        assert_eq!(tokio.version_req, Some("1.0".into()));
        assert_eq!(tokio.features, vec!["full"]);
        assert!(
            tokio.version_range.is_some(),
            "version_range should be set for tokio"
        );
    }

    #[test]
    fn test_parse_workspace_and_regular_dependencies() {
        // Per `fs_probe::snapshot_guard`'s doc: every fs_probe-touching test here must hold it.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let toml = r#"
[workspace]
members = ["crates/*"]

[workspace.dependencies]
serde = "1.0"

[dependencies]
tokio = "1.0"
"#;
        let result = parse_cargo_toml(toml, &test_url()).unwrap();
        assert_eq!(result.dependencies.len(), 2);

        let serde = result.dependencies.iter().find(|d| d.name == "serde");
        assert!(serde.is_some());
        assert_matches!(
            serde.unwrap().section,
            CargoDependencySection::WorkspaceDependencies
        );

        let tokio = result.dependencies.iter().find(|d| d.name == "tokio");
        assert!(tokio.is_some());
        assert_matches!(tokio.unwrap().section, CargoDependencySection::Dependencies);
    }

    #[test]
    fn test_find_workspace_root_skips_over_depth_ancestor() {
        // Per `fs_probe::snapshot_guard`'s doc: every fs_probe-touching test here must hold it.
        let _guard = deps_core::fs_probe::snapshot_guard();
        // Directory layout:
        //   <root>/workspace/Cargo.toml        - valid, has [workspace]
        //   <root>/workspace/mid/Cargo.toml     - malicious: over MAX_TOML_NESTING_DEPTH
        //   <root>/workspace/mid/pkg/Cargo.toml - the file actually opened
        // find_workspace_root must skip the malicious ancestor (log + continue)
        // rather than failing the whole parse, and still find the valid
        // workspace root further up.
        let root = tempfile::tempdir().unwrap();
        let workspace_dir = root.path().join("workspace");
        let mid_dir = workspace_dir.join("mid");
        let pkg_dir = mid_dir.join("pkg");
        std::fs::create_dir_all(&pkg_dir).unwrap();

        std::fs::write(
            workspace_dir.join("Cargo.toml"),
            "[workspace]\nmembers = [\"mid/pkg\"]\n",
        )
        .unwrap();

        let malicious = format!("a = {}1{}", "[".repeat(300), "]".repeat(300));
        std::fs::write(mid_dir.join("Cargo.toml"), malicious).unwrap();

        let opened_content = "[dependencies]\nserde = \"1.0\"\n";
        let opened_path = pkg_dir.join("Cargo.toml");
        std::fs::write(&opened_path, opened_content).unwrap();

        let doc_uri = Url::from_file_path(&opened_path).unwrap();
        let result = parse_cargo_toml(opened_content, &doc_uri).unwrap();

        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.workspace_root, Some(workspace_dir));
    }

    /// N1 regression: the merged ancestor walk must **not** stop collecting
    /// `.cargo/config.toml` paths once it finds the workspace root — a config file living
    /// *above* the workspace root (e.g. `~/projects/.cargo/config.toml` over
    /// `~/projects/myrepo/`) is exactly what Cargo itself still consults, and #440 already
    /// shipped that for the alias-resolution path. A naive merge of the workspace-root
    /// search with config discovery would silently regress this already-shipped behavior —
    /// this is the regression gate for that merge, and it fails against a naive
    /// stop-at-workspace-root implementation. The fixture places the config *outside* the
    /// tmpdir workspace directory, since a config placed inside the workspace passes either
    /// way (naive or correct).
    #[test]
    fn test_discover_workspace_config_above_workspace_root_still_resolves() {
        // Per `fs_probe::snapshot_guard`'s doc: every fs_probe-touching test here must hold it.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let root = tempfile::tempdir().unwrap();
        let workspace_dir = root.path().join("workspace");
        std::fs::create_dir_all(&workspace_dir).unwrap();
        std::fs::write(
            workspace_dir.join("Cargo.toml"),
            "[workspace]\nmembers = [\"pkg\"]\n",
        )
        .unwrap();

        // The config file lives at `root/.cargo/config.toml` — an ancestor of
        // `workspace_dir`, but not itself inside it.
        std::fs::create_dir_all(root.path().join(".cargo")).unwrap();
        std::fs::write(
            root.path().join(".cargo/config.toml"),
            "[registries.above-root]\nindex = \"sparse+https://above-root.example\"\n",
        )
        .unwrap();

        let pkg_dir = workspace_dir.join("pkg");
        std::fs::create_dir_all(&pkg_dir).unwrap();
        let manifest_content =
            "[dependencies]\ninternal-crate = { version = \"1.0\", registry = \"above-root\" }\n";
        let manifest_path = pkg_dir.join("Cargo.toml");
        std::fs::write(&manifest_path, manifest_content).unwrap();

        let doc_uri = Url::from_file_path(&manifest_path).unwrap();
        let result = parse_cargo_toml(manifest_content, &doc_uri).unwrap();

        assert_eq!(result.workspace_root, Some(workspace_dir));
        match &result.dependencies[0].source {
            DependencySource::AlternateRegistry { index, .. } => {
                assert_eq!(index, "https://above-root.example");
            }
            other => panic!(
                "expected the above-workspace-root config to resolve the alias, got {other:?}"
            ),
        }
    }

    /// The ancestor walk stops at [`MAX_CONFIG_ANCESTOR_DEPTH`], for both the workspace-root
    /// search and config-path collection — a pathologically deep tree must not do unbounded
    /// work per parse.
    #[test]
    fn test_discover_workspace_stops_at_max_ancestor_depth() {
        // Per `fs_probe::snapshot_guard`'s doc: every fs_probe-touching test here must hold it.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let root = tempfile::tempdir().unwrap();

        // A chain deeper than MAX_CONFIG_ANCESTOR_DEPTH, with a `[workspace]`-carrying
        // `Cargo.toml` at the very top (beyond the cap) that must never be found.
        let mut current = root.path().to_path_buf();
        for i in 0..(MAX_CONFIG_ANCESTOR_DEPTH + 5) {
            current = current.join(format!("d{i}"));
        }
        std::fs::create_dir_all(&current).unwrap();

        std::fs::write(
            root.path().join("Cargo.toml"),
            "[workspace]\nmembers = [\"*\"]\n",
        )
        .unwrap();

        let opened_content = "[dependencies]\nserde = \"1.0\"\n";
        let opened_path = current.join("Cargo.toml");
        std::fs::write(&opened_path, opened_content).unwrap();

        let doc_uri = Url::from_file_path(&opened_path).unwrap();
        let result = parse_cargo_toml(opened_content, &doc_uri).unwrap();

        assert_eq!(
            result.workspace_root, None,
            "a workspace root beyond MAX_CONFIG_ANCESTOR_DEPTH must not be found"
        );
    }

    /// An ancestor `Cargo.toml` over [`deps_core::MAX_CACHED_FILE_BYTES`] must be skipped
    /// during workspace-root discovery via the cheap `stat`-based size pre-filter, which
    /// rejects it before `deps_core::fs_probe::read_to_string_capped` is even called — this
    /// proves the CWE-400 (uncontrolled resource consumption) rejection path, not the
    /// TOCTOU-closing property of the capped read itself (both `read_to_string` and
    /// `read_to_string_capped` would pass this test identically, since the pre-filter is
    /// what actually stops the read here). The bound on the read call itself is proven
    /// independently by `deps_core::fs_probe::tests::read_to_string_capped_rejects_content_over_cap`.
    #[test]
    fn test_discover_workspace_skips_oversized_ancestor_cargo_toml() {
        let root = tempfile::tempdir().unwrap();

        // A chain deeper than MAX_CONFIG_ANCESTOR_DEPTH, so the depth cap stops the walk
        // inside this tempdir — never escaping into the real filesystem's ancestry, which
        // could make the read-count assertion below flaky.
        let mut current = root.path().to_path_buf();
        for i in 0..(MAX_CONFIG_ANCESTOR_DEPTH + 5) {
            current = current.join(format!("d{i}"));
        }
        std::fs::create_dir_all(&current).unwrap();

        // Sparse file, large enough to exceed the cap without allocating real disk space.
        let oversized_manifest = current
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("Cargo.toml");
        let file = std::fs::File::create(&oversized_manifest).unwrap();
        file.set_len(deps_core::MAX_CACHED_FILE_BYTES + 1).unwrap();
        drop(file);

        let opened_content = "[dependencies]\nserde = \"1.0\"\n";
        let opened_path = current.join("Cargo.toml");
        std::fs::write(&opened_path, opened_content).unwrap();
        let doc_uri = Url::from_file_path(&opened_path).unwrap();

        let _guard = deps_core::fs_probe::snapshot_guard();
        let (_, reads_before) = deps_core::fs_probe::snapshot();
        let discovery = discover_workspace(&doc_uri).unwrap();
        let (_, reads_after) = deps_core::fs_probe::snapshot();

        assert_eq!(
            discovery.workspace_root, None,
            "an oversized ancestor Cargo.toml must never be treated as the workspace root"
        );
        assert_eq!(
            reads_after - reads_before,
            1,
            "expected exactly one read: the opened document's own directory Cargo.toml — the \
             oversized ancestor two levels up must be rejected by the stat-based pre-filter \
             without ever being opened for a read"
        );
    }

    /// P1 (plan-1b §4 Performance/M4, flagged missing by the tester validator): the real
    /// bound on the merged ancestor walk is "at most two stats per ancestor directory,
    /// capped at MAX_CONFIG_ANCESTOR_DEPTH" — verified here by actually counting `stat`
    /// calls (via `deps_core::fs_probe`), not merely asserting the depth cap holds.
    /// Uses a purely synthetic chain deeper than the cap, with no `Cargo.toml`/
    /// `.cargo/config.toml` anywhere in it, so neither search ever short-circuits before the
    /// cap — pinning the count to exactly `2 * MAX_CONFIG_ANCESTOR_DEPTH` regardless of the
    /// real filesystem's ancestry above the tempdir.
    #[test]
    fn test_discover_workspace_stats_at_most_two_per_ancestor() {
        let root = tempfile::tempdir().unwrap();
        let mut current = root.path().to_path_buf();
        for i in 0..(MAX_CONFIG_ANCESTOR_DEPTH + 5) {
            current = current.join(format!("d{i}"));
        }
        std::fs::create_dir_all(&current).unwrap();

        let opened_content = "[dependencies]\nserde = \"1.0\"\n";
        let opened_path = current.join("Cargo.toml");
        std::fs::write(&opened_path, opened_content).unwrap();
        let doc_uri = Url::from_file_path(&opened_path).unwrap();

        // Calls `discover_workspace` directly, not `parse_cargo_toml` — bounds the merged
        // ancestor walk itself, independent of the downstream config resolution's own
        // (unrelated) `$CARGO_HOME/config.toml` stat.
        let _guard = deps_core::fs_probe::snapshot_guard();
        let (stats_before, _) = deps_core::fs_probe::snapshot();
        let discovery = discover_workspace(&doc_uri).unwrap();
        let (stats_after, _) = deps_core::fs_probe::snapshot();

        assert_eq!(discovery.workspace_root, None);
        assert_eq!(
            stats_after - stats_before,
            2 * MAX_CONFIG_ANCESTOR_DEPTH,
            "expected exactly two stats per ancestor for all MAX_CONFIG_ANCESTOR_DEPTH levels"
        );
    }

    /// #836 item 4: a genuine I/O error reading an ancestor `Cargo.toml` (as opposed to the
    /// size-cap/nesting-depth rejections, which already warned) must not be silently dropped.
    #[cfg(unix)]
    #[test]
    fn test_discover_workspace_logs_warn_on_unreadable_ancestor_cargo_toml() {
        use std::os::unix::fs::PermissionsExt;

        let _guard = deps_core::fs_probe::snapshot_guard();

        let root = tempfile::tempdir().unwrap();
        let project_dir = root.path().join("proj");
        std::fs::create_dir_all(&project_dir).unwrap();

        let opened_content = "[dependencies]\nserde = \"1.0\"\n";
        let opened_path = project_dir.join("Cargo.toml");
        std::fs::write(&opened_path, opened_content).unwrap();
        let doc_uri = Url::from_file_path(&opened_path).unwrap();

        let unreadable_manifest = root.path().join("Cargo.toml");
        std::fs::write(&unreadable_manifest, "[workspace]\nmembers = [\"proj\"]\n").unwrap();
        let mut perms = std::fs::metadata(&unreadable_manifest)
            .unwrap()
            .permissions();
        perms.set_mode(0o000);
        std::fs::set_permissions(&unreadable_manifest, perms.clone()).unwrap();

        let output = deps_core::test_util::capture_tracing_output(|| {
            discover_workspace(&doc_uri).unwrap();
        });

        // Restore permissions so the tempdir can clean itself up.
        perms.set_mode(0o644);
        let _ = std::fs::set_permissions(&unreadable_manifest, perms);

        assert!(
            output.contains(
                "skipping ancestor Cargo.toml during workspace root discovery: read failed"
            ),
            "expected a warn log for the unreadable ancestor Cargo.toml, got: {output:?}"
        );
        assert!(
            output.contains(&unreadable_manifest.display().to_string()),
            "expected the warn log to include the unreadable ancestor's path, got: {output:?}"
        );
    }

    /// #1240: a duplicate table whose name is credential-shaped, in an *ancestor* Cargo.toml
    /// consulted during workspace-root discovery, must not leak the credential into the
    /// `tracing::warn!` this function logs — a separate site from `parse_cargo_toml`'s own.
    #[test]
    fn test_discover_workspace_redacts_credential_in_ancestor_cargo_toml_parse_error() {
        let _guard = deps_core::fs_probe::snapshot_guard();

        let root = tempfile::tempdir().unwrap();
        let project_dir = root.path().join("proj");
        std::fs::create_dir_all(&project_dir).unwrap();

        let opened_content = "[dependencies]\nserde = \"1.0\"\n";
        let opened_path = project_dir.join("Cargo.toml");
        std::fs::write(&opened_path, opened_content).unwrap();
        let doc_uri = Url::from_file_path(&opened_path).unwrap();

        let malformed_manifest = root.path().join("Cargo.toml");
        std::fs::write(
            &malformed_manifest,
            "[\"https://svcacct:ghp_SUPERSECRETTOKEN123@pkg.internal.corp/x\"]\na = 1\n[\"https://svcacct:ghp_SUPERSECRETTOKEN123@pkg.internal.corp/x\"]\nb = 2\n",
        )
        .unwrap();

        let output = deps_core::test_util::capture_tracing_output(|| {
            discover_workspace(&doc_uri).unwrap();
        });

        assert!(!output.contains("ghp_SUPERSECRETTOKEN123"));
        assert!(!output.contains("svcacct"));
        assert!(output.contains("pkg.internal.corp"));
    }

    use deps_core::test_util::reported;

    #[test]
    fn test_non_string_non_table_entries_are_reported() {
        let result = parse_cargo_toml(
            "[dependencies]\nserde = 5\ntokio = true\nlog = \"0.4\"\n",
            &deps_core::test_util::test_uri("/p/Cargo.toml"),
        )
        .unwrap();

        assert_eq!(result.dependencies.len(), 1);
        let mut keys: Vec<_> = reported(&result);
        keys.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(
            keys,
            [
                (
                    "serde".to_owned(),
                    deps_core::InvalidDeclarationReason::UnsupportedValue
                ),
                (
                    "tokio".to_owned(),
                    deps_core::InvalidDeclarationReason::UnsupportedValue
                ),
            ]
        );
    }

    /// #2283: unsupported-value declarations at the cap must not displace a valid dependency.
    #[test]
    fn test_invalid_declarations_at_cap_do_not_displace_dependency() {
        let mut toml = String::from("[dependencies]\n");
        for i in 0..deps_core::MAX_DEPENDENCIES_PER_DOCUMENT {
            toml.push_str(&format!("a{i:06} = 5\n"));
        }
        toml.push_str("zvalid = \"1.0\"\n");

        let result = parse_cargo_toml(&toml, &test_url()).unwrap();

        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name.as_str(), "zvalid");
        assert_eq!(
            deps_core::ParseResult::invalid_declarations(&result).len(),
            deps_core::MAX_DEPENDENCIES_PER_DOCUMENT
        );
    }
}
