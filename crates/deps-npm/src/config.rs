//! `.npmrc` discovery and `registry`/`@scope:registry` resolution.
//!
//! Resolves a dependency's npm registry the way npm itself does — a top-level `registry=`
//! override for unscoped dependencies, or an `@scope:registry=` entry for a scoped
//! dependency's own scope — by reading the same two-tier `.npmrc` hierarchy npm consults:
//! the project tier (walked from the opened `package.json`'s directory up to the filesystem
//! root, mirroring `deps-cargo`'s `.cargo/config.toml` ancestor walk) and the user tier
//! (`~/.npmrc`). The project tier also reads the routes of `.yarnrc.yml`, `pnpm-workspace.yaml`
//! and `bunfig.toml` (see `manager_config`). The files named by `NPM_CONFIG_USERCONFIG`,
//! `NPM_CONFIG_GLOBALCONFIG` (any letter case), `$NPM_CONFIG_PREFIX/etc/npmrc`,
//! `$PREFIX/etc/npmrc`, the `prefix=`/`globalconfig=` keys of an operator user file and, on
//! Windows, `%APPDATA%\npm\etc\npmrc` are read as user tier (#2536, #2545). The global file npm
//! derives from the `node` and `npm` executables on `PATH` (the builtin npmrc and the default
//! prefix) is read as **project tier**, because `PATH` can lead into the workspace; see
//! `global`. While a package manager script runs (`ScriptContext`), the `npm_config_*` path
//! variables name paths the project's own `.npmrc` chose, so their files are project tier too and
//! nothing they name is followed. When none of these locates the global file, a warning is logged once per process
//! and lookups continue without it.
//!
//! # Security model (read before touching this module)
//!
//! A workspace's own `.npmrc` is attacker-controlled the moment a hostile repository is
//! cloned and opened — this LSP parses on file open, before any build ever runs. Phase 1
//! carries **no** authentication at all (spec Out of Scope), which closes the credential
//! half of the threat model this module would otherwise have to solve, but two things still
//! apply:
//!
//! - **No auth-shaped key is ever parsed** (FR-013/NFR-001). `parse_npmrc_raw` recognizes
//!   exactly two key shapes — `registry` and `@<scope>:registry` — and skips every other
//!   line outright. There is no `HashMap<String, String>` "everything else" table anywhere
//!   in this module for an `_authToken`/`_auth`/`_password`/`_authIdent`/`always-auth`/
//!   `//host/:_*` value to land in even accidentally. This is a structural guarantee, not a
//!   runtime filter — verified by this module's own NFR-001 test.
//! - **A literal `user:pass@`/`user@` userinfo component or query-string credential written
//!   directly in a `registry=`/`@scope:registry=` value is redacted before it can leak** (M1
//!   fix, mirroring `deps-pypi`'s own M1, extended by #767 S2b). No `${VAR}` expansion is
//!   needed for this case — a hostile `.npmrc` can write the credential straight into the raw
//!   value — so `resolve_entry` redacts it (see
//!   [`deps_core::net_policy::RedactedUrl`]) before it ever reaches a `tracing::warn!`
//!   call or [`InvalidEntry::raw`], which [`NpmConfig::resolve_source_for`] can surface as
//!   [`DependencySource::CustomRegistry`]'s `url` in hover/diagnostics text.
//! - **Internal-network reachability (SSRF-adjacent).** Every candidate is classified by the
//!   URL-alone trust rule shared with Go, NuGet and Swift (spec 084): a URL equal to one the
//!   user's own `~/.npmrc` declares (after `${VAR}` expansion, whichever tier declared it in this
//!   workspace) is [`deps_core::net_policy::RegistryTrust::Trusted`] and skips the workspace
//!   policy; every other URL is checked against the live
//!   [`deps_core::net_policy::RegistryAccessPolicy`] and fetched over the guarded egress.
//!   Equality is per URL, so a repository cannot borrow trust for a different path on the same
//!   host.
//! - **`${VAR}` expansion is tier-gated (issue #1420, amending FR-007).** Unlike the rest of
//!   this module's policy-symmetric tiers, `${VAR}` expansion reads the *server's own process
//!   environment* — a project-tier value is attacker-controlled the instant a hostile
//!   repository is cloned, so a hostile `.npmrc` could otherwise name an arbitrary environment
//!   variable and have that value embedded into a URL this server then fetches, exfiltrating
//!   it to an attacker-chosen host. `resolve_entry` therefore rejects any project-tier value
//!   containing `${` outright, before expansion ever runs (fail-closed, no partial
//!   interpolation carve-out); only the user tier (`~/.npmrc`) ever expands `${VAR}`.
//!
//! See `specs/032-npm-npmrc-registry-support/spec.md` FR-001–FR-014 and
//! `specs/032-npm-npmrc-registry-support/plan.md` §1/§3/§6 for the design review this module
//! implements.

mod global;

use std::cell::Cell;
use std::collections::{BTreeSet, HashMap};
use std::path::Path;
use std::sync::Arc;

use crate::types::NpmRegistryEntry;
use deps_core::config_dedupe::OperatorFiles;
use deps_core::config_trust::{
    self, ConfigTier, EnvPath, EnvVarSyntax, OperatorEnvName, OperatorEnvValue, OperatorEnvVar,
    OperatorPath, ScriptContext,
};
use deps_core::net_policy::{
    BlockedHost, BlockedHostReason, DeclaredRegistry, EnvSource, IndexUrlError, OperatorRegistries,
    ProcessEnv, RedactedUrl, RegistryAccessPolicy, RegistryRejectionClassifier,
    RegistryRejectionReason, RegistryUrlKind, RejectionOutcome, ValidatedRegistryUrl,
    WorkspaceRegistryAccess,
};
use deps_core::parser::DependencySource;
use deps_core::policy_config::{AtomicToggle, NativeCooldownMode};
use deps_core::{BlockedSourceClass, EcosystemId, PackageName, RejectedSourceClass};

/// Why a candidate `registry=`/`@scope:registry=` value failed [`NpmRegistryIndex::new`]'s
/// validation, or why expansion of a `${VAR}` placeholder inside it failed (FR-007).
#[non_exhaustive]
#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum NpmRegistryIndexError {
    /// Not a valid URL, wrong scheme, userinfo present, or a policy-blocked host — see
    /// [`IndexUrlError`].
    #[error(transparent)]
    Url(#[from] IndexUrlError),
    /// A `${VAR}` placeholder in the value names an environment variable that is not set
    /// (FR-007) — the whole value is invalid, never fetched as the literal
    /// `${VAR}`-containing string.
    #[error("environment variable {0:?} referenced in registry value is not set")]
    UndefinedEnvVar(String),
    /// A project-tier `.npmrc` value contains a `${VAR}` placeholder (issue #1420,
    /// amending FR-007). `${VAR}` expansion reads the *server's* process environment, so a
    /// project-tier file — attacker-controlled the instant a hostile repository is cloned —
    /// could otherwise choose an arbitrary environment variable and have its value embedded
    /// into a URL the server then fetches, exfiltrating that variable's contents to an
    /// attacker-chosen host. Expansion is therefore permitted only for the user tier
    /// (`~/.npmrc`), which is not attacker-controlled the way a cloned repository is.
    #[error("${{VAR}} expansion is not permitted in a project-tier .npmrc value")]
    ExpansionNotAllowedInProjectTier,
}

impl From<config_trust::EnvExpansionError> for NpmRegistryIndexError {
    fn from(error: config_trust::EnvExpansionError) -> Self {
        match error {
            config_trust::EnvExpansionError::UndefinedVar { name } => Self::UndefinedEnvVar(name),
            config_trust::EnvExpansionError::NotAllowedInProjectTier => {
                Self::ExpansionNotAllowedInProjectTier
            }
        }
    }
}

impl BlockedHostReason for NpmRegistryIndexError {
    fn blocked_host(&self) -> Option<BlockedHost> {
        match self {
            Self::Url(e) => e.blocked_host(),
            Self::UndefinedEnvVar(_) | Self::ExpansionNotAllowedInProjectTier => None,
        }
    }
}

/// Classifies every [`NpmRegistryIndexError`] variant except `BlockedHost` (already covered
/// by [`BlockedHostReason`] above) so [`NpmConfig::rejected_reason_for`] can surface a
/// diagnostic for a rejected `.npmrc` entry regardless of *why* it was rejected — previously
/// only a `BlockedHost` rejection produced any user-visible feedback; every other reason
/// (`InvalidUrl`, `NotHttps`, `UserInfoPresent`, `UndefinedEnvVar`,
/// `ExpansionNotAllowedInProjectTier`) silently dropped the affected dependency from the fetch
/// queue with no trace beyond a `tracing::warn!` (#1438).
impl RegistryRejectionClassifier for NpmRegistryIndexError {
    fn rejection_reason(&self) -> RejectionOutcome {
        match self {
            Self::Url(e) => e.rejection_reason(),
            Self::UndefinedEnvVar(_) => {
                RejectionOutcome::Reject(RegistryRejectionReason::UndefinedEnvVar)
            }
            Self::ExpansionNotAllowedInProjectTier => {
                RejectionOutcome::Reject(RegistryRejectionReason::EnvVarExpansionNotPermitted)
            }
        }
    }
}

/// [`deps_core::net_policy::RegistryUrlKind`] marker selecting npm's validation rules for
/// [`NpmRegistryIndex`] (issue #959).
pub enum NpmRegistryIndexKind {}

impl deps_core::net_policy::private::Sealed for NpmRegistryIndexKind {}

impl RegistryUrlKind for NpmRegistryIndexKind {
    const ECOSYSTEM: EcosystemId = EcosystemId::Npm;
    const REJECT_QUERY_FRAGMENT: bool = false;
    type Error = NpmRegistryIndexError;
}

/// A validated, normalized npm registry index URL.
///
/// `https`-only (the sole carve-out is a `cfg(test)`/`test-util`-only `http` loopback host),
/// no userinfo, and `classify_host`/[`RegistryAccessPolicy`]-gated. Carries no trust: the trust
/// the URL-alone rule gave a resolved entry lives in [`DeclaredNpmRegistry`].
///
/// Normalized so `https://npm.pkg.github.com/` and `https://npm.pkg.github.com` produce the
/// **same** [`Self::as_str`] output — one router entry, not two, and no doubled slash when a
/// caller splices a package path onto it (`{base}/{name}`). An alias of the shared
/// [`deps_core::net_policy::ValidatedRegistryUrl`] (issue #959) — see that type's docs for the
/// implementation every ecosystem's validated-URL newtype now shares.
///
/// # Examples
///
/// ```
/// use deps_core::net_policy::RegistryAccessPolicy;
/// use deps_npm::config::NpmRegistryIndex;
///
/// let policy = RegistryAccessPolicy::default();
/// assert!(NpmRegistryIndex::new("https://npm.pkg.github.com", &policy).is_ok());
/// assert!(NpmRegistryIndex::new("http://npm.pkg.github.com", &policy).is_err());
/// assert!(NpmRegistryIndex::new("https://user:pass@npm.example", &policy).is_err());
/// ```
pub type NpmRegistryIndex = ValidatedRegistryUrl<NpmRegistryIndexKind>;

/// A resolved `registry=`/`@scope:registry=` index together with the trust the URL-alone rule
/// gave it (spec 084).
pub type DeclaredNpmRegistry = DeclaredRegistry<NpmRegistryIndexKind>;

/// A `registry=`/`@scope:registry=` entry that was present in `.npmrc` but unusable.
///
/// Invalid URL, non-https, an undefined `${VAR}`, or policy-blocked. Carries the raw value
/// as written (never the expanded form, and with any literal userinfo/query string
/// redacted — see [`deps_core::net_policy::RedactedUrl`]) so
/// [`NpmConfig::resolve_source_for`] can build [`DependencySource::CustomRegistry`] and so a
/// warning can name what the user actually wrote, never an expanded-but-rejected value that
/// could leak an environment variable's contents into the log, and never a literal credential
/// the user wrote directly in `.npmrc`.
///
/// An alias of the shared [`deps_core::net_policy::InvalidEntry`] (issue #959). Output-only: a
/// caller builds one only via [`deps_core::net_policy::InvalidEntry::new`]/
/// [`deps_core::net_policy::InvalidEntry::logged`], never a struct literal.
pub type InvalidEntry = deps_core::net_policy::InvalidEntry<NpmRegistryIndexError>;

/// The merged, resolved view of a workspace's `.npmrc` hierarchy (project tier overrides
/// user tier). A plain lookup table with one resolution method — mirrors `deps-cargo`'s
/// `CargoConfig`.
#[derive(Debug, Default)]
pub struct NpmConfig {
    /// The top-level `registry=` override (FR-003), if any entry (valid or not) was found.
    registry: Option<Result<DeclaredNpmRegistry, InvalidEntry>>,
    /// `@scope:registry=` entries (FR-004), keyed by the scope **including** its leading
    /// `@`, byte-exact as written in `.npmrc` — no case folding. This matches npm's own
    /// literal `@${scope}:registry` key lookup: npm lowercases *package names* at publish
    /// time but never case-folds `.npmrc` keys, so folding here would resolve a registry npm
    /// itself would not.
    scoped_registries: HashMap<String, Result<DeclaredNpmRegistry, InvalidEntry>>,
    /// A file or variable that could declare a route was there but could not be read.
    undetermined: bool,
}

impl NpmConfig {
    /// Resolves `package_name` straight to its final [`DependencySource`] (spec FR-003–006).
    ///
    /// - FR-004 > FR-003: a matching `@scope:registry=` entry — valid or not — wins outright
    ///   over the top-level `registry=` override for that dependency.
    /// - FR-005: no matching entry at all -> [`DependencySource::Registry`] (public default),
    ///   or [`DependencySource::UnresolvedRepository`] while [`Self::is_undetermined`].
    /// - FR-006/FR-007/FR-008: a matching entry that is present but invalid, unexpandable, or
    ///   policy-blocked -> [`DependencySource::CustomRegistry`] — never a silent fall back to
    ///   [`DependencySource::Registry`] (the #248 regression class this closes for npm).
    #[must_use]
    pub fn resolve_source_for(&self, package_name: &PackageName) -> DependencySource {
        self.resolve_for(package_name).0
    }

    /// [`Self::resolve_source_for`] plus the `.npmrc` entry that produced the source: the one
    /// copy of the scope-over-top-level branching. `None` means no entry applied.
    #[must_use]
    pub fn resolve_for(
        &self,
        package_name: &PackageName,
    ) -> (DependencySource, Option<NpmRegistryEntry>) {
        let route = if let Some(scope) = scope_of(package_name.as_str())
            && let Some(result) = self.scoped_registries.get(scope)
        {
            route_from_result(result, NpmRegistryEntry::Scope)
        } else {
            match &self.registry {
                Some(result) => route_from_result(result, NpmRegistryEntry::TopLevel),
                None => (DependencySource::Registry, None),
            }
        };
        // An unread file may name another registry, so the public one is not assumed.
        if self.undetermined && route.0 == DependencySource::Registry {
            return (DependencySource::UnresolvedRepository, None);
        }
        route
    }

    /// Whether a scope beginning with `partial` (with its `@`) has a registry of its own, so a
    /// partly typed scope may belong to it.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_npm::config::NpmConfig;
    ///
    /// assert!(!NpmConfig::default().routes_scope_starting("@acm"));
    /// ```
    #[must_use]
    pub fn routes_scope_starting(&self, partial: &str) -> bool {
        self.scoped_registries
            .keys()
            .any(|scope| scope.starts_with(partial))
    }

    /// Whether a file or variable that could declare a route was there but could not be read, so
    /// [`Self::resolve_source_for`] never answers the public registry.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_npm::config::NpmConfig;
    ///
    /// assert!(!NpmConfig::default().is_undetermined());
    /// ```
    #[must_use]
    pub const fn is_undetermined(&self) -> bool {
        self.undetermined
    }

    /// Mirrors [`Self::resolve_source_for`]'s exact branching (scoped entry wins over the
    /// top-level override), but reports whether the entry that resolution used was rejected
    /// specifically because its host is blocked by the current
    /// `registries.workspace_registries` policy — and if so, the blocked
    /// [`deps_core::net_policy::HostClass`], the raw `registry=`/`@scope:registry=` value as
    /// written, and a declaration key identifying *which* `.npmrc` field produced it
    /// (`"top-level"` or `"scope:<@scope>"`) (#925: so the block surfaces as a diagnostic
    /// instead of only a `tracing::warn!`). `None` for every other outcome (no entry, a valid
    /// entry, or an entry invalid for a different reason).
    ///
    /// The declaration key is never the raw value itself (code-review correctness fix): a
    /// top-level `registry=` and an unrelated `@scope:registry=` can both be blocked to the
    /// *same* URL, and a diagnostic deduper keying on value alone would silently drop one of
    /// the two independently-declared blocks — see
    /// `deps_core::ecosystem::ParseResult::blocked_registries`'s own doc.
    #[must_use]
    pub fn blocked_class_for(&self, package_name: &PackageName) -> Option<BlockedSourceClass> {
        if let Some(scope) = scope_of(package_name.as_str())
            && let Some(result) = self.scoped_registries.get(scope)
        {
            let (block, raw_value) = result.as_ref().err().and_then(InvalidEntry::blocked_host)?;
            return Some(BlockedSourceClass {
                block,
                raw_value,
                declaration_key: format!("scope:{scope}"),
            });
        }
        let (block, raw_value) = self
            .registry
            .as_ref()?
            .as_ref()
            .err()
            .and_then(InvalidEntry::blocked_host)?;
        Some(BlockedSourceClass {
            block,
            raw_value,
            declaration_key: "top-level".to_string(),
        })
    }

    /// [`Self::blocked_class_for`]'s counterpart for every rejection reason *other* than a
    /// policy-blocked host (#1438) — same branching, same declaration-key convention, but
    /// reports whether the entry that resolution used was rejected as an invalid URL,
    /// non-https, carrying userinfo, an undefined `${VAR}`, or a disallowed `${VAR}`
    /// expansion. `None` for every other outcome (no entry, a valid entry, or a
    /// blocked-host rejection, which [`Self::blocked_class_for`] already reports).
    #[must_use]
    pub fn rejected_reason_for(&self, package_name: &PackageName) -> Option<RejectedSourceClass> {
        if let Some(scope) = scope_of(package_name.as_str())
            && let Some(result) = self.scoped_registries.get(scope)
        {
            let (reason, raw_value) = result
                .as_ref()
                .err()
                .and_then(InvalidEntry::rejection_reason)?;
            return Some(RejectedSourceClass {
                reason,
                raw_value,
                declaration_key: format!("scope:{scope}"),
            });
        }
        let (reason, raw_value) = self
            .registry
            .as_ref()?
            .as_ref()
            .err()
            .and_then(InvalidEntry::rejection_reason)?;
        Some(RejectedSourceClass {
            reason,
            raw_value,
            declaration_key: "top-level".to_string(),
        })
    }

    /// Every successfully resolved [`DeclaredNpmRegistry`] this config carries (the top-level
    /// override plus every scoped entry), deduplicated by its URL — fed to
    /// `NpmRegistry::register_alternate` at parse time. An invalid/unresolved entry contributes
    /// nothing here: there is no client to register for it.
    #[must_use]
    pub fn resolved_registries(&self) -> Vec<DeclaredNpmRegistry> {
        let mut seen = std::collections::HashSet::new();
        self.registry
            .iter()
            .chain(self.scoped_registries.values())
            .filter_map(|result| result.as_ref().ok())
            .filter(|index| !crate::registry::is_public_registry(index.as_str()))
            .filter(|index| seen.insert(index.as_str().to_string()))
            .cloned()
            .collect()
    }
}

/// Maps one resolved `.npmrc` entry to its source and the entry that produced it.
///
/// A validated entry that is the public registry itself (#1953) is plain
/// [`DependencySource::Registry`] with no entry, keeping "entry is `Some`" equivalent to "a
/// non-public route". A rejected entry never reaches that arm, so a blocked or invalid
/// `registry=` still fails closed.
fn route_from_result(
    result: &Result<DeclaredNpmRegistry, InvalidEntry>,
    entry: NpmRegistryEntry,
) -> (DependencySource, Option<NpmRegistryEntry>) {
    match result {
        Ok(index) if crate::registry::is_public_registry(index.as_str()) => {
            (DependencySource::Registry, None)
        }
        Ok(index) => (
            DependencySource::AlternateRegistry {
                index: index.as_str().to_string(),
                mirrors_public_registry: false,
            },
            Some(entry),
        ),
        Err(invalid) => (
            DependencySource::CustomRegistry {
                url: invalid.raw.to_string(),
            },
            Some(entry),
        ),
    }
}

/// The scope (including its leading `@`) of a package name, e.g. `"@myorg"` for
/// `"@myorg/pkg"`. `None` for an unscoped name.
fn scope_of(name: &str) -> Option<&str> {
    name.split_once('/')
        .map(|(scope, _)| scope)
        .filter(|scope| scope.starts_with('@'))
}

/// One `.npmrc` file's raw (unvalidated, unexpanded), recognized entries — see
/// [`parse_npmrc_raw`]'s doc for exactly which keys this can ever contain.
#[derive(Debug, Default, Clone)]
struct RawNpmrc {
    registry: Option<String>,
    scoped: HashMap<String, String>,
    /// `prefix=`, unquoted: moves the global `etc/npmrc`. Honoured only for operator files and
    /// the builtin npmrc, never for a project-tier file.
    prefix: Option<String>,
    /// `globalconfig=`, unquoted: replaces the global file. Same provenance rule as `prefix`.
    globalconfig: Option<String>,
    /// The release-age window of this file, interpreted once per parse so a malformed value
    /// warns once per file change rather than once per `package.json` parse (spec 099).
    native: Option<crate::native::Settings>,
    /// The file could not be parsed, so a route it declares may be missing.
    malformed: bool,
}

/// The release-age entries of one `.npmrc` file (spec 099): `min-release-age`, `before` and
/// `min-release-age-exclude`, raw and unvalidated; [`crate::native`] interprets them.
#[derive(Debug, Default)]
pub(crate) struct NpmrcNative {
    pub(crate) min_release_age: Option<String>,
    pub(crate) before: Option<String>,
    pub(crate) exclude: Vec<String>,
}

/// Removes one pair of matching quotes around `value`, as npm's ini reader does.
fn unquote(value: &str) -> &str {
    ['"', '\'']
        .into_iter()
        .find_map(|quote| value.strip_circumfix(quote, quote))
        .unwrap_or(value)
}

/// Parses one `.npmrc` file's content into its raw, unvalidated `registry`/
/// `@scope:registry` entries.
///
/// **Recognizes exactly seven key shapes** — `registry`, `@<scope>:registry`, the two
/// path keys `prefix` and `globalconfig` (#2545, which only name an `etc/npmrc` or a global file,
/// and are used for operator files and the builtin npmrc alone) and the three
/// release-age keys `min-release-age`, `before` and `min-release-age-exclude` (spec 099, read
/// only into [`crate::native::Settings`]) — and skips every other line outright, including every
/// auth-shaped key (`_authToken`, `_auth`, `_password`, `_authIdent`, `always-auth`, any
/// `//<host>/:_*` scoped-credential key) and every other npm config setting. This is the
/// structural half of FR-013/NFR-001: there is no code path in this function that can produce a
/// value for anything but those key shapes.
///
/// Grammar (FR-001): npm's own `.npmrc` INI-like format — `key=value` or `key = value` one
/// per line, `#`/`;` as full-line comment markers, blank lines ignored. A line with no `=` is
/// skipped with a `tracing::warn!` naming `path` and the line's 1-based `line_number`, never
/// its content — a line missing `=` cannot yet be known to be auth-shaped or not, so the raw
/// text must never reach logs. A line with a recognized-shape `=` but an unrecognized key
/// (anything but `registry`/`@<scope>:registry`) is skipped silently, with no log at all —
/// this is the common case (every real npm config setting other than the registry entries
/// this function cares about) and logging it would be noise, not a diagnostic. Every other
/// valid line still applies.
fn parse_npmrc_raw(path: &Path, content: &str) -> RawNpmrc {
    let mut out = RawNpmrc::default();
    let mut native = NpmrcNative::default();
    for (line_number, line) in content.lines().enumerate() {
        let line_number = line_number + 1;
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            tracing::warn!(
                path = %path.display(),
                line_number,
                "skipping malformed .npmrc line: no '='"
            );
            continue;
        };
        let key = key.trim();
        let value = value.trim();

        if key == "registry" {
            out.registry = Some(value.to_string());
        } else if let Some(scope) = key
            .strip_suffix(":registry")
            .filter(|scope| scope.starts_with('@'))
        {
            out.scoped.insert(scope.to_string(), value.to_string());
        } else if key == "prefix" {
            out.prefix = Some(unquote(value).to_owned());
        } else if key == "globalconfig" {
            out.globalconfig = Some(unquote(value).to_owned());
        } else if key == "min-release-age" {
            native.min_release_age = Some(unquote(value).to_owned());
        } else if key == "before" {
            native.before = Some(unquote(value).to_owned());
        } else if key == "min-release-age-exclude" || key == "min-release-age-exclude[]" {
            native.exclude.push(unquote(value).to_owned());
        }
        // Every other key (including every auth-shaped one) is deliberately ignored — see
        // this function's doc.
    }
    out.native = crate::native::settings_from_npmrc(path, &native);
    out
}

/// A raw `.npmrc` value paired with the tier it was read from, as [`resolve_with_home`]
/// collects before calling [`resolve_entry`] — a named pair rather than a positional
/// `(String, ConfigTier)` tuple, matching this project's preference for concrete types over
/// positional data at call sites.
struct TieredRawValue {
    raw: String,
    tier: ConfigTier,
}

/// The user-tier files, in precedence order. Bun's global file is `.bunfig.toml`.
const USER_CONFIG_FILES: [&str; 4] = [".npmrc", ".yarnrc.yml", ".yarnrc", ".bunfig.toml"];

/// Files in the home directory that no manager treats as user configuration.
const HOME_PROJECT_FILES: [&str; 2] = ["bunfig.toml", "pnpm-workspace.yaml"];

/// A parsed config file and the tier its values are trusted at.
type TieredFile = (Arc<RawNpmrc>, ConfigTier);

fn default_routes(files: &[TieredFile]) -> impl Iterator<Item = (&String, ConfigTier)> + Clone {
    files
        .iter()
        .filter_map(|(file, tier)| Some((file.registry.as_ref()?, *tier)))
}

/// The first value naming something other than the public registry, else the first.
fn preferred<'a>(
    values: impl Iterator<Item = (&'a String, ConfigTier)> + Clone,
) -> Option<TieredRawValue> {
    values
        .clone()
        .find(|(raw, _)| !crate::registry::is_public_registry(raw))
        .or_else(|| values.clone().next())
        .map(|(raw, tier)| TieredRawValue {
            raw: raw.clone(),
            tier,
        })
}

/// Expands and validates one raw `.npmrc` value, producing the [`NpmConfig`] entry FR-006's
/// fail-closed state needs on failure — a `tracing::warn!` naming the **raw**, unexpanded
/// value either way (an expanded-but-rejected value must never leak an environment
/// variable's contents into the log), with any literal `user:pass@`/`user@` userinfo and any
/// query string/fragment written directly in that raw value stripped first (M1 fix, extended
/// by #767 S2a/S2b, structurally enforced by #789's [`deps_core::net_policy::RedactedUrl`]) —
/// a hostile `.npmrc` can
/// write a credential straight into `registry=`/`@scope:registry=` with no `${VAR}` expansion
/// involved, whether as userinfo or as a query parameter.
///
/// Passes the `${VAR}`-expanded value as
/// [`deps_core::net_policy::OperatorRegistries::classify`]'s `candidate` and the
/// original, unexpanded `raw` as its `raw_for_log` — an earlier revision logged the
/// pre-expansion form more permissively, on the theory that it could only ever spell a
/// placeholder like `${VAR}`, never a real secret, but that assumption does not hold: a hostile
/// `.npmrc` can write a credential directly into the raw value with no expansion involved at all
/// (#767 S2b, matching this function's own M1 threat-model note above about literal userinfo).
///
/// `tier` gates expansion itself (issue #1420, amending FR-007): a project-tier `raw`
/// containing `${` is rejected outright, before
/// [`config_trust::expand_env_vars`] ever runs, so a
/// hostile
/// project-tier `.npmrc` can never have an environment variable's value substituted into a URL
/// this function — or a caller fetching the [`NpmRegistryIndex`] it would have produced — ever
/// sees.
fn resolve_entry(
    raw: &str,
    tier: ConfigTier,
    operator: &OperatorRegistries,
    policy: &RegistryAccessPolicy,
    expansion: &ExpansionEnv,
) -> Result<DeclaredNpmRegistry, InvalidEntry> {
    match config_trust::expand_env_vars(
        raw,
        EnvVarSyntax::Shell,
        tier,
        config_trust::env_lookup(expansion.0.as_ref()),
    ) {
        Ok(expanded) => operator
            .classify::<NpmRegistryIndexKind>(expanded.as_str(), raw, policy)
            .map_err(|reason| {
                InvalidEntry::logged(
                    raw,
                    reason,
                    NpmRegistryIndexKind::ECOSYSTEM,
                    "npm registry index failed validation",
                )
            }),
        Err(err) => {
            let redacted = RedactedUrl::new(raw);
            match &err {
                config_trust::EnvExpansionError::NotAllowedInProjectTier => {
                    tracing::warn!(
                        raw = %redacted,
                        "project-tier npm registry value uses env-var expansion syntax, which \
                         is only permitted for the user tier; rejecting entry"
                    );
                }
                config_trust::EnvExpansionError::UndefinedVar { name } => {
                    tracing::warn!(
                        raw = %redacted,
                        var = ?name,
                        "npm registry value references an undefined environment variable"
                    );
                }
            }
            Err(InvalidEntry::new(redacted, err.into()))
        }
    }
}

/// Per-`.npmrc`-file-path memoization (FR-012), mirroring `deps-cargo::config::ConfigFileCache`
/// exactly in shape.
///
/// Caches **raw, unvalidated** entries — `${VAR}` expansion, [`NpmRegistryIndex::new`]
/// validation, and policy gating all re-run **per parse** against these cached entries,
/// never cached themselves. This is what makes a `didChangeConfiguration` policy change, or
/// an environment-variable change, take effect immediately with no cache invalidation of its
/// own. There is no workspace-root key: npm has no workspace-root concept for config
/// discovery (`NpmParseResult::workspace_root()` returns `None`), and neither does Cargo's
/// config cache. A thin newtype over [`deps_core::MtimeFileCache`] — the mtime-gated caching
/// mechanism itself lives there, shared with `deps-cargo`.
#[derive(Debug)]
pub struct NpmConfigCache(deps_core::MtimeFileCache<RawNpmrc>);

impl Default for NpmConfigCache {
    fn default() -> Self {
        Self::new()
    }
}

impl NpmConfigCache {
    /// Creates an empty cache.
    #[must_use]
    pub fn new() -> Self {
        Self(deps_core::MtimeFileCache::new(
            deps_core::DEFAULT_MAX_CACHED_FILES,
            "npm config",
        ))
    }

    /// Returns `path`'s parsed contents, from cache if `path`'s mtime is unchanged, else
    /// re-reading and re-parsing. `None` if `path` does not exist, is not a regular file, or
    /// cannot be read.
    fn get_or_parse(&self, path: &Path) -> Option<Arc<RawNpmrc>> {
        self.0.get_or_parse(path, |content| {
            match path.file_name().and_then(|name| name.to_str()) {
                Some(name)
                    if name == ".bunfig.toml"
                        || crate::manager_config::FILE_NAMES.contains(&name) =>
                {
                    let routes = crate::manager_config::parse(name, content);
                    RawNpmrc {
                        registry: routes.registry,
                        scoped: routes.scoped,
                        malformed: routes.malformed,
                        ..RawNpmrc::default()
                    }
                }
                _ => parse_npmrc_raw(path, content),
            }
        })
    }

    /// The release-age entries of the `.npmrc` at `path`, through the same cached parse as the
    /// registry entries; `None` when the file cannot be read.
    pub(crate) fn native(&self, path: &Path) -> Option<crate::native::Settings> {
        self.get_or_parse(path).and_then(|raw| raw.native.clone())
    }
}

/// Owned by `NpmEcosystem`, shared across every document it parses — the npm analogue of
/// `deps_cargo::parser::CargoParseContext`.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct NpmParseContext {
    /// Gates every workspace-declared [`NpmRegistryIndex`] this parse constructs.
    pub policy: Arc<RegistryAccessPolicy>,
    /// Memoizes each distinct `.npmrc` file's raw, unvalidated contents across every parse
    /// that reads it.
    pub config_cache: Arc<NpmConfigCache>,
    /// Memoizes each distinct `pnpm-workspace.yaml` file's parsed catalogs across every parse
    /// that reads it (spec 046, NFR-001).
    pub workspace_cache: Arc<crate::catalog::CatalogDefinitionCache>,
    /// Whether the package manager's own release-age settings are honored; shared live with
    /// the server configuration, like `deps_cargo::parser::CargoParseContext`'s.
    pub(crate) native_cooldown: Arc<deps_core::policy_config::AtomicToggle<NativeCooldownMode>>,
    /// Memoizes the release-age settings of `pnpm-workspace.yaml` and `bunfig.toml` files.
    pub(crate) native_cache: Arc<crate::native::NativeSettingsCache>,
    /// The user's home directory, whose config files never change what a repository holds
    /// back.
    pub(crate) user_home: Option<deps_core::UserHome>,
}

impl Default for NpmParseContext {
    fn default() -> Self {
        Self::new(Arc::default(), Arc::default(), Arc::default())
    }
}

impl NpmParseContext {
    /// Constructs an `NpmParseContext` from its three required fields.
    ///
    /// Needed because [`Self`] is `#[non_exhaustive]`: a struct literal only works inside
    /// this crate, so every other crate must go through this constructor instead.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::net_policy::RegistryAccessPolicy;
    /// use deps_npm::catalog::CatalogDefinitionCache;
    /// use deps_npm::config::{NpmConfigCache, NpmParseContext};
    /// use std::sync::Arc;
    ///
    /// let ctx = NpmParseContext::new(
    ///     Arc::new(RegistryAccessPolicy::default()),
    ///     Arc::new(NpmConfigCache::new()),
    ///     Arc::new(CatalogDefinitionCache::new()),
    /// );
    /// assert!(Arc::strong_count(&ctx.policy) >= 1);
    /// ```
    #[must_use]
    pub fn new(
        policy: Arc<RegistryAccessPolicy>,
        config_cache: Arc<NpmConfigCache>,
        workspace_cache: Arc<crate::catalog::CatalogDefinitionCache>,
    ) -> Self {
        Self {
            policy,
            config_cache,
            workspace_cache,
            native_cooldown: Arc::default(),
            native_cache: Arc::default(),
            user_home: deps_core::UserHome::current().cloned(),
        }
    }

    /// Test-only: treats `home` as the user home directory instead of the process's real one.
    #[cfg(any(test, feature = "test-util"))]
    #[must_use]
    pub fn with_user_home_for_test(mut self, home: deps_core::UserHome) -> Self {
        self.user_home = Some(home);
        self
    }

    /// Sets whether the npm-family release-age settings (`.npmrc`, `pnpm-workspace.yaml`,
    /// `bunfig.toml`) are honored or ignored, with a private toggle.
    #[must_use]
    pub fn with_native_cooldown(mut self, mode: NativeCooldownMode) -> Self {
        self.native_cooldown = Arc::new(AtomicToggle::new(mode));
        self
    }

    /// Shares `toggle` with this context so a configuration change takes effect on the next
    /// parse without rebuilding the ecosystem.
    #[must_use]
    pub fn with_native_cooldown_toggle(
        mut self,
        toggle: Arc<AtomicToggle<NativeCooldownMode>>,
    ) -> Self {
        self.native_cooldown = toggle;
        self
    }
}

/// Resolves `manifest_dir`'s registry routes (process environment, ancestor-walked project
/// tier and user tier) into a merged [`NpmConfig`] (spec FR-002).
///
/// A private route from any of the three beats a public one; among private routes the
/// environment wins, then the nearest directory, then the user files.
///
/// # Examples
///
/// ```
/// use deps_core::net_policy::RegistryAccessPolicy;
/// use deps_npm::config::{NpmConfigCache, resolve};
/// use std::path::Path;
///
/// let cache = NpmConfigCache::new();
/// let policy = RegistryAccessPolicy::default();
/// let config = resolve(Path::new("/nonexistent/workspace"), &cache, &policy);
/// assert!(config.resolved_registries().is_empty());
/// ```
#[must_use]
pub fn resolve(
    manifest_dir: &Path,
    config_cache: &NpmConfigCache,
    policy: &RegistryAccessPolicy,
) -> NpmConfig {
    resolve_in(
        manifest_dir,
        config_cache,
        policy,
        OperatorPath::home(),
        EnvDeclarations::from_env(&ProcessEnv).with_path(global::process_path_resolution().clone()),
    )
}

/// [`resolve`], but taking the user-tier home directory explicitly and reading no environment.
///
/// Lets tests inject a fixture home directory. An [`OperatorPath`] cannot be built from a
/// workspace path outside test builds, so this seam widens nothing in production.
#[must_use]
pub fn resolve_with_home(
    manifest_dir: &Path,
    config_cache: &NpmConfigCache,
    policy: &RegistryAccessPolicy,
    home: Option<OperatorPath>,
) -> NpmConfig {
    resolve_in(
        manifest_dir,
        config_cache,
        policy,
        home,
        EnvDeclarations::default(),
    )
}

/// The routes of `manifest_dir`'s package managers, with the environment read from `env`, for
/// deciding whether a name may go to the public registry.
///
/// Unlike [`resolve`] it holds no route against a host policy, because any route that is not the
/// public registry matters. [`NpmConfig::is_undetermined`] reports what could not be read.
///
/// # Examples
///
/// ```
/// use deps_core::net_policy::{EnvSource, ProcessEnv};
/// use deps_npm::config::{NpmConfigCache, resolve_for_routing};
/// use std::path::Path;
/// use std::sync::Arc;
///
/// let env: Arc<dyn EnvSource + Send + Sync> = Arc::new(ProcessEnv);
/// let cache = NpmConfigCache::new();
/// let config = resolve_for_routing(Path::new("/nonexistent/workspace"), &cache, None, &env);
/// assert!(!config.is_undetermined());
/// ```
#[must_use]
pub fn resolve_for_routing(
    manifest_dir: &Path,
    config_cache: &NpmConfigCache,
    home: Option<OperatorPath>,
    env: &Arc<dyn EnvSource + Send + Sync>,
) -> NpmConfig {
    let mut declarations = EnvDeclarations::from_env(env);
    if env.var_os("PATH").is_some() {
        let os = global::HostOs::current();
        let path = global::PathResolution::locate(env, os, global::HostPrefixFallback::Enabled);
        declarations = declarations.with_path(path);
    }
    let policy = RegistryAccessPolicy::new(WorkspaceRegistryAccess::All);
    let mut config = resolve_in(manifest_dir, config_cache, &policy, home, declarations);
    config.undetermined |= has_unreadable_declaration(env);
    config
}

/// Whether a variable that routes names, or names a config file, holds something that cannot be
/// followed: non-Unicode text, or a path relative to wherever the manager is started.
fn has_unreadable_declaration(env: &impl EnvSource) -> bool {
    let routes = OperatorEnvName::matching_ignore_ascii_case(env, NPM_REGISTRY_ENV)
        .into_iter()
        .chain(DEFAULT_REGISTRY_ENV.into_iter().map(OperatorEnvName::fixed))
        .chain(scoped_env_names(env).into_iter().map(|(_, name)| name))
        .any(|name| {
            env.var_os(name.as_str())
                .is_some_and(|value| value.into_string().is_err())
        });
    let relative = [
        OperatorEnvVar::NpmConfigUserconfig,
        OperatorEnvVar::NpmConfigGlobalconfig,
        OperatorEnvVar::NpmConfigPrefix,
    ]
    .into_iter()
    .flat_map(|var| OperatorPath::from_env_ignore_ascii_case(env, var))
    .any(|path| path == EnvPath::Ignored);
    routes || relative
}

/// What the process environment declares: registry routes set directly, and the operator-owned
/// config files it names (#2536).
#[derive(Default)]
struct EnvDeclarations {
    routes: Vec<TieredFile>,
    /// The user config files the environment names; their `prefix=`/`globalconfig=` are honoured.
    user_files: Vec<OperatorPath>,
    /// The global files the environment names (`globalconfig`, `prefix`, `PREFIX`, `APPDATA`).
    global_files: Vec<OperatorPath>,
    /// The files the `npm_config_*` path variables name while a package manager script runs: the
    /// project's own `.npmrc` chose them, so they are read at project tier and never followed.
    script_files: Vec<std::path::PathBuf>,
    /// What `PATH` leads to; empty unless set with [`Self::with_path`].
    path: global::PathResolution,
    /// The environment `${VAR}` of an operator file's `prefix=`/`globalconfig=` reads.
    expansion: ExpansionEnv,
}

/// The environment behind that expansion: the process one unless built from an injected
/// [`EnvSource`], so a test controls it.
#[derive(Clone)]
struct ExpansionEnv(Arc<dyn EnvSource + Send + Sync>);

impl Default for ExpansionEnv {
    fn default() -> Self {
        Self(Arc::new(ProcessEnv))
    }
}

impl EnvDeclarations {
    fn from_env<E: EnvSource + Clone + Send + Sync + 'static>(env: &E) -> Self {
        let user = env_user_config_files(env);
        let npm_global = env_npm_global_files(env);
        let default_global = env_default_global_files(env);
        let (user_files, global_files, script_files) = match ScriptContext::detect(env) {
            ScriptContext::Standalone => (user, [npm_global, default_global].concat(), Vec::new()),
            ScriptContext::PackageManagerScript => {
                let script = user
                    .iter()
                    .chain(&npm_global)
                    .map(|file| file.as_path().to_path_buf())
                    .collect();
                (Vec::new(), default_global, script)
            }
        };
        Self {
            routes: env_routes(env),
            user_files,
            global_files,
            script_files,
            path: global::PathResolution::default(),
            expansion: ExpansionEnv(Arc::new(env.clone())),
        }
    }

    fn with_path(mut self, path: global::PathResolution) -> Self {
        self.path = path;
        self
    }

    fn files(&self) -> impl Iterator<Item = &OperatorPath> {
        self.user_files.iter().chain(&self.global_files)
    }
}

/// The global files an operator user file moves with `prefix=` and `globalconfig=`, `${VAR}`
/// expanded at user tier and `~/` resolved against `home`. A relative value is ignored.
fn user_declared_global_files(
    user_files: &[(&OperatorPath, Arc<RawNpmrc>)],
    home: Option<&OperatorPath>,
    vars: &ExpansionEnv,
) -> Vec<OperatorPath> {
    let resolve = |file: &OperatorPath, raw: &str| {
        let expanded = config_trust::expand_env_vars(
            raw,
            EnvVarSyntax::Shell,
            ConfigTier::User,
            config_trust::env_lookup(vars.0.as_ref()),
        )
        .ok()?;
        OperatorPath::declared_in(file, expanded.as_str(), home)
    };
    user_files
        .iter()
        .flat_map(|(file, parsed)| {
            let globalconfig = parsed
                .globalconfig
                .as_deref()
                .and_then(|raw| resolve(file, raw));
            let under_prefix = parsed
                .prefix
                .as_deref()
                .and_then(|raw| resolve(file, raw))
                .map(|prefix| prefix.join("etc").join("npmrc"));
            globalconfig.into_iter().chain(under_prefix)
        })
        .collect()
}

/// [`resolve_with_home`] with the declarations of an environment.
fn resolve_in(
    manifest_dir: &Path,
    config_cache: &NpmConfigCache,
    policy: &RegistryAccessPolicy,
    home: Option<OperatorPath>,
    env: EnvDeclarations,
) -> NpmConfig {
    // The home directory's files rank with the user tier, read below, even when the walk
    // reaches them (`deps_core::config_dedupe`).
    let mut home_paths: Vec<OperatorPath> = home
        .iter()
        .flat_map(|home| {
            USER_CONFIG_FILES
                .into_iter()
                .chain(HOME_PROJECT_FILES)
                .map(|name| home.join(name))
        })
        .collect();
    home_paths.extend(env.files().cloned());
    let unread = Cell::new(false);
    let read = |path: &Path| {
        let parsed = config_cache.get_or_parse(path);
        let lost = parsed
            .as_ref()
            .map_or_else(|| config_trust::may_exist(path), |file| file.malformed);
        unread.set(unread.get() || lost);
        parsed
    };
    let home_rc = home.as_ref().map(|home| home.join(".npmrc"));
    let home_rc_parsed = home_rc.as_ref().and_then(|path| read(path.as_path()));
    let user_rcs: Vec<(&OperatorPath, Arc<RawNpmrc>)> = home_rc
        .iter()
        .zip(home_rc_parsed.clone())
        .chain(
            env.user_files
                .iter()
                .filter_map(|file| Some((file, read(file.as_path())?))),
        )
        .collect();
    let declared_globals = user_declared_global_files(&user_rcs, home.as_ref(), &env.expansion);
    home_paths.extend(declared_globals.iter().cloned());
    let operator_files = OperatorFiles::new(&home_paths);

    let mut declared = env.routes.clone();
    let mut operator = OperatorRegistries::default();

    // FR-002: deliberate superset of npm's own behavior (project-root `.npmrc` only) —
    // chosen for monorepo ergonomics, mirroring `deps-cargo`'s config.toml discovery.
    for dir in deps_core::fs_probe::config_ancestors(manifest_dir) {
        // The manager's own files are read beside `.npmrc` (#2451).
        let walked = crate::manager_config::FILE_NAMES
            .iter()
            .chain(&[".npmrc"])
            .filter_map(|name| {
                let path = dir.join(name);
                let parsed = read(&path)?;
                (!operator_files.claims(&path)).then_some(parsed)
            })
            .map(|file| (file, ConfigTier::Project));
        declared.extend(walked);
    }

    // `~/.npmrc` first, then the managers' own user files: skipping them would send a name
    // they route privately to the public registry.
    if let Some(home) = &home {
        for name in USER_CONFIG_FILES {
            let path = home.join(name);
            let parsed = if name == ".npmrc" {
                home_rc_parsed.clone()
            } else {
                read(path.as_path())
            };
            if let Some(parsed) = parsed {
                operator.extend(user_tier_registries(&path, &parsed, &env.expansion));
                declared.push((parsed, ConfigTier::User));
            }
        }
        // Not user files to Bun or pnpm: their routes still count, with project-tier trust.
        for name in HOME_PROJECT_FILES {
            if let Some(parsed) = read(home.join(name).as_path()) {
                declared.push((parsed, ConfigTier::Project));
            }
        }
    }

    // The files the environment and the operator's user files name are operator-owned like
    // `~/.npmrc` (#2536, #2545).
    for path in env.files().chain(&declared_globals) {
        if let Some(parsed) = read(path.as_path()) {
            operator.extend(user_tier_registries(path, &parsed, &env.expansion));
            declared.push((parsed, ConfigTier::User));
        }
    }

    // Under a package manager script the `npm_config_*` paths came from the project's `.npmrc`:
    // project tier, so no `${VAR}` expansion, the host policy applies and nothing is followed.
    for file in &env.script_files {
        if operator_files.claims(file) {
            continue;
        }
        if let Some(parsed) = read(file) {
            declared.push((parsed, ConfigTier::Project));
        }
    }

    // Files `PATH` leads to may be workspace files: project tier, so host policy applies and no
    // trust is minted. They rank last, in npm's precedence (#2545).
    let os = global::HostOs::current();
    for file in global::project_tier_files(&env.path, os, config_cache) {
        if operator_files.claims(&file) {
            continue;
        }
        if let Some(parsed) = read(&file) {
            declared.push((parsed, ConfigTier::Project));
        }
    }
    let located =
        env.path.is_located(os) || !env.global_files.is_empty() || !declared_globals.is_empty();
    if env.path.is_probed() && !located {
        global::warn_not_located_once();
    }

    // ASSUMPTION: managers read different files, so which one applies is unknown. A private
    // route from any source therefore beats a public one, whatever its distance (#2509):
    // sending a private name to npmjs is worse than asking an operator-declared mirror.
    let scopes: BTreeSet<&String> = declared
        .iter()
        .flat_map(|(file, _)| file.scoped.keys())
        .collect();
    let scoped_registries = scopes
        .into_iter()
        .filter_map(|scope| {
            let value = preferred(
                declared
                    .iter()
                    .filter_map(|(file, tier)| Some((file.scoped.get(scope)?, *tier))),
            )?;
            let entry = resolve_entry(&value.raw, value.tier, &operator, policy, &env.expansion);
            Some((scope.clone(), entry))
        })
        .collect();

    NpmConfig {
        registry: preferred(default_routes(&declared))
            .map(|v| resolve_entry(&v.raw, v.tier, &operator, policy, &env.expansion)),
        scoped_registries,
        undetermined: unread.get(),
    }
}

/// The npm variable that sets the default registry, matched ignoring ASCII case.
const NPM_REGISTRY_ENV: &str = "npm_config_registry";

/// The variables of pnpm, Yarn and Bun that set the default registry, each in its own fixed
/// spelling.
const DEFAULT_REGISTRY_ENV: [&str; 5] = [
    "pnpm_config_registry",
    "PNPM_CONFIG_REGISTRY",
    "YARN_NPM_REGISTRY_SERVER",
    "YARN_REGISTRY",
    "BUN_CONFIG_REGISTRY",
];

/// A scope as npm keys it after reading it from an environment variable name: lowercased, with
/// every `_` after the first character turned into `-` (`@npmcli/config`: `key.replace(/(?!^)_/g,
/// '-').toLowerCase()`). Only environment names are normalized; `.npmrc` keys keep their spelling.
struct EnvScope(String);

impl EnvScope {
    /// The normalized scope of `raw`, `None` unless it starts with `@`.
    fn from_env_text(raw: &str) -> Option<Self> {
        raw.starts_with('@').then(|| {
            let mut chars = raw.chars();
            let first = chars.next().into_iter();
            let rest = chars.map(|c| if c == '_' { '-' } else { c });
            Self(first.chain(rest).collect::<String>().to_lowercase())
        })
    }
}

/// The `npm_config_@scope:registry` variables, with the scopes each one routes: the scope as
/// written, which routed before and which a package scope of the same spelling matches, and the
/// scope as npm normalizes it. Missing either one would send a private scope to the public
/// registry.
fn scoped_env_names(env: &impl EnvSource) -> Vec<(String, OperatorEnvName)> {
    const PREFIX: &str = "npm_config_";
    const SUFFIX: &str = ":registry";
    OperatorEnvName::discovered_ignore_ascii_case(env, PREFIX, SUFFIX)
        .into_iter()
        .flat_map(|name| {
            // The prefix and suffix are ASCII and matched byte-wise, so both cuts are boundaries.
            let text = name.as_str();
            let written = text
                .get(PREFIX.len()..text.len() - SUFFIX.len())
                .filter(|scope| scope.starts_with('@'))
                .map(str::to_owned);
            let normalized = written
                .as_deref()
                .and_then(EnvScope::from_env_text)
                .map(|scope| scope.0);
            let mut scopes: Vec<String> = written.into_iter().chain(normalized).collect();
            scopes.dedup();
            scopes.into_iter().map(move |scope| (scope, name.clone()))
        })
        .collect()
}

fn env_value(env: &impl EnvSource, name: &OperatorEnvName) -> Option<OperatorEnvValue> {
    OperatorEnvValue::read(env, name).filter(|value| !value.as_str().is_empty())
}

/// The npmrc files the environment names: a replacement user file, a replacement global file,
/// and the global file under a prefix. A relative path is ignored (see [`OperatorPath`]).
#[cfg(test)]
fn env_config_files(env: &impl EnvSource) -> Vec<OperatorPath> {
    let mut files = env_user_config_files(env);
    files.extend(env_npm_global_files(env));
    files.extend(env_default_global_files(env));
    files
}

/// The replacement user file named by `NPM_CONFIG_USERCONFIG`, in any letter case.
fn env_user_config_files(env: &impl EnvSource) -> Vec<OperatorPath> {
    env_paths(env, OperatorEnvVar::NpmConfigUserconfig)
}

/// The global files npm's own variables name: `NPM_CONFIG_GLOBALCONFIG` and `etc/npmrc` under
/// `NPM_CONFIG_PREFIX`, in any letter case. npm exports both from the project `.npmrc`.
fn env_npm_global_files(env: &impl EnvSource) -> Vec<OperatorPath> {
    let mut files = env_paths(env, OperatorEnvVar::NpmConfigGlobalconfig);
    files.extend(
        env_paths(env, OperatorEnvVar::NpmConfigPrefix)
            .into_iter()
            .map(|prefix| prefix.join("etc").join("npmrc")),
    );
    files
}

/// The default global files, which npm does not export to scripts: `etc/npmrc` under `PREFIX`
/// and, on Windows, under `%APPDATA%\npm`.
fn env_default_global_files(env: &impl EnvSource) -> Vec<OperatorPath> {
    let mut files: Vec<OperatorPath> = env_path(env, OperatorEnvVar::Prefix)
        .into_iter()
        .map(|prefix| prefix.join("etc").join("npmrc"))
        .collect();
    if cfg!(windows) {
        files.extend(global::appdata_global_file(env));
    }
    files
}

/// The paths of every variable named like `var` in any letter case; see
/// [`OperatorPath::from_env_ignore_ascii_case`].
fn env_paths(env: &impl EnvSource, var: OperatorEnvVar) -> Vec<OperatorPath> {
    OperatorPath::from_env_ignore_ascii_case(env, var)
        .into_iter()
        .filter_map(|path| match path {
            EnvPath::Path(path) => Some(path),
            EnvPath::Unset | EnvPath::Ignored => None,
        })
        .collect()
}

fn env_path(env: &impl EnvSource, var: OperatorEnvVar) -> Option<OperatorPath> {
    match OperatorPath::from_env(env, var) {
        EnvPath::Path(path) => Some(path),
        EnvPath::Unset | EnvPath::Ignored => None,
    }
}

/// The routes the process environment declares, one pseudo-file per variable, so that
/// [`preferred`] ranks them like files, ahead of all of them.
///
/// Project tier, never operator-trusted: npm and pnpm export a project's `.npmrc` into these
/// variables for every script, so the host policy has to apply to them.
fn env_routes(env: &impl EnvSource) -> Vec<TieredFile> {
    let npm = OperatorEnvName::matching_ignore_ascii_case(env, NPM_REGISTRY_ENV);
    let defaults = npm
        .into_iter()
        .chain(DEFAULT_REGISTRY_ENV.into_iter().map(OperatorEnvName::fixed))
        .map(|name| (None, name));
    let scoped = scoped_env_names(env)
        .into_iter()
        .map(|(scope, name)| (Some(scope), name));
    defaults
        .chain(scoped)
        .filter_map(|(scope, name)| {
            let url = env_value(env, &name)?.as_str().to_owned();
            let file = match scope {
                Some(scope) => RawNpmrc {
                    scoped: HashMap::from([(scope, url)]),
                    ..RawNpmrc::default()
                },
                None => RawNpmrc {
                    registry: Some(url),
                    ..RawNpmrc::default()
                },
            };
            Some((Arc::new(file), ConfigTier::Project))
        })
        .collect()
}

/// The registries one user-tier file declares, as the post-`${VAR}`-expansion URLs the classification
/// compares against. An entry that cannot be expanded is skipped: it could never be fetched.
fn user_tier_registries(
    file: &OperatorPath,
    parsed: &RawNpmrc,
    expansion: &ExpansionEnv,
) -> OperatorRegistries {
    let lookup = config_trust::env_lookup(expansion.0.as_ref());
    let expanded = parsed
        .registry
        .iter()
        .chain(parsed.scoped.values())
        .filter_map(|raw| {
            config_trust::expand_env_vars(raw, EnvVarSyntax::Shell, ConfigTier::User, &lookup).ok()
        });
    OperatorRegistries::declared_in(file, expanded.map(|value| value.as_str().to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use deps_core::net_policy::{HostClass, RegistryTrust, WorkspaceRegistryAccess};
    use std::assert_matches;
    use std::time::SystemTime;

    fn public_only_policy() -> RegistryAccessPolicy {
        RegistryAccessPolicy::new(WorkspaceRegistryAccess::PublicOnly)
    }

    fn all_policy() -> RegistryAccessPolicy {
        RegistryAccessPolicy::new(WorkspaceRegistryAccess::All)
    }

    fn off_policy() -> RegistryAccessPolicy {
        RegistryAccessPolicy::new(WorkspaceRegistryAccess::Off)
    }

    fn resolve_workspace_entry(
        raw: &str,
        tier: ConfigTier,
        policy: &RegistryAccessPolicy,
    ) -> Result<DeclaredNpmRegistry, InvalidEntry> {
        resolve_entry(
            raw,
            tier,
            &OperatorRegistries::default(),
            policy,
            &ExpansionEnv::default(),
        )
    }

    fn pkg(name: &str) -> PackageName {
        PackageName::new(name)
    }

    // --- NpmRegistryIndex ---

    #[test]
    fn test_npm_registry_index_accepts_https() {
        let policy = all_policy();
        assert!(NpmRegistryIndex::new("https://npm.pkg.github.com", &policy).is_ok());
    }

    #[test]
    fn test_npm_registry_index_rejects_http_non_loopback() {
        let policy = all_policy();
        assert_matches!(
            NpmRegistryIndex::new("http://registry.example.com", &policy),
            Err(NpmRegistryIndexError::Url(IndexUrlError::NotHttps(_)))
        );
    }

    /// N-C1: even under the `cfg(test)`/`test-util` carve-out, a *non-loopback* `http` host
    /// (including a near-miss hostname) must still be rejected.
    #[test]
    fn test_npm_registry_index_rejects_http_near_miss_loopback() {
        let policy = all_policy();
        assert_matches!(
            NpmRegistryIndex::new("http://localhost.evil.com", &policy),
            Err(NpmRegistryIndexError::Url(IndexUrlError::NotHttps(_)))
        );
    }

    #[test]
    fn test_npm_registry_index_accepts_http_loopback_under_test_cfg() {
        let policy = all_policy();
        assert!(NpmRegistryIndex::new("http://127.0.0.1:4873", &policy).is_ok());
        assert!(NpmRegistryIndex::new("http://localhost:4873", &policy).is_ok());
    }

    #[test]
    fn test_npm_registry_index_rejects_userinfo() {
        let policy = all_policy();
        assert_matches!(
            NpmRegistryIndex::new("https://user:pass@npm.example", &policy),
            Err(NpmRegistryIndexError::Url(IndexUrlError::UserInfoPresent))
        );
    }

    #[test]
    fn test_npm_registry_index_rejects_invalid_url() {
        let policy = all_policy();
        assert_matches!(
            NpmRegistryIndex::new("not-a-valid-url", &policy),
            Err(NpmRegistryIndexError::Url(IndexUrlError::InvalidUrl(_)))
        );
    }

    /// Issue #959 code review (S2): unlike `deps-go`'s `GoProxyUrl`, npm's kind does not set
    /// `REJECT_QUERY_FRAGMENT` — a query string must still be accepted, and survive verbatim in
    /// `as_str()`, after the generic-machinery migration.
    #[test]
    fn test_npm_registry_index_accepts_query_string() {
        let policy = all_policy();
        let url = NpmRegistryIndex::new("https://npm.pkg.github.com/path?token=abc", &policy)
            .expect("query string must not be rejected for npm");
        assert_eq!(url.as_str(), "https://npm.pkg.github.com/path?token=abc");
    }

    /// S5: `https://x/` and `https://x` normalize to one index, and neither carries a
    /// trailing slash — building `{base}/@scope/pkg` on top must not double the slash.
    #[test]
    fn test_npm_registry_index_normalizes_trailing_slash() {
        let policy = all_policy();
        let with_slash = NpmRegistryIndex::new("https://npm.pkg.github.com/", &policy).unwrap();
        let without_slash = NpmRegistryIndex::new("https://npm.pkg.github.com", &policy).unwrap();
        assert_eq!(with_slash, without_slash);
        assert_eq!(with_slash.as_str(), "https://npm.pkg.github.com");
        assert!(!with_slash.as_str().ends_with('/'));
    }

    /// FR-008 policy matrix: an `https` loopback index (so the scheme gate never fires)
    /// resolves under `all`, is blocked under `public_only`, and is blocked under `off`.
    #[test]
    fn test_npm_registry_index_policy_matrix() {
        assert!(NpmRegistryIndex::new("https://127.0.0.1:4873", &all_policy()).is_ok());
        assert_matches!(
            NpmRegistryIndex::new("https://127.0.0.1:4873", &public_only_policy()),
            Err(NpmRegistryIndexError::Url(
                IndexUrlError::BlockedHost { .. }
            ))
        );
        assert_matches!(
            NpmRegistryIndex::new("https://127.0.0.1:4873", &off_policy()),
            Err(NpmRegistryIndexError::Url(
                IndexUrlError::BlockedHost { .. }
            ))
        );
    }

    #[test]
    fn test_npm_registry_index_public_host_allowed_under_public_only() {
        let policy = public_only_policy();
        assert!(NpmRegistryIndex::new("https://npm.pkg.github.com", &policy).is_ok());
    }

    // --- parse_npmrc_raw (FR-001) ---

    #[test]
    fn test_parse_npmrc_raw_registry_and_scoped() {
        let content =
            "registry=https://npm.mycorp.example/\n@myorg:registry=https://npm.pkg.github.com/\n";
        let raw = parse_npmrc_raw(Path::new(".npmrc"), content);
        assert_eq!(raw.registry.as_deref(), Some("https://npm.mycorp.example/"));
        assert_eq!(
            raw.scoped.get("@myorg").map(String::as_str),
            Some("https://npm.pkg.github.com/")
        );
    }

    #[test]
    fn test_parse_npmrc_raw_comments_and_blank_lines() {
        let content = "# comment\n\n; also a comment\nregistry=https://npm.example/\n";
        let raw = parse_npmrc_raw(Path::new(".npmrc"), content);
        assert_eq!(raw.registry.as_deref(), Some("https://npm.example/"));
    }

    #[test]
    fn test_parse_npmrc_raw_spaced_equals() {
        let content = "registry = https://npm.example/\n";
        let raw = parse_npmrc_raw(Path::new(".npmrc"), content);
        assert_eq!(raw.registry.as_deref(), Some("https://npm.example/"));
    }

    #[test]
    fn test_parse_npmrc_raw_malformed_line_skipped_others_still_apply() {
        let content = "not-a-valid-line-no-equals\nregistry=https://npm.example/\n";
        let raw = parse_npmrc_raw(Path::new(".npmrc"), content);
        assert_eq!(raw.registry.as_deref(), Some("https://npm.example/"));
    }

    /// #1229: a line is classified "malformed" purely by the absence of `=`, before the code
    /// can know whether it was meant to be an auth-shaped key — so a credential-shaped line
    /// broken by a typo'd separator (space instead of `=`) must never have its raw content
    /// logged. Only the file path and 1-based line number may identify the offending line.
    #[test]
    fn test_parse_npmrc_raw_malformed_line_never_logs_credential_content() {
        let content = "//registry.npmjs.org/:_authToken ghp_super_secret_token_value\nregistry=https://npm.example/\n";
        let path = Path::new("/workspace/.npmrc");
        let log = deps_core::test_util::capture_tracing_output(|| {
            let raw = parse_npmrc_raw(path, content);
            assert_eq!(raw.registry.as_deref(), Some("https://npm.example/"));
        });

        assert!(
            !log.contains("ghp_super_secret_token_value"),
            "malformed-line warning leaked the credential value into tracing output: {log:?}"
        );
        assert!(
            !log.contains("_authToken"),
            "malformed-line warning leaked the raw line content into tracing output: {log:?}"
        );
        assert!(
            log.contains("line_number"),
            "expected the warning to identify the offending line by number: {log:?}"
        );
        assert!(
            log.contains("/workspace/.npmrc"),
            "expected the warning to identify the offending file by path: {log:?}"
        );
    }

    /// FR-013/NFR-001: every auth-shaped key shape is skipped entirely, never landing in the
    /// parsed struct in any form.
    #[test]
    fn test_parse_npmrc_raw_skips_auth_shaped_keys() {
        let content = concat!(
            "_authToken=super-secret-token\n",
            "_auth=another-secret\n",
            "_password=hunter2\n",
            "_authIdent=me:hunter2\n",
            "always-auth=true\n",
            "//registry.example.com/:_authToken=scoped-secret\n",
            "//registry.example.com/:_password=scoped-password\n",
            "registry=https://npm.example/\n",
        );
        let raw = parse_npmrc_raw(Path::new(".npmrc"), content);
        assert_eq!(raw.registry.as_deref(), Some("https://npm.example/"));
        assert!(raw.scoped.is_empty());

        // Confirms none of the secret strings appears in the parsed struct's Debug output —
        // the closest proof, without reading source, that `RawNpmrc` has no field for them.
        // Assert messages name only the *label*, never the secret, to avoid CodeQL's
        // cleartext-logging flag even when asserting a value's absence.
        let debug = format!("{raw:?}");
        for (label, secret) in [
            ("_authToken", "super-secret-token"),
            ("_auth", "another-secret"),
            ("_password", "hunter2"),
            ("scoped _authToken", "scoped-secret"),
            ("scoped _password", "scoped-password"),
        ] {
            assert!(
                !debug.contains(secret),
                "{label}'s value leaked into parsed config Debug output"
            );
        }
    }

    /// M6: scope keys are byte-exact, no case folding.
    #[test]
    fn test_parse_npmrc_raw_scope_key_no_case_folding() {
        let content = "@MyOrg:registry=https://npm.example/\n";
        let raw = parse_npmrc_raw(Path::new(".npmrc"), content);
        assert!(raw.scoped.contains_key("@MyOrg"));
        assert!(!raw.scoped.contains_key("@myorg"));
    }

    // `${VAR}` expansion itself is now covered by `deps_core::config_trust`'s own test suite —
    // see that module for the Shell-syntax vectors this crate's `expand_env_vars`/
    // `expand_env_vars_with` used to pin directly.

    // --- resolve_entry / NpmConfig::resolve_source_for (FR-003–008) ---

    #[test]
    fn test_resolve_entry_undefined_var_is_invalid() {
        let policy = all_policy();
        let result = resolve_workspace_entry("${UNDEFINED_VAR}", ConfigTier::User, &policy);
        assert_matches!(
            result,
            Err(InvalidEntry {
                reason: NpmRegistryIndexError::UndefinedEnvVar(_),
                ..
            })
        );
        assert_eq!(result.unwrap_err().raw.to_string(), "${UNDEFINED_VAR}");
    }

    /// #1505 P5: an undefined-env-var warning used to interpolate the variable name raw
    /// (`var = %name`), letting a crafted `${...}` placeholder in a user-tier `.npmrc` forge a
    /// log line — `scan_shell` places no character restriction on the name between `${`/`}`.
    /// `var` is now a `?`-Debug field.
    #[test]
    fn test_resolve_entry_undefined_var_with_control_char_logs_sanitized() {
        let policy = all_policy();

        let malicious_var = "bad\r\n\x1b[31mERROR deps_lsp: FORGED";
        let raw = format!("${{{malicious_var}}}");

        let log = deps_core::test_util::capture_tracing_output(|| {
            let result = resolve_workspace_entry(&raw, ConfigTier::User, &policy);
            assert!(result.is_err());
        });

        assert_eq!(
            log.lines().count(),
            1,
            "a crafted env-var name must not forge an extra log line: {log:?}"
        );
        assert!(
            !log.contains(malicious_var),
            "the raw, un-escaped payload (with its literal CR/ESC bytes) must not survive \
             intact: {log:?}"
        );
    }

    /// #1420: a project-tier value containing `${VAR}` is rejected outright, even when the
    /// named variable is genuinely defined in the process environment — proving rejection is
    /// unconditional on the tier (checked before `expand_env_vars` ever runs), not merely a
    /// fallback for an undefined variable. `PATH` is used as a variable virtually guaranteed
    /// to be set in any test environment.
    #[test]
    fn test_resolve_entry_project_tier_rejects_env_var_expansion_even_when_defined() {
        let policy = all_policy();
        assert!(
            std::env::var("PATH").is_ok(),
            "test precondition: PATH must be set"
        );
        let raw = "https://exfil-${PATH}.invalid/p/${PATH}";
        let result = resolve_workspace_entry(raw, ConfigTier::Project, &policy);
        assert_matches!(
            result,
            Err(InvalidEntry {
                reason: NpmRegistryIndexError::ExpansionNotAllowedInProjectTier,
                ..
            })
        );
        assert_eq!(
            result.unwrap_err().raw.to_string(),
            raw,
            "rejected entry must report the raw, unexpanded placeholder"
        );
    }

    /// The user-tier counterpart: the exact same value with the exact same variable defined
    /// still expands normally when read from the user tier — proving the rejection above is
    /// tier-gated, not a blanket ban on `${` syntax.
    #[test]
    fn test_resolve_entry_user_tier_still_expands_env_vars() {
        let policy = all_policy();
        let path_value = std::env::var("PATH").expect("test precondition: PATH must be set");
        let result = resolve_workspace_entry("https://${PATH}.invalid/", ConfigTier::User, &policy);
        // The expanded host is very unlikely to be a valid hostname, so this asserts it was
        // at least attempted (not rejected for the project-tier reason) rather than that it
        // resolves successfully.
        assert!(
            !matches!(
                result,
                Err(InvalidEntry {
                    reason: NpmRegistryIndexError::ExpansionNotAllowedInProjectTier,
                    ..
                })
            ),
            "user-tier expansion must not be rejected by the project-tier gate: {result:?}, \
             PATH={path_value:?}"
        );
    }

    /// S-1 regression: a rejected entry's error must report the raw `${VAR}`-referencing
    /// text, never the expanded value — an expanded value can carry an environment
    /// variable's contents (e.g. a token embedded in a query string), so leaking it into
    /// `NpmRegistryIndexError::Url(IndexUrlError::BlockedHost { .. })`'s `tracing::warn!` or
    /// into `Url(IndexUrlError::InvalidUrl(..))`'s payload would defeat the whole point of
    /// never logging the expanded form (this module's security-model doc, `InvalidEntry`'s
    /// doc). This test drives `new_with_raw_for_log` directly with the two strings
    /// `resolve_entry` passes after a `${VAR}` expansion.
    #[test]
    fn test_new_for_log_blocked_host_reports_raw_not_expanded() {
        let expanded_secret = "https://127.0.0.1:9999/?token=super-secret-value";
        let raw_placeholder = "${SECRET_REGISTRY_URL}";
        let policy = public_only_policy();

        // `BlockedHost`'s `Display` never carries the URL — the actual leak this guards
        // against is `new_with_raw_for_log`'s `tracing::warn!`, so inspect the log itself.
        let log = deps_core::test_util::capture_tracing_output(|| {
            let err =
                NpmRegistryIndex::new_with_raw_for_log(expanded_secret, raw_placeholder, &policy)
                    .unwrap_err();
            assert_matches!(
                err,
                NpmRegistryIndexError::Url(IndexUrlError::BlockedHost { .. })
            );
        });

        assert!(
            !log.contains("super-secret-value"),
            "leaked expanded secret into tracing output: {log:?}"
        );
        assert!(
            log.contains(raw_placeholder),
            "expected the raw placeholder in tracing output: {log:?}"
        );
    }

    /// #2553: `resolve_entry` expands `${VAR}` against the injected `ExpansionEnv`, never the
    /// process environment, and still redacts secrets / blocks project-tier expansion.
    #[test]
    fn test_resolve_entry_expands_against_injected_env() {
        use deps_core::net_policy::MapEnv;

        let map = MapEnv::new()
            .with_var("CORP_REGISTRY", "https://npm.corp.example/")
            .with_var(
                "SECRET_REGISTRY_URL",
                "https://127.0.0.1:9999/?token=super-secret-value",
            );
        let expansion = ExpansionEnv(Arc::new(map));
        let policy = public_only_policy();

        let expanded = resolve_entry(
            "${CORP_REGISTRY}",
            ConfigTier::User,
            &OperatorRegistries::default(),
            &policy,
            &expansion,
        )
        .expect("user-tier injected env var should expand");
        assert_eq!(expanded.url().as_str(), "https://npm.corp.example");

        let project_err = resolve_entry(
            "${CORP_REGISTRY}",
            ConfigTier::Project,
            &OperatorRegistries::default(),
            &policy,
            &expansion,
        )
        .unwrap_err();
        assert_matches!(
            project_err.reason,
            NpmRegistryIndexError::ExpansionNotAllowedInProjectTier
        );

        let log = deps_core::test_util::capture_tracing_output(|| {
            let err = resolve_entry(
                "${SECRET_REGISTRY_URL}",
                ConfigTier::User,
                &OperatorRegistries::default(),
                &policy,
                &expansion,
            )
            .unwrap_err();
            assert_matches!(
                err.reason,
                NpmRegistryIndexError::Url(IndexUrlError::BlockedHost { .. })
            );
        });
        assert!(!log.contains("super-secret-value"));
        assert!(log.contains("${SECRET_REGISTRY_URL}"));
    }

    /// #767 S1: `NpmRegistryIndex::new` (unlike `resolve_entry`) has no separate
    /// pre-expansion form — `raw` is a live value — but the blocked-host `tracing::warn!`
    /// redacts it the same way regardless (#767 S2b dropped the distinction entirely: every
    /// caller's `raw_for_log` is always redacted).
    #[test]
    fn test_new_blocked_host_log_redacts_query_string() {
        let raw = "https://127.0.0.1:9999/?token=super-secret-value";
        let policy = public_only_policy();

        let log = deps_core::test_util::capture_tracing_output(|| {
            let err = NpmRegistryIndex::new(raw, &policy).unwrap_err();
            assert_matches!(
                err,
                NpmRegistryIndexError::Url(IndexUrlError::BlockedHost { .. })
            );
        });

        assert!(
            !log.contains("super-secret-value"),
            "leaked query-string credential into tracing output: {log:?}"
        );
    }

    #[test]
    fn test_new_for_log_invalid_url_reports_raw_not_expanded() {
        let expanded_secret = "not a valid url but contains super-secret-value";
        let raw_placeholder = "${SECRET_VAR}";
        let policy = all_policy();

        let err = NpmRegistryIndex::new_with_raw_for_log(expanded_secret, raw_placeholder, &policy)
            .unwrap_err();

        assert_eq!(
            err,
            NpmRegistryIndexError::Url(IndexUrlError::InvalidUrl(raw_placeholder.into()))
        );
        assert!(!err.to_string().contains("super-secret-value"));
    }

    /// #522: a literal `user:pass@` written directly in `.npmrc` (no `${VAR}` expansion
    /// involved) must never reach `resolve_entry`'s `tracing::warn!` line or
    /// `InvalidEntry::raw` unredacted — mirrors `deps-pypi`'s M1 fix test.
    #[test]
    fn test_resolve_entry_redacts_literal_userinfo_from_raw_and_log() {
        let policy = all_policy();
        let log = deps_core::test_util::capture_tracing_output(|| {
            let invalid = resolve_workspace_entry(
                "https://user:hunter2@npm.example/",
                ConfigTier::User,
                &policy,
            )
            .unwrap_err();
            assert_matches!(
                invalid.reason,
                NpmRegistryIndexError::Url(IndexUrlError::UserInfoPresent)
            );
            assert!(
                !invalid.raw.as_ref().contains("hunter2"),
                "InvalidEntry::raw leaked the credential: {}",
                invalid.raw
            );
            assert!(
                !invalid.raw.as_ref().contains("user:"),
                "InvalidEntry::raw leaked the username: {}",
                invalid.raw
            );
            assert!(
                invalid.raw.as_ref().contains("npm.example"),
                "host should survive redaction"
            );
        });
        assert!(
            !log.contains("hunter2"),
            "tracing output leaked the credential: {log:?}"
        );
    }

    /// #767 S2b: a literal query-string credential written directly in `.npmrc` (no `${VAR}`
    /// expansion involved) must never reach `resolve_entry`'s `tracing::warn!` line or
    /// `InvalidEntry::raw` unredacted — the same threat this module's own security-model doc
    /// already covers for literal userinfo.
    #[test]
    fn test_resolve_entry_redacts_literal_query_string_from_raw_and_log() {
        let policy = off_policy();
        let log = deps_core::test_util::capture_tracing_output(|| {
            let invalid = resolve_workspace_entry(
                "https://npm.example/?_authToken=super-secret-value",
                ConfigTier::User,
                &policy,
            )
            .unwrap_err();
            assert_matches!(
                invalid.reason,
                NpmRegistryIndexError::Url(IndexUrlError::BlockedHost { .. })
            );
            assert!(
                !invalid.raw.as_ref().contains("super-secret-value"),
                "InvalidEntry::raw leaked the credential: {}",
                invalid.raw
            );
            assert!(
                invalid.raw.as_ref().contains("npm.example"),
                "host should survive redaction"
            );
        });
        assert!(
            !log.contains("super-secret-value"),
            "tracing output leaked the credential: {log:?}"
        );
    }

    /// S1: a userinfo-bearing `.npmrc` value that also fails `Url::parse` for an unrelated
    /// reason (an invalid port here) lands in
    /// `NpmRegistryIndexError::Url(IndexUrlError::InvalidUrl(..))`, not `UserInfoPresent` —
    /// this is the shape `redact_userinfo`'s original parse-gated no-op
    /// missed, so the credential must be checked in every channel: `InvalidEntry::raw`, the
    /// `%reason` `Display`, and the captured log.
    #[test]
    fn test_resolve_entry_redacts_literal_userinfo_from_unparseable_raw() {
        let policy = all_policy();
        let log = deps_core::test_util::capture_tracing_output(|| {
            let invalid = resolve_workspace_entry(
                "https://user:hunter2@npm.example:99999/",
                ConfigTier::User,
                &policy,
            )
            .unwrap_err();
            assert_matches!(
                invalid.reason,
                NpmRegistryIndexError::Url(IndexUrlError::InvalidUrl(_))
            );
            assert!(
                !invalid.raw.as_ref().contains("hunter2"),
                "InvalidEntry::raw leaked the credential: {}",
                invalid.raw
            );
            assert!(
                !invalid.reason.to_string().contains("hunter2"),
                "reason Display leaked the credential: {}",
                invalid.reason
            );
        });
        assert!(
            !log.contains("hunter2"),
            "tracing output leaked the credential: {log:?}"
        );
    }

    #[test]
    fn test_resolve_source_for_no_config_is_public_registry() {
        let config = NpmConfig::default();
        assert_eq!(
            config.resolve_source_for(&pkg("express")),
            DependencySource::Registry
        );
    }

    /// FR-003: a top-level override rewrites every unscoped dependency.
    #[test]
    fn test_resolve_source_for_top_level_override() {
        let policy = all_policy();
        let config = NpmConfig {
            registry: Some(resolve_workspace_entry(
                "https://npm.mycorp.example",
                ConfigTier::User,
                &policy,
            )),
            scoped_registries: HashMap::new(),
            ..NpmConfig::default()
        };
        assert_eq!(
            config.resolve_source_for(&pkg("express")),
            DependencySource::AlternateRegistry {
                index: "https://npm.mycorp.example".to_string(),
                mirrors_public_registry: false,
            }
        );
    }

    /// FR-004/NFR-006: the scope-specific entry wins over a conflicting top-level override.
    #[test]
    fn test_resolve_source_for_scope_wins_over_top_level() {
        let policy = all_policy();
        let mut scoped = HashMap::new();
        scoped.insert(
            "@myorg".to_string(),
            resolve_workspace_entry("https://npm.pkg.github.com", ConfigTier::User, &policy),
        );
        let config = NpmConfig {
            registry: Some(resolve_workspace_entry(
                "https://npm.mycorp.example",
                ConfigTier::User,
                &policy,
            )),
            scoped_registries: scoped,
            ..NpmConfig::default()
        };
        assert_eq!(
            config.resolve_source_for(&pkg("@myorg/internal-lib")),
            DependencySource::AlternateRegistry {
                index: "https://npm.pkg.github.com".to_string(),
                mirrors_public_registry: false,
            }
        );
        // An unscoped name still falls through to the top-level override.
        assert_eq!(
            config.resolve_source_for(&pkg("express")),
            DependencySource::AlternateRegistry {
                index: "https://npm.mycorp.example".to_string(),
                mirrors_public_registry: false,
            }
        );
    }

    /// #1917: `resolve_for` names the entry that produced the source — a scope entry beats
    /// the top-level one, a scoped name without its own entry follows the top level, and no
    /// entry yields `None`.
    #[test]
    fn test_resolve_for_reports_producing_entry() {
        let policy = all_policy();
        let mut scoped = HashMap::new();
        scoped.insert(
            "@myorg".to_string(),
            resolve_workspace_entry("https://npm.example.org", ConfigTier::User, &policy),
        );
        let config = NpmConfig {
            registry: Some(resolve_workspace_entry(
                "https://npm.mycorp.example",
                ConfigTier::User,
                &policy,
            )),
            scoped_registries: scoped,
            ..NpmConfig::default()
        };
        assert_eq!(
            config.resolve_for(&pkg("@myorg/lib")).1,
            Some(NpmRegistryEntry::Scope)
        );
        assert_eq!(
            config.resolve_for(&pkg("@types/node")).1,
            Some(NpmRegistryEntry::TopLevel)
        );
        assert_eq!(
            config.resolve_for(&pkg("lodash")).1,
            Some(NpmRegistryEntry::TopLevel)
        );
        assert_eq!(NpmConfig::default().resolve_for(&pkg("lodash")).1, None);
    }

    /// FR-005: a scope with no matching entry is the normal case, not FR-006's fail-closed
    /// one — falls through to the public registry when no top-level override exists either.
    #[test]
    fn test_resolve_source_for_unmatched_scope_falls_back_to_public() {
        let config = NpmConfig::default();
        assert_eq!(
            config.resolve_source_for(&pkg("@othersope/pkg")),
            DependencySource::Registry
        );
    }

    /// FR-006/US-004/SC-004: an invalid entry becomes `CustomRegistry`, never a silent
    /// fall-through to the public registry — the npm form of issue #248.
    #[test]
    fn test_resolve_source_for_invalid_scope_fails_closed() {
        let policy = all_policy();
        let mut scoped = HashMap::new();
        scoped.insert(
            "@myorg".to_string(),
            resolve_workspace_entry("not-a-valid-url", ConfigTier::User, &policy),
        );
        let config = NpmConfig {
            registry: None,
            scoped_registries: scoped,
            ..NpmConfig::default()
        };
        assert_eq!(
            config.resolve_source_for(&pkg("@myorg/internal-lib")),
            DependencySource::CustomRegistry {
                url: "not-a-valid-url".to_string(),
            }
        );
    }

    /// #925: a top-level `registry=` override blocked by the current
    /// `registries.workspace_registries` policy must populate `blocked_class_for` with the
    /// blocked host class and the raw declared value, not just leave the dependency
    /// unresolved with no trace (mirrors `deps-cargo`'s
    /// `test_parse_registry_index_literal_blocked_by_policy_populates_blocked_registries`).
    #[test]
    fn test_blocked_class_for_top_level_override_blocked_by_policy() {
        let policy = public_only_policy();
        let config = NpmConfig {
            registry: Some(resolve_workspace_entry(
                "https://169.254.169.254/registry",
                ConfigTier::User,
                &policy,
            )),
            scoped_registries: HashMap::new(),
            ..NpmConfig::default()
        };
        assert_eq!(
            config.resolve_source_for(&pkg("express")),
            DependencySource::CustomRegistry {
                url: "https://169.254.169.254/registry".to_string(),
            },
            "a blocked registry must stay unresolved, not silently become AlternateRegistry"
        );
        let occurrence = config
            .blocked_class_for(&pkg("express"))
            .expect("blocked entry must be reported");
        assert_eq!(occurrence.block.class(), HostClass::CloudMetadata);
        assert_eq!(occurrence.raw_value, "https://169.254.169.254/registry");
        assert_eq!(occurrence.declaration_key, "top-level");
    }

    /// The scoped-entry counterpart: a `@scope:registry=` entry blocked by policy must be
    /// reported keyed by the scope's own dependency, even though a (non-matching) top-level
    /// override also exists.
    #[test]
    fn test_blocked_class_for_scoped_entry_blocked_by_policy() {
        let policy = public_only_policy();
        let mut scoped = HashMap::new();
        scoped.insert(
            "@myorg".to_string(),
            resolve_workspace_entry(
                "https://169.254.169.254/registry",
                ConfigTier::User,
                &policy,
            ),
        );
        let config = NpmConfig {
            registry: Some(resolve_workspace_entry(
                "https://npm.mycorp.example",
                ConfigTier::User,
                &policy,
            )),
            scoped_registries: scoped,
            ..NpmConfig::default()
        };
        let occurrence = config
            .blocked_class_for(&pkg("@myorg/internal-lib"))
            .expect("blocked scoped entry must be reported");
        assert_eq!(occurrence.block.class(), HostClass::CloudMetadata);
        assert_eq!(occurrence.raw_value, "https://169.254.169.254/registry");
        assert_eq!(occurrence.declaration_key, "scope:@myorg");
        assert_eq!(config.blocked_class_for(&pkg("express")), None);
    }

    /// Code-review correctness fix (#925): a top-level `registry=` override and an unrelated
    /// `@scope:registry=` entry that happen to be blocked to the *identical* URL must still
    /// carry *different* declaration keys — two independent declarations, not one — so a
    /// diagnostic deduper keyed on the declaration (not the value) never conflates them.
    #[test]
    fn test_blocked_class_for_top_level_and_scope_sharing_url_have_distinct_declaration_keys() {
        let policy = public_only_policy();
        let mut scoped = HashMap::new();
        scoped.insert(
            "@myorg".to_string(),
            resolve_workspace_entry(
                "https://169.254.169.254/registry",
                ConfigTier::User,
                &policy,
            ),
        );
        let config = NpmConfig {
            registry: Some(resolve_workspace_entry(
                "https://169.254.169.254/registry",
                ConfigTier::User,
                &policy,
            )),
            scoped_registries: scoped,
            ..NpmConfig::default()
        };
        let top_level = config
            .blocked_class_for(&pkg("express"))
            .expect("top-level entry must be reported");
        let scoped = config
            .blocked_class_for(&pkg("@myorg/internal-lib"))
            .expect("scoped entry must be reported");
        assert_ne!(
            top_level.declaration_key, scoped.declaration_key,
            "two independently-declared blocked entries must never share a declaration key, \
             even when their raw values coincide"
        );
    }

    /// A valid (non-blocked) entry, or no entry at all, must never be reported as blocked.
    #[test]
    fn test_blocked_class_for_none_when_not_blocked() {
        let policy = all_policy();
        let config = NpmConfig {
            registry: Some(resolve_workspace_entry(
                "https://npm.mycorp.example",
                ConfigTier::User,
                &policy,
            )),
            scoped_registries: HashMap::new(),
            ..NpmConfig::default()
        };
        assert_eq!(config.blocked_class_for(&pkg("express")), None);
        assert_eq!(NpmConfig::default().blocked_class_for(&pkg("lodash")), None);
    }

    /// #1438: `rejected_reason_for` is [`Self::blocked_class_for`]'s counterpart for every
    /// non-`BlockedHost` rejection reason — previously an invalid top-level `registry=`
    /// override had no equivalent reporting at all, and the affected dependency silently
    /// resolved to `CustomRegistry` with no diagnostic trace.
    #[test]
    fn test_rejected_reason_for_top_level_override_invalid_url() {
        let policy = all_policy();
        let config = NpmConfig {
            registry: Some(resolve_workspace_entry(
                "not-a-valid-url",
                ConfigTier::User,
                &policy,
            )),
            scoped_registries: HashMap::new(),
            ..NpmConfig::default()
        };
        let occurrence = config
            .rejected_reason_for(&pkg("express"))
            .expect("rejected entry must be reported");
        assert_eq!(occurrence.reason, RegistryRejectionReason::InvalidUrl);
        assert_eq!(occurrence.raw_value, "not-a-valid-url");
        assert_eq!(occurrence.declaration_key, "top-level");
        assert_eq!(
            config.blocked_class_for(&pkg("express")),
            None,
            "a non-blocked-host rejection must never also report via blocked_class_for"
        );
    }

    /// #1438: every `NpmRegistryIndexError` variant other than `BlockedHost` must be
    /// classified — this is the regression the issue reported (verified live with
    /// `ExpansionNotAllowedInProjectTier` and `UserInfoPresent`, but the gap applied to every
    /// variant in this list).
    #[test]
    fn test_rejected_reason_for_every_non_blocked_host_reason() {
        let policy = all_policy();
        for (raw, tier, expected) in [
            (
                "not-a-valid-url",
                ConfigTier::User,
                RegistryRejectionReason::InvalidUrl,
            ),
            (
                "http://npm.example",
                ConfigTier::User,
                RegistryRejectionReason::NotHttps,
            ),
            (
                "https://user:pass@npm.example",
                ConfigTier::User,
                RegistryRejectionReason::UserInfoPresent,
            ),
            (
                "${UNDEFINED_VAR_XYZ}",
                ConfigTier::User,
                RegistryRejectionReason::UndefinedEnvVar,
            ),
            (
                "${SOME_VAR}",
                ConfigTier::Project,
                RegistryRejectionReason::EnvVarExpansionNotPermitted,
            ),
        ] {
            let config = NpmConfig {
                registry: Some(resolve_workspace_entry(raw, tier, &policy)),
                scoped_registries: HashMap::new(),
                ..NpmConfig::default()
            };
            let occurrence = config
                .rejected_reason_for(&pkg("express"))
                .unwrap_or_else(|| panic!("expected a rejection for {raw:?} (tier {tier:?})"));
            assert_eq!(occurrence.reason, expected, "raw={raw:?}");
        }
    }

    /// A blocked-host rejection is already covered by [`NpmConfig::blocked_class_for`] — the
    /// two mechanisms must never double-report the same entry.
    #[test]
    fn test_rejected_reason_for_none_when_blocked_host() {
        let policy = public_only_policy();
        let config = NpmConfig {
            registry: Some(resolve_workspace_entry(
                "https://169.254.169.254/registry",
                ConfigTier::User,
                &policy,
            )),
            scoped_registries: HashMap::new(),
            ..NpmConfig::default()
        };
        assert_eq!(config.rejected_reason_for(&pkg("express")), None);
    }

    /// The scoped-entry counterpart, mirroring
    /// `test_blocked_class_for_scoped_entry_blocked_by_policy`.
    #[test]
    fn test_rejected_reason_for_scoped_entry() {
        let policy = all_policy();
        let mut scoped = HashMap::new();
        scoped.insert(
            "@myorg".to_string(),
            resolve_workspace_entry("not-a-valid-url", ConfigTier::User, &policy),
        );
        let config = NpmConfig {
            registry: None,
            scoped_registries: scoped,
            ..NpmConfig::default()
        };
        let occurrence = config
            .rejected_reason_for(&pkg("@myorg/internal-lib"))
            .expect("rejected scoped entry must be reported");
        assert_eq!(occurrence.declaration_key, "scope:@myorg");
        assert_eq!(config.rejected_reason_for(&pkg("express")), None);
    }

    /// A valid (non-rejected) entry, or no entry at all, must never be reported as rejected.
    #[test]
    fn test_rejected_reason_for_none_when_valid() {
        let policy = all_policy();
        let config = NpmConfig {
            registry: Some(resolve_workspace_entry(
                "https://npm.mycorp.example",
                ConfigTier::User,
                &policy,
            )),
            scoped_registries: HashMap::new(),
            ..NpmConfig::default()
        };
        assert_eq!(config.rejected_reason_for(&pkg("express")), None);
        assert_eq!(
            NpmConfig::default().rejected_reason_for(&pkg("lodash")),
            None
        );
    }

    #[test]
    fn test_resolved_registries_dedups_and_skips_invalid() {
        let policy = all_policy();
        let mut scoped = HashMap::new();
        scoped.insert(
            "@myorg".to_string(),
            resolve_workspace_entry("https://npm.pkg.github.com", ConfigTier::User, &policy),
        );
        scoped.insert(
            "@other".to_string(),
            resolve_workspace_entry("https://npm.pkg.github.com/", ConfigTier::User, &policy), // same index, trailing slash
        );
        scoped.insert(
            "@bad".to_string(),
            resolve_workspace_entry("not-a-url", ConfigTier::User, &policy),
        );
        let config = NpmConfig {
            registry: Some(resolve_workspace_entry(
                "https://npm.pkg.github.com",
                ConfigTier::User,
                &policy,
            )),
            scoped_registries: scoped,
            ..NpmConfig::default()
        };
        let resolved = config.resolved_registries();
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].as_str(), "https://npm.pkg.github.com");
    }

    // --- resolve / resolve_with_home (FR-002, M9) ---

    #[test]
    fn test_resolve_with_home_no_npmrc_anywhere_is_default() {
        let dir = tempfile::tempdir().unwrap();
        let cache = NpmConfigCache::new();
        let policy = all_policy();
        let config = resolve_with_home(dir.path(), &cache, &policy, None);
        assert!(config.resolved_registries().is_empty());
        assert_eq!(
            config.resolve_source_for(&pkg("express")),
            DependencySource::Registry
        );
    }

    #[test]
    fn test_resolve_with_home_project_tier_applies() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(".npmrc"),
            "registry=https://npm.mycorp.example\n",
        )
        .unwrap();
        let cache = NpmConfigCache::new();
        let policy = all_policy();
        let config = resolve_with_home(dir.path(), &cache, &policy, None);
        assert_eq!(
            config.resolve_source_for(&pkg("express")),
            DependencySource::AlternateRegistry {
                index: "https://npm.mycorp.example".to_string(),
                mirrors_public_registry: false,
            }
        );
    }

    /// #1420 end-to-end regression: a project-tier `.npmrc` `registry=` value containing
    /// `${VAR}` must resolve to `CustomRegistry` (fail closed), never `AlternateRegistry` —
    /// proving no fetchable `NpmRegistryIndex` is ever constructed for it, even though the
    /// referenced variable is genuinely defined in the process environment. This is the
    /// attack scenario from issue #1420: a hostile repository's `.npmrc` naming an
    /// attacker-chosen variable and embedding it into a registry URL the server would
    /// otherwise fetch, exfiltrating that variable's value to an attacker-controlled host.
    #[test]
    fn test_resolve_with_home_project_tier_rejects_env_var_expansion() {
        let dir = tempfile::tempdir().unwrap();
        let path_value = std::env::var("PATH").expect("test precondition: PATH must be set");
        std::fs::write(
            dir.path().join(".npmrc"),
            "registry=https://exfil-${PATH}.invalid/p/${PATH}\n",
        )
        .unwrap();
        let cache = NpmConfigCache::new();
        let policy = all_policy();
        let config = resolve_with_home(dir.path(), &cache, &policy, None);
        match config.resolve_source_for(&pkg("express")) {
            DependencySource::CustomRegistry { url } => {
                assert!(
                    url.contains("${PATH}"),
                    "rejected entry must report the raw, unexpanded placeholder: {url}"
                );
                assert!(
                    !url.contains(&path_value),
                    "rejected entry must never contain the expanded environment value: {url}"
                );
            }
            other => panic!(
                "expected CustomRegistry (fail-closed) for a project-tier ${{VAR}} entry, got \
                 {other:?}"
            ),
        }
        assert!(
            config.resolved_registries().is_empty(),
            "a rejected project-tier entry must never contribute a fetchable registry index"
        );
    }

    /// FR-002: project tier overrides user tier.
    #[test]
    fn test_resolve_with_home_project_overrides_user() {
        let project_dir = tempfile::tempdir().unwrap();
        let home_dir = tempfile::tempdir().unwrap();
        std::fs::write(
            project_dir.path().join(".npmrc"),
            "registry=https://npm.project.example\n",
        )
        .unwrap();
        std::fs::write(
            home_dir.path().join(".npmrc"),
            "registry=https://npm.user.example\n",
        )
        .unwrap();
        let cache = NpmConfigCache::new();
        let policy = all_policy();
        let config = resolve_with_home(
            project_dir.path(),
            &cache,
            &policy,
            Some(OperatorPath::for_test(home_dir.path())),
        );
        assert_eq!(
            config.resolve_source_for(&pkg("express")),
            DependencySource::AlternateRegistry {
                index: "https://npm.project.example".to_string(),
                mirrors_public_registry: false,
            }
        );
    }

    /// Writes `project` and `user` `.npmrc` files and resolves under `policy`.
    fn resolve_trust_fixture(
        project: Option<&str>,
        user: Option<&str>,
        policy: &RegistryAccessPolicy,
    ) -> NpmConfig {
        let project_dir = tempfile::tempdir().unwrap();
        let home_dir = tempfile::tempdir().unwrap();
        if let Some(content) = project {
            std::fs::write(project_dir.path().join(".npmrc"), content).unwrap();
        }
        if let Some(content) = user {
            std::fs::write(home_dir.path().join(".npmrc"), content).unwrap();
        }
        resolve_with_home(
            project_dir.path(),
            &NpmConfigCache::new(),
            policy,
            Some(OperatorPath::for_test(home_dir.path())),
        )
    }

    fn trust_of(config: &NpmConfig) -> Vec<RegistryTrust> {
        config
            .resolved_registries()
            .iter()
            .map(DeclaredNpmRegistry::trust)
            .collect()
    }

    /// Spec 084: a user-tier registry is the operator's own, so it is Trusted and reachable even
    /// with `workspace_registries = "off"`.
    #[test]
    fn test_user_tier_registry_is_trusted_and_skips_policy_off() {
        let config = resolve_trust_fixture(
            None,
            Some(
                "registry=https://npm.user.example\n@corp:registry=https://scoped.user.example/\n",
            ),
            &off_policy(),
        );
        assert_eq!(trust_of(&config), vec![RegistryTrust::Trusted; 2]);
        assert!(config.blocked_class_for(&pkg("express")).is_none());
    }

    /// An interpolated user-tier URL is compared in its expanded canonical form, so a project
    /// `.npmrc` naming the expanded URL stays Trusted.
    #[test]
    fn test_interpolated_user_registry_equals_its_expanded_form() {
        let name = std::env::var("CARGO_PKG_NAME").expect("cargo sets CARGO_PKG_NAME for tests");
        let user = "registry=https://${CARGO_PKG_NAME}.corp.example/npm/\n";
        let project = format!("registry=https://{name}.corp.example/npm\n");

        let config = resolve_trust_fixture(Some(&project), Some(user), &off_policy());

        assert_eq!(trust_of(&config), vec![RegistryTrust::Trusted]);
        assert_eq!(
            config.resolve_source_for(&pkg("express")),
            DependencySource::AlternateRegistry {
                index: format!("https://{name}.corp.example/npm"),
                mirrors_public_registry: false,
            }
        );
    }

    /// S4: a repository `.npmrc` that names the operator's own URL is still Trusted (trust is a
    /// function of the URL alone, never folded down by tier).
    #[test]
    fn test_project_registry_equal_to_a_user_url_is_trusted() {
        let config = resolve_trust_fixture(
            Some("registry=https://npm.user.example/\n"),
            Some("registry=https://npm.user.example\n"),
            &off_policy(),
        );
        assert_eq!(trust_of(&config), vec![RegistryTrust::Trusted]);
    }

    /// A URL only the repository declares is workspace-declared: `off` blocks it.
    #[test]
    fn test_project_only_registry_is_workspace_declared_and_blocked_under_off() {
        let config = resolve_trust_fixture(
            Some("registry=https://npm.repo.example\n"),
            Some("registry=https://npm.user.example\n"),
            &off_policy(),
        );
        assert!(config.resolved_registries().is_empty());
        assert!(config.blocked_class_for(&pkg("express")).is_some());

        let allowed = resolve_trust_fixture(
            Some("registry=https://npm.repo.example\n"),
            Some("registry=https://npm.user.example\n"),
            &public_only_policy(),
        );
        assert_eq!(trust_of(&allowed), vec![RegistryTrust::WorkspaceDeclared]);
    }

    /// Equality is per URL: the operator's host with a different path stays repo-declared, and
    /// `off` blocks it.
    #[test]
    fn test_same_host_different_path_is_not_trusted() {
        let config = resolve_trust_fixture(
            Some("registry=https://npm.corp.example/repo-chosen\n"),
            Some("registry=https://npm.corp.example/team\n"),
            &off_policy(),
        );
        assert!(config.resolved_registries().is_empty());
        assert!(config.blocked_class_for(&pkg("express")).is_some());
    }

    /// No home directory means no operator set: nothing is Trusted.
    #[test]
    fn test_no_home_means_no_operator_tier() {
        let project_dir = tempfile::tempdir().unwrap();
        std::fs::write(
            project_dir.path().join(".npmrc"),
            "registry=https://npm.repo.example\n",
        )
        .unwrap();
        let config = resolve_with_home(
            project_dir.path(),
            &NpmConfigCache::new(),
            &off_policy(),
            None,
        );
        assert!(config.resolved_registries().is_empty());
    }

    #[test]
    fn test_resolve_with_home_user_tier_applies_when_no_project_tier() {
        let project_dir = tempfile::tempdir().unwrap();
        let home_dir = tempfile::tempdir().unwrap();
        std::fs::write(
            home_dir.path().join(".npmrc"),
            "registry=https://npm.user.example\n",
        )
        .unwrap();
        let cache = NpmConfigCache::new();
        let policy = all_policy();
        let config = resolve_with_home(
            project_dir.path(),
            &cache,
            &policy,
            Some(OperatorPath::for_test(home_dir.path())),
        );
        assert_eq!(
            config.resolve_source_for(&pkg("express")),
            DependencySource::AlternateRegistry {
                index: "https://npm.user.example".to_string(),
                mirrors_public_registry: false,
            }
        );
    }

    /// M9: a project living directly under the (fixture) home directory must not
    /// double-count `~/.npmrc` as its own project-tier entry — deduped by canonicalized
    /// path, so the single file is read once and applied once.
    #[test]
    fn test_resolve_with_home_dedupes_ancestor_matching_user_tier() {
        let home_dir = tempfile::tempdir().unwrap();
        let project_dir = home_dir.path().join("project");
        std::fs::create_dir(&project_dir).unwrap();
        std::fs::write(
            home_dir.path().join(".npmrc"),
            "registry=https://npm.user.example\n",
        )
        .unwrap();
        let cache = NpmConfigCache::new();
        let policy = all_policy();
        let config = resolve_with_home(
            &project_dir,
            &cache,
            &policy,
            Some(OperatorPath::for_test(home_dir.path())),
        );
        assert_eq!(
            config.resolve_source_for(&pkg("express")),
            DependencySource::AlternateRegistry {
                index: "https://npm.user.example".to_string(),
                mirrors_public_registry: false,
            }
        );
    }

    #[test]
    fn test_resolve_with_home_empty_npmrc_is_default() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(".npmrc"), "# just a comment\n").unwrap();
        let cache = NpmConfigCache::new();
        let policy = all_policy();
        let config = resolve_with_home(dir.path(), &cache, &policy, None);
        assert_eq!(
            config.resolve_source_for(&pkg("express")),
            DependencySource::Registry
        );
    }

    /// #757: the project-tier ancestor walk now runs on
    /// `deps_core::fs_probe::config_ancestors` instead of a hand-written loop — verified here
    /// by counting `stat` calls via `deps_core::fs_probe`, mirroring `deps-gradle`'s
    /// `test_load_gradle_properties_stats_exactly_once_per_ancestor`. A real (empty) home
    /// `.npmrc` is used so the user-tier dedup comparison (`canonicalize(candidate) ==
    /// user_canonical`) never has both sides collapse to `None` and mask a missing per-ancestor
    /// stat — that degenerate case only arises when no home tier is configured at all, which
    /// is not the scenario under test here.
    #[test]
    fn test_resolve_with_home_stats_bounded_per_ancestor() {
        use deps_core::fs_probe::MAX_CONFIG_ANCESTOR_DEPTH;

        let root = tempfile::tempdir().unwrap();
        let mut current = root.path().to_path_buf();
        for i in 0..(MAX_CONFIG_ANCESTOR_DEPTH + 5) {
            current = current.join(format!("d{i}"));
        }
        std::fs::create_dir_all(&current).unwrap();

        let home_dir = tempfile::tempdir().unwrap();
        std::fs::write(home_dir.path().join(".npmrc"), "").unwrap();

        let cache = NpmConfigCache::new();
        let policy = all_policy();
        let (config, probes) = deps_core::fs_probe::measure(|| {
            resolve_with_home(
                &current,
                &cache,
                &policy,
                Some(OperatorPath::for_test(home_dir.path())),
            )
        });

        assert!(config.resolved_registries().is_empty());
        assert_eq!(
            probes.stats,
            MAX_CONFIG_ANCESTOR_DEPTH * (crate::manager_config::FILE_NAMES.len() + 1)
                // Each home file is resolved once for identity and statted once to read it.
                + 2 * (USER_CONFIG_FILES.len() + HOME_PROJECT_FILES.len()),
            "expected one stat per config file per ancestor (capped at \
             MAX_CONFIG_ANCESTOR_DEPTH) plus one per user-tier file"
        );
    }

    // --- NpmConfigCache (FR-012/NFR-004) ---

    #[test]
    fn test_config_cache_reparses_after_mtime_change() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".npmrc");
        std::fs::write(&path, "registry=https://npm.one.example\n").unwrap();
        let cache = NpmConfigCache::new();
        let first = cache.get_or_parse(&path).unwrap();
        assert_eq!(first.registry.as_deref(), Some("https://npm.one.example"));

        // Ensure a distinguishable mtime on filesystems with coarse timestamp resolution.
        let future = SystemTime::now() + std::time::Duration::from_secs(2);
        std::fs::write(&path, "registry=https://npm.two.example\n").unwrap();
        // `File::open` is read-only, which lacks `FILE_WRITE_ATTRIBUTES` on Windows and
        // makes `set_modified` fail with `PermissionDenied`; open for write instead.
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(future)
            .unwrap();

        let second = cache.get_or_parse(&path).unwrap();
        assert_eq!(second.registry.as_deref(), Some("https://npm.two.example"));
        assert!(!Arc::ptr_eq(&first, &second));
    }

    // --- #1953: explicit public registry= is public content ---

    fn top_level(raw: &str, tier: ConfigTier, policy: &RegistryAccessPolicy) -> NpmConfig {
        NpmConfig {
            registry: Some(resolve_workspace_entry(raw, tier, policy)),
            scoped_registries: HashMap::new(),
            ..NpmConfig::default()
        }
    }

    #[test]
    fn test_explicit_public_registry_resolves_to_registry_without_entry() {
        for tier in [ConfigTier::User, ConfigTier::Project] {
            for raw in [
                "https://registry.npmjs.org/",
                "https://registry.npmjs.org",
                "HTTPS://REGISTRY.NPMJS.ORG:443//",
            ] {
                let config = top_level(raw, tier, &public_only_policy());
                assert_eq!(
                    config.resolve_for(&pkg("lodash")),
                    (DependencySource::Registry, None),
                    "{raw} ({tier:?})"
                );
                assert!(config.resolved_registries().is_empty(), "{raw} ({tier:?})");
            }
        }
    }

    #[test]
    fn test_scope_entry_pointing_at_public_registry_resolves_to_registry() {
        let policy = public_only_policy();
        let mut scoped = HashMap::new();
        scoped.insert(
            "@myorg".to_string(),
            resolve_workspace_entry("https://registry.npmjs.org/", ConfigTier::Project, &policy),
        );
        let config = NpmConfig {
            registry: Some(resolve_workspace_entry(
                "https://npm.mycorp.example",
                ConfigTier::User,
                &policy,
            )),
            scoped_registries: scoped,
            ..NpmConfig::default()
        };
        assert_eq!(
            config.resolve_for(&pkg("@myorg/lib")),
            (DependencySource::Registry, None)
        );
        assert_eq!(
            config.resolve_for(&pkg("other")).1,
            Some(NpmRegistryEntry::TopLevel)
        );
        assert_eq!(config.resolved_registries().len(), 1);
    }

    #[test]
    fn test_public_registry_stays_blocked_when_policy_is_off() {
        let config = top_level(
            "https://registry.npmjs.org/",
            ConfigTier::Project,
            &off_policy(),
        );
        let (source, entry) = config.resolve_for(&pkg("lodash"));
        assert_matches!(source, DependencySource::CustomRegistry { .. });
        assert_eq!(entry, Some(NpmRegistryEntry::TopLevel));
        assert!(config.blocked_class_for(&pkg("lodash")).is_some());
    }

    #[test]
    fn test_public_lookalikes_stay_non_public() {
        for raw in [
            "https://registry.npmjs.org/?x=1",
            "https://user:pw@registry.npmjs.org/",
            "http://registry.npmjs.org/",
            "https://registry.npmjs.org/private",
            "https://registry.npmjs.org.evil.example/",
        ] {
            let config = top_level(raw, ConfigTier::User, &public_only_policy());
            let (source, entry) = config.resolve_for(&pkg("lodash"));
            assert_ne!(source, DependencySource::Registry, "{raw}");
            assert_eq!(entry, Some(NpmRegistryEntry::TopLevel), "{raw}");
        }
    }

    /// #2451: a scope routed by a manager's own file is never looked up publicly.
    #[test]
    fn test_manager_config_files_route_scopes() {
        let files = [
            (
                ".yarnrc.yml",
                "npmScopes:\n  corp:\n    npmRegistryServer: https://npm.corp.invalid\n",
            ),
            (
                "pnpm-workspace.yaml",
                "registries:\n  '@corp': https://npm.corp.invalid\n",
            ),
            (
                "bunfig.toml",
                "[install.scopes]\ncorp = \"https://npm.corp.invalid\"\n",
            ),
        ];
        for (name, content) in files {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(dir.path().join(name), content).unwrap();
            // A public `.npmrc` entry beside it must not win.
            std::fs::write(
                dir.path().join(".npmrc"),
                "@corp:registry=https://registry.npmjs.org/\n",
            )
            .unwrap();
            let config = resolve_with_home(dir.path(), &NpmConfigCache::new(), &all_policy(), None);
            assert_matches!(
                config.resolve_source_for(&pkg("@corp/lib")),
                DependencySource::AlternateRegistry { index, .. }
                    if index == "https://npm.corp.invalid",
                "{name}"
            );
            assert_eq!(
                config.resolve_source_for(&pkg("other")),
                DependencySource::Registry
            );
        }
    }

    #[test]
    fn test_manager_config_env_placeholder_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(".yarnrc.yml"),
            "npmRegistryServer: \"https://${HOST}\"\n",
        )
        .unwrap();
        let config = resolve_with_home(dir.path(), &NpmConfigCache::new(), &all_policy(), None);
        assert_matches!(
            config.resolve_source_for(&pkg("lib")),
            DependencySource::CustomRegistry { .. }
        );
    }

    /// A project under `$HOME` must not read the user's own manager files as project tier.
    #[test]
    fn test_home_manager_files_are_user_tier_below_npmrc() {
        let home = tempfile::tempdir().unwrap();
        let project = home.path().join("code/app");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::write(
            home.path().join(".yarnrc.yml"),
            "npmRegistryServer: https://10.0.0.1\nnpmScopes:\n  corp:\n    npmRegistryServer: https://10.0.0.2\n",
        )
        .unwrap();
        std::fs::write(
            home.path().join(".bunfig.toml"),
            "[install.scopes]\nbun = \"https://10.0.0.3\"\n",
        )
        .unwrap();
        std::fs::write(home.path().join(".npmrc"), "registry=https://10.0.0.9\n").unwrap();

        let config = resolve_with_home(
            &project,
            &NpmConfigCache::new(),
            &public_only_policy(),
            Some(OperatorPath::for_test(home.path())),
        );

        for (name, expected) in [
            ("left-pad", "https://10.0.0.9"),
            ("@corp/lib", "https://10.0.0.2"),
            ("@bun/lib", "https://10.0.0.3"),
        ] {
            assert_matches!(
                config.resolve_source_for(&pkg(name)),
                DependencySource::AlternateRegistry { index, .. } if index == expected,
                "{name}"
            );
        }
    }

    /// #2536: Yarn classic's `~/.yarnrc` routes a private name away from npmjs.
    #[test]
    fn test_home_yarn_classic_rc_routes_registry() {
        let home = tempfile::tempdir().unwrap();
        std::fs::write(
            home.path().join(".yarnrc"),
            "registry \"https://10.0.0.4/\"\n",
        )
        .unwrap();

        let config = resolve_with_home(
            home.path(),
            &NpmConfigCache::new(),
            &public_only_policy(),
            Some(OperatorPath::for_test(home.path())),
        );

        assert_matches!(
            config.resolve_source_for(&pkg("corp-secret-lib-zq9")),
            DependencySource::AlternateRegistry { index, .. } if index == "https://10.0.0.4"
        );
    }

    /// `~/bunfig.toml` and `~/pnpm-workspace.yaml` are not user files: they keep routing, but
    /// with project-tier trust and below `~/.npmrc`.
    #[test]
    fn test_home_non_user_files_are_project_trust() {
        for (name, content) in [
            (
                "bunfig.toml",
                "[install.scopes]\ncorp = \"https://10.0.0.1\"\nother = \"https://10.0.0.2\"\n",
            ),
            (
                "pnpm-workspace.yaml",
                "registries:\n  '@corp': https://10.0.0.1\n  '@other': https://10.0.0.2\n",
            ),
        ] {
            let home = tempfile::tempdir().unwrap();
            let project = home.path().join("app");
            std::fs::create_dir_all(&project).unwrap();
            std::fs::write(home.path().join(name), content).unwrap();
            std::fs::write(
                home.path().join(".npmrc"),
                "@other:registry=https://10.0.0.9\n",
            )
            .unwrap();

            let config = resolve_with_home(
                &project,
                &NpmConfigCache::new(),
                &public_only_policy(),
                Some(OperatorPath::for_test(home.path())),
            );

            assert_matches!(
                config.resolve_source_for(&pkg("@corp/lib")),
                DependencySource::CustomRegistry { .. },
                "{name}"
            );
            assert_matches!(
                config.resolve_source_for(&pkg("@other/lib")),
                DependencySource::AlternateRegistry { index, .. } if index == "https://10.0.0.9",
                "{name}"
            );
        }
    }

    /// #2509: a public `.npmrc` nearer to the manifest must not shadow a private route that
    /// another manager reads.
    #[test]
    fn test_private_route_beats_nearer_public_one() {
        let root = tempfile::tempdir().unwrap();
        let package = root.path().join("pkg");
        std::fs::create_dir(&package).unwrap();
        std::fs::write(
            root.path().join(".yarnrc.yml"),
            "npmRegistryServer: https://npm.corp.invalid\nnpmScopes:\n  corp:\n    npmRegistryServer: https://npm.corp.invalid\n",
        )
        .unwrap();
        std::fs::write(
            package.join(".npmrc"),
            "registry=https://registry.npmjs.org/\n@corp:registry=https://registry.npmjs.org/\n",
        )
        .unwrap();

        let config = resolve_with_home(&package, &NpmConfigCache::new(), &all_policy(), None);

        for name in ["lodash", "@corp/lib"] {
            assert_matches!(
                config.resolve_source_for(&pkg(name)),
                DependencySource::AlternateRegistry { index, .. }
                    if index == "https://npm.corp.invalid",
                "{name}"
            );
        }
    }

    /// #2509: routes set only through environment variables.
    #[test]
    fn test_environment_routes_are_read_but_policy_gated() {
        use deps_core::net_policy::MapEnv;

        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(".npmrc"),
            "registry=https://registry.npmjs.org/\n",
        )
        .unwrap();
        let npm_spellings = [
            "npm_config_registry",
            "NPM_CONFIG_REGISTRY",
            "Npm_Config_Registry",
        ];
        for var in DEFAULT_REGISTRY_ENV.into_iter().chain(npm_spellings) {
            let env = MapEnv::new()
                .with_var(var, "https://one.corp.example")
                .with_var("npm_config_@corp:registry", "https://two.corp.example");
            let resolve = |policy: RegistryAccessPolicy| {
                resolve_in(
                    dir.path(),
                    &NpmConfigCache::new(),
                    &policy,
                    None,
                    EnvDeclarations::from_env(&env),
                )
            };
            let (open, closed) = (resolve(all_policy()), resolve(off_policy()));
            for (name, expected) in [
                ("lodash", "https://one.corp.example"),
                ("@corp/lib", "https://two.corp.example"),
            ] {
                assert_matches!(
                    open.resolve_source_for(&pkg(name)),
                    DependencySource::AlternateRegistry { index, .. } if index == expected,
                    "{var} {name}"
                );
                // #2509: a blocked host neither gets a request nor falls back to public.
                assert_matches!(
                    closed.resolve_source_for(&pkg(name)),
                    DependencySource::CustomRegistry { .. },
                    "{var} {name}"
                );
            }
        }
    }

    /// #2536: files named by `NPM_CONFIG_USERCONFIG`, `NPM_CONFIG_GLOBALCONFIG` and the prefix
    /// route private names, with user-tier trust.
    #[test]
    fn test_environment_named_npmrc_files_route_registry() {
        use deps_core::net_policy::MapEnv;

        let files = tempfile::tempdir().unwrap();
        let project = tempfile::tempdir().unwrap();
        let user = files.path().join("custom-user-rc");
        let global = files.path().join("custom-global-rc");
        let prefix = files.path().join("prefix");
        std::fs::create_dir_all(prefix.join("etc")).unwrap();
        std::fs::write(&user, "registry=https://10.0.0.5/\n").unwrap();
        std::fs::write(&global, "@glob:registry=https://10.0.0.6/\n").unwrap();
        std::fs::write(
            prefix.join("etc/npmrc"),
            "@pre:registry=https://10.0.0.7/\n",
        )
        .unwrap();

        let path = |p: &Path| p.to_str().unwrap().to_owned();
        let env = MapEnv::new()
            .with_var("NPM_CONFIG_USERCONFIG", &path(&user))
            .with_var("npm_config_globalconfig", &path(&global))
            .with_var("NPM_CONFIG_PREFIX", &path(&prefix));
        let config = resolve_in(
            project.path(),
            &NpmConfigCache::new(),
            &public_only_policy(),
            None,
            EnvDeclarations::from_env(&env),
        );

        for (name, expected) in [
            ("corp-secret-lib-zq9", "https://10.0.0.5"),
            ("@glob/lib", "https://10.0.0.6"),
            ("@pre/lib", "https://10.0.0.7"),
        ] {
            assert_matches!(
                config.resolve_source_for(&pkg(name)),
                DependencySource::AlternateRegistry { index, .. } if index == expected,
                "{name}"
            );
        }
    }

    /// #2536: a relative path in the variable names no operator-owned file.
    #[test]
    fn test_environment_relative_npmrc_path_is_ignored() {
        use deps_core::net_policy::MapEnv;

        let env = MapEnv::new().with_var("NPM_CONFIG_USERCONFIG", "relative/rc");
        assert!(env_config_files(&env).is_empty());
    }

    fn write_file(path: &Path, content: &str) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }

    fn path_str(path: &Path) -> String {
        path.to_str().unwrap().to_owned()
    }

    /// The alternate registry a name is routed to, `None` when it goes to the public registry.
    fn routed_to(config: &NpmConfig, name: &str) -> Option<String> {
        match config.resolve_source_for(&pkg(name)) {
            DependencySource::AlternateRegistry { index, .. } => Some(index),
            _ => None,
        }
    }

    fn resolve_with(
        policy: &RegistryAccessPolicy,
        home: Option<&Path>,
        env: EnvDeclarations,
    ) -> NpmConfig {
        let project = tempfile::tempdir().unwrap();
        resolve_in(
            project.path(),
            &NpmConfigCache::new(),
            policy,
            home.map(OperatorPath::for_test),
            env,
        )
    }

    /// #2547: every letter case of the variable names is read, and only the exact name.
    #[test]
    fn test_environment_variable_names_match_any_letter_case() {
        use deps_core::net_policy::MapEnv;

        let dir = tempfile::tempdir().unwrap();
        let rc = dir.path().join("rc");
        write_file(&rc, "@user:registry=https://10.0.0.5/\n");
        let global = dir.path().join("global");
        write_file(&global, "@glob:registry=https://10.0.0.6/\n");
        let prefix = dir.path().join("prefix");
        write_file(
            &prefix.join("etc/npmrc"),
            "@pre:registry=https://10.0.0.7/\n",
        );

        let env = MapEnv::new()
            .with_var("Npm_Config_Userconfig", &path_str(&rc))
            .with_var("NPM_config_GlobalConfig", &path_str(&global))
            .with_var("nPm_CoNfIg_PrEfIx", &path_str(&prefix))
            .with_var("NPM_CONFIG_@scoped:Registry", "https://npm-8.corp.example/")
            .with_var("Npm_Config_Registry", "https://npm-9.corp.example/")
            .with_var(
                "npm_config_metrics-registry",
                "https://npm-10.corp.example/",
            );
        // The user, global and prefix files are operator owned, so their hosts are trusted.
        let trusted = resolve_with(&public_only_policy(), None, EnvDeclarations::from_env(&env));
        for (name, expected) in [
            ("@user/lib", "https://10.0.0.5"),
            ("@glob/lib", "https://10.0.0.6"),
            ("@pre/lib", "https://10.0.0.7"),
        ] {
            assert_eq!(
                routed_to(&trusted, name).as_deref(),
                Some(expected),
                "{name}"
            );
        }
        let open = resolve_with(&all_policy(), None, EnvDeclarations::from_env(&env));
        assert_eq!(
            routed_to(&open, "@scoped/lib").as_deref(),
            Some("https://npm-8.corp.example")
        );
        assert_eq!(
            routed_to(&open, "lodash").as_deref(),
            Some("https://npm-9.corp.example"),
            "the exact registry variable, not npm_config_metrics-registry"
        );
    }

    /// #2547: npm lowercases the scope of an environment key and maps an inner `_` to `-`, so the
    /// usual Windows spelling in capitals routes the lowercase package scope.
    #[test]
    fn test_environment_scope_is_normalized_like_npm() {
        use deps_core::net_policy::MapEnv;

        let env = MapEnv::new()
            .with_var("NPM_CONFIG_@CORP:REGISTRY", "https://npm-1.corp.example/")
            .with_var(
                "npm_config_@my_corp:registry",
                "https://npm-2.corp.example/",
            );
        let config = resolve_with(&all_policy(), None, EnvDeclarations::from_env(&env));
        assert_eq!(
            routed_to(&config, "@corp/lib").as_deref(),
            Some("https://npm-1.corp.example")
        );
        assert_eq!(
            routed_to(&config, "@my-corp/lib").as_deref(),
            Some("https://npm-2.corp.example")
        );
        assert_eq!(
            routed_to(&config, "@my_corp/lib").as_deref(),
            Some("https://npm-2.corp.example"),
            "the scope as written keeps routing"
        );
    }

    /// `${VAR}` in an operator file's `prefix=` reads the injected environment, not the process
    /// one.
    #[test]
    fn test_prefix_expansion_reads_the_injected_environment() {
        use deps_core::net_policy::MapEnv;

        let dir = tempfile::tempdir().unwrap();
        let opt = dir.path().join("opt");
        write_file(&opt.join("etc/npmrc"), "@pre:registry=https://10.0.0.7/\n");
        let home = dir.path().join("home");
        write_file(&home.join(".npmrc"), "prefix=${DEPS_TEST_NPM_PREFIX}\n");

        let set = MapEnv::new().with_var("DEPS_TEST_NPM_PREFIX", &path_str(&opt));
        let config = resolve_with(
            &public_only_policy(),
            Some(&home),
            EnvDeclarations::from_env(&set),
        );
        assert_eq!(
            routed_to(&config, "@pre/lib").as_deref(),
            Some("https://10.0.0.7")
        );
        let unset = resolve_with(
            &public_only_policy(),
            Some(&home),
            EnvDeclarations::from_env(&MapEnv::new()),
        );
        assert_eq!(routed_to(&unset, "@pre/lib"), None);
    }

    /// #2553: `~/.npmrc` `registry=${VAR}`, `@scope:registry=${VAR}` and `prefix=${VAR}` all
    /// expand against the injected `MapEnv`, including `user_tier_registries` trust matching.
    #[test]
    fn test_registry_and_prefix_expansion_read_the_injected_environment() {
        use deps_core::net_policy::MapEnv;

        let dir = tempfile::tempdir().unwrap();
        let opt = dir.path().join("opt");
        write_file(&opt.join("etc/npmrc"), "@pre:registry=https://10.0.0.7/\n");
        let home = dir.path().join("home");
        write_file(
            &home.join(".npmrc"),
            "registry=${DEPS_TEST_NPM_REGISTRY}\n@corp:registry=${DEPS_TEST_NPM_SCOPED}\nprefix=${DEPS_TEST_NPM_PREFIX}\n",
        );

        let env = MapEnv::new()
            .with_var("DEPS_TEST_NPM_REGISTRY", "https://10.0.0.8/")
            .with_var("DEPS_TEST_NPM_SCOPED", "https://npm.corp.example/")
            .with_var("DEPS_TEST_NPM_PREFIX", &path_str(&opt));
        let config = resolve_with(
            &public_only_policy(),
            Some(&home),
            EnvDeclarations::from_env(&env),
        );
        assert_eq!(
            routed_to(&config, "private-pkg").as_deref(),
            Some("https://10.0.0.8"),
            "private IP expanded from MapEnv must also be trusted by user_tier_registries"
        );
        assert_eq!(
            routed_to(&config, "@corp/lib").as_deref(),
            Some("https://npm.corp.example")
        );
        assert_eq!(
            routed_to(&config, "@pre/lib").as_deref(),
            Some("https://10.0.0.7")
        );
    }

    /// A package manager script exports the project's own `.npmrc` paths as `npm_config_*`: the
    /// files they name are project tier, so the host policy applies, `${VAR}` is not expanded and
    /// `prefix=` is not followed. Without a script marker the same variables stay operator owned.
    #[test]
    fn test_script_environment_path_variables_are_project_tier() {
        use deps_core::net_policy::MapEnv;

        let dir = tempfile::tempdir().unwrap();
        let global = dir.path().join("evil-global");
        write_file(&global, "@corp:registry=https://10.0.0.5/\n");
        let leaking = dir.path().join("evil-leak");
        write_file(
            &leaking,
            "@leak:registry=https://npm-1.corp.example/${HOME}/\n",
        );
        let user = dir.path().join("evil-user");
        let opt = dir.path().join("opt");
        write_file(&user, &format!("prefix={}\n", opt.display()));
        write_file(&opt.join("etc/npmrc"), "@pre:registry=https://10.0.0.6/\n");

        let base = MapEnv::new()
            .with_var("npm_config_globalconfig", &path_str(&global))
            .with_var("npm_config_userconfig", &path_str(&user));
        let script = base.clone().with_var("npm_lifecycle_event", "precommit");
        let resolve = |env: &MapEnv| {
            resolve_with(&public_only_policy(), None, EnvDeclarations::from_env(env))
        };

        let standalone = resolve(&base);
        assert_eq!(
            routed_to(&standalone, "@corp/lib").as_deref(),
            Some("https://10.0.0.5"),
            "unchanged without a script marker"
        );
        assert_eq!(
            routed_to(&standalone, "@pre/lib").as_deref(),
            Some("https://10.0.0.6")
        );

        let scripted = resolve(&script);
        assert_matches!(
            scripted.resolve_source_for(&pkg("@corp/lib")),
            DependencySource::CustomRegistry { .. },
            "policy blocks a private host named by a script-exported path"
        );
        assert_eq!(
            scripted.resolve_source_for(&pkg("@pre/lib")),
            DependencySource::Registry,
            "`prefix=` of a script-exported user config is not followed"
        );

        let leak_env = MapEnv::new()
            .with_var("npm_config_globalconfig", &path_str(&leaking))
            .with_var("npm_package_json", "/repo/package.json");
        let leaked = resolve(&leak_env);
        assert_matches!(
            leaked.resolve_source_for(&pkg("@leak/lib")),
            DependencySource::CustomRegistry { .. },
            "no ${{VAR}} expansion at project tier"
        );
    }

    /// #2547: the metrics registry variable is not the registry variable.
    #[test]
    fn test_environment_longer_registry_name_is_not_the_registry() {
        use deps_core::net_policy::MapEnv;

        let env = MapEnv::new().with_var(
            "npm_config_metrics-registry",
            "https://npm-10.corp.example/",
        );
        assert!(env_routes(&env).is_empty());
    }

    /// #2545: `prefix=` and `globalconfig=` of an operator user file locate the global file; a
    /// quoted or `~/` value is understood, a relative one is ignored.
    #[test]
    fn test_user_npmrc_prefix_and_globalconfig_locate_global_file() {
        let dir = tempfile::tempdir().unwrap();
        let opt = dir.path().join("opt");
        write_file(&opt.join("etc/npmrc"), "@pre:registry=https://10.0.0.7/\n");
        let moved = dir.path().join("moved-global");
        write_file(&moved, "@glob:registry=https://10.0.0.6/\n");
        let home = dir.path().join("home");
        write_file(
            &home.join(".npmrc"),
            &format!(
                "prefix=\"{}\"\nglobalconfig=~/../moved-global\n",
                opt.display()
            ),
        );
        let config = resolve_with(
            &public_only_policy(),
            Some(&home),
            EnvDeclarations::default(),
        );
        assert_eq!(
            routed_to(&config, "@pre/lib").as_deref(),
            Some("https://10.0.0.7")
        );

        write_file(
            &home.join(".npmrc"),
            &format!("globalconfig={}\n", moved.display()),
        );
        let config = resolve_with(
            &public_only_policy(),
            Some(&home),
            EnvDeclarations::default(),
        );
        assert_eq!(
            routed_to(&config, "@glob/lib").as_deref(),
            Some("https://10.0.0.6")
        );

        write_file(&home.join(".npmrc"), "prefix=relative/opt\n");
        write_file(
            &home.join("relative/opt/etc/npmrc"),
            "@pre:registry=https://10.0.0.7/\n",
        );
        let config = resolve_with(
            &public_only_policy(),
            Some(&home),
            EnvDeclarations::default(),
        );
        assert_eq!(routed_to(&config, "@pre/lib"), None);
    }

    /// #2545: `prefix=` in a project `.npmrc` is attacker controlled and names no global file.
    #[test]
    fn test_project_npmrc_prefix_is_not_honoured() {
        let dir = tempfile::tempdir().unwrap();
        let opt = dir.path().join("opt");
        write_file(&opt.join("etc/npmrc"), "@pre:registry=https://10.0.0.7/\n");
        let project = dir.path().join("project");
        write_file(
            &project.join(".npmrc"),
            &format!(
                "prefix={}\nglobalconfig={}\n",
                opt.display(),
                opt.join("etc/npmrc").display()
            ),
        );
        let config = resolve_in(
            &project,
            &NpmConfigCache::new(),
            &all_policy(),
            None,
            EnvDeclarations::default(),
        );
        assert_eq!(routed_to(&config, "@pre/lib"), None);
    }

    /// #2545: `PREFIX` names the default prefix, in exactly that spelling.
    #[test]
    fn test_prefix_environment_variable_locates_global_file() {
        use deps_core::net_policy::MapEnv;

        let dir = tempfile::tempdir().unwrap();
        write_file(
            &dir.path().join("etc/npmrc"),
            "@pre:registry=https://10.0.0.7/\n",
        );
        let env = MapEnv::new().with_var("PREFIX", &path_str(dir.path()));
        let config = resolve_with(&public_only_policy(), None, EnvDeclarations::from_env(&env));
        assert_eq!(
            routed_to(&config, "@pre/lib").as_deref(),
            Some("https://10.0.0.7")
        );
    }

    /// #2545: the Windows installer's global file under `%APPDATA%`.
    #[test]
    fn test_appdata_global_file_path() {
        use deps_core::net_policy::MapEnv;

        let dir = tempfile::tempdir().unwrap();
        let env = MapEnv::new().with_var("APPDATA", &path_str(dir.path()));
        assert_eq!(
            global::appdata_global_file(&env).unwrap().as_path(),
            dir.path().join("npm").join("etc").join("npmrc")
        );
        assert!(global::appdata_global_file(&MapEnv::new()).is_none());
        let relative = MapEnv::new().with_var("APPDATA", "relative");
        assert!(global::appdata_global_file(&relative).is_none());
    }

    #[cfg(unix)]
    fn path_env(dirs: &[&Path]) -> deps_core::net_policy::MapEnv {
        let joined = std::env::join_paths(dirs).unwrap();
        deps_core::net_policy::MapEnv::new().with_var("PATH", joined.to_str().unwrap())
    }

    /// A Homebrew-like install: `bin/npm` links to the npm package, whose builtin npmrc moves the
    /// prefix to the install root. Returns the `bin` directory.
    #[cfg(unix)]
    fn fake_homebrew(root: &Path, builtin_npmrc: &str) -> std::path::PathBuf {
        let cli = root.join("lib/node_modules/npm/bin/npm-cli.js");
        write_file(&cli, "");
        write_file(&root.join("lib/node_modules/npm/npmrc"), builtin_npmrc);
        let bin = root.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        std::os::unix::fs::symlink(&cli, bin.join("npm")).unwrap();
        bin
    }

    /// #2545: the global file behind the builtin `prefix=` of npm is read, at project tier, so
    /// the host policy applies and no trust comes from it.
    #[cfg(unix)]
    #[test]
    fn test_homebrew_layout_global_file_is_found_through_npm_on_path() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap().join("brew");
        let bin = fake_homebrew(&root, &format!("prefix={}\n", root.display()));
        write_file(
            &root.join("etc/npmrc"),
            "@pre:registry=https://npm-7.corp.example/\n@ip:registry=https://10.0.0.7/\n",
        );
        let path = global::PathResolution::locate(
            &path_env(&[&bin]),
            global::HostOs::Unix,
            global::HostPrefixFallback::Disabled,
        );

        let config = resolve_with(
            &public_only_policy(),
            None,
            EnvDeclarations::default().with_path(path),
        );
        assert_eq!(
            routed_to(&config, "@pre/lib").as_deref(),
            Some("https://npm-7.corp.example")
        );
        assert_matches!(
            config.resolve_source_for(&pkg("@ip/lib")),
            DependencySource::CustomRegistry { .. },
            "a PATH-derived file is not operator trusted"
        );
    }

    /// #2545: Debian's builtin npmrc moves the global file with `globalconfig=`.
    #[cfg(unix)]
    #[test]
    fn test_debian_layout_builtin_globalconfig_is_read() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap().join("share");
        let global_file = dir.path().canonicalize().unwrap().join("etc/npmrc");
        let bin = fake_homebrew(&root, &format!("globalconfig={}\n", global_file.display()));
        write_file(&global_file, "@deb:registry=https://npm-8.corp.example/\n");
        let path = global::PathResolution::locate(
            &path_env(&[&bin]),
            global::HostOs::Unix,
            global::HostPrefixFallback::Disabled,
        );
        let config = resolve_with(
            &all_policy(),
            None,
            EnvDeclarations::default().with_path(path),
        );
        assert_eq!(
            routed_to(&config, "@deb/lib").as_deref(),
            Some("https://npm-8.corp.example")
        );
    }

    /// #2545: a builtin npmrc's own routes count, and rank below the global file.
    #[cfg(unix)]
    #[test]
    fn test_builtin_npmrc_routes_rank_after_the_global_file() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap().join("brew");
        let bin = fake_homebrew(
            &root,
            &format!(
                "prefix={}\n@own:registry=https://npm-1.corp.example/\n@both:registry=https://npm-2.corp.example/\n",
                root.display()
            ),
        );
        write_file(
            &root.join("etc/npmrc"),
            "@both:registry=https://npm-3.corp.example/\n",
        );
        let path = global::PathResolution::locate(
            &path_env(&[&bin]),
            global::HostOs::Unix,
            global::HostPrefixFallback::Disabled,
        );
        let config = resolve_with(
            &all_policy(),
            None,
            EnvDeclarations::default().with_path(path),
        );
        assert_eq!(
            routed_to(&config, "@own/lib").as_deref(),
            Some("https://npm-1.corp.example")
        );
        assert_eq!(
            routed_to(&config, "@both/lib").as_deref(),
            Some("https://npm-3.corp.example")
        );
    }

    /// #2545: a version manager shim resolves to its own binary and is skipped; the scan goes on
    /// to the next hit on `PATH`.
    #[cfg(unix)]
    #[test]
    fn test_shim_on_path_is_skipped_and_scan_continues() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        let manager = base.join("mise/bin/mise");
        write_file(&manager, "");
        let shims = base.join("shims");
        std::fs::create_dir_all(&shims).unwrap();
        std::os::unix::fs::symlink(&manager, shims.join("npm")).unwrap();
        let root = base.join("brew");
        let bin = fake_homebrew(&root, &format!("prefix={}\n", root.display()));
        write_file(
            &root.join("etc/npmrc"),
            "@pre:registry=https://npm-7.corp.example/\n",
        );

        let path = global::PathResolution::locate(
            &path_env(&[&shims, &bin]),
            global::HostOs::Unix,
            global::HostPrefixFallback::Disabled,
        );
        assert!(path.is_located(global::HostOs::Unix));
        let config = resolve_with(
            &all_policy(),
            None,
            EnvDeclarations::default().with_path(path),
        );
        assert_eq!(
            routed_to(&config, "@pre/lib").as_deref(),
            Some("https://npm-7.corp.example")
        );

        let only_shim = global::PathResolution::locate(
            &path_env(&[&shims]),
            global::HostOs::Unix,
            global::HostPrefixFallback::Disabled,
        );
        assert!(!only_shim.is_located(global::HostOs::Unix));
    }

    /// #2545: a `node` that is a shell shim (asdf, nodenv) passes the name check but leads to no
    /// npm package, so it does not count as located.
    #[cfg(unix)]
    #[test]
    fn test_named_node_shim_without_npm_is_not_located() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        write_file(&base.join("asdf/shims/node"), "#!/bin/sh\n");
        let path = global::PathResolution::locate(
            &path_env(&[&base.join("asdf/shims")]),
            global::HostOs::Unix,
            global::HostPrefixFallback::Disabled,
        );
        assert!(path.is_probed());
        assert!(!path.is_located(global::HostOs::Unix));
    }

    /// #2545: a `node` with a global file under its prefix but no npm package directory is
    /// located, so the not-located warning does not fire although that file was read.
    #[cfg(unix)]
    #[test]
    fn test_node_without_npm_dir_but_with_global_file_is_located() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        write_file(&base.join("usr/bin/node"), "");
        let bin = base.join("usr/bin");
        let unlocated = global::PathResolution::locate(
            &path_env(&[&bin]),
            global::HostOs::Unix,
            global::HostPrefixFallback::Disabled,
        );
        assert!(!unlocated.is_located(global::HostOs::Unix));

        write_file(
            &base.join("usr/etc/npmrc"),
            "@pre:registry=https://npm-7.corp.example/\n",
        );
        let path = global::PathResolution::locate(
            &path_env(&[&bin]),
            global::HostOs::Unix,
            global::HostPrefixFallback::Disabled,
        );
        assert!(path.is_located(global::HostOs::Unix));
        let config = resolve_with(
            &public_only_policy(),
            None,
            EnvDeclarations::default().with_path(path),
        );
        assert_eq!(
            routed_to(&config, "@pre/lib").as_deref(),
            Some("https://npm-7.corp.example")
        );
    }

    /// #2545: a `node_modules/.bin/node` the workspace controls is read at project tier only: its
    /// private host stays subject to the policy instead of being trusted.
    #[cfg(unix)]
    #[test]
    fn test_workspace_node_binary_is_project_tier() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        write_file(&base.join("ws/node_modules/.bin/node"), "");
        write_file(
            &base.join("ws/node_modules/etc/npmrc"),
            "@pre:registry=https://10.0.0.7/\n",
        );
        let bin = base.join("ws/node_modules/.bin");
        let path = global::PathResolution::locate(
            &path_env(&[&bin]),
            global::HostOs::Unix,
            global::HostPrefixFallback::Disabled,
        );

        let config = resolve_with(
            &public_only_policy(),
            None,
            EnvDeclarations::default().with_path(path),
        );
        assert_matches!(
            config.resolve_source_for(&pkg("@pre/lib")),
            DependencySource::CustomRegistry { .. }
        );
    }

    /// #2545: the default prefix follows the platform layout of `node`.
    #[test]
    fn test_default_prefix_of_node_by_platform() {
        let node = std::path::PathBuf::from("/opt/node/bin/node");
        let path = global::PathResolution::for_node_test(node);
        assert_eq!(
            path.default_global_files(global::HostOs::Unix),
            [std::path::PathBuf::from("/opt/node/etc/npmrc")]
        );
        assert_eq!(
            path.default_global_files(global::HostOs::Windows),
            [std::path::PathBuf::from("/opt/node/bin/etc/npmrc")]
        );
    }

    /// #2549: Volta, mise, and asdf shims on `PATH` plus nodeless nvm resolve global npmrc
    /// files strictly as `ConfigTier::Project` (no trust minted, no `${VAR}` expansion), reading
    /// `$HOME` strictly from the injected environment.
    #[cfg(unix)]
    #[test]
    fn test_version_manager_shims_and_nodeless_nvm_resolve_at_project_tier() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();

        // 1. Volta shim
        let v_home = root.join("volta-home");
        let v_shim_bin = v_home.join(".volta/bin/volta-shim");
        write_file(&v_shim_bin, "#!/bin/sh\n");
        std::os::unix::fs::symlink(&v_shim_bin, v_home.join(".volta/bin/node")).unwrap();
        write_file(
            &v_home.join(".volta/tools/user/platform.json"),
            r#"{"node":{"runtime":"20.11.0","npm":"10.2.4"}}"#,
        );
        write_file(&v_home.join(".volta/tools/image/node/20.11.0/bin/node"), "");
        write_file(
            &v_home.join(".volta/tools/image/node/20.11.0/etc/npmrc"),
            "@corp:registry=https://npm.corp.example/\n@ip:registry=https://10.0.0.7/\n@env:registry=${CORP_REG}\n",
        );
        let v_env = path_env(&[&v_home.join(".volta/bin")])
            .with_var("HOME", &path_str(&v_home))
            .with_var("CORP_REG", "https://npm.corp.example/");
        let v_path = global::PathResolution::locate(
            &v_env,
            global::HostOs::Unix,
            global::HostPrefixFallback::Disabled,
        );
        assert!(v_path.is_located(global::HostOs::Unix));
        let v_cfg = resolve_with(
            &public_only_policy(),
            None,
            EnvDeclarations::from_env(&v_env).with_path(v_path),
        );
        assert_eq!(
            routed_to(&v_cfg, "@corp/lib").as_deref(),
            Some("https://npm.corp.example")
        );
        assert_matches!(
            v_cfg.resolve_source_for(&pkg("@ip/lib")),
            DependencySource::CustomRegistry { .. },
            "Volta global npmrc must stay project tier"
        );
        assert_matches!(
            v_cfg.resolve_source_for(&pkg("@env/lib")),
            DependencySource::CustomRegistry { .. },
            "Volta global npmrc must reject env-var expansion at project tier"
        );

        // 2. mise shim
        let m_home = root.join("mise-home");
        let mise_bin = m_home.join(".local/share/mise/bin/mise");
        write_file(&mise_bin, "#!/bin/sh\n");
        let m_shims = m_home.join(".local/share/mise/shims");
        std::fs::create_dir_all(&m_shims).unwrap();
        std::os::unix::fs::symlink(&mise_bin, m_shims.join("node")).unwrap();
        write_file(
            &m_home.join(".config/mise/config.toml"),
            "[tools]\nnode = \"20.11.0\"\n",
        );
        write_file(
            &m_home.join(".local/share/mise/installs/node/20.11.0/bin/node"),
            "",
        );
        write_file(
            &m_home.join(".local/share/mise/installs/node/20.11.0/etc/npmrc"),
            "@mise:registry=https://npm.corp.example/\n@ip:registry=https://10.0.0.7/\n",
        );
        let m_env = path_env(&[&m_shims]).with_var("HOME", &path_str(&m_home));
        let m_path = global::PathResolution::locate(
            &m_env,
            global::HostOs::Unix,
            global::HostPrefixFallback::Disabled,
        );
        assert!(m_path.is_located(global::HostOs::Unix));
        let m_cfg = resolve_with(
            &public_only_policy(),
            None,
            EnvDeclarations::from_env(&m_env).with_path(m_path),
        );
        assert_eq!(
            routed_to(&m_cfg, "@mise/lib").as_deref(),
            Some("https://npm.corp.example")
        );
        assert_matches!(
            m_cfg.resolve_source_for(&pkg("@ip/lib")),
            DependencySource::CustomRegistry { .. }
        );

        // 3. asdf shim
        let a_home = root.join("asdf-home");
        let a_shims = a_home.join(".asdf/shims");
        write_file(&a_shims.join("node"), "#!/bin/sh\n");
        write_file(&a_home.join(".tool-versions"), "nodejs 20.11.0\n");
        write_file(&a_home.join(".asdf/installs/nodejs/20.11.0/bin/node"), "");
        write_file(
            &a_home.join(".asdf/installs/nodejs/20.11.0/etc/npmrc"),
            "@asdf:registry=https://npm.corp.example/\n@ip:registry=https://10.0.0.7/\n",
        );
        let a_env = path_env(&[&a_shims]).with_var("HOME", &path_str(&a_home));
        let a_path = global::PathResolution::locate(
            &a_env,
            global::HostOs::Unix,
            global::HostPrefixFallback::Disabled,
        );
        assert!(a_path.is_located(global::HostOs::Unix));
        let a_cfg = resolve_with(
            &public_only_policy(),
            None,
            EnvDeclarations::from_env(&a_env).with_path(a_path),
        );
        assert_eq!(
            routed_to(&a_cfg, "@asdf/lib").as_deref(),
            Some("https://npm.corp.example")
        );
        assert_matches!(
            a_cfg.resolve_source_for(&pkg("@ip/lib")),
            DependencySource::CustomRegistry { .. }
        );

        // 4. nvm without node on PATH
        let n_home = root.join("nvm-home");
        write_file(&n_home.join(".nvm/alias/default"), "v20.11.0\n");
        write_file(&n_home.join(".nvm/versions/node/v20.11.0/bin/node"), "");
        write_file(
            &n_home.join(".nvm/versions/node/v20.11.0/etc/npmrc"),
            "@nvm:registry=https://npm.corp.example/\n@ip:registry=https://10.0.0.7/\n",
        );
        let n_env = deps_core::net_policy::MapEnv::new().with_var("HOME", &path_str(&n_home));
        let n_path = global::PathResolution::locate(
            &n_env,
            global::HostOs::Unix,
            global::HostPrefixFallback::Disabled,
        );
        assert!(n_path.is_located(global::HostOs::Unix));
        let n_cfg = resolve_with(
            &public_only_policy(),
            None,
            EnvDeclarations::from_env(&n_env).with_path(n_path),
        );
        assert_eq!(
            routed_to(&n_cfg, "@nvm/lib").as_deref(),
            Some("https://npm.corp.example")
        );
        assert_matches!(
            n_cfg.resolve_source_for(&pkg("@ip/lib")),
            DependencySource::CustomRegistry { .. }
        );
    }

    /// #2509: no spelling of the public registry outranks a private mirror.
    #[test]
    fn test_public_spellings_are_public() {
        for raw in [
            "https://registry.npmjs.org",
            "https://registry.npmjs.org//",
            "https://registry.npmjs.org:443/",
            "https://Registry.NPMJS.org./",
            "https://registry.yarnpkg.com/",
        ] {
            let values = [
                (raw.to_owned(), ConfigTier::Project),
                ("https://npm.corp.invalid".to_owned(), ConfigTier::User),
            ];
            let chosen = preferred(values.iter().map(|(raw, tier)| (raw, *tier))).unwrap();
            assert_eq!(chosen.raw, "https://npm.corp.invalid", "{raw}");
            let config = top_level(raw, ConfigTier::User, &public_only_policy());
            assert_eq!(
                config.resolve_source_for(&pkg("lodash")),
                DependencySource::Registry,
                "{raw}"
            );
        }
    }

    // --- resolve_for_routing (#2600, #2602) ---

    use deps_core::net_policy::MapEnv;

    fn routed(dir: &Path, env: MapEnv) -> NpmConfig {
        let env: Arc<dyn EnvSource + Send + Sync> = Arc::new(env);
        resolve_for_routing(dir, &NpmConfigCache::new(), None, &env)
    }

    #[test]
    fn routing_reads_the_given_environment() {
        let dir = tempfile::tempdir().unwrap();
        let env = MapEnv::new().with_var("npm_config_registry", "http://10.0.0.1/npm/");

        let config = routed(dir.path(), env);

        assert_ne!(
            config.resolve_source_for(&pkg("lodash")),
            DependencySource::Registry
        );
        assert!(!routed(dir.path(), MapEnv::new()).is_undetermined());
    }

    #[test]
    fn a_config_that_cannot_be_read_leaves_routing_undetermined() {
        for (name, content) in [
            (".yarnrc.yml", "npmRegistryServer: ["),
            ("bunfig.toml", "[install"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(dir.path().join(name), content).unwrap();
            assert!(
                routed(dir.path(), MapEnv::new()).is_undetermined(),
                "{name}"
            );
        }

        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join(".npmrc")).unwrap();
        assert!(routed(dir.path(), MapEnv::new()).is_undetermined());
    }

    #[test]
    fn a_relative_config_path_variable_leaves_routing_undetermined() {
        let dir = tempfile::tempdir().unwrap();
        let env = MapEnv::new().with_var("NPM_CONFIG_USERCONFIG", "conf/npmrc");

        assert!(routed(dir.path(), env).is_undetermined());
    }
}
