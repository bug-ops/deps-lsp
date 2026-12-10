use crate::diagnostic::Severity;
use crate::lsp_helpers::{PackagePattern, SuppressionSet};
use serde::Deserialize;

/// Where the registry HTTP cache keeps its entries.
///
/// Deserialized from the lowercase strings `"memory"` and `"disk"`; any other value is rejected
/// so a typo cannot silently select a tier. The default is [`Self::Disk`].
///
/// # Examples
///
/// ```
/// use deps_core::policy_config::CachePersistence;
///
/// let tier: CachePersistence = serde_json::from_str("\"disk\"").unwrap();
/// assert_eq!(tier, CachePersistence::Disk);
/// assert!(serde_json::from_str::<CachePersistence>("\"Disk\"").is_err());
/// ```
#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum CachePersistence {
    /// Entries live only in process memory.
    Memory,
    /// Entries are also persisted to the per-user cache directory.
    #[default]
    Disk,
}

/// The policy-relevant subset of `deps-lsp`'s configuration.
///
/// Diagnostic severities, HTTP caching, release-freshness, supply-chain trust,
/// custom-registry access, network/offline mode, and license policy. Split out from
/// `deps-lsp::config::DepsConfig` (which keeps only its editor-only sections — inlay hints,
/// loading indicator, code lens, cold-start disk loading) so `deps-lsp` and `deps-cli` compose
/// the identical, single-sourced type instead of each parsing its own copy (constitution
/// principle 1).
///
/// Every section struct below (`DiagnosticsConfig`, `CacheConfig`, `FreshnessConfig`,
/// `SupplyChainConfig`, `RegistriesConfig`, `NetworkConfig`, `LicensePolicyConfig`,
/// `TyposquatConfig`, `GossipConfig`) is
/// `#[non_exhaustive]`, matching `deps-core`'s general convention (issue #1064) — a field added
/// to any of them no longer breaks every downstream crate that names the struct's full literal
/// shape. `PolicyConfig` itself deliberately stays exhaustive: issue #1064/FR-006 scopes this to
/// the 9 leaf structs specifically, since `PolicyConfig`'s own fields only change when a whole
/// new policy *section* is added — a much rarer, more architecturally significant event than a
/// field added to an existing section.
///
/// This used to cost an exhaustive-destructure security guarantee (issue #592 security M1):
/// `deps-lsp::config::reparse_scope` used to destructure every field of every section here
/// directly, so the compiler rejected the build when a new field was added without an explicit
/// decision on whether it invalidates already-open documents. That guarantee now lives in
/// [`PolicyConfig::diff`] instead: it performs the same exhaustive, `..`-free destructuring, but
/// from inside `deps-core`, where `#[non_exhaustive]` does not restrict same-crate
/// destructuring. Its result, `PolicyConfigDiff`, is a plain (not `#[non_exhaustive]`) struct
/// that `deps-lsp::config::reparse_scope` destructures exhaustively in turn, carrying the same
/// compile-time guarantee across the crate boundary.
///
/// # Examples
///
/// ```
/// use deps_core::policy_config::PolicyConfig;
///
/// let policy = PolicyConfig::default();
/// assert!(policy.diagnostics.vulnerabilities_enabled);
/// assert!(!policy.network.offline);
/// ```
#[derive(Debug, Clone, Deserialize, Default)]
pub struct PolicyConfig {
    /// Diagnostic severity and behavior settings.
    #[serde(default)]
    pub diagnostics: DiagnosticsConfig,
    /// HTTP response cache settings.
    #[serde(default)]
    pub cache: CacheConfig,
    /// Release-cooldown / freshness-window settings.
    #[serde(default)]
    pub freshness: FreshnessConfig,
    /// Supply-chain trust signal (Scorecard/SLSA) settings.
    #[serde(default)]
    pub supply_chain: SupplyChainConfig,
    /// Custom/alternate registry settings.
    #[serde(default)]
    pub registries: RegistriesConfig,
    /// Network access and offline-mode settings.
    #[serde(default)]
    pub network: NetworkConfig,
    /// License policy (allow/deny list) settings.
    #[serde(default)]
    pub license_policy: LicensePolicyConfig,
    /// Typosquat-similarity diagnostic settings (issue #1437).
    #[serde(default)]
    pub typosquat: TyposquatConfig,
    /// deps.dev GOSSIP-signal settings (issue #1456).
    #[serde(default)]
    pub gossip: GossipConfig,
}

/// Which leaf fields differ between two [`PolicyConfig`] snapshots, at the exact granularity
/// `deps-lsp::config::reparse_scope` classifies them at.
///
/// Deliberately **not** `#[non_exhaustive]`, unlike every section struct above:
/// `deps-lsp::config::reparse_scope` destructures this exhaustively (no `..`) to guarantee
/// every leaf field is mapped to a `ReparseScope` decision. Only `registries`'s three fields
/// are individually parse-affecting today (each scopes a different set of ecosystems), so this
/// carries one bool per leaf field of that section rather than one bool per section — see
/// [`PolicyConfig::diff`]'s doc for why the other six sections have no fields here at all.
///
/// # The E0027 mechanism this design relies on (issue #1064, NFR-004)
///
/// [`PolicyConfig::diff`] destructures every section of [`PolicyConfig`] exhaustively — no `..`
/// rest pattern at any level — so a field added to any of the 8 policy section structs without
/// also naming it in that destructuring fails to compile (rustc E0027), exactly as
/// `deps-lsp::config::reparse_scope` used to enforce directly before issue #592's guarantee
/// moved here. The doctest below only illustrates that underlying Rust language mechanism on a
/// synthetic, unrelated struct — an exhaustive struct-destructure pattern (no `..`) fails to
/// compile once the struct gains a field the pattern does not name. It does **not** itself
/// re-verify that `PolicyConfig::diff`'s or `reparse_scope`'s *real* destructuring stays
/// `..`-free (it would keep passing even if a `..` crept into either); a CI grep step
/// (`.github/workflows/ci.yml`'s `doc-and-hygiene` job, mirroring that job's existing
/// `test-util` leak guard) asserts that instead, on every PR.
///
/// ```compile_fail
/// struct Example {
///     a: bool,
///     b: bool,
///     // A hypothetical field added later without updating the destructure below — the same
///     // shape as adding a field to, say, `SupplyChainConfig` without updating
///     // `PolicyConfig::diff`'s destructure of it.
///     c: bool,
/// }
///
/// let e = Example { a: true, b: false, c: true };
/// // Missing `c` here fails with E0027.
/// let Example { a: _, b: _ } = e;
/// ```
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PolicyConfigDiff {
    /// Whether [`RegistriesConfig::workspace_registries`] changed.
    pub workspace_registries_changed: SettingChange,
    /// Whether [`RegistriesConfig::nuget_user_profile_sources`] changed.
    pub nuget_user_profile_sources_changed: SettingChange,
    /// Whether [`RegistriesConfig::swift_keychain_credentials`] changed.
    pub swift_keychain_credentials_changed: SettingChange,
    /// Whether [`RegistriesConfig::swift_scm_to_registry`] changed. Every open Swift document
    /// must be re-parsed, not only re-fetched: the setting decides which form the parser emits.
    pub swift_scm_to_registry_changed: SettingChange,
    /// Whether [`RegistriesConfig::gitlab_instance_host`] changed.
    pub gitlab_instance_host_changed: SettingChange,
    /// Whether [`RegistriesConfig::gradle_remote_scripts`] changed. Every open Gradle document
    /// must be re-parsed, because remote `apply from:` scripts affect routing at parse time.
    pub gradle_remote_scripts_changed: SettingChange,
    /// Whether [`FreshnessConfig::honor_native_cooldown`] changed. The window is resolved at
    /// parse time, so every open Cargo document must be re-parsed.
    pub native_cooldown_changed: SettingChange,
}

/// Whether one setting differs between two config snapshots.
///
/// A two-variant enum rather than a `bool`, so a diff field cannot be confused with an unrelated
/// flag and every consumer states which case it handles.
///
/// # Examples
///
/// ```
/// use deps_core::policy_config::SettingChange;
///
/// assert_eq!(SettingChange::of(&1, &2), SettingChange::Changed);
/// assert!(!SettingChange::of(&1, &1).is_changed());
/// ```
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SettingChange {
    /// The two snapshots agree.
    #[default]
    Unchanged,
    /// The two snapshots differ.
    Changed,
}

impl SettingChange {
    /// `Changed` iff `old != new`.
    #[must_use]
    pub fn of<T: PartialEq>(old: &T, new: &T) -> Self {
        if old == new {
            Self::Unchanged
        } else {
            Self::Changed
        }
    }

    /// Whether this is [`Self::Changed`].
    #[must_use]
    pub const fn is_changed(self) -> bool {
        matches!(self, Self::Changed)
    }
}

/// The two states of a network-check gate, for exhaustive `match`es on a [`Checks`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckState {
    /// The check may run.
    Active,
    /// The check is disabled or the network is unreachable.
    Inactive,
}

mod sealed {
    /// Seals [`super::NetworkCheck`] to the markers this module defines.
    pub trait Sealed {}

    /// Bool round-trip for [`super::AtomicToggle`] storage; sealed so a value can only be
    /// rebuilt from the bool it was stored as.
    pub trait ToggleRepr: Sized {
        fn from_repr(on: bool) -> Self;
        fn to_repr(self) -> bool;
    }
}

use sealed::ToggleRepr;

/// A feature gated on both its config switch and network reachability.
///
/// Sealed: the markers [`Osv`], [`Typosquat`] and [`Gossip`] are the only implementors, so a
/// gate for one feature can never be passed where another feature's gate is expected.
pub trait NetworkCheck: sealed::Sealed {
    /// Whether `policy` enables the feature itself, ignoring network reachability.
    fn enabled(policy: &PolicyConfig) -> bool;
}

/// Marker for the OSV vulnerability check.
#[derive(Debug, Clone, Copy)]
pub enum Osv {}

/// Marker for the typosquat-similarity check.
#[derive(Debug, Clone, Copy)]
pub enum Typosquat {}

/// Marker for the GOSSIP (deps.dev findings) check.
#[derive(Debug, Clone, Copy)]
pub enum Gossip {}

impl sealed::Sealed for Osv {}
impl sealed::Sealed for Typosquat {}
impl sealed::Sealed for Gossip {}

impl NetworkCheck for Osv {
    fn enabled(policy: &PolicyConfig) -> bool {
        policy.diagnostics.vulnerabilities_enabled
    }
}

impl NetworkCheck for Typosquat {
    fn enabled(policy: &PolicyConfig) -> bool {
        policy.typosquat.enabled
    }
}

impl NetworkCheck for Gossip {
    fn enabled(policy: &PolicyConfig) -> bool {
        policy.gossip.enabled
    }
}

/// The result of a feature gate: the feature enabled and the network reachable.
///
/// Opaque and tagged with the feature marker `F`: the only constructors are
/// [`PolicyConfig::checks`] and, for snapshot-based OSV call sites, [`OsvChecks::resolve`],
/// so every call site agrees on the `enabled && online` rule and a [`TyposquatChecks`]
/// cannot be passed where a [`GossipChecks`] is expected. Callers inspect the value through
/// [`Checks::state`], an exhaustive enum, or [`Checks::is_active`].
///
/// # Examples
///
/// ```
/// use deps_core::NetworkMode;
/// use deps_core::policy_config::OsvChecks;
///
/// assert!(OsvChecks::resolve(true, NetworkMode::Online).is_active());
/// assert!(!OsvChecks::resolve(true, NetworkMode::Offline).is_active());
/// assert!(!OsvChecks::resolve(false, NetworkMode::Online).is_active());
/// ```
///
/// Forging an active value does not compile:
///
/// ```compile_fail
/// use deps_core::policy_config::{CheckState, Checks, Osv};
///
/// let forged = Checks::<Osv>(CheckState::Active, std::marker::PhantomData);
/// ```
///
/// Gates for different features do not mix:
///
/// ```compile_fail
/// use deps_core::policy_config::{GossipChecks, PolicyConfig, Typosquat};
///
/// let typosquat = PolicyConfig::default().checks::<Typosquat>();
/// let _: GossipChecks = typosquat;
/// ```
pub struct Checks<F: NetworkCheck>(CheckState, std::marker::PhantomData<fn() -> F>);

/// The OSV vulnerability-check gate.
pub type OsvChecks = Checks<Osv>;
/// The typosquat-similarity-check gate.
pub type TyposquatChecks = Checks<Typosquat>;
/// The GOSSIP-check gate.
pub type GossipChecks = Checks<Gossip>;

impl<F: NetworkCheck> Clone for Checks<F> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<F: NetworkCheck> Copy for Checks<F> {}

impl<F: NetworkCheck> PartialEq for Checks<F> {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

impl<F: NetworkCheck> Eq for Checks<F> {}

impl<F: NetworkCheck> std::fmt::Debug for Checks<F> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Checks").field(&self.0).finish()
    }
}

impl<F: NetworkCheck> Checks<F> {
    const fn from_active(active: bool) -> Self {
        Self(
            if active {
                CheckState::Active
            } else {
                CheckState::Inactive
            },
            std::marker::PhantomData,
        )
    }

    /// The gate state, for exhaustive `match`es.
    #[must_use]
    pub const fn state(self) -> CheckState {
        self.0
    }

    /// Whether the check may run, for leaf conditions where a `match` adds nothing.
    #[must_use]
    pub const fn is_active(self) -> bool {
        match self.0 {
            CheckState::Active => true,
            CheckState::Inactive => false,
        }
    }

    /// Whether this gate is `Active` while `previous` was `Inactive`: the edge that must
    /// trigger a catch-up pass over already-open documents.
    ///
    /// Covers both a feature being enabled and the network coming back online.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::NetworkMode;
    /// use deps_core::policy_config::OsvChecks;
    ///
    /// let offline = OsvChecks::resolve(true, NetworkMode::Offline);
    /// let online = OsvChecks::resolve(true, NetworkMode::Online);
    /// assert!(online.activated_since(offline));
    /// assert!(!offline.activated_since(online));
    /// assert!(!online.activated_since(online));
    /// ```
    #[must_use]
    pub const fn activated_since(self, previous: Self) -> bool {
        matches!(
            (self.0, previous.0),
            (CheckState::Active, CheckState::Inactive)
        )
    }
}

impl Checks<Osv> {
    /// The OSV gate for call sites that carry the two inputs separately (e.g. diagnostics
    /// generation, which must observe a caller-captured severities snapshot).
    ///
    /// [`PolicyConfig::checks`] is the entry point for code that holds a policy.
    #[must_use]
    pub const fn resolve(vulnerabilities_enabled: bool, network: crate::NetworkMode) -> Self {
        Self::from_active(vulnerabilities_enabled && network.is_online())
    }
}

impl<F: NetworkCheck> ToggleRepr for Checks<F> {
    fn from_repr(on: bool) -> Self {
        Self::from_active(on)
    }

    fn to_repr(self) -> bool {
        self.is_active()
    }
}

/// A value an [`AtomicToggle`] can store: a two-state type with no other construction path.
///
/// Sealed; implemented for every [`Checks`] gate and for [`UserProfileSources`].
pub trait ToggleValue: ToggleRepr + Copy {}

impl<F: NetworkCheck> ToggleValue for Checks<F> {}

/// Lock-free live storage for a two-state setting shared across tasks.
///
/// Typed by the stored value, so a typosquat toggle cannot be read as a gossip gate and no
/// call site handles the underlying `bool`.
///
/// # Examples
///
/// ```
/// use deps_core::policy_config::{AtomicToggle, Osv, PolicyConfig};
///
/// let mut policy = PolicyConfig::default();
/// let toggle = AtomicToggle::new(policy.checks::<Osv>());
/// assert!(toggle.get().is_active());
///
/// policy.diagnostics.vulnerabilities_enabled = false;
/// toggle.set(policy.checks());
/// assert!(!toggle.get().is_active());
/// ```
pub struct AtomicToggle<T: ToggleValue>(
    std::sync::atomic::AtomicBool,
    std::marker::PhantomData<fn() -> T>,
);

impl<T: ToggleValue> std::fmt::Debug for AtomicToggle<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("AtomicToggle")
            .field(&self.0.load(std::sync::atomic::Ordering::Relaxed))
            .finish()
    }
}

impl<T: ToggleValue + Default> Default for AtomicToggle<T> {
    fn default() -> Self {
        Self::new(T::default())
    }
}

impl<T: ToggleValue> AtomicToggle<T> {
    /// Creates a toggle holding `value`.
    #[must_use]
    pub fn new(value: T) -> Self {
        Self(
            std::sync::atomic::AtomicBool::new(value.to_repr()),
            std::marker::PhantomData,
        )
    }

    /// Reads the current value.
    #[must_use]
    pub fn get(&self) -> T {
        T::from_repr(self.0.load(std::sync::atomic::Ordering::Relaxed))
    }

    /// Stores a new value.
    pub fn set(&self, value: T) {
        self.0
            .store(value.to_repr(), std::sync::atomic::Ordering::Relaxed);
    }
}

/// Whether a NuGet user-profile `NuGet.Config` source may become a routing hop.
///
/// The typed form of `registries.nuget_user_profile_sources`; the config file still spells
/// it as a JSON boolean.
///
/// # Examples
///
/// ```
/// use deps_core::policy_config::UserProfileSources;
///
/// let parsed: UserProfileSources = serde_json::from_str("true").unwrap();
/// assert_eq!(parsed, UserProfileSources::Enabled);
/// assert_eq!(UserProfileSources::default(), UserProfileSources::Disabled);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UserProfileSources {
    /// User-profile sources only supply credentials for repo-declared entries.
    #[default]
    Disabled,
    /// User-profile sources also become routing hops.
    Enabled,
}

impl UserProfileSources {
    /// The single named conversion from the config boundary's `bool` representation.
    ///
    /// Deliberately not a `From<bool>` impl, which would let any unrelated `bool` convert
    /// (same rationale as [`crate::NetworkMode::from_offline_flag`]).
    #[must_use]
    pub const fn from_enabled_flag(enabled: bool) -> Self {
        if enabled {
            Self::Enabled
        } else {
            Self::Disabled
        }
    }
}

impl<'de> Deserialize<'de> for UserProfileSources {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        bool::deserialize(deserializer).map(Self::from_enabled_flag)
    }
}

impl ToggleRepr for UserProfileSources {
    fn from_repr(on: bool) -> Self {
        Self::from_enabled_flag(on)
    }

    fn to_repr(self) -> bool {
        match self {
            Self::Disabled => false,
            Self::Enabled => true,
        }
    }
}

impl ToggleValue for UserProfileSources {}

impl PolicyConfig {
    /// The gate for feature `F`: enabled by this policy and the network reachable.
    ///
    /// Single source of the `enabled && !offline` rule every gated call site must agree on;
    /// reading the two flags separately lets a site forget one of them.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::policy_config::{Gossip, Osv, PolicyConfig};
    ///
    /// let mut policy = PolicyConfig::default();
    /// assert!(policy.checks::<Osv>().is_active());
    /// assert!(!policy.checks::<Gossip>().is_active());
    ///
    /// policy.gossip.enabled = true;
    /// assert!(policy.checks::<Gossip>().is_active());
    ///
    /// policy.network.offline = true;
    /// assert!(!policy.checks::<Gossip>().is_active());
    /// assert!(!policy.checks::<Osv>().is_active());
    /// ```
    #[must_use]
    pub fn checks<F: NetworkCheck>(&self) -> Checks<F> {
        Checks::from_active(F::enabled(self) && self.network.mode().is_online())
    }

    /// The OSV vulnerability-check gate. See [`Self::checks`].
    #[must_use]
    pub fn osv_checks(&self) -> OsvChecks {
        self.checks()
    }

    /// The typosquat-similarity-check gate. See [`Self::checks`].
    #[must_use]
    pub fn typosquat_checks(&self) -> TyposquatChecks {
        self.checks()
    }

    /// The GOSSIP-check gate. See [`Self::checks`].
    #[must_use]
    pub fn gossip_checks(&self) -> GossipChecks {
        self.checks()
    }

    /// Reports which leaf fields differ between `old` and `new`.
    ///
    /// Exhaustively destructures both snapshots' sections — no `..` rest pattern at any
    /// level — so a field added to any of the 8 section structs forces an explicit decision
    /// here (see [`PolicyConfigDiff`]'s compile-time guarantee). `diagnostics`, `cache`,
    /// `freshness`, `supply_chain`, `network`, `license_policy`, and `typosquat` are destructured
    /// field-by-field purely to force that decision — as of today, none of their leaf fields
    /// are parse-affecting (a config change there is picked up the next time diagnostics/hover
    /// are requested, without invalidating already-parsed document state), so no field of
    /// theirs appears in [`PolicyConfigDiff`] itself. Only `registries`'s three fields are
    /// individually parse-affecting, since each scopes a different, narrower set of
    /// ecosystems (see `deps-lsp::config::{NUGET_USER_PROFILE_SOURCES_ECOSYSTEMS,
    /// GITLAB_INSTANCE_HOST_ECOSYSTEMS}`).
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::policy_config::{PolicyConfig, UserProfileSources};
    ///
    /// let old = PolicyConfig::default();
    /// let mut new = PolicyConfig::default();
    /// new.registries.nuget_user_profile_sources = UserProfileSources::Enabled;
    ///
    /// let diff = PolicyConfig::diff(&old, &new);
    /// assert!(diff.nuget_user_profile_sources_changed.is_changed());
    /// assert!(!diff.workspace_registries_changed.is_changed());
    /// assert!(!diff.gitlab_instance_host_changed.is_changed());
    /// ```
    #[must_use]
    pub fn diff(old: &Self, new: &Self) -> PolicyConfigDiff {
        let Self {
            diagnostics: new_diagnostics,
            cache: new_cache,
            freshness: new_freshness,
            supply_chain: new_supply_chain,
            registries: new_registries,
            network: new_network,
            license_policy: new_license_policy,
            typosquat: new_typosquat,
            gossip: new_gossip,
        } = new;

        // Not parse-affecting: exhaustive `_` bindings (never `..`) force a decision when a
        // field is added. `_` is rustc's E0027 fix-it default, but if a new field affects
        // already-parsed document state, add a diff bool instead (mirroring `registries` below).
        let DiagnosticsConfig {
            outdated_severity: _,
            unknown_severity: _,
            yanked_severity: _,
            unsatisfiable_severity: _,
            deprecated_severity: _,
            mutable_ref_pin_severity: _,
            mutable_ref_pin_enabled: _,
            sha_comment_mismatch_severity: _,
            unknown_ref_severity: _,
            vulnerabilities_enabled: _,
            suppress: _,
            ignore: _,
        } = new_diagnostics;
        let CacheConfig {
            enabled: _,
            fetch_timeout: _,
            max_concurrent_fetches: _,
            persistence: _,
        } = new_cache;
        let FreshnessConfig {
            enabled: _,
            cooldown_secs: _,
            honor_native_cooldown: new_native_cooldown,
        } = new_freshness;
        let SupplyChainConfig { enabled: _ } = new_supply_chain;
        let NetworkConfig { offline: _ } = new_network;
        let LicensePolicyConfig { allow: _, deny: _ } = new_license_policy;
        let TyposquatConfig { enabled: _ } = new_typosquat;
        let GossipConfig { enabled: _ } = new_gossip;

        // Parse-affecting: each leaf field of `registries` is individually diffed.
        let RegistriesConfig {
            workspace_registries: new_workspace_registries,
            nuget_user_profile_sources: new_nuget_user_profile_sources,
            swift_keychain_credentials: new_swift_keychain_credentials,
            swift_scm_to_registry: new_swift_scm_to_registry,
            gitlab_instance_host: new_gitlab_instance_host,
            gradle_remote_scripts: new_gradle_remote_scripts,
        } = new_registries;
        let RegistriesConfig {
            workspace_registries: old_workspace_registries,
            nuget_user_profile_sources: old_nuget_user_profile_sources,
            swift_keychain_credentials: old_swift_keychain_credentials,
            swift_scm_to_registry: old_swift_scm_to_registry,
            gitlab_instance_host: old_gitlab_instance_host,
            gradle_remote_scripts: old_gradle_remote_scripts,
        } = &old.registries;

        PolicyConfigDiff {
            workspace_registries_changed: SettingChange::of(
                old_workspace_registries,
                new_workspace_registries,
            ),
            nuget_user_profile_sources_changed: SettingChange::of(
                old_nuget_user_profile_sources,
                new_nuget_user_profile_sources,
            ),
            swift_keychain_credentials_changed: SettingChange::of(
                old_swift_keychain_credentials,
                new_swift_keychain_credentials,
            ),
            swift_scm_to_registry_changed: SettingChange::of(
                old_swift_scm_to_registry,
                new_swift_scm_to_registry,
            ),
            gitlab_instance_host_changed: SettingChange::of(
                old_gitlab_instance_host,
                new_gitlab_instance_host,
            ),
            gradle_remote_scripts_changed: SettingChange::of(
                old_gradle_remote_scripts,
                new_gradle_remote_scripts,
            ),
            native_cooldown_changed: SettingChange::of(
                &old.freshness.honor_native_cooldown,
                new_native_cooldown,
            ),
        }
    }
}

/// Configuration for diagnostic severity levels.
///
/// Controls the severity level reported for different types of dependency issues.
/// This allows users to customize whether issues appear as errors, warnings, hints, etc.
///
/// # Defaults
///
/// - `outdated_severity`: `HINT` - Dependencies with available updates
/// - `unknown_severity`: `WARNING` - Dependencies not found in registry
/// - `yanked_severity`: `WARNING` - Dependencies using yanked versions
/// - `unsatisfiable_severity`: `WARNING` - Dependencies whose requirement matches zero published versions
/// - `deprecated_severity`: `WARNING` - Dependencies on a package the registry reports as deprecated/abandoned
/// - `mutable_ref_pin_severity`: `HINT` - Dependencies pinned to a mutable ref (tag/branch) instead of a commit SHA (GitHub Actions `uses:` steps, GitLab CI `project:`/`component:` includes)
/// - `mutable_ref_pin_enabled`: `true` - Whether the mutable-ref-pin diagnostic runs at all
/// - `sha_comment_mismatch_severity`: `WARNING` - SHA-pinned GitHub Actions steps whose trailing version comment names a tag that is not the pinned commit's tag
/// - `unknown_ref_severity`: `WARNING` - Tag pins (GitHub Actions `uses:` steps, GitLab CI `project:` includes) whose ref is a full release that no published tag matches
///
/// # Examples
///
/// ```
/// use deps_core::policy_config::DiagnosticsConfig;
/// use deps_core::diagnostic::Severity;
///
/// let config = DiagnosticsConfig::new()
///     .with_outdated_severity(Severity::Information)
///     .with_unknown_severity(Severity::Error)
///     .with_yanked_severity(Severity::Error)
///     .with_unsatisfiable_severity(Severity::Error)
///     .with_deprecated_severity(Severity::Error)
///     .with_mutable_ref_pin_severity(Severity::Error)
///     .with_mutable_ref_pin_enabled(true)
///     .with_sha_comment_mismatch_severity(Severity::Error)
///     .with_unknown_ref_severity(Severity::Error)
///     .with_vulnerabilities_enabled(true);
///
/// assert_eq!(config.unknown_severity, Severity::Error);
/// ```
#[non_exhaustive]
#[derive(Debug, Clone, Deserialize)]
pub struct DiagnosticsConfig {
    /// Severity for a dependency with a newer version available.
    #[serde(default = "default_outdated_severity")]
    pub outdated_severity: Severity,
    /// Severity for a dependency not found in the registry.
    #[serde(default = "default_unknown_severity")]
    pub unknown_severity: Severity,
    /// Severity for a dependency pinned to a yanked/retracted version.
    #[serde(default = "default_yanked_severity")]
    pub yanked_severity: Severity,
    /// Severity for a dependency whose requirement matches zero published versions.
    #[serde(default = "default_unsatisfiable_severity")]
    pub unsatisfiable_severity: Severity,
    /// Severity for a dependency on a package the registry reports as
    /// deprecated/abandoned (issue #205). No corresponding `deprecated_enabled`
    /// toggle: unlike `vulnerabilities_enabled`, this signal is derived from
    /// already-fetched data (zero new registry requests — see #205's plan §1
    /// D2), so a boolean would gate only string formatting, not a network
    /// call. Matches the severity-only precedent set by the four fields above.
    #[serde(default = "default_deprecated_severity")]
    pub deprecated_severity: Severity,
    /// Severity for a dependency pinned to a mutable ref (a tag/branch) instead of a
    /// full commit SHA — a GitHub Actions `uses:` step (issue #473) or a GitLab CI
    /// `project:`/`component:` include (issue #634). Tunes loudness only; see
    /// `mutable_ref_pin_enabled` for the on/off toggle.
    #[serde(default = "default_mutable_ref_pin_severity")]
    pub mutable_ref_pin_severity: Severity,
    /// Whether the mutable-ref-pin diagnostic (issue #473, extended to GitLab CI by
    /// issue #634) runs at all. Default
    /// `true`. **Corrected during implementation review (spec 031 FR-009)**: unlike
    /// `deprecated_severity`, this diagnostic *does* need a real `_enabled` toggle —
    /// `Severity` has no suppression value, and severity is never treated
    /// as a suppression input anywhere in this codebase, so without this boolean the
    /// diagnostic would be permanent and unremovable on every tag-pinned `uses:` step
    /// (the dominant pinning style), even for teams that intentionally reject
    /// SHA-pinning. Mirrors `vulnerabilities_enabled`'s exact shape.
    #[serde(default = "default_true")]
    pub mutable_ref_pin_enabled: bool,
    /// Severity for a SHA-pinned GitHub Actions `uses:` step whose trailing version comment
    /// names a tag that is provably not the pinned commit's tag. Severity only; there is no
    /// toggle because only a provable mismatch is reported.
    #[serde(default = "default_sha_comment_mismatch_severity")]
    pub sha_comment_mismatch_severity: Severity,
    /// Severity for a tag pin (GitHub Actions `uses:` step, GitLab CI `project:` include)
    /// whose ref is a full release that no published tag matches (`4.3.1` beside tag
    /// `v4.3.1`, a typo, a deleted tag). Severity only; there is no toggle because only a full
    /// release shape against a complete tag list is reported, so documented branch pins like
    /// `ruby/setup-ruby@v1` never are.
    #[serde(default = "default_unknown_ref_severity")]
    pub unknown_ref_severity: Severity,
    /// Whether to run the OSV.dev vulnerability scan and render its
    /// diagnostics/hover content. Default `true` (opt-out): `cargo audit`/
    /// `npm audit` run by default, and an opt-in gate would undercut the
    /// feature (approved Q5).
    #[serde(default = "default_true")]
    pub vulnerabilities_enabled: bool,
    /// Per-package diagnostic suppression rules (#1927, spec 094): each names a package or
    /// single-wildcard glob and the diagnostic kinds to silence for it. Vulnerability advisories
    /// are never suppressible (workspace settings can be repository-controlled); an advisory
    /// classified as unmaintained is hidden together with `deprecated`. Not parse-affecting: it
    /// is read on every diagnostics generation.
    #[serde(default)]
    pub suppress: SuppressionSet,
    /// Packages whose outdated/deprecated/yanked/license diagnostics and hints are all hidden
    /// (#1967, spec 094). Same pattern grammar as `suppress`; wins over a `suppress` rule.
    #[serde(default)]
    pub ignore: Vec<PackagePattern>,
}

impl Default for DiagnosticsConfig {
    fn default() -> Self {
        Self::new()
    }
}

impl DiagnosticsConfig {
    /// Builds the default configuration (mirrors [`Self::default`]).
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::policy_config::DiagnosticsConfig;
    /// use deps_core::diagnostic::Severity;
    ///
    /// let config = DiagnosticsConfig::new();
    /// assert_eq!(config.outdated_severity, Severity::Hint);
    /// ```
    #[must_use]
    pub const fn new() -> Self {
        Self {
            outdated_severity: default_outdated_severity(),
            unknown_severity: default_unknown_severity(),
            yanked_severity: default_yanked_severity(),
            unsatisfiable_severity: default_unsatisfiable_severity(),
            deprecated_severity: default_deprecated_severity(),
            mutable_ref_pin_severity: default_mutable_ref_pin_severity(),
            mutable_ref_pin_enabled: true,
            sha_comment_mismatch_severity: default_sha_comment_mismatch_severity(),
            unknown_ref_severity: default_unknown_ref_severity(),
            vulnerabilities_enabled: true,
            suppress: SuppressionSet::new(Vec::new()),
            ignore: Vec::new(),
        }
    }

    /// The `suppress` rules merged with the `ignore` patterns, as one compiled set.
    #[must_use]
    pub fn effective_suppression(&self) -> SuppressionSet {
        self.suppress.clone().with_ignored(self.ignore.clone())
    }

    /// Overrides [`Self::outdated_severity`]. See [`Self::new`].
    #[must_use]
    pub const fn with_outdated_severity(mut self, outdated_severity: Severity) -> Self {
        self.outdated_severity = outdated_severity;
        self
    }

    /// Overrides [`Self::unknown_severity`]. See [`Self::new`].
    #[must_use]
    pub const fn with_unknown_severity(mut self, unknown_severity: Severity) -> Self {
        self.unknown_severity = unknown_severity;
        self
    }

    /// Overrides [`Self::yanked_severity`]. See [`Self::new`].
    #[must_use]
    pub const fn with_yanked_severity(mut self, yanked_severity: Severity) -> Self {
        self.yanked_severity = yanked_severity;
        self
    }

    /// Overrides [`Self::unsatisfiable_severity`]. See [`Self::new`].
    #[must_use]
    pub const fn with_unsatisfiable_severity(mut self, unsatisfiable_severity: Severity) -> Self {
        self.unsatisfiable_severity = unsatisfiable_severity;
        self
    }

    /// Overrides [`Self::deprecated_severity`]. See [`Self::new`].
    #[must_use]
    pub const fn with_deprecated_severity(mut self, deprecated_severity: Severity) -> Self {
        self.deprecated_severity = deprecated_severity;
        self
    }

    /// Overrides [`Self::mutable_ref_pin_severity`]. See [`Self::new`].
    #[must_use]
    pub const fn with_mutable_ref_pin_severity(
        mut self,
        mutable_ref_pin_severity: Severity,
    ) -> Self {
        self.mutable_ref_pin_severity = mutable_ref_pin_severity;
        self
    }

    /// Overrides [`Self::mutable_ref_pin_enabled`]. See [`Self::new`].
    #[must_use]
    pub const fn with_mutable_ref_pin_enabled(mut self, mutable_ref_pin_enabled: bool) -> Self {
        self.mutable_ref_pin_enabled = mutable_ref_pin_enabled;
        self
    }

    /// Overrides [`Self::sha_comment_mismatch_severity`]. See [`Self::new`].
    #[must_use]
    pub const fn with_sha_comment_mismatch_severity(
        mut self,
        sha_comment_mismatch_severity: Severity,
    ) -> Self {
        self.sha_comment_mismatch_severity = sha_comment_mismatch_severity;
        self
    }

    /// Overrides [`Self::unknown_ref_severity`]. See [`Self::new`].
    #[must_use]
    pub const fn with_unknown_ref_severity(mut self, unknown_ref_severity: Severity) -> Self {
        self.unknown_ref_severity = unknown_ref_severity;
        self
    }

    /// Overrides [`Self::vulnerabilities_enabled`]. See [`Self::new`].
    #[must_use]
    pub const fn with_vulnerabilities_enabled(mut self, vulnerabilities_enabled: bool) -> Self {
        self.vulnerabilities_enabled = vulnerabilities_enabled;
        self
    }

    /// Overrides [`Self::suppress`]. See [`Self::new`].
    #[must_use]
    pub fn with_suppress(mut self, suppress: SuppressionSet) -> Self {
        self.suppress = suppress;
        self
    }

    /// Converts this LSP-facing config into the `deps-core` DTO threaded
    /// through `ParsedManifest::generate_diagnostics`.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::policy_config::DiagnosticsConfig;
    ///
    /// let config = DiagnosticsConfig::default();
    /// let severities = config.to_severities();
    /// assert_eq!(severities.outdated, config.outdated_severity);
    /// assert_eq!(severities.unknown, config.unknown_severity);
    /// assert_eq!(severities.yanked, config.yanked_severity);
    /// assert_eq!(severities.unsatisfiable, config.unsatisfiable_severity);
    /// assert_eq!(severities.deprecated, config.deprecated_severity);
    /// assert_eq!(severities.mutable_ref_pin, config.mutable_ref_pin_severity);
    /// assert_eq!(severities.mutable_ref_pin_enabled, config.mutable_ref_pin_enabled);
    /// assert_eq!(severities.sha_comment_mismatch, config.sha_comment_mismatch_severity);
    /// assert_eq!(severities.unknown_ref, config.unknown_ref_severity);
    /// ```
    #[must_use]
    pub const fn to_severities(&self) -> crate::DiagnosticSeverities {
        crate::DiagnosticSeverities::new()
            .with_outdated(self.outdated_severity)
            .with_unknown(self.unknown_severity)
            .with_yanked(self.yanked_severity)
            .with_unsatisfiable(self.unsatisfiable_severity)
            .with_deprecated(self.deprecated_severity)
            .with_mutable_ref_pin(self.mutable_ref_pin_severity)
            .with_mutable_ref_pin_enabled(self.mutable_ref_pin_enabled)
            .with_sha_comment_mismatch(self.sha_comment_mismatch_severity)
            .with_unknown_ref(self.unknown_ref_severity)
            .with_vulnerabilities_enabled(self.vulnerabilities_enabled)
    }
}

/// Configuration for HTTP caching behavior.
///
/// Controls cache settings for registry requests. The cache uses ETag and
/// Last-Modified headers for validation, minimizing network traffic.
///
/// # Defaults
///
/// - `enabled`: `true`
/// - `fetch_timeout_secs` (field [`Self::fetch_timeout`]): `5` (5 seconds per package)
/// - `max_concurrent_fetches`: `20` (20 concurrent requests)
///
/// # Examples
///
/// ```
/// use deps_core::policy_config::{CacheConfig, FetchConcurrency, FetchTimeout};
///
/// let config = CacheConfig::new()
///     .with_fetch_timeout(FetchTimeout::try_from_secs(8).unwrap())
///     .with_max_concurrent_fetches(FetchConcurrency::try_new(20).unwrap());
///
/// assert_eq!(config.fetch_timeout.as_secs(), 8);
/// ```
#[non_exhaustive]
#[derive(Debug, Clone, Deserialize)]
pub struct CacheConfig {
    /// Whether `deps_core::cache::HttpCache`'s entry map is used at all (issue #482):
    /// `false` bypasses it entirely (fetch fresh every time, never store).
    ///
    /// **Offline override**: while `network.offline` (see [`NetworkConfig::offline`]) is
    /// set, this flag's `false` value is overridden and treated as `true` — otherwise a
    /// warm entry fetched before going offline could never survive an online→offline
    /// transition, since nothing would have been stored while online in the first place.
    ///
    /// **Maven exception**: `deps-maven`'s `peek_cached`-based stale-data fallback
    /// (`crates/deps-maven/src/registry.rs`) behaves differently from every other
    /// ecosystem under `enabled: false`, which has no equivalent second-layer fallback to
    /// diverge on. This only "always misses" for a process that started cold with the
    /// flag already off — `peek_cached` reads the entry map directly and
    /// `set_cache_enabled` never clears it, so a *live* `true` -> `false` toggle leaves
    /// every already-stored entry servable through this fallback indefinitely.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Timeout for fetching a single package's versions (default: 5 seconds). The config key
    /// stays `fetch_timeout_secs`; an out-of-range value is clamped with a warning.
    #[serde(
        rename = "fetch_timeout_secs",
        default = "FetchTimeout::default",
        deserialize_with = "deserialize_fetch_timeout"
    )]
    pub fetch_timeout: FetchTimeout,
    /// Maximum concurrent package fetches (default: 20); an out-of-range value is clamped
    /// with a warning.
    #[serde(
        default = "FetchConcurrency::default",
        deserialize_with = "deserialize_max_concurrent"
    )]
    pub max_concurrent_fetches: FetchConcurrency,
    /// Where registry responses are kept: in memory only, or also on disk (default).
    #[serde(default)]
    pub persistence: CachePersistence,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self::new()
    }
}

impl CacheConfig {
    /// Builds the default configuration (mirrors [`Self::default`]).
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::policy_config::CacheConfig;
    ///
    /// let config = CacheConfig::new();
    /// assert!(config.enabled);
    /// ```
    #[must_use]
    pub const fn new() -> Self {
        Self {
            enabled: true,
            fetch_timeout: FetchTimeout::DEFAULT,
            max_concurrent_fetches: FetchConcurrency::DEFAULT,
            persistence: CachePersistence::Disk,
        }
    }

    /// Overrides [`Self::enabled`]. See [`Self::new`].
    #[must_use]
    pub const fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    /// Overrides [`Self::fetch_timeout`]. See [`Self::new`].
    #[must_use]
    pub const fn with_fetch_timeout(mut self, fetch_timeout: FetchTimeout) -> Self {
        self.fetch_timeout = fetch_timeout;
        self
    }

    /// Overrides [`Self::max_concurrent_fetches`]. See [`Self::new`].
    ///
    /// The value is used directly as `futures::StreamExt::buffer_unordered`'s concurrency
    /// limit, which never polls its source for `0` (issue #833); [`FetchConcurrency`] cannot be
    /// zero, so no caller needs a floor of its own.
    #[must_use]
    pub const fn with_max_concurrent_fetches(
        mut self,
        max_concurrent_fetches: FetchConcurrency,
    ) -> Self {
        self.max_concurrent_fetches = max_concurrent_fetches;
        self
    }
}

const fn default_true() -> bool {
    true
}

const fn default_outdated_severity() -> Severity {
    Severity::Hint
}

const fn default_unknown_severity() -> Severity {
    Severity::Warning
}

const fn default_yanked_severity() -> Severity {
    Severity::Warning
}

const fn default_unsatisfiable_severity() -> Severity {
    Severity::Warning
}

const fn default_deprecated_severity() -> Severity {
    Severity::Warning
}

const fn default_mutable_ref_pin_severity() -> Severity {
    Severity::Hint
}

const fn default_sha_comment_mismatch_severity() -> Severity {
    Severity::Warning
}

const fn default_unknown_ref_severity() -> Severity {
    Severity::Warning
}

/// Why a value is not a valid [`FetchTimeout`] or [`FetchConcurrency`].
///
/// # Examples
///
/// ```
/// use deps_core::policy_config::{FetchConcurrency, FetchTimeout};
///
/// assert!(FetchTimeout::try_from_secs(0).is_err());
/// assert!(FetchConcurrency::try_new(101).is_err());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum FetchLimitError {
    /// The timeout is outside `FetchTimeout::MIN..=FetchTimeout::MAX` seconds.
    #[error("fetch timeout of {secs}s is outside {min}..={max} seconds", min = FetchTimeout::MIN.as_secs(), max = FetchTimeout::MAX.as_secs())]
    TimeoutOutOfRange {
        /// The rejected value.
        secs: u64,
    },
    /// The concurrency is outside `FetchConcurrency::MIN..=FetchConcurrency::MAX`.
    #[error("fetch concurrency of {count} is outside {min}..={max}", min = FetchConcurrency::MIN.get(), max = FetchConcurrency::MAX.get())]
    ConcurrencyOutOfRange {
        /// The rejected value.
        count: usize,
    },
}

/// Per-package registry fetch timeout, between 1 and 300 seconds.
///
/// A zero timeout would elapse every fetch before it starts, so the type cannot hold one;
/// the 300 s ceiling keeps a typo from stalling a fetch for hours. An untrusted configuration
/// value is clamped into range with a warning instead of rejected.
///
/// # Examples
///
/// ```
/// use deps_core::policy_config::FetchTimeout;
/// use std::time::Duration;
///
/// let timeout = FetchTimeout::try_from_secs(30).unwrap();
/// assert_eq!(timeout.as_duration(), Duration::from_secs(30));
/// assert!(FetchTimeout::try_from_secs(301).is_err());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FetchTimeout(std::num::NonZeroU64);

/// The longest a background scan waits on one registry or feed fetch, however long the
/// configured [`FetchTimeout`] is.
///
/// # Examples
///
/// ```
/// use deps_core::policy_config::{FETCH_TIMEOUT_CEILING, FetchTimeout};
///
/// let configured = FetchTimeout::MAX.as_duration();
/// assert_eq!(configured.min(FETCH_TIMEOUT_CEILING), FETCH_TIMEOUT_CEILING);
/// ```
pub const FETCH_TIMEOUT_CEILING: std::time::Duration = std::time::Duration::from_secs(30);

impl FetchTimeout {
    /// The shortest accepted timeout, 1 second.
    pub const MIN: Self = Self(std::num::NonZeroU64::MIN);
    /// The longest accepted timeout, 300 seconds.
    pub const MAX: Self = Self::constant::<300>();
    /// The default timeout, 5 seconds.
    pub const DEFAULT: Self = Self::constant::<5>();

    /// A timeout known at compile time; a value outside `1..=300` fails the build.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::policy_config::FetchTimeout;
    ///
    /// const SCAN: FetchTimeout = FetchTimeout::constant::<30>();
    /// assert_eq!(SCAN.as_secs(), 30);
    /// ```
    #[must_use]
    pub const fn constant<const SECS: u64>() -> Self {
        const {
            let in_range = matches!(SECS, 1..=300);
            assert!(in_range, "fetch timeout must be 1..=300 seconds");
        };
        Self::fixed(SECS)
    }

    /// Callers pass a nonzero value; `0` falls back to [`Self::MIN`] rather than failing.
    const fn fixed(secs: u64) -> Self {
        match std::num::NonZeroU64::new(secs) {
            Some(secs) => Self(secs),
            None => Self::MIN,
        }
    }

    /// Validates `secs` against the accepted range.
    ///
    /// # Errors
    ///
    /// Returns [`FetchLimitError::TimeoutOutOfRange`] when `secs` is `0` or above 300.
    pub fn try_from_secs(secs: u64) -> Result<Self, FetchLimitError> {
        match std::num::NonZeroU64::new(secs) {
            Some(nonzero) if secs <= Self::MAX.as_secs() => Ok(Self(nonzero)),
            Some(_) | None => Err(FetchLimitError::TimeoutOutOfRange { secs }),
        }
    }

    /// The timeout in whole seconds, always `1..=300`.
    #[must_use]
    pub const fn as_secs(self) -> u64 {
        self.0.get()
    }

    /// The timeout as a [`Duration`](std::time::Duration).
    #[must_use]
    pub const fn as_duration(self) -> std::time::Duration {
        std::time::Duration::from_secs(self.0.get())
    }

    fn clamped(secs: u64) -> Self {
        Self::fixed(secs.clamp(Self::MIN.as_secs(), Self::MAX.as_secs()))
    }
}

impl Default for FetchTimeout {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Maximum concurrent package fetches, between 1 and 100.
///
/// Used as the limit of `futures::StreamExt::buffer_unordered`, which never polls its source
/// when given `0`, so the type cannot hold one. An untrusted configuration value is clamped
/// into range with a warning instead of rejected.
///
/// # Examples
///
/// ```
/// use deps_core::policy_config::FetchConcurrency;
///
/// assert_eq!(FetchConcurrency::try_new(20).unwrap().get(), 20);
/// assert!(FetchConcurrency::try_new(0).is_err());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FetchConcurrency(std::num::NonZeroUsize);

impl FetchConcurrency {
    /// The lowest accepted concurrency, 1.
    pub const MIN: Self = Self(std::num::NonZeroUsize::MIN);
    /// The highest accepted concurrency, 100.
    pub const MAX: Self = Self::constant::<100>();
    /// The default concurrency, 20.
    pub const DEFAULT: Self = Self::constant::<20>();

    /// A concurrency known at compile time; a value outside `1..=100` fails the build.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::policy_config::FetchConcurrency;
    ///
    /// const LICENSES: FetchConcurrency = FetchConcurrency::constant::<8>();
    /// assert_eq!(LICENSES.get(), 8);
    /// ```
    #[must_use]
    pub const fn constant<const COUNT: usize>() -> Self {
        const {
            let in_range = matches!(COUNT, 1..=100);
            assert!(in_range, "fetch concurrency must be 1..=100");
        };
        Self::fixed(COUNT)
    }

    /// Callers pass a nonzero value; `0` falls back to [`Self::MIN`] rather than failing.
    const fn fixed(count: usize) -> Self {
        match std::num::NonZeroUsize::new(count) {
            Some(count) => Self(count),
            None => Self::MIN,
        }
    }

    /// Validates `count` against the accepted range.
    ///
    /// # Errors
    ///
    /// Returns [`FetchLimitError::ConcurrencyOutOfRange`] when `count` is `0` or above 100.
    pub fn try_new(count: usize) -> Result<Self, FetchLimitError> {
        match std::num::NonZeroUsize::new(count) {
            Some(nonzero) if count <= Self::MAX.get() => Ok(Self(nonzero)),
            Some(_) | None => Err(FetchLimitError::ConcurrencyOutOfRange { count }),
        }
    }

    /// The concurrency limit, always `1..=100`.
    #[must_use]
    pub const fn get(self) -> usize {
        self.0.get()
    }

    fn clamped(count: usize) -> Self {
        Self::fixed(count.clamp(Self::MIN.get(), Self::MAX.get()))
    }
}

impl Default for FetchConcurrency {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Custom deserializer for `fetch_timeout_secs` that clamps into the accepted range
fn deserialize_fetch_timeout<'de, D>(deserializer: D) -> Result<FetchTimeout, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let secs = u64::deserialize(deserializer)?;
    let timeout = FetchTimeout::clamped(secs);
    if timeout.as_secs() != secs {
        tracing::warn!(
            "fetch_timeout_secs {} clamped to {} (valid range: {}-{})",
            secs,
            timeout.as_secs(),
            FetchTimeout::MIN.as_secs(),
            FetchTimeout::MAX.as_secs()
        );
    }
    Ok(timeout)
}

/// Custom deserializer for `max_concurrent_fetches` that clamps into the accepted range
fn deserialize_max_concurrent<'de, D>(deserializer: D) -> Result<FetchConcurrency, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let count = usize::deserialize(deserializer)?;
    let concurrency = FetchConcurrency::clamped(count);
    if concurrency.get() != count {
        tracing::warn!(
            "max_concurrent_fetches {} clamped to {} (valid range: {}-{})",
            count,
            concurrency.get(),
            FetchConcurrency::MIN.get(),
            FetchConcurrency::MAX.get()
        );
    }
    Ok(concurrency)
}

/// Configuration for the release-freshness signal (issue #145).
///
/// Controls whether a recently published "latest" version is flagged as
/// still within a cooldown window, mirroring GitHub Dependabot's default
/// 3-day package cooldown. Applied uniformly across all ecosystems — no
/// per-ecosystem override.
///
/// # Defaults
///
/// - `enabled`: `true`
/// - `cooldown_secs`: `259200` (3 days)
///
/// # Examples
///
/// ```
/// use deps_core::policy_config::FreshnessConfig;
///
/// let config = FreshnessConfig::new().with_cooldown_secs(3600);
///
/// assert_eq!(config.cooldown_secs, 3600);
/// ```
#[non_exhaustive]
#[derive(Debug, Clone, Deserialize)]
pub struct FreshnessConfig {
    /// Whether the release-cooldown freshness signal is enabled at all.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Cooldown window in seconds, clamped to 0..=30 days (default: 3 days)
    #[serde(
        default = "default_cooldown_secs",
        deserialize_with = "deserialize_cooldown_secs"
    )]
    pub cooldown_secs: u64,
    /// Whether the package manager's own publish-age window is honored (explain-only).
    #[serde(default, deserialize_with = "deserialize_native_cooldown_mode")]
    pub honor_native_cooldown: NativeCooldownMode,
}

/// Whether native package-manager publish-age windows (Cargo's `min-publish-age`) are
/// honored. Configured as the boolean `freshness.honor_native_cooldown`.
///
/// # Examples
///
/// ```
/// use deps_core::policy_config::NativeCooldownMode;
///
/// assert_eq!(NativeCooldownMode::default(), NativeCooldownMode::Honor);
/// assert_eq!(NativeCooldownMode::from(false), NativeCooldownMode::Ignore);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NativeCooldownMode {
    /// Read and apply the window.
    #[default]
    Honor,
    /// Ignore the window entirely: no window is resolved or logged.
    Ignore,
}

impl ToggleRepr for NativeCooldownMode {
    fn from_repr(on: bool) -> Self {
        Self::from(on)
    }

    fn to_repr(self) -> bool {
        matches!(self, Self::Honor)
    }
}

impl ToggleValue for NativeCooldownMode {}

impl From<bool> for NativeCooldownMode {
    fn from(honor: bool) -> Self {
        if honor { Self::Honor } else { Self::Ignore }
    }
}

fn deserialize_native_cooldown_mode<'de, D>(deserializer: D) -> Result<NativeCooldownMode, D::Error>
where
    D: serde::Deserializer<'de>,
{
    bool::deserialize(deserializer).map(NativeCooldownMode::from)
}

impl Default for FreshnessConfig {
    fn default() -> Self {
        Self::new()
    }
}

impl FreshnessConfig {
    /// Builds the default configuration (mirrors [`Self::default`]).
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::policy_config::FreshnessConfig;
    ///
    /// let config = FreshnessConfig::new();
    /// assert!(config.enabled);
    /// ```
    #[must_use]
    pub const fn new() -> Self {
        Self {
            enabled: true,
            cooldown_secs: default_cooldown_secs(),
            honor_native_cooldown: NativeCooldownMode::Honor,
        }
    }

    /// Overrides [`Self::enabled`]. See [`Self::new`].
    #[must_use]
    pub const fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    /// Overrides [`Self::cooldown_secs`]. See [`Self::new`]. Not clamped to the bounds
    /// `deserialize_cooldown_secs` enforces — that validation only guards untrusted
    /// LSP-client input, not construction from trusted Rust code.
    #[must_use]
    pub const fn with_cooldown_secs(mut self, cooldown_secs: u64) -> Self {
        self.cooldown_secs = cooldown_secs;
        self
    }

    /// Converts this LSP-facing config into the `deps-core` DTO threaded
    /// through `ParsedManifest::generate_hover`/`generate_diagnostics`.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::policy_config::FreshnessConfig;
    ///
    /// let config = FreshnessConfig::default();
    /// let settings = config.to_freshness();
    /// assert!(settings.is_enabled());
    /// ```
    #[must_use]
    pub const fn to_freshness(&self) -> crate::FreshnessSettings {
        if self.enabled {
            crate::FreshnessSettings::Enabled {
                cooldown: crate::CooldownWindow::from_secs(self.cooldown_secs),
            }
        } else {
            crate::FreshnessSettings::Disabled
        }
    }
}

const fn default_cooldown_secs() -> u64 {
    crate::DEFAULT_COOLDOWN_SECS
}

/// Configuration for the supply-chain trust signal (spec 037, issue #543).
///
/// Controls whether hover attempts a deps.dev OpenSSF Scorecard / SLSA
/// provenance lookup for the hovered dependency. This is the first feature
/// to send package names to a third party that is not the package's own
/// registry, so it gets an off switch like every other opt-out-able signal
/// in this server (`diagnostics.vulnerabilities_enabled`), rather than
/// requiring a user on a locked-down network to go fully offline.
///
/// # Defaults
///
/// - `enabled`: `true`
///
/// # Examples
///
/// ```
/// use deps_core::policy_config::SupplyChainConfig;
///
/// let config = SupplyChainConfig::default();
/// assert!(config.enabled);
/// ```
#[non_exhaustive]
#[derive(Debug, Clone, Deserialize)]
pub struct SupplyChainConfig {
    /// Whether supply-chain trust signals (OpenSSF Scorecard/SLSA provenance) are fetched.
    #[serde(default = "default_true")]
    pub enabled: bool,
}

// Hand-written, not derived: a derived `Default` would silently ship this disabled. Delegates
// to `Self::new` so the literal has one source of truth (mirrors `CodeLensConfig`).
impl Default for SupplyChainConfig {
    fn default() -> Self {
        Self::new()
    }
}

impl SupplyChainConfig {
    /// Builds the default configuration (mirrors [`Self::default`]).
    ///
    /// Needed because [`Self`] is `#[non_exhaustive]`: a struct literal only works inside
    /// `deps-core`, so every other crate must chain the `with_*` setters onto this
    /// constructor instead.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::policy_config::SupplyChainConfig;
    ///
    /// let config = SupplyChainConfig::new();
    /// assert!(config.enabled);
    /// ```
    #[must_use]
    pub const fn new() -> Self {
        Self { enabled: true }
    }

    /// Overrides [`Self::enabled`]. See [`Self::new`].
    #[must_use]
    pub const fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }
}

/// Minimum cooldown window (seconds) — 0 disables the cooldown callout
/// while keeping age display.
const MIN_COOLDOWN_SECS: u64 = 0;
/// Maximum cooldown window — 30 days.
///
/// The single bound for a `freshness.cooldown_secs` config value and a `--cooldown` override.
///
/// # Examples
///
/// ```
/// use deps_core::policy_config::MAX_COOLDOWN;
///
/// assert_eq!(MAX_COOLDOWN.as_secs(), 30 * 24 * 60 * 60);
/// ```
pub const MAX_COOLDOWN: std::time::Duration = std::time::Duration::from_hours(30 * 24);
const MAX_COOLDOWN_SECS: u64 = MAX_COOLDOWN.as_secs();

/// Custom deserializer for `cooldown_secs` that validates bounds.
fn deserialize_cooldown_secs<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let secs = u64::deserialize(deserializer)?;
    let clamped = secs.clamp(MIN_COOLDOWN_SECS, MAX_COOLDOWN_SECS);
    if clamped != secs {
        tracing::warn!(
            "freshness.cooldown_secs {} clamped to {} (valid range: {}-{})",
            secs,
            clamped,
            MIN_COOLDOWN_SECS,
            MAX_COOLDOWN_SECS
        );
    }
    Ok(clamped)
}

/// Whether SE-0292 registry credentials may be read from the macOS Keychain.
///
/// Reading goes through `/usr/bin/security`, which can show an access prompt, so it is opt-in.
/// Ignored (with a warning) off macOS and in `deps-cli`.
///
/// # Examples
///
/// ```
/// use deps_core::policy_config::KeychainCredentials;
///
/// assert_eq!(KeychainCredentials::default(), KeychainCredentials::Disabled);
/// let setting: KeychainCredentials = serde_json::from_str("\"enabled\"").unwrap();
/// assert_eq!(setting, KeychainCredentials::Enabled);
/// ```
#[derive(Debug, Clone, Copy, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum KeychainCredentials {
    /// Never read the Keychain.
    #[default]
    Disabled,
    /// Read the Keychain for user-declared SE-0292 registries, after the environment and
    /// `SWIFTPM_NETRC_DATA` and instead of `~/.netrc`.
    Enabled,
}

/// Whether an eligible SwiftPM `.package(url:)` dependency is replaced by its registry identity,
/// as SwiftPM's `--replace-scm-with-registry` does (spec 088, #1757).
///
/// Detection cannot come from files (the flags exist only on the `swift`/`xcodebuild` command
/// line), so the signal is explicit configuration. There is deliberately no value for
/// `--use-registry-identity-for-scm`: it keeps source control as the version source, so nothing
/// observable would change.
///
/// # Examples
///
/// ```
/// use deps_core::policy_config::ScmToRegistry;
///
/// assert_eq!(ScmToRegistry::default(), ScmToRegistry::Disabled);
/// let setting: ScmToRegistry = serde_json::from_str("\"replace\"").unwrap();
/// assert_eq!(setting, ScmToRegistry::Replace);
/// let setting: ScmToRegistry = serde_json::from_str("\"from_xcode\"").unwrap();
/// assert_eq!(setting, ScmToRegistry::FromXcode);
/// assert!(serde_json::from_str::<ScmToRegistry>("\"use_identity\"").is_err());
/// ```
#[derive(Debug, Clone, Copy, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ScmToRegistry {
    /// Source-control dependencies keep their source-control versions.
    #[default]
    Disabled,
    /// An eligible `url:` dependency whose repository the trusted user-tier default registry
    /// maps to exactly one identity is shown with that identity's registry versions.
    Replace,
    /// Follow Xcode's own `IDEPackageDependencySCMToRegistryTransformation` user default: behave
    /// as [`Self::Replace`] when it is `useRegistryIdentityAndSources`, otherwise as
    /// [`Self::Disabled`]. Read once per process, off the request path, on macOS only; a change
    /// in Xcode takes effect after the server restarts.
    FromXcode,
}

/// How Gradle build scripts handle remote `apply from:` URLs that cannot be read offline
/// (#2550).
///
/// Exhaustive by design: every consumer must handle both states.
///
/// # Examples
///
/// ```
/// use deps_core::policy_config::GradleRemoteScriptsSetting;
///
/// assert_eq!(GradleRemoteScriptsSetting::default(), GradleRemoteScriptsSetting::FailClosed);
/// let setting: GradleRemoteScriptsSetting = serde_json::from_str("\"ignore_unfetched\"").unwrap();
/// assert_eq!(setting, GradleRemoteScriptsSetting::IgnoreUnfetched);
/// ```
#[derive(Debug, Clone, Copy, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum GradleRemoteScriptsSetting {
    /// Fail closed on remote `apply from:` URLs (direct or property-templated), treating
    /// dependencies as governed by an unresolved repository so private coordinates are never
    /// looked up publicly.
    #[default]
    FailClosed,
    /// Ignore unfetched remote `apply from:` URLs (warn once without failing closed).
    IgnoreUnfetched,
}

impl ToggleRepr for GradleRemoteScriptsSetting {
    fn from_repr(on: bool) -> Self {
        if on {
            Self::IgnoreUnfetched
        } else {
            Self::FailClosed
        }
    }

    fn to_repr(self) -> bool {
        match self {
            Self::FailClosed => false,
            Self::IgnoreUnfetched => true,
        }
    }
}

impl ToggleValue for GradleRemoteScriptsSetting {}

/// Cross-ecosystem workspace-declared registry settings (spec #443/plan-1b §1.7, renamed
/// from `cargo.workspace_registries` by `032-npm-npmrc-registry-support` FR-008/C2).
///
/// **Breaking, pre-1.0, no alias.** `HttpCache` holds exactly one global
/// `Arc<RegistryAccessPolicy>`, so this setting was never actually Cargo-scoped — it already
/// governed every ecosystem's workspace-declared registry fetches (the npm `.npmrc`
/// `registry=`/`@scope:registry=` path included, once that feature also reads it). A client
/// still sending the old `cargo` key fails `DepsConfig`'s top-level `deny_unknown_fields`
/// parse — since that attribute sits on `DepsConfig` itself, not on this section, the
/// rejection takes the **whole** settings payload with it, not just this one setting. Sent at
/// `initialize` (the common case) that means every setting reverts to its default — safely,
/// for the security-relevant one here, since `WorkspaceRegistriesSetting::default()` is
/// `PublicOnly` and `HttpCache::new` already starts there; sent later via
/// `workspace/didChangeConfiguration` the previously applied configuration is kept instead.
/// Either way the failure is logged (`tracing::warn!`), just not surfaced by most editors.
///
/// # Examples
///
/// ```
/// use deps_core::policy_config::{RegistriesConfig, WorkspaceRegistriesSetting};
///
/// let config = RegistriesConfig::default();
/// assert_eq!(config.workspace_registries, WorkspaceRegistriesSetting::PublicOnly);
/// ```
///
/// `#[derive(RedactingDebug)]` (#936): `gitlab_instance_host` is a raw, unvalidated host
/// literal that can be credential-shaped (e.g. `user:hunter2@gitlab.corp`) since no
/// validation happens at deserialization time (see that field's own doc) — without redaction,
/// a derived `Debug` would print it verbatim into `server.rs`'s
/// `tracing::debug!("loaded configuration: {:?}", config)` at `RUST_LOG=debug`, before
/// `deps_gitlab_ci::host::GitlabInstanceHost::get` ever gets a chance to reject it.
#[non_exhaustive]
#[derive(Clone, Deserialize, crate::redact_debug::RedactingDebug)]
pub struct RegistriesConfig {
    /// Whether workspace-declared registry hosts (e.g. a manifest's own custom index
    /// URLs) may be reached at all, or only the default public registry.
    #[serde(default)]
    #[raw]
    pub workspace_registries: WorkspaceRegistriesSetting,
    /// Issue #561, FR-006: whether a NuGet user-profile-tier `NuGet.Config` `<add>` with no
    /// repo-declared counterpart becomes a routing hop (`AlternateRegistry`-sourced, so
    /// OSV/deps.dev/hover-trust are suppressed for it — spec 035 §5a), not just a credential
    /// source for a repo-declared entry at the same URL. `#[serde(default)]`: additive-safe,
    /// since `RegistriesConfig` itself is not under `DepsConfig`'s top-level
    /// `deny_unknown_fields`. Default `false` — zero routing effect from any user-profile file
    /// unless explicitly opted in.
    #[serde(default)]
    #[raw]
    pub nuget_user_profile_sources: UserProfileSources,
    /// Issue #1771: whether SE-0292 registry credentials may be read from the macOS Keychain
    /// (through `/usr/bin/security`, which can show an access prompt). Opt-in; only
    /// user-declared registries receive a Keychain credential, and only on macOS.
    /// `#[serde(default)]`: additive-safe, same rationale as `nuget_user_profile_sources`.
    #[serde(default)]
    #[raw]
    pub swift_keychain_credentials: KeychainCredentials,
    /// Spec 088, #1757: whether eligible `.package(url:)` dependencies are replaced by their
    /// registry identity. `Replace` consults only the user-tier `[default]` registry and only
    /// when it is trusted. `#[serde(default)]`: additive-safe, same rationale as
    /// `nuget_user_profile_sources`.
    #[serde(default)]
    #[raw]
    pub swift_scm_to_registry: ScmToRegistry,
    /// Issue #466, spec FR-005a/FR-011a: the GitLab instance host that `project:` includes
    /// and `$CI_SERVER_FQDN`-relative `component:` includes resolve against. It never
    /// receives `GITLAB_TOKEN`: that is bound to `gitlab.com` or the `GITLAB_TOKEN_HOST`
    /// environment variable (#1790).
    /// `#[serde(default)]`: additive-safe, same rationale as `nuget_user_profile_sources`
    /// above. Default `""` (unset); an empty string is written through as `None` into the
    /// shared `Arc<RwLock<Option<String>>>` handle. **No validation happens at deserialization
    /// time** — `deps-lsp` must not depend on `deps-gitlab-ci` for host semantics, so this
    /// type accepts any string. Two validation points exist downstream instead: once per
    /// config update, via `deps_engine::setup::validate_gitlab_instance_host` (which surfaces
    /// a rejection to the user); and lazily on every read, via
    /// `deps_gitlab_ci::host::GitlabInstanceHost::get`, which also documents the
    /// already-open-document limitation of a live change to this setting.
    #[serde(default)]
    #[redact(url)]
    pub gitlab_instance_host: String,
    /// Issue #2550: how Gradle handles remote `apply from:` scripts (`"fail_closed"` default,
    /// or `"ignore_unfetched"` to only warn without withholding registry lookups).
    #[serde(default)]
    #[raw]
    pub gradle_remote_scripts: GradleRemoteScriptsSetting,
}

// Hand-written, not derived, delegating to `Self::new` for a single source of truth
// (matches `SupplyChainConfig`'s/`NetworkConfig`'s rationale).
impl Default for RegistriesConfig {
    fn default() -> Self {
        Self::new()
    }
}

impl RegistriesConfig {
    /// Builds the default configuration (mirrors [`Self::default`]).
    ///
    /// Needed because [`Self`] is `#[non_exhaustive]`: a struct literal only works inside
    /// `deps-core`, so every other crate must chain the `with_*` setters onto this
    /// constructor instead. Not `const`, unlike `SupplyChainConfig::new`/`NetworkConfig::new` —
    /// `gitlab_instance_host` is a `String`, the same reason `InlayHintsConfig::new`
    /// (`deps-lsp/src/config.rs`) isn't `const` either.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::policy_config::{RegistriesConfig, WorkspaceRegistriesSetting};
    ///
    /// let config = RegistriesConfig::new();
    /// assert_eq!(config.workspace_registries, WorkspaceRegistriesSetting::PublicOnly);
    /// ```
    #[must_use]
    pub fn new() -> Self {
        Self {
            workspace_registries: WorkspaceRegistriesSetting::PublicOnly,
            nuget_user_profile_sources: UserProfileSources::Disabled,
            swift_keychain_credentials: KeychainCredentials::Disabled,
            swift_scm_to_registry: ScmToRegistry::Disabled,
            gitlab_instance_host: String::new(),
            gradle_remote_scripts: GradleRemoteScriptsSetting::FailClosed,
        }
    }

    /// Overrides [`Self::workspace_registries`]. See [`Self::new`].
    #[must_use]
    pub const fn with_workspace_registries(
        mut self,
        workspace_registries: WorkspaceRegistriesSetting,
    ) -> Self {
        self.workspace_registries = workspace_registries;
        self
    }

    /// Overrides [`Self::nuget_user_profile_sources`]. See [`Self::new`].
    #[must_use]
    pub const fn with_nuget_user_profile_sources(
        mut self,
        nuget_user_profile_sources: UserProfileSources,
    ) -> Self {
        self.nuget_user_profile_sources = nuget_user_profile_sources;
        self
    }

    /// Overrides [`Self::swift_keychain_credentials`]. See [`Self::new`].
    #[must_use]
    pub const fn with_swift_keychain_credentials(
        mut self,
        swift_keychain_credentials: KeychainCredentials,
    ) -> Self {
        self.swift_keychain_credentials = swift_keychain_credentials;
        self
    }

    /// Overrides [`Self::swift_scm_to_registry`]. See [`Self::new`].
    #[must_use]
    pub const fn with_swift_scm_to_registry(
        mut self,
        swift_scm_to_registry: ScmToRegistry,
    ) -> Self {
        self.swift_scm_to_registry = swift_scm_to_registry;
        self
    }

    /// Overrides [`Self::gitlab_instance_host`]. See [`Self::new`].
    #[must_use]
    pub fn with_gitlab_instance_host(mut self, gitlab_instance_host: impl Into<String>) -> Self {
        self.gitlab_instance_host = gitlab_instance_host.into();
        self
    }

    /// Overrides [`Self::gradle_remote_scripts`]. See [`Self::new`].
    #[must_use]
    pub const fn with_gradle_remote_scripts(
        mut self,
        gradle_remote_scripts: GradleRemoteScriptsSetting,
    ) -> Self {
        self.gradle_remote_scripts = gradle_remote_scripts;
        self
    }
}

/// The three live-updatable settings [`RegistriesConfig::resolve`] derives from a config
/// snapshot.
///
/// Every consumer that needs to turn a [`RegistriesConfig`] into runtime-usable values
/// (`deps_engine::setup::EcosystemRuntime::from_policy`, and `deps-lsp`'s two config-reload
/// call sites in `initialize`/`did_change_configuration`) shares this one derivation instead
/// of each re-deriving `gitlab_instance_host`'s empty-string-to-`None` normalization
/// independently — three copies of that normalization is exactly the kind of drift-prone
/// duplication issue #1058 (T009) found and closed.
#[derive(Clone, PartialEq, Eq)]
pub struct RegistryRuntimeSettings {
    /// Resolved workspace-registry access policy — see [`WorkspaceRegistriesSetting::to_policy`].
    pub workspace_registries: crate::net_policy::WorkspaceRegistryAccess,
    /// Whether `"all"` is actually backed by a private-registry allowlist — see
    /// [`WorkspaceRegistriesEffect`]. Used only to warn the user.
    pub workspace_registries_effect: WorkspaceRegistriesEffect,
    /// See [`RegistriesConfig::nuget_user_profile_sources`].
    pub nuget_user_profile_sources: UserProfileSources,
    /// See [`RegistriesConfig::swift_keychain_credentials`].
    pub swift_keychain_credentials: KeychainCredentials,
    /// See [`RegistriesConfig::swift_scm_to_registry`].
    pub swift_scm_to_registry: ScmToRegistry,
    /// See [`RegistriesConfig::gitlab_instance_host`] — normalized from an empty string to
    /// `None`.
    pub gitlab_instance_host: Option<String>,
    /// See [`RegistriesConfig::gradle_remote_scripts`].
    pub gradle_remote_scripts: GradleRemoteScriptsSetting,
}

impl std::fmt::Debug for RegistryRuntimeSettings {
    /// Manual, not derived: `gitlab_instance_host` is a raw host string one hop away from
    /// [`RegistriesConfig`]'s own redacting `Debug` impl (#936), the same "sibling missed by a
    /// prior sweep" pattern as the rest of this leak class (CWE-532, #1222).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegistryRuntimeSettings")
            .field("workspace_registries", &self.workspace_registries)
            .field(
                "workspace_registries_effect",
                &self.workspace_registries_effect,
            )
            .field(
                "nuget_user_profile_sources",
                &self.nuget_user_profile_sources,
            )
            .field(
                "swift_keychain_credentials",
                &self.swift_keychain_credentials,
            )
            .field("swift_scm_to_registry", &self.swift_scm_to_registry)
            .field("gradle_remote_scripts", &self.gradle_remote_scripts)
            .field(
                "gitlab_instance_host",
                &self
                    .gitlab_instance_host
                    .as_deref()
                    .map(crate::redact::RedactedUrl::new),
            )
            .finish()
    }
}

/// What `registries.workspace_registries = "all"` actually grants, given the process-wide
/// `DEPS_LSP_PRIVATE_REGISTRY_HOSTS` allowlist.
///
/// The setting is repository-controllable, so `"all"` alone reaches no private host; this
/// records the mismatch so a caller can tell the user once, on transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WorkspaceRegistriesEffect {
    /// The setting does what it says: it is not `"all"`, or the allowlist is non-empty.
    #[default]
    AsConfigured,
    /// `"all"` with no allowlist: behaves like `"public_only"`.
    AllWithoutAllowlist,
    /// `"all"` while the allowlist variable was set but rejected: behaves like `"public_only"`.
    AllWithInvalidAllowlist,
}

impl WorkspaceRegistriesEffect {
    /// A user-facing explanation for a setting that does not do what it says, shared by every
    /// adapter; `None` for [`Self::AsConfigured`].
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::policy_config::WorkspaceRegistriesEffect;
    ///
    /// assert!(WorkspaceRegistriesEffect::AsConfigured.user_message().is_none());
    /// assert!(WorkspaceRegistriesEffect::AllWithoutAllowlist
    ///     .user_message()
    ///     .is_some_and(|m| m.contains("DEPS_LSP_PRIVATE_REGISTRY_HOSTS")));
    /// ```
    #[must_use]
    pub const fn user_message(self) -> Option<&'static str> {
        match self {
            Self::AsConfigured => None,
            Self::AllWithoutAllowlist => Some(
                "registries.workspace_registries = \"all\" has no effect on private hosts: \
                 DEPS_LSP_PRIVATE_REGISTRY_HOSTS is not set, so it behaves like \"public_only\". \
                 The setting is repository-controllable; the environment variable is the \
                 effective control. Once exported, any repository you open can send \
                 unauthenticated GET requests to the listed hosts on any port, so list \
                 registry hosts or narrow CIDRs only.",
            ),
            Self::AllWithInvalidAllowlist => Some(concat!(
                "registries.workspace_registries = \"all\" has no effect on private hosts: ",
                "DEPS_LSP_PRIVATE_REGISTRY_HOSTS is set but invalid (entries must be bare ",
                "CIDR ranges, IPs or lowercase host names without ports, paths or ",
                "wildcards, and prefixes of at least /",
                crate::net_policy::min_v4_prefix!(),
                " for IPv4 or /",
                crate::net_policy::min_v6_prefix!(),
                " for IPv6), so it behaves like \"public_only\"."
            )),
        }
    }

    /// The effect of `setting` under `allowlist`.
    #[must_use]
    pub fn of(
        setting: WorkspaceRegistriesSetting,
        allowlist: &crate::net_policy::AllowlistOutcome,
    ) -> Self {
        use crate::net_policy::AllowlistOutcome;
        use WorkspaceRegistriesSetting::{All, Off, PublicOnly};
        match (setting, allowlist) {
            (Off | PublicOnly, _) | (All, AllowlistOutcome::Parsed(_)) => Self::AsConfigured,
            (All, AllowlistOutcome::Unset) => Self::AllWithoutAllowlist,
            (All, AllowlistOutcome::Invalid(_)) => Self::AllWithInvalidAllowlist,
        }
    }
}

impl RegistriesConfig {
    /// Derives the three live-updatable settings this section resolves into, under the
    /// process-wide private-registry `allowlist`.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::net_policy::{AllowlistOutcome, WorkspaceRegistryAccess};
    /// use deps_core::policy_config::RegistriesConfig;
    ///
    /// let config = RegistriesConfig::new().with_gitlab_instance_host("gitlab.corp");
    /// let resolved = config.resolve(&AllowlistOutcome::Unset);
    /// assert_eq!(resolved.workspace_registries, WorkspaceRegistryAccess::PublicOnly);
    /// assert_eq!(resolved.gitlab_instance_host.as_deref(), Some("gitlab.corp"));
    /// ```
    #[must_use]
    pub fn resolve(
        &self,
        allowlist: &crate::net_policy::AllowlistOutcome,
    ) -> RegistryRuntimeSettings {
        RegistryRuntimeSettings {
            workspace_registries: self.workspace_registries.to_policy(),
            workspace_registries_effect: WorkspaceRegistriesEffect::of(
                self.workspace_registries,
                allowlist,
            ),
            nuget_user_profile_sources: self.nuget_user_profile_sources,
            swift_keychain_credentials: self.swift_keychain_credentials,
            swift_scm_to_registry: self.swift_scm_to_registry,
            gitlab_instance_host: (!self.gitlab_instance_host.is_empty())
                .then(|| self.gitlab_instance_host.clone()),
            gradle_remote_scripts: self.gradle_remote_scripts,
        }
    }
}

/// Controls which workspace-declared registry index hosts this LSP will ever fetch.
///
/// Shared by every ecosystem with a workspace-declared-registry concept (spec #443,
/// plan-1b §1.1/§1.7; `032-npm-npmrc-registry-support` FR-008 widened this from Cargo-only
/// to cross-ecosystem).
///
/// Applies to Cargo's `registry`/`registry-index` alias path (#440), a
/// `[source.crates-io] replace-with` chain (1b), and npm's `.npmrc` `registry=`/
/// `@scope:registry=` resolution alike. Never affects a `$CARGO_HOME/config.toml`-configured
/// Cargo registry, which is the user's own trusted configuration, not something a cloned
/// repository controls — npm's `.npmrc` has no equivalent always-trusted tier (both its
/// project and user tiers are policy-symmetric, since phase 1 carries no credential
/// provenance to protect).
///
/// # Defaults
///
/// `"public_only"` — blocking the observed attack shape (an IP literal in a metadata/RFC1918
/// range) without breaking a legitimate corporate `https://index.mycorp.dev` registry (a DNS
/// name cannot be classified as internal without resolving it — see
/// [`crate::net_policy`]'s module docs for the residual risk this leaves and why `off`
/// is the only complete boundary).
///
/// # Examples
///
/// ```
/// use deps_core::policy_config::WorkspaceRegistriesSetting;
///
/// let setting: WorkspaceRegistriesSetting = serde_json::from_str("\"off\"").unwrap();
/// assert_eq!(setting, WorkspaceRegistriesSetting::Off);
/// ```
#[non_exhaustive]
#[derive(Debug, Clone, Copy, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceRegistriesSetting {
    /// Block every workspace-declared registry index — the only complete boundary. This
    /// blocks the `registry`/`registry-index` alias path as well as `[source]`; it does
    /// **not** affect `$CARGO_HOME`-configured registries, which keep working.
    Off,
    /// Allow only a host classified as public (spec `deps_core::net_policy::HostClass::Global`).
    #[default]
    PublicOnly,
    /// Allow public hosts plus the private hosts listed in the process-wide
    /// `DEPS_LSP_PRIVATE_REGISTRY_HOSTS` allowlist — the escape hatch for a workspace that
    /// legitimately points at an RFC1918 registry. Without that variable this behaves like
    /// [`Self::PublicOnly`]: the setting is repository-controllable, so the variable is the
    /// effective control.
    All,
}

impl WorkspaceRegistriesSetting {
    /// Converts this LSP-facing setting into the `deps-core` policy value threaded through
    /// `deps_cargo::config::RegistryIndex::declared`.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::net_policy::WorkspaceRegistryAccess;
    /// use deps_core::policy_config::WorkspaceRegistriesSetting;
    ///
    /// assert_eq!(
    ///     WorkspaceRegistriesSetting::Off.to_policy(),
    ///     WorkspaceRegistryAccess::Off
    /// );
    /// ```
    #[must_use]
    pub const fn to_policy(self) -> crate::net_policy::WorkspaceRegistryAccess {
        match self {
            Self::Off => crate::net_policy::WorkspaceRegistryAccess::Off,
            Self::PublicOnly => crate::net_policy::WorkspaceRegistryAccess::PublicOnly,
            Self::All => crate::net_policy::WorkspaceRegistryAccess::All,
        }
    }
}

/// Configuration for outbound network access (issue #483).
///
/// # Defaults
///
/// - `offline`: `false`
///
/// # Examples
///
/// ```
/// use deps_core::policy_config::NetworkConfig;
///
/// let config = NetworkConfig::default();
/// assert!(!config.offline);
/// ```
#[non_exhaustive]
#[derive(Debug, Clone, Deserialize)]
pub struct NetworkConfig {
    /// When `true`, blocks every *new* outbound registry/OSV/GitHub-tags request
    /// (`deps_core::cache::HttpCache`'s 4 send sites) instead of making it, serving
    /// already-cached data where available and returning `deps_core::DepsError::Offline`
    /// otherwise. Also forces `cache.enabled` semantics to `true` for the duration (see
    /// [`CacheConfig::enabled`]'s doc comment), so a warm entry keeps serving through an
    /// online→offline transition even if caching was explicitly disabled.
    ///
    /// `HttpCache::set_offline` is a bare atomic store: a request already past its
    /// `ensure_online` check and awaiting a response completes normally, and toggling
    /// this flag never cancels in-flight requests.
    #[serde(default)]
    pub offline: bool,
}

// Hand-written, not derived, delegating to `Self::new` for a single source of truth
// (matches `SupplyChainConfig`'s rationale).
impl Default for NetworkConfig {
    fn default() -> Self {
        Self::new()
    }
}

impl NetworkConfig {
    /// Builds the default configuration (mirrors [`Self::default`]).
    ///
    /// Needed because [`Self`] is `#[non_exhaustive]`: a struct literal only works inside
    /// `deps-core`, so every other crate must chain the `with_*` setters onto this
    /// constructor instead.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::policy_config::NetworkConfig;
    ///
    /// let config = NetworkConfig::new();
    /// assert!(!config.offline);
    /// ```
    #[must_use]
    pub const fn new() -> Self {
        Self { offline: false }
    }

    /// Overrides [`Self::offline`]. See [`Self::new`].
    #[must_use]
    pub const fn with_offline(mut self, offline: bool) -> Self {
        self.offline = offline;
        self
    }

    /// Converts [`Self::offline`] into the typed [`crate::NetworkMode`] every
    /// network-reachability call site reads instead of the raw config flag.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::NetworkMode;
    /// use deps_core::policy_config::NetworkConfig;
    ///
    /// let config = NetworkConfig::new().with_offline(true);
    /// assert_eq!(config.mode(), NetworkMode::Offline);
    /// ```
    #[must_use]
    pub fn mode(&self) -> crate::NetworkMode {
        crate::NetworkMode::from_offline_flag(self.offline)
    }
}

/// SPDX allow-list/deny-list policy for the license-policy diagnostic (issue #661, spec 010
/// Phase 2).
///
/// Both lists are independently optional; an empty/default policy produces no diagnostics.
/// Not parse-affecting (see `deps-lsp::config::reparse_scope`): a change here is picked up
/// the next time diagnostics are pulled, without forcing a document reparse, since policy
/// evaluation reads the current config fresh on every diagnostics request rather than being
/// baked into parse-time state.
///
/// # Defaults
///
/// - `allow`: `[]`
/// - `deny`: `[]`
///
/// # Examples
///
/// ```
/// use deps_core::policy_config::LicensePolicyConfig;
///
/// let config = LicensePolicyConfig::default();
/// assert!(config.to_policy().is_empty());
/// ```
#[non_exhaustive]
#[derive(Debug, Clone, Deserialize, Default)]
pub struct LicensePolicyConfig {
    /// SPDX identifiers a dependency's license must include at least one of, when non-empty.
    #[serde(default, deserialize_with = "deserialize_spdx_list")]
    pub allow: Vec<String>,
    /// SPDX identifiers a dependency's license must not include any of.
    #[serde(default, deserialize_with = "deserialize_spdx_list")]
    pub deny: Vec<String>,
}

impl LicensePolicyConfig {
    /// Builds an empty allow/deny policy (mirrors [`Self::default`]).
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::policy_config::LicensePolicyConfig;
    ///
    /// let config = LicensePolicyConfig::new();
    /// assert!(config.allow.is_empty());
    /// ```
    #[must_use]
    pub const fn new() -> Self {
        Self {
            allow: Vec::new(),
            deny: Vec::new(),
        }
    }

    /// Overrides [`Self::allow`]. See [`Self::new`]. Takes `Vec<String>` rather than
    /// `impl Into<String>` — this field is a list, not a single string — mirroring
    /// `deps_core::ResolvedPackage::with_dependencies`'s existing precedent for a `Vec<String>`
    /// field, not this module's single-`String`-field setters (e.g.
    /// `deps-lsp::config::InlayHintsConfig::with_up_to_date_text`).
    #[must_use]
    pub fn with_allow(mut self, allow: Vec<String>) -> Self {
        self.allow = allow;
        self
    }

    /// Overrides [`Self::deny`]. See [`Self::new`] and [`Self::with_allow`]'s note on this
    /// setter's parameter type.
    #[must_use]
    pub fn with_deny(mut self, deny: Vec<String>) -> Self {
        self.deny = deny;
        self
    }

    /// Converts this LSP-facing config into the `deps-core` policy threaded through
    /// [`crate::licenses::evaluate`].
    ///
    /// Both fields already went through `deserialize_spdx_list` at config-load time, so
    /// this never drops entries or logs a warning of its own — [`crate::LicensePolicy::new`]
    /// simply re-validates already-clean data, which is a no-op.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::policy_config::LicensePolicyConfig;
    ///
    /// let config = LicensePolicyConfig::new()
    ///     .with_allow(vec!["MIT".to_string()])
    ///     .with_deny(vec!["GPL-3.0".to_string()]);
    /// let policy = config.to_policy();
    /// assert_eq!(policy.allow, vec!["MIT".to_string()]);
    /// ```
    #[must_use]
    pub fn to_policy(&self) -> crate::LicensePolicy {
        crate::LicensePolicy::new(self.allow.clone(), self.deny.clone())
    }
}

/// Configuration for the typosquat-similarity diagnostic (issue #1437, spec 071).
///
/// Controls whether a declared dependency is checked against deps.dev's
/// `GetSimilarlyNamedPackages` endpoint for a much-more-popular, similarly-named package —
/// a possible sign of a typo or a typosquat. Ships **disabled by default**: unlike
/// `supply_chain`/`diagnostics.vulnerabilities_enabled` (both opt-out), this signal is built
/// on an undocumented, v3alpha (no stability guarantee) similarity algorithm, so spec 071
/// §9 resolves it as opt-in only at launch, with default-on deferred to a separate future
/// issue once the endpoint has shown stability across releases.
///
/// # Defaults
///
/// - `enabled`: `false`
///
/// # Examples
///
/// ```
/// use deps_core::policy_config::TyposquatConfig;
///
/// let config = TyposquatConfig::default();
/// assert!(!config.enabled);
/// ```
#[non_exhaustive]
#[derive(Debug, Clone, Deserialize, Default)]
pub struct TyposquatConfig {
    /// Whether the typosquat-similarity diagnostic runs at all.
    #[serde(default)]
    pub enabled: bool,
}

impl TyposquatConfig {
    /// Builds the default (disabled) configuration (mirrors [`Self::default`]).
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::policy_config::TyposquatConfig;
    ///
    /// let config = TyposquatConfig::new();
    /// assert!(!config.enabled);
    /// ```
    #[must_use]
    pub const fn new() -> Self {
        Self { enabled: false }
    }

    /// Overrides [`Self::enabled`]. See [`Self::new`].
    #[must_use]
    pub const fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }
}

/// Configuration for deps.dev GOSSIP-sourced signals (issue #1456, spec 072).
///
/// Controls whether a document's declared dependencies are batch-checked against deps.dev's
/// `GetFindingsBatch`/`GetFindings` endpoints for Dynamic Cooldown and Low-Usage-Packages
/// findings. Ships **disabled by default**, structural twin of [`TyposquatConfig`] for the
/// identical reason: the per-document prefetch discloses every declared dependency's name to
/// deps.dev.
///
/// # Defaults
///
/// - `enabled`: `false`
///
/// # Examples
///
/// ```
/// use deps_core::policy_config::GossipConfig;
///
/// let config = GossipConfig::default();
/// assert!(!config.enabled);
/// ```
#[non_exhaustive]
#[derive(Debug, Clone, Deserialize, Default)]
pub struct GossipConfig {
    /// Whether GOSSIP-sourced cooldown/low-usage signals are fetched at all.
    #[serde(default)]
    pub enabled: bool,
}

impl GossipConfig {
    /// Builds the default (disabled) configuration (mirrors [`Self::default`]).
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::policy_config::GossipConfig;
    ///
    /// let config = GossipConfig::new();
    /// assert!(!config.enabled);
    /// ```
    #[must_use]
    pub const fn new() -> Self {
        Self { enabled: false }
    }

    /// Overrides [`Self::enabled`]. See [`Self::new`].
    #[must_use]
    pub const fn with_enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }
}

/// Custom deserializer for `LicensePolicyConfig`'s `allow`/`deny` lists: drops (and warns
/// about, via [`crate::licenses::filter_valid_spdx_ids`]) any entry that isn't
/// syntactically a plausible single SPDX identifier, exactly once at config-load time —
/// same "warn, never crash" contract as every other custom deserializer in this module (spec
/// 010 plan.md's "Invalid SPDX identifier in policy" decision: `initializationOptions` has no
/// document URI to anchor an LSP diagnostic to, so a log warning is the only feedback
/// channel).
fn deserialize_spdx_list<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = Vec::<String>::deserialize(deserializer)?;
    Ok(crate::licenses::filter_valid_spdx_ids(raw))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net_policy::AllowlistOutcome;

    #[test]
    fn test_checks_gate_requires_feature_enabled_and_online() {
        let mut policy = PolicyConfig::default();
        assert!(policy.osv_checks().is_active());
        assert!(!policy.typosquat_checks().is_active());
        assert!(!policy.gossip_checks().is_active());

        policy.typosquat.enabled = true;
        policy.gossip.enabled = true;
        assert!(policy.typosquat_checks().is_active());
        assert!(policy.gossip_checks().is_active());

        policy.network.offline = true;
        assert!(!policy.osv_checks().is_active());
        assert!(!policy.typosquat_checks().is_active());
        assert!(!policy.gossip_checks().is_active());
    }

    #[test]
    fn test_checks_activated_since_detects_offline_to_online_edge() {
        let mut policy = PolicyConfig::default();
        policy.typosquat.enabled = true;
        policy.network.offline = true;
        let offline = policy.typosquat_checks();
        policy.network.offline = false;
        let online = policy.typosquat_checks();

        assert!(online.activated_since(offline));
        assert!(!offline.activated_since(online));
        assert!(!online.activated_since(online));
        assert_eq!(online.state(), CheckState::Active);
    }

    #[test]
    fn test_atomic_toggle_round_trips_typed_values() {
        let toggle = AtomicToggle::new(UserProfileSources::Disabled);
        assert_eq!(toggle.get(), UserProfileSources::Disabled);
        toggle.set(UserProfileSources::Enabled);
        assert_eq!(toggle.get(), UserProfileSources::Enabled);

        let gate = AtomicToggle::new(PolicyConfig::default().gossip_checks());
        assert!(!gate.get().is_active());
        let mut policy = PolicyConfig::default();
        policy.gossip.enabled = true;
        gate.set(policy.gossip_checks());
        assert!(gate.get().is_active());
    }

    #[test]
    fn test_user_profile_sources_deserializes_from_bool() {
        let registries: RegistriesConfig =
            serde_json::from_str(r#"{"nuget_user_profile_sources": true}"#).unwrap();
        assert_eq!(
            registries.nuget_user_profile_sources,
            UserProfileSources::Enabled
        );
        let registries: RegistriesConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(
            registries.nuget_user_profile_sources,
            UserProfileSources::Disabled
        );
        assert!(serde_json::from_str::<UserProfileSources>(r#""enabled""#).is_err());
    }

    #[test]
    fn test_policy_config_defaults() {
        let policy = PolicyConfig::default();
        assert!(policy.diagnostics.vulnerabilities_enabled);
        assert!(!policy.network.offline);
        assert_eq!(
            policy.registries.workspace_registries,
            WorkspaceRegistriesSetting::PublicOnly
        );
    }

    #[test]
    fn test_workspace_registries_setting_deserializes_all_variants() {
        assert_eq!(
            serde_json::from_str::<WorkspaceRegistriesSetting>("\"off\"").unwrap(),
            WorkspaceRegistriesSetting::Off
        );
        assert_eq!(
            serde_json::from_str::<WorkspaceRegistriesSetting>("\"public_only\"").unwrap(),
            WorkspaceRegistriesSetting::PublicOnly
        );
        assert_eq!(
            serde_json::from_str::<WorkspaceRegistriesSetting>("\"all\"").unwrap(),
            WorkspaceRegistriesSetting::All
        );
    }

    /// #936: `RegistriesConfig`'s `#[derive(RedactingDebug)]`-generated `Debug` impl must
    /// redact a credential-shaped `gitlab_instance_host` while still identifying the host.
    #[test]
    fn test_registries_config_debug_redacts_gitlab_instance_host_credential() {
        let config = RegistriesConfig {
            gitlab_instance_host: "user:hunter2@gitlab.corp".to_string(),
            ..RegistriesConfig::default()
        };

        let section_debug = format!("{config:?}");
        assert!(!section_debug.contains("hunter2"), "{section_debug}");
        assert!(section_debug.contains("gitlab.corp"), "{section_debug}");
    }

    #[test]
    fn test_workspace_registries_setting_to_policy() {
        use crate::net_policy::WorkspaceRegistryAccess;

        assert_eq!(
            WorkspaceRegistriesSetting::Off.to_policy(),
            WorkspaceRegistryAccess::Off
        );
        assert_eq!(
            WorkspaceRegistriesSetting::PublicOnly.to_policy(),
            WorkspaceRegistryAccess::PublicOnly
        );
        assert_eq!(
            WorkspaceRegistriesSetting::All.to_policy(),
            WorkspaceRegistryAccess::All
        );
    }

    /// #1058 M1: `WorkspaceRegistryAccess::default()` (`net_policy.rs`) and
    /// `WorkspaceRegistriesSetting::default()` (this module) are two independent `#[default]`
    /// derives that must resolve to the same policy — `ServerState::new`'s
    /// `EcosystemRuntime::from_policy(&PolicyConfig::default())` relies on this equivalence to
    /// reproduce the same defaults its old hand-built `RegistryAccessPolicy::default()` call
    /// had. Nothing else catches the two drifting apart; this test does.
    #[test]
    fn test_workspace_registry_access_default_matches_workspace_registries_setting_default() {
        assert_eq!(
            crate::net_policy::WorkspaceRegistryAccess::default(),
            WorkspaceRegistriesSetting::default().to_policy()
        );
    }

    #[test]
    fn test_registries_config_resolve_normalizes_empty_gitlab_instance_host_to_none() {
        let resolved = RegistriesConfig::default().resolve(&AllowlistOutcome::Unset);
        assert_eq!(resolved.gitlab_instance_host, None);
        assert_eq!(
            resolved.nuget_user_profile_sources,
            UserProfileSources::Disabled
        );
    }

    #[test]
    fn test_workspace_registries_effect_matrix() {
        use WorkspaceRegistriesSetting::{All, Off, PublicOnly};

        let unset = AllowlistOutcome::Unset;
        let parsed = AllowlistOutcome::for_test(&["10.0.0.0/8"]);
        let invalid = AllowlistOutcome::invalid_for_test();

        for setting in [Off, PublicOnly] {
            for outcome in [&unset, &parsed, &invalid] {
                assert_eq!(
                    WorkspaceRegistriesEffect::of(setting, outcome),
                    WorkspaceRegistriesEffect::AsConfigured
                );
            }
        }
        assert_eq!(
            WorkspaceRegistriesEffect::of(All, &unset),
            WorkspaceRegistriesEffect::AllWithoutAllowlist
        );
        assert_eq!(
            WorkspaceRegistriesEffect::of(All, &parsed),
            WorkspaceRegistriesEffect::AsConfigured
        );
        assert_eq!(
            WorkspaceRegistriesEffect::of(All, &invalid),
            WorkspaceRegistriesEffect::AllWithInvalidAllowlist
        );
    }

    #[test]
    fn test_registries_config_resolve_carries_non_default_settings() {
        use crate::net_policy::WorkspaceRegistryAccess;

        let config = RegistriesConfig {
            workspace_registries: WorkspaceRegistriesSetting::All,
            nuget_user_profile_sources: UserProfileSources::Enabled,
            swift_keychain_credentials: KeychainCredentials::Enabled,
            swift_scm_to_registry: ScmToRegistry::Replace,
            gitlab_instance_host: "gitlab.corp".to_string(),
            gradle_remote_scripts: GradleRemoteScriptsSetting::IgnoreUnfetched,
        };

        let resolved = config.resolve(&AllowlistOutcome::for_test(&["10.0.0.0/8"]));
        assert_eq!(resolved.workspace_registries, WorkspaceRegistryAccess::All);
        assert_eq!(
            resolved.workspace_registries_effect,
            WorkspaceRegistriesEffect::AsConfigured
        );
        assert_eq!(
            resolved.nuget_user_profile_sources,
            UserProfileSources::Enabled
        );
        assert_eq!(
            resolved.swift_keychain_credentials,
            KeychainCredentials::Enabled
        );
        assert_eq!(resolved.swift_scm_to_registry, ScmToRegistry::Replace);
        assert_eq!(
            resolved.gitlab_instance_host.as_deref(),
            Some("gitlab.corp")
        );
        assert_eq!(
            resolved.gradle_remote_scripts,
            GradleRemoteScriptsSetting::IgnoreUnfetched
        );
    }

    #[test]
    fn test_diagnostics_config_sha_comment_mismatch_severity_default_and_override() {
        let default: DiagnosticsConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(default.sha_comment_mismatch_severity, Severity::Warning);
        assert_eq!(
            default.to_severities().sha_comment_mismatch,
            Severity::Warning
        );

        let config: DiagnosticsConfig =
            serde_json::from_str(r#"{ "sha_comment_mismatch_severity": 1 }"#).unwrap();
        assert_eq!(config.sha_comment_mismatch_severity, Severity::Error);
        assert_eq!(config.to_severities().sha_comment_mismatch, Severity::Error);
    }

    #[test]
    fn test_diagnostics_config_unknown_ref_severity_default_and_override() {
        let default: DiagnosticsConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(default.unknown_ref_severity, Severity::Warning);
        assert_eq!(default.to_severities().unknown_ref, Severity::Warning);

        let config: DiagnosticsConfig =
            serde_json::from_str(r#"{ "unknown_ref_severity": 4 }"#).unwrap();
        assert_eq!(config.unknown_ref_severity, Severity::Hint);
        assert_eq!(config.to_severities().unknown_ref, Severity::Hint);
    }

    #[test]
    fn test_diagnostics_config_deserialization() {
        let json = r#"{
            "outdated_severity": 1,
            "unknown_severity": 2,
            "yanked_severity": 2,
            "unsatisfiable_severity": 1,
            "deprecated_severity": 1
        }"#;

        let config: DiagnosticsConfig = serde_json::from_str(json).unwrap();
        assert_eq!(config.outdated_severity, Severity::Error);
        assert_eq!(config.unknown_severity, Severity::Warning);
        assert_eq!(config.yanked_severity, Severity::Warning);
        assert_eq!(config.unsatisfiable_severity, Severity::Error);
        assert_eq!(config.deprecated_severity, Severity::Error);
    }

    #[test]
    fn test_diagnostics_config_mutable_ref_pin_enabled_can_be_disabled() {
        let json = r#"{ "mutable_ref_pin_enabled": false }"#;
        let config: DiagnosticsConfig = serde_json::from_str(json).unwrap();
        assert!(!config.mutable_ref_pin_enabled);
    }

    #[test]
    fn test_diagnostics_config_suppress_parses_and_defaults_empty() {
        let default: DiagnosticsConfig = serde_json::from_str("{}").unwrap();
        assert!(default.suppress.is_empty());
        let config: DiagnosticsConfig = serde_json::from_str(
            r#"{"suppress":[{"package":"request","kinds":["deprecated","outdated"]}]}"#,
        )
        .unwrap();
        assert!(!config.suppress.is_empty());
        assert!(
            serde_json::from_str::<DiagnosticsConfig>(
                r#"{"suppress":[{"package":"request","kinds":["vulnerability"]}]}"#
            )
            .is_err()
        );
    }

    #[test]
    fn test_diff_ignores_suppress_changes() {
        let old = PolicyConfig::default();
        let mut new = PolicyConfig::default();
        new.diagnostics = new.diagnostics.with_suppress(
            serde_json::from_str(r#"[{"package":"x","kinds":["yanked"]}]"#).unwrap(),
        );
        assert_eq!(PolicyConfig::diff(&old, &new), PolicyConfigDiff::default());
    }

    #[test]
    fn test_diff_flags_native_cooldown_changes() {
        let old = PolicyConfig::default();
        let mut new = PolicyConfig::default();
        new.freshness.honor_native_cooldown = NativeCooldownMode::Ignore;
        assert_eq!(
            PolicyConfig::diff(&old, &new),
            PolicyConfigDiff {
                native_cooldown_changed: SettingChange::Changed,
                ..PolicyConfigDiff::default()
            }
        );
    }

    #[test]
    fn test_native_cooldown_mode_round_trips_through_an_atomic_toggle() {
        let toggle = AtomicToggle::new(NativeCooldownMode::Honor);
        assert_eq!(toggle.get(), NativeCooldownMode::Honor);
        toggle.set(NativeCooldownMode::Ignore);
        assert_eq!(toggle.get(), NativeCooldownMode::Ignore);
    }

    #[test]
    fn test_freshness_config_native_cooldown_deserialization() {
        let default: FreshnessConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(default.honor_native_cooldown, NativeCooldownMode::Honor);
        let off: FreshnessConfig =
            serde_json::from_str(r#"{"honor_native_cooldown":false}"#).unwrap();
        assert_eq!(off.honor_native_cooldown, NativeCooldownMode::Ignore);
        assert!(
            serde_json::from_str::<FreshnessConfig>(r#"{"honor_native_cooldown":"yes"}"#).is_err()
        );
    }

    #[test]
    fn test_diagnostics_config_vulnerabilities_enabled_can_be_disabled() {
        let json = r#"{ "vulnerabilities_enabled": false }"#;
        let config: DiagnosticsConfig = serde_json::from_str(json).unwrap();
        assert!(!config.vulnerabilities_enabled);
    }

    #[test]
    fn test_cache_config_deserialization() {
        let json = r#"{
            "enabled": false
        }"#;

        let config: CacheConfig = serde_json::from_str(json).unwrap();
        assert!(!config.enabled);
    }

    #[test]
    fn test_cache_config_with_enabled() {
        let config = CacheConfig::new().with_enabled(false);
        assert!(!config.enabled);
    }

    #[test]
    fn test_cache_config_defaults() {
        let config = CacheConfig::default();
        assert!(config.enabled);
        assert_eq!(config.fetch_timeout, FetchTimeout::DEFAULT);
        assert_eq!(config.fetch_timeout.as_secs(), 5);
        assert_eq!(config.max_concurrent_fetches, FetchConcurrency::DEFAULT);
        assert_eq!(config.max_concurrent_fetches.get(), 20);
    }

    #[test]
    fn test_cache_config_fetch_timeout_clamped() {
        for (raw, expected) in [(0, 1), (1, 1), (300, 300), (301, 300), (10_000, 300)] {
            let json = format!(r#"{{ "fetch_timeout_secs": {raw} }}"#);
            let config: CacheConfig = serde_json::from_str(&json).unwrap();
            assert_eq!(config.fetch_timeout.as_secs(), expected, "{raw}");
        }
    }

    #[test]
    fn test_cache_config_max_concurrent_fetches_clamped() {
        for (raw, expected) in [(0, 1), (1, 1), (100, 100), (101, 100), (100_000, 100)] {
            let json = format!(r#"{{ "max_concurrent_fetches": {raw} }}"#);
            let config: CacheConfig = serde_json::from_str(&json).unwrap();
            assert_eq!(config.max_concurrent_fetches.get(), expected, "{raw}");
        }
    }

    #[test]
    fn test_fetch_timeout_try_from_secs_boundaries() {
        assert_eq!(
            FetchTimeout::try_from_secs(0),
            Err(FetchLimitError::TimeoutOutOfRange { secs: 0 })
        );
        assert_eq!(FetchTimeout::try_from_secs(1), Ok(FetchTimeout::MIN));
        assert_eq!(FetchTimeout::try_from_secs(300), Ok(FetchTimeout::MAX));
        assert_eq!(
            FetchTimeout::try_from_secs(301),
            Err(FetchLimitError::TimeoutOutOfRange { secs: 301 })
        );
        assert_eq!(
            FetchTimeout::try_from_secs(u64::MAX),
            Err(FetchLimitError::TimeoutOutOfRange { secs: u64::MAX })
        );
    }

    #[test]
    fn test_fetch_concurrency_try_new_boundaries() {
        assert_eq!(
            FetchConcurrency::try_new(0),
            Err(FetchLimitError::ConcurrencyOutOfRange { count: 0 })
        );
        assert_eq!(FetchConcurrency::try_new(1), Ok(FetchConcurrency::MIN));
        assert_eq!(FetchConcurrency::try_new(100), Ok(FetchConcurrency::MAX));
        assert_eq!(
            FetchConcurrency::try_new(101),
            Err(FetchLimitError::ConcurrencyOutOfRange { count: 101 })
        );
        assert_eq!(
            FetchConcurrency::try_new(usize::MAX),
            Err(FetchLimitError::ConcurrencyOutOfRange { count: usize::MAX })
        );
    }

    #[test]
    fn test_fetch_limit_defaults_are_inside_their_ranges() {
        assert_eq!(
            FetchTimeout::try_from_secs(FetchTimeout::DEFAULT.as_secs()),
            Ok(FetchTimeout::DEFAULT)
        );
        assert_eq!(
            FetchConcurrency::try_new(FetchConcurrency::DEFAULT.get()),
            Ok(FetchConcurrency::DEFAULT)
        );
    }

    #[test]
    fn test_freshness_config_defaults() {
        let config = FreshnessConfig::default();
        assert!(config.enabled);
        assert_eq!(config.cooldown_secs, crate::DEFAULT_COOLDOWN_SECS);
    }

    #[test]
    fn test_freshness_config_cooldown_clamped() {
        let json = r#"{ "cooldown_secs": 99999999 }"#;
        let config: FreshnessConfig = serde_json::from_str(json).unwrap();
        assert_eq!(config.cooldown_secs, MAX_COOLDOWN_SECS);
    }

    #[test]
    fn test_supply_chain_config_defaults() {
        assert!(SupplyChainConfig::default().enabled);
    }

    #[test]
    fn test_supply_chain_config_with_enabled() {
        assert!(!SupplyChainConfig::new().with_enabled(false).enabled);
    }

    #[test]
    fn test_network_config_defaults() {
        assert!(!NetworkConfig::default().offline);
    }

    #[test]
    fn test_network_config_with_offline() {
        assert!(NetworkConfig::new().with_offline(true).offline);
    }

    #[test]
    fn test_gossip_config_defaults() {
        assert!(!GossipConfig::default().enabled);
    }

    #[test]
    fn test_gossip_config_with_enabled() {
        assert!(GossipConfig::new().with_enabled(true).enabled);
    }

    /// Regression for plan.md M12: a partial `{"gossip":{}}` section (missing `enabled`)
    /// must parse successfully rather than failing the whole config reload — the exact bug
    /// a missing `#[serde(default)]` on `enabled` would cause.
    #[test]
    fn test_gossip_config_partial_object_parses() {
        let config: PolicyConfig = serde_json::from_str(r#"{"gossip": {}}"#).unwrap();
        assert!(!config.gossip.enabled);
    }

    #[test]
    fn test_policy_config_diff_no_change_returns_all_false() {
        let old = PolicyConfig::default();
        let new = PolicyConfig::default();
        assert_eq!(PolicyConfig::diff(&old, &new), PolicyConfigDiff::default());
    }

    #[test]
    fn test_policy_config_diff_workspace_registries_change() {
        let old = PolicyConfig::default();
        let mut new = PolicyConfig::default();
        new.registries.workspace_registries = WorkspaceRegistriesSetting::Off;

        let diff = PolicyConfig::diff(&old, &new);
        assert!(diff.workspace_registries_changed.is_changed());
        assert!(!diff.nuget_user_profile_sources_changed.is_changed());
        assert!(!diff.gitlab_instance_host_changed.is_changed());
    }

    #[test]
    fn test_policy_config_diff_nuget_user_profile_sources_change() {
        let old = PolicyConfig::default();
        let mut new = PolicyConfig::default();
        new.registries.nuget_user_profile_sources = UserProfileSources::Enabled;

        let diff = PolicyConfig::diff(&old, &new);
        assert!(!diff.workspace_registries_changed.is_changed());
        assert!(diff.nuget_user_profile_sources_changed.is_changed());
        assert!(!diff.gitlab_instance_host_changed.is_changed());
    }

    #[test]
    fn test_policy_config_diff_swift_keychain_credentials_change() {
        let old = PolicyConfig::default();
        let mut new = PolicyConfig::default();
        new.registries.swift_keychain_credentials = KeychainCredentials::Enabled;

        let diff = PolicyConfig::diff(&old, &new);
        assert!(diff.swift_keychain_credentials_changed.is_changed());
        assert!(!diff.nuget_user_profile_sources_changed.is_changed());
        assert!(!diff.workspace_registries_changed.is_changed());
        assert!(!diff.gitlab_instance_host_changed.is_changed());
        assert!(
            !PolicyConfig::diff(&new, &new)
                .swift_keychain_credentials_changed
                .is_changed()
        );
    }

    #[test]
    fn test_registries_config_parses_keychain_setting_and_rejects_unknown_value() {
        let config: RegistriesConfig =
            serde_json::from_str(r#"{"swift_keychain_credentials": "enabled"}"#).unwrap();
        assert_eq!(
            config.swift_keychain_credentials,
            KeychainCredentials::Enabled
        );
        assert_eq!(
            RegistriesConfig::default().swift_keychain_credentials,
            KeychainCredentials::Disabled
        );
        assert!(
            serde_json::from_str::<RegistriesConfig>(r#"{"swift_keychain_credentials": "yes"}"#)
                .is_err()
        );
    }

    #[test]
    fn test_policy_config_diff_swift_scm_to_registry_change() {
        let old = PolicyConfig::default();
        let mut new = PolicyConfig::default();
        new.registries.swift_scm_to_registry = ScmToRegistry::Replace;

        let diff = PolicyConfig::diff(&old, &new);
        assert!(diff.swift_scm_to_registry_changed.is_changed());
        assert!(!diff.swift_keychain_credentials_changed.is_changed());
        assert!(!diff.workspace_registries_changed.is_changed());
        assert!(
            !PolicyConfig::diff(&new, &new)
                .swift_scm_to_registry_changed
                .is_changed()
        );
    }

    #[test]
    fn test_registries_config_parses_scm_to_registry_and_rejects_unknown_value() {
        let config: RegistriesConfig =
            serde_json::from_str(r#"{"swift_scm_to_registry": "replace"}"#).unwrap();
        assert_eq!(config.swift_scm_to_registry, ScmToRegistry::Replace);
        assert_eq!(
            RegistriesConfig::default().swift_scm_to_registry,
            ScmToRegistry::Disabled
        );
        for bad in [r#""use_identity""#, r#""yes""#, "true"] {
            let json = format!(r#"{{"swift_scm_to_registry": {bad}}}"#);
            assert!(
                serde_json::from_str::<RegistriesConfig>(&json).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn test_policy_config_diff_gitlab_instance_host_change() {
        let old = PolicyConfig::default();
        let mut new = PolicyConfig::default();
        new.registries.gitlab_instance_host = "gitlab.corp".to_string();

        let diff = PolicyConfig::diff(&old, &new);
        assert!(!diff.workspace_registries_changed.is_changed());
        assert!(!diff.nuget_user_profile_sources_changed.is_changed());
        assert!(diff.gitlab_instance_host_changed.is_changed());
    }

    /// A non-registries change (issue #1064) must not surface in the diff at all — this is the
    /// same "not parse-affecting" set `reparse_scope` already ignored before this PR.
    #[test]
    fn test_policy_config_diff_non_registries_change_returns_all_false() {
        let old = PolicyConfig::default();
        let mut new = PolicyConfig::default();
        new.network.offline = true;
        new.freshness.cooldown_secs = 60;

        assert_eq!(PolicyConfig::diff(&old, &new), PolicyConfigDiff::default());
    }

    #[test]
    fn test_license_policy_config_invalid_spdx_dropped() {
        let json = r#"{ "allow": ["MIT", "not a valid spdx id!!"] }"#;
        let config: LicensePolicyConfig = serde_json::from_str(json).unwrap();
        assert_eq!(config.allow, vec!["MIT".to_string()]);
    }

    crate::debug_redaction_conformance!(
        test_registry_runtime_settings_debug_redacts_credentials,
        1,
        RegistryRuntimeSettings {
            workspace_registries: crate::net_policy::WorkspaceRegistryAccess::PublicOnly,
            workspace_registries_effect: WorkspaceRegistriesEffect::AsConfigured,
            nuget_user_profile_sources: UserProfileSources::Disabled,
            swift_keychain_credentials: KeychainCredentials::Disabled,
            swift_scm_to_registry: ScmToRegistry::Disabled,
            gitlab_instance_host: Some(crate::conformance::CREDENTIAL_PROBE_URL.to_string()),
            gradle_remote_scripts: GradleRemoteScriptsSetting::FailClosed,
        },
    );

    #[test]
    fn test_policy_config_diff_gradle_remote_scripts_change() {
        let old = PolicyConfig::default();
        let mut new = PolicyConfig::default();
        new.registries.gradle_remote_scripts = GradleRemoteScriptsSetting::IgnoreUnfetched;

        let diff = PolicyConfig::diff(&old, &new);
        assert!(diff.gradle_remote_scripts_changed.is_changed());
        assert!(!diff.workspace_registries_changed.is_changed());
        assert!(
            !PolicyConfig::diff(&new, &new)
                .gradle_remote_scripts_changed
                .is_changed()
        );
    }

    #[test]
    fn test_registries_config_parses_gradle_remote_scripts_and_rejects_unknown_value() {
        let config: RegistriesConfig =
            serde_json::from_str(r#"{"gradle_remote_scripts": "ignore_unfetched"}"#).unwrap();
        assert_eq!(
            config.gradle_remote_scripts,
            GradleRemoteScriptsSetting::IgnoreUnfetched
        );
        assert_eq!(
            RegistriesConfig::default().gradle_remote_scripts,
            GradleRemoteScriptsSetting::FailClosed
        );
        for bad in [r#""allow""#, r#""yes""#, "true"] {
            let json = format!(r#"{{"gradle_remote_scripts": {bad}}}"#);
            assert!(
                serde_json::from_str::<RegistriesConfig>(&json).is_err(),
                "{bad}"
            );
        }
    }
}
