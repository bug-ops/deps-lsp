//! Command-line argument surface for the `deps-cli` binary.

use crate::report::FailOnToken;
use crate::walk::{GitignorePolicy, SymlinkPolicy};
use clap::{Parser, Subcommand, ValueEnum};
use deps_core::policy_config::CachePersistence;
use std::path::PathBuf;

/// Upper bound on a `--cooldown` value, [`deps_core::policy_config::MAX_COOLDOWN`] — the
/// clamp on `cooldown_secs` — so a CLI-supplied override can never exceed what a
/// `deps.toml`-supplied one could.
const MAX_COOLDOWN_SECS: u64 = deps_core::policy_config::MAX_COOLDOWN.as_secs();

/// `deps-cli`: dependency-health checks for CI, pre-commit hooks, and shell workflows.
///
/// # Examples
///
/// ```
/// use clap::Parser;
/// use deps_cli::cli::{Cli, Command};
///
/// let cli = Cli::parse_from(["deps-cli", "check", "Cargo.toml"]);
/// let Command::Check(args) = cli.command else {
///     unreachable!()
/// };
/// assert_eq!(args.paths, vec![std::path::PathBuf::from("Cargo.toml")]);
/// ```
#[derive(Debug, Parser)]
#[command(
    name = "deps-cli",
    version,
    about = "Dependency-health checks for CI, pre-commit hooks, and shell workflows",
    // Without this clap prints the whole doc comment, examples included (#2571).
    long_about = None
)]
pub struct Cli {
    /// The subcommand to run.
    #[command(subcommand)]
    pub command: Command,
}

/// Top-level `deps-cli` subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Walk PATH(s), classify every discovered manifest's dependencies through the same
    /// pipeline `deps-lsp` uses, and report findings.
    Check(CheckArgs),
    /// Plan and write back version-requirement edits for one manifest's outdated or
    /// vulnerable dependencies.
    // Spec 068, #1329.
    Update(UpdateArgs),
}

/// Output format for a `check` run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    /// Human-readable table, grouped by file then severity (the default).
    Table,
    /// Versioned JSON document.
    Json,
    /// SARIF 2.1.0 document, for GitHub code scanning and other SARIF consumers.
    Sarif,
}

/// Arguments for `deps-cli check`.
#[derive(Debug, Parser)]
pub struct CheckArgs {
    /// Paths to walk. Defaults to the current directory when empty.
    pub paths: Vec<PathBuf>,

    /// Output format.
    #[arg(long, value_enum, default_value_t = OutputFormat::Table)]
    pub format: OutputFormat,

    /// Comma-separated categories that make the run exit with code 1: `outdated`, `yanked`,
    /// `vulnerable`, `unsatisfiable`, `mutable-ref`, `sha-comment-mismatch`, `unknown-ref`,
    /// `license`, `deprecated`, `quarantined`, `other`.
    /// Defaults to `vulnerable,yanked,unsatisfiable,quarantined` when omitted; an explicit
    /// value replaces that default. `sha-comment-mismatch` selects SHA pins whose version
    /// comment is not confirmed by the repository's tag index. `unknown-ref` selects tag pins
    /// whose ref is neither a published tag nor a branch of the repository (a full release
    /// no tag matches, or a partial tag such as `v40` that is not a branch either); branch
    /// existence is probed against the GitHub/GitLab API, so set `GITHUB_TOKEN`/`GITLAB_TOKEN`
    /// in CI to avoid probes being skipped on the anonymous rate budget. `other`
    /// covers every finding matching none of the ten specific categories, including informational notices:
    /// offline, skipped lookups for manifests without a lock file, unresolved GitLab hosts,
    /// dependency-ceiling and registry-fetch failures. It therefore fails any manifest
    /// without a lock file and every `--offline` run.
    ///
    /// `unchecked` is a strict, additive run-level gate: the run also exits 1 when
    /// vulnerability data was not checked for at least one dependency (an unverified registry
    /// mirror or custom source, including a PyPI extra, supplemental or named index, an
    /// additive NuGet feed, a Bundler `source` mirror and a Composer mirror replacing
    /// Packagist; an incomplete or failed scan, a dependency missing from an existing lock
    /// file, or a dependency whose satisfying lock-file entries were not all scanned even
    /// though some already carry advisories; a Gradle dependency bound to a repository whose
    /// location cannot be determined or to the local Maven cache; a dependency bound to a private
    /// registry; or a declaration that was not checked: unreadable, importing an unchecked
    /// file, or replaced by a workspace file), or when vulnerability scanning is
    /// disabled in the config. Git, path and URL dependencies are not counted, nor are GitLab
    /// CI and pre-commit sources, which have no advisory data. It adds to the
    /// categories rather than replacing them: `--fail-on unchecked` keeps the default
    /// `vulnerable,yanked,unsatisfiable,quarantined`, and `--fail-on outdated,unchecked` fails on `outdated`
    /// plus the gate. It cannot be combined with `--offline`, which checks nothing (exit 2).
    // The default list is FR-010.
    #[arg(long, value_delimiter = ',')]
    pub fail_on: Vec<FailOnToken>,

    /// Serve only already-cached registry data; never make a new outbound request.
    #[arg(long)]
    pub offline: bool,

    /// Where registry responses are kept: `disk` also reuses them across runs for up to 10
    /// minutes after their last validation, `memory` touches no cache directory. Overrides
    /// `cache.persistence`.
    #[arg(long, value_enum)]
    pub cache_persistence: Option<CachePersistenceArg>,

    /// Overrides `freshness.cooldown_secs` for this run. Accepts a bare number of seconds
    /// or a suffixed duration (`30m`, `12h`, `3d`).
    #[arg(long, value_parser = parse_cooldown)]
    pub cooldown: Option<u64>,

    /// Path to a `deps.toml` config file. Defaults to `./deps.toml` when present, and to
    /// built-in defaults otherwise.
    #[arg(long)]
    pub config: Option<PathBuf>,

    /// Restore `.gitignore`/`.ignore` awareness during the walk (`git`'s own default
    /// behavior). `check` does not respect either by default: as a CI
    /// security gate (`git checkout && deps-cli check .` against an untrusted fork PR), both
    /// files are attacker-controlled input, and a one-line addition to either would otherwise
    /// silently remove a manifest from the scan with no warning and exit code 0. Pass this
    /// flag only when scanning a target you trust as much as your own `deps.toml`.
    // #1109.
    #[arg(long)]
    pub respect_gitignore: bool,

    /// Follow symlinks during the directory walk and resolve a symlinked manifest's target for
    /// scanning. A symlink whose resolved, canonicalized target falls outside the
    /// walked root is never followed regardless of this flag. When this flag is not passed (the
    /// default), a symlink to a manifest-shaped file is still detected and reported via a warning
    /// (non-zero exit code), it is simply not resolved and scanned.
    // #1112.
    #[arg(long)]
    pub follow_symlinks: bool,

    /// Path to an operator-owned advisory exemption file (`[[advisory]]` entries with `id`,
    /// `reason` and optional `expires`). Never discovered automatically and never read from
    /// `deps.toml`. A missing or malformed file exits 2. Exempted advisories are replaced by an
    /// informational notice per dependency (`--fail-on other` still fails on it);
    /// confirmed-malware advisories cannot be exempted. When scanning an untrusted pull
    /// request (`pull_request_target`, fork PRs), keep this file outside the checked-out tree.
    #[arg(long, value_name = "PATH")]
    pub advisory_exemptions: Option<PathBuf>,
}

impl CheckArgs {
    /// The paths to walk: [`Self::paths`] verbatim, or the current directory when empty
    /// (FR-001).
    ///
    /// # Examples
    ///
    /// ```
    /// use clap::Parser;
    /// use deps_cli::cli::{Cli, Command};
    ///
    /// let cli = Cli::parse_from(["deps-cli", "check"]);
    /// let Command::Check(args) = cli.command else {
    ///     unreachable!()
    /// };
    /// assert_eq!(args.walk_paths(), vec![std::path::PathBuf::from(".")]);
    /// ```
    #[must_use]
    pub fn walk_paths(&self) -> Vec<PathBuf> {
        if self.paths.is_empty() {
            vec![PathBuf::from(".")]
        } else {
            self.paths.clone()
        }
    }

    /// [`Self::respect_gitignore`] translated to [`GitignorePolicy`] — the transposition-proof
    /// type `walk::walk` and `run_check` take, so a `bool` never has to travel past this point.
    #[must_use]
    pub fn gitignore_policy(&self) -> GitignorePolicy {
        if self.respect_gitignore {
            GitignorePolicy::Respect
        } else {
            GitignorePolicy::Ignore
        }
    }

    /// [`Self::follow_symlinks`] translated to [`SymlinkPolicy`] — the transposition-proof
    /// type `walk::walk` and `run_check` take, so a `bool` never has to travel past this point.
    #[must_use]
    pub fn symlink_policy(&self) -> SymlinkPolicy {
        if self.follow_symlinks {
            SymlinkPolicy::Follow
        } else {
            SymlinkPolicy::Skip
        }
    }
}

/// The `--cache-persistence` value, kept apart from [`CachePersistence`] so `deps-core` needs no
/// `clap`.
///
/// # Examples
///
/// ```
/// use deps_cli::cli::CachePersistenceArg;
/// use deps_core::policy_config::CachePersistence;
///
/// assert_eq!(
///     CachePersistence::from(CachePersistenceArg::Memory),
///     CachePersistence::Memory
/// );
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CachePersistenceArg {
    /// Keep registry responses in process memory only.
    Memory,
    /// Also keep them in the per-user cache directory.
    Disk,
}

impl From<CachePersistenceArg> for CachePersistence {
    fn from(value: CachePersistenceArg) -> Self {
        match value {
            CachePersistenceArg::Memory => Self::Memory,
            CachePersistenceArg::Disk => Self::Disk,
        }
    }
}

/// Output format for an `update` run.
///
/// A separate enum from [`OutputFormat`] (not `sarif`-capable, per NFR-005's "duplicate,
/// don't share" precedent): `update` has no diagnostic-finding concept for SARIF to
/// describe, so accepting `--format sarif` only to reject it at runtime would be a worse UX
/// than never accepting it syntactically at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum UpdateOutputFormat {
    /// Human-readable table, one line per item (the default).
    Table,
    /// Versioned JSON document.
    Json,
}

/// The semver levels `deps-cli update --only` writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum UpdateOnly {
    /// Patch updates only.
    Patch,
    /// Minor and patch updates.
    Minor,
    /// Major updates only.
    Major,
}

impl UpdateOnly {
    /// The planner scope this flag value selects.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_cli::cli::UpdateOnly;
    /// use deps_core::edit::UpdateScope;
    ///
    /// assert_eq!(UpdateOnly::Minor.scope(), UpdateScope::MinorAndPatch);
    /// ```
    #[must_use]
    pub const fn scope(self) -> deps_core::edit::UpdateScope {
        match self {
            Self::Patch => deps_core::edit::UpdateScope::Patch,
            Self::Minor => deps_core::edit::UpdateScope::MinorAndPatch,
            Self::Major => deps_core::edit::UpdateScope::Major,
        }
    }
}

/// Arguments for `deps-cli update`.
// Spec 068, #1329. `--config`/`--offline`/`--cooldown` are duplicated from `CheckArgs` rather
// than shared via a flattened `CommonArgs` (NFR-005), which keeps the public field layout and
// clap surface of `CheckArgs` untouched. No `--respect-gitignore`/`--follow-symlinks`: an
// explicitly named manifest path is already an explicit choice.
#[derive(Debug, Parser)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each field is an independent command-line switch clap parses as a flag"
)]
pub struct UpdateArgs {
    /// The single manifest to update. A directory, a glob expanding to more than one path,
    /// or a path no ecosystem recognizes is an execution error.
    // FR-002.
    pub manifest: PathBuf,

    /// Narrows the update set to only the named dependencies (repeatable). Names are compared
    /// the way the manifest's ecosystem compares them.
    // FR-005: `formatter.normalize_package_name` on both sides.
    #[arg(long, action = clap::ArgAction::Append)]
    pub package: Vec<String>,

    /// Updates only dependencies with known vulnerabilities, to the version that fixes them
    /// rather than the latest one, and overrides every `[update].ignore` rule. A registry that
    /// does not report yanked releases cannot be checked for them, so such a dependency can be
    /// reported `applied` although its yanked status is unknown.
    // FR-008 through FR-015; the yank limitation is FR-013.
    #[arg(long)]
    pub security_only: bool,

    /// Writes only updates of this size: `patch`, `minor` (minor and patch) or `major`. An
    /// update whose size cannot be determined, because no in-use version resolved for its
    /// requirement, is left out and reported.
    #[arg(long, value_enum, conflicts_with = "security_only")]
    pub only: Option<UpdateOnly>,

    /// Plans and reports without writing the manifest.
    #[arg(long)]
    pub dry_run: bool,

    /// Output format.
    #[arg(long, value_enum, default_value_t = UpdateOutputFormat::Table)]
    pub format: UpdateOutputFormat,

    /// Path to a `deps.toml` config file, the only way `[update].ignore` rules are loaded:
    /// `update` never discovers a `deps.toml` on its own.
    // FR-007.
    #[arg(long)]
    pub config: Option<PathBuf>,

    /// Serve only already-cached registry data; never make a new outbound request.
    #[arg(long)]
    pub offline: bool,

    /// Where registry responses are kept: `disk` also reuses them across runs for up to 10
    /// minutes after their last validation, `memory` touches no cache directory. Overrides
    /// `cache.persistence`.
    #[arg(long, value_enum)]
    pub cache_persistence: Option<CachePersistenceArg>,

    /// Overrides `freshness.cooldown_secs` for this run. Accepts a bare number of seconds
    /// or a suffixed duration (`30m`, `12h`, `3d`). No effect under `--security-only`.
    // FR-014.
    #[arg(long, value_parser = parse_cooldown)]
    pub cooldown: Option<u64>,

    /// Whether to regenerate the lockfile with the ecosystem's own tool after the manifest
    /// edit (`skip` leaves it alone).
    #[arg(long, value_enum, default_value_t)]
    pub lockfile: crate::update::regen::LockfileMode,

    /// Commits the update on a `deps-cli/...` branch, pushes it and opens a pull or merge
    /// request with `gh` or `glab`. Requires `--lockfile regenerate`.
    #[arg(long, value_enum, conflicts_with_all = ["dry_run", "offline"])]
    pub open_pr: Option<crate::update::pr::PrHost>,

    /// After opening the request, closes this author's open `deps-cli/...` requests that it
    /// supersedes (same manifest, group and mode; one commit; every target at or below the new
    /// one). Requires `--open-pr`.
    #[arg(long, requires = "open_pr")]
    pub close_superseded: bool,

    /// Restricts the update to the named `[update.groups.<name>]` group of `--config`.
    #[arg(long, requires = "config", conflicts_with = "security_only")]
    pub group: Option<crate::config::GroupName>,
}

/// Parses a `--cooldown` value into a clamped second count.
///
/// Accepts a bare integer (seconds) or an integer suffixed with `s`/`m`/`h`/`d`. Clamped to
/// `MAX_COOLDOWN_SECS` so a CLI override can never exceed `deps.toml`'s own bound.
///
/// # Examples
///
/// ```
/// use deps_cli::cli::parse_cooldown;
///
/// assert_eq!(parse_cooldown("3600").unwrap(), 3600);
/// assert_eq!(parse_cooldown("1h").unwrap(), 3600);
/// assert_eq!(parse_cooldown("3d").unwrap(), 3 * 24 * 60 * 60);
/// assert!(parse_cooldown("nonsense").is_err());
/// ```
///
/// # Errors
///
/// Returns a human-readable message when `input` is empty, has a non-numeric magnitude, or
/// uses an unrecognized unit suffix.
pub fn parse_cooldown(input: &str) -> Result<u64, String> {
    let trimmed = input.trim();
    let Some(last) = trimmed.chars().last() else {
        return Err("cooldown must not be empty".to_string());
    };

    let (digits, unit) = if last.is_ascii_alphabetic() {
        let prefix_len = trimmed.len() - last.len_utf8();
        let digits = trimmed.get(..prefix_len).unwrap_or_default();
        (digits, last.to_ascii_lowercase())
    } else {
        (trimmed, 's')
    };

    let value: u64 = digits
        .parse()
        .map_err(|_| format!("invalid cooldown duration: {input:?}"))?;

    let seconds = match unit {
        's' => Some(value),
        'm' => value.checked_mul(60),
        'h' => value.checked_mul(3_600),
        'd' => value.checked_mul(86_400),
        other => {
            return Err(format!(
                "unknown cooldown unit '{other}' (expected s, m, h, or d)"
            ));
        }
    }
    .ok_or_else(|| format!("cooldown duration overflowed: {input:?}"))?;

    Ok(seconds.min(MAX_COOLDOWN_SECS))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::Category;

    #[test]
    fn long_help_omits_the_rustdoc_examples() {
        let help = <Cli as clap::CommandFactory>::command()
            .render_long_help()
            .to_string();

        assert!(help.starts_with("Dependency-health checks"), "{help}");
        assert!(!help.contains("# Examples"), "{help}");
    }

    /// #2654: help is written for users of the command, at every level of it.
    #[test]
    fn long_help_of_every_command_holds_no_internal_references() {
        fn assert_user_facing(command: &mut clap::Command) {
            let help = command.render_long_help().to_string();
            for word in ["FR-", "NFR-", "recommended_fix", "normalize_package_name"] {
                assert!(!help.contains(word), "{word}: {help}");
            }
            for prefix in ["#", "spec "] {
                let numbered = help
                    .split(prefix)
                    .skip(1)
                    .any(|rest| rest.starts_with(|c: char| c.is_ascii_digit()));
                assert!(!numbered, "{prefix}<number>: {help}");
            }
            // Lowercase snake_case reads as a code name; these two are names a user writes.
            let identifiers = help
                .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .filter(|word| word.contains('_') && !word.chars().any(|c| c.is_ascii_uppercase()));
            for identifier in identifiers {
                assert!(
                    ["cooldown_secs", "pull_request_target"].contains(&identifier),
                    "{identifier}: {help}"
                );
            }
            command.get_subcommands_mut().for_each(assert_user_facing);
        }

        let mut command = <Cli as clap::CommandFactory>::command();
        command.build();
        assert_user_facing(&mut command);
    }

    #[test]
    fn test_walk_paths_defaults_to_current_directory() {
        let cli = Cli::parse_from(["deps-cli", "check"]);
        let Command::Check(args) = cli.command else {
            unreachable!()
        };
        assert_eq!(args.walk_paths(), vec![PathBuf::from(".")]);
    }

    #[test]
    fn test_walk_paths_keeps_explicit_paths() {
        let cli = Cli::parse_from(["deps-cli", "check", "a/Cargo.toml", "b/package.json"]);
        let Command::Check(args) = cli.command else {
            unreachable!()
        };
        assert_eq!(
            args.walk_paths(),
            vec![
                PathBuf::from("a/Cargo.toml"),
                PathBuf::from("b/package.json")
            ]
        );
    }

    #[test]
    fn test_fail_on_parses_valid_category_list() {
        let cli = Cli::parse_from(["deps-cli", "check", "--fail-on", "vulnerable,license"]);
        let Command::Check(args) = cli.command else {
            unreachable!()
        };
        assert_eq!(
            args.fail_on,
            vec![
                FailOnToken::Category(Category::Vulnerable),
                FailOnToken::Category(Category::License)
            ]
        );
    }

    #[test]
    fn test_fail_on_mutable_ref_token_matches_fr009() {
        let cli = Cli::parse_from(["deps-cli", "check", "--fail-on", "mutable-ref"]);
        let Command::Check(args) = cli.command else {
            unreachable!()
        };
        assert_eq!(
            args.fail_on,
            vec![FailOnToken::Category(Category::MutableRefPin)]
        );
    }

    #[test]
    fn test_fail_on_other_token_is_accepted() {
        let cli = Cli::parse_from(["deps-cli", "check", "--fail-on", "vulnerable,other"]);
        let Command::Check(args) = cli.command else {
            unreachable!()
        };
        assert_eq!(
            args.fail_on,
            vec![
                FailOnToken::Category(Category::Vulnerable),
                FailOnToken::Category(Category::Other)
            ]
        );
    }

    #[test]
    fn test_fail_on_unchecked_token_is_accepted_alone_and_in_a_list() {
        let cli = Cli::parse_from(["deps-cli", "check", "--fail-on", "unchecked"]);
        let Command::Check(args) = cli.command else {
            unreachable!()
        };
        assert_eq!(args.fail_on, vec![FailOnToken::Unchecked]);

        let cli = Cli::parse_from(["deps-cli", "check", "--fail-on", "outdated,unchecked"]);
        let Command::Check(args) = cli.command else {
            unreachable!()
        };
        assert_eq!(
            args.fail_on,
            vec![
                FailOnToken::Category(Category::Outdated),
                FailOnToken::Unchecked
            ]
        );
    }

    #[test]
    fn test_fail_on_rejects_unknown_category() {
        let result = Cli::try_parse_from(["deps-cli", "check", "--fail-on", "not-a-category"]);
        assert!(result.is_err());
    }

    #[test]
    fn test_format_defaults_to_table() {
        let cli = Cli::parse_from(["deps-cli", "check"]);
        let Command::Check(args) = cli.command else {
            unreachable!()
        };
        assert_eq!(args.format, OutputFormat::Table);
    }

    #[test]
    fn test_format_json_parses() {
        let cli = Cli::parse_from(["deps-cli", "check", "--format", "json"]);
        let Command::Check(args) = cli.command else {
            unreachable!()
        };
        assert_eq!(args.format, OutputFormat::Json);
    }

    #[test]
    fn test_format_sarif_parses() {
        let cli = Cli::parse_from(["deps-cli", "check", "--format", "sarif"]);
        let Command::Check(args) = cli.command else {
            unreachable!()
        };
        assert_eq!(args.format, OutputFormat::Sarif);
    }

    #[test]
    fn test_parse_cooldown_bare_seconds() {
        assert_eq!(parse_cooldown("42").unwrap(), 42);
    }

    #[test]
    fn test_parse_cooldown_suffixed_units() {
        assert_eq!(parse_cooldown("30m").unwrap(), 1_800);
        assert_eq!(parse_cooldown("2h").unwrap(), 7_200);
        assert_eq!(parse_cooldown("1d").unwrap(), 86_400);
    }

    #[test]
    fn test_parse_cooldown_clamps_to_thirty_days() {
        assert_eq!(parse_cooldown("999d").unwrap(), MAX_COOLDOWN_SECS);
    }

    #[test]
    fn test_parse_cooldown_rejects_empty() {
        assert!(parse_cooldown("").is_err());
    }

    #[test]
    fn test_parse_cooldown_rejects_unknown_unit() {
        assert!(parse_cooldown("5x").is_err());
    }

    #[test]
    fn test_parse_cooldown_rejects_non_numeric() {
        assert!(parse_cooldown("abc").is_err());
    }

    // --- Command::Update (spec 068, T008) ---

    #[test]
    fn test_update_no_flags_parses_and_reaches_command_update() {
        let cli = Cli::parse_from(["deps-cli", "update", "Cargo.toml"]);
        let Command::Update(args) = cli.command else {
            unreachable!()
        };
        assert_eq!(args.manifest, PathBuf::from("Cargo.toml"));
        assert!(args.package.is_empty());
        assert!(!args.security_only);
        assert!(!args.dry_run);
        assert_eq!(args.format, UpdateOutputFormat::Table);
        assert!(args.config.is_none());
        assert!(!args.offline);
        assert!(args.cooldown.is_none());
    }

    #[test]
    fn test_update_repeatable_package_flag() {
        let cli = Cli::parse_from([
            "deps-cli",
            "update",
            "--package",
            "serde",
            "--package",
            "tokio",
            "Cargo.toml",
        ]);
        let Command::Update(args) = cli.command else {
            unreachable!()
        };
        assert_eq!(args.package, vec!["serde".to_string(), "tokio".to_string()]);
    }

    #[test]
    fn test_update_security_only_and_dry_run_flags() {
        let cli = Cli::parse_from([
            "deps-cli",
            "update",
            "--security-only",
            "--dry-run",
            "Cargo.toml",
        ]);
        let Command::Update(args) = cli.command else {
            unreachable!()
        };
        assert!(args.security_only);
        assert!(args.dry_run);
    }

    #[test]
    fn test_update_only_selects_a_scope() {
        use deps_core::edit::UpdateScope;

        for (flag, scope) in [
            ("patch", UpdateScope::Patch),
            ("minor", UpdateScope::MinorAndPatch),
            ("major", UpdateScope::Major),
        ] {
            let cli = Cli::parse_from(["deps-cli", "update", "--only", flag, "Cargo.toml"]);
            let Command::Update(args) = cli.command else {
                unreachable!()
            };
            assert_eq!(args.only.map(UpdateOnly::scope), Some(scope), "{flag}");
        }
        let cli = Cli::parse_from(["deps-cli", "update", "Cargo.toml"]);
        let Command::Update(args) = cli.command else {
            unreachable!()
        };
        assert_eq!(args.only, None);
    }

    #[test]
    fn test_update_only_conflicts_with_security_only() {
        let error = Cli::try_parse_from([
            "deps-cli",
            "update",
            "--only",
            "patch",
            "--security-only",
            "Cargo.toml",
        ])
        .expect_err("--only and --security-only are exclusive");
        assert_eq!(error.kind(), clap::error::ErrorKind::ArgumentConflict);
    }

    #[test]
    fn test_update_config_offline_cooldown_flags() {
        let cli = Cli::parse_from([
            "deps-cli",
            "update",
            "--config",
            "deps.toml",
            "--offline",
            "--cooldown",
            "1h",
            "Cargo.toml",
        ]);
        let Command::Update(args) = cli.command else {
            unreachable!()
        };
        assert_eq!(args.config, Some(PathBuf::from("deps.toml")));
        assert!(args.offline);
        assert_eq!(args.cooldown, Some(3_600));
    }

    #[test]
    fn test_update_requires_a_manifest_argument() {
        let result = Cli::try_parse_from(["deps-cli", "update"]);
        assert!(result.is_err());
    }

    /// `update` has no SARIF concept — `--format sarif` must be rejected at parse time, not
    /// accepted and rejected later at runtime.
    #[test]
    fn test_update_format_sarif_is_rejected_at_parse_time() {
        let result = Cli::try_parse_from(["deps-cli", "update", "--format", "sarif", "Cargo.toml"]);
        assert!(result.is_err());
    }

    #[test]
    fn test_update_format_json_parses() {
        let cli = Cli::parse_from(["deps-cli", "update", "--format", "json", "Cargo.toml"]);
        let Command::Update(args) = cli.command else {
            unreachable!()
        };
        assert_eq!(args.format, UpdateOutputFormat::Json);
    }
}
