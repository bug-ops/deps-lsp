//! go.mod parser with position tracking.
//!
//! Parses go.mod files using regex patterns and line-by-line parsing.
//! Critical for LSP features like hover, completion, and inlay hints.
//!
//! # Key Features
//!
//! - Position-preserving parsing with byte-to-LSP conversion
//! - Handles go.mod directives: module, go, require, replace, exclude
//! - Supports multi-line blocks and inline/block comments
//! - Extracts indirect dependency markers (// indirect)
//! - Note: retract directive is defined in types but not yet parsed

use crate::config::{GoEnvConfig, GoParseContext, GoProxyChain, GoSettingSource};
use crate::gowork::{self, WorkReplacements, WorkTarget};
use crate::registry::{MAX_MODULE_PATH_LENGTH, MAX_VERSION_LENGTH};
use crate::types::{GoDependency, GoDirective};
use deps_core::lsp_helpers::{LineOffsetTable, byte_span_to_range};
use deps_core::parser::DependencySource;
use deps_core::position::Range;
use deps_core::{PackageName, VersionOverride, VersionReq};
use regex::Regex;
use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap, HashSet};
use url::Url;

/// Result of parsing a go.mod file.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct GoParseResult {
    /// All dependencies found in the file
    pub dependencies: Vec<GoDependency>,
    /// Module path declared in `module` directive
    pub module_path: Option<String>,
    /// Minimum Go version from `go` directive
    pub go_version: Option<String>,
    /// Document URI
    pub uri: Url,
    /// Every `$GOENV`-resolved `GOPROXY`/`GOPRIVATE`-bypass chain this parse implies (spec
    /// 034), ready for `GoRegistry::register_alternate`. Empty when `$GOENV` declares no
    /// override (US-005).
    pub resolved_chains: Vec<GoProxyChain>,
    /// Occurrences for a `GOPROXY` whose every hop was rejected by the current
    /// `registries.workspace_registries` policy (#958, mirrors
    /// `deps_cargo::parser::CargoParseResult::blocked_registries`). Empty unless some
    /// `require`/`replace`/`exclude` module fell back to
    /// [`deps_core::parser::DependencySource::CustomRegistry`].
    ///
    /// Unlike Cargo/npm's per-alias declarations, `GOPROXY` is a single config-global setting,
    /// so every entry shares one declaration key naming the variable and its source
    /// (`GOPROXY (process environment)` or `GOPROXY ($GOENV file)`, #1937). The first entry is
    /// anchored at the document start, followed by one per affected module, so `deps_core`'s
    /// `blocked_registry_diagnostics` collapses the group into one document-level diagnostic
    /// with the modules as `related_information`. Surfaced via [`Self::blocked_registries`]'s
    /// trait override as an informational diagnostic, so the block never degrades silently.
    pub blocked_registries: Vec<deps_core::BlockedRegistryOccurrence>,
    /// [`Self::blocked_registries`]'s counterpart for every rejection reason *other* than a
    /// policy-blocked host (#1438) — a `GOPROXY` hop that failed to parse as a URL, used a
    /// non-https scheme, or carried userinfo. Same document-start anchor, per-module fan-out and
    /// declaration key shape as `blocked_registries`. Surfaced via
    /// [`Self::rejected_registries`]'s trait override as a diagnostic.
    pub rejected_registries: Vec<deps_core::RejectedRegistryOccurrence>,
    /// `Some((kept, total))` once the manifest declared more dependencies than
    /// `deps_core::MAX_DEPENDENCIES_PER_DOCUMENT` (#796), read by
    /// [`deps_core::ParseResult::dependency_truncation`]'s override below.
    pub dependency_truncation: Option<deps_core::DependencyTruncation>,
    /// `require` lines that name no version (#2181) or that `go.work` replaces (#2498), read by
    /// [`deps_core::ParseResult::invalid_declarations`].
    pub invalid_declarations: Vec<deps_core::InvalidDeclarationOccurrence>,
}

/// Parses a go.mod file and extracts all dependencies with positions, using a fresh, default
/// [`GoParseContext`].
///
/// No live `$GOENV` policy handle — every dependency resolves to plain
/// [`deps_core::parser::DependencySource::Registry`], byte-identical to pre-#519 behavior.
/// Production parsing goes through [`parse_go_mod_with_context`] instead.
#[must_use]
pub fn parse_go_mod(content: &str, doc_uri: &Url) -> GoParseResult {
    parse_go_mod_with_context(content, doc_uri, &GoParseContext::default())
}

/// The longest filesystem `replace` target kept, in bytes (Linux's `PATH_MAX`). Every
/// `require` it covers holds a copy, so an unbounded one grows memory quadratically.
pub(crate) const MAX_REPLACE_PATH_LENGTH: usize = 4096;

/// The `go.mod` block the parser is inside; the entries of a block omit its keyword.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GoBlock {
    None,
    Require,
    Replace,
    Exclude,
}

impl GoBlock {
    /// The block in effect after a line that opens one (`require (`, `replace (`, `exclude (`);
    /// [`Self::None`] when the same line also closes it, `None` for any other line.
    fn opened_by(line: &str) -> Option<Self> {
        [
            ("require", Self::Require),
            ("replace", Self::Replace),
            ("exclude", Self::Exclude),
        ]
        .into_iter()
        .find_map(|(keyword, block)| {
            let rest = line.strip_prefix(keyword)?.trim_start().strip_prefix('(')?;
            Some(if rest.contains(')') {
                Self::None
            } else {
                block
            })
        })
    }

    /// The operands of a `keyword` directive on `line`: the whole line inside the `own` block,
    /// the text after the keyword for a single-line directive, `None` otherwise.
    fn operands<'a>(self, line: &'a str, own: Self, keyword: &str) -> Option<&'a str> {
        if self == own {
            return Some(line);
        }
        match self {
            Self::None | Self::Require => line
                .strip_prefix(keyword)?
                .strip_prefix(char::is_whitespace)
                .map(str::trim_start),
            Self::Replace | Self::Exclude => None,
        }
    }
}

/// Parses a go.mod file and extracts all dependencies with positions.
///
/// Resolves each dependency's [`deps_core::parser::DependencySource`] against `ctx`'s
/// `$GOENV`-derived `GOPROXY`/`GOPRIVATE` configuration (spec 034 FR-002/FR-007/FR-008/FR-009).
///
/// Applies `replace` and `exclude` to each `require` the way `go` does: an unversioned
/// `replace` covers every version, a versioned one only that version, and an excluded version is
/// never selected. An overridden `require` becomes [`GoDirective::OverriddenRequire`], and each
/// module replacement in effect adds a [`GoDirective::ReplaceTarget`] entry after the others.
/// Replacements are not chained.
///
/// A `replace` target longer than a registry accepts (or a filesystem path longer than 4096
/// bytes) is reported in [`GoParseResult::invalid_declarations`]. A module target is then not
/// applied, so the `require` is checked as declared; a path is cut short and still applies.
///
/// A `replace` in the governing `go.work` overrides the file's own. A module replacement marks
/// the `require` overridden and adds a [`GoDirective::WorkspaceTarget`] entry, so the version in
/// the build is checked. A directory replacement has no version, so the `require` is reported in
/// [`GoParseResult::invalid_declarations`] as not checked.
///
/// Apart from that, only the file itself is read: a `go < 1.17` file that omits transitive requirements gets no
/// target for their replacements, and an excluded `require` with an unversioned `replace` gets a
/// target even if nothing else keeps the module in the build.
#[must_use]
pub fn parse_go_mod_with_context(
    content: &str,
    doc_uri: &Url,
    ctx: &GoParseContext,
) -> GoParseResult {
    tracing::debug!(uri = ?doc_uri, "Parsing go.mod file");

    let line_table = LineOffsetTable::new(content);
    let mut dependencies = Vec::with_capacity(50);
    let mut module_path = None;
    let mut go_version = None;
    let mut invalid_declarations = Vec::new();
    let mut invalid_budget =
        deps_core::InvalidDeclarationBudget::new(deps_core::MAX_DEPENDENCIES_PER_DOCUMENT);

    // Compile-time-constant patterns; a malformed literal is a build-visible programmer
    // error, not attacker-influenceable input.
    #[expect(clippy::unwrap_used, reason = "constant regex literal")]
    // Trailing `(?:\s+(\S+))?` (group 4, the replacement's own version) is optional: a
    // filesystem replacement (`replace X => ./local/path`) carries no version at all (#1202)
    // — a mandatory version there previously made the whole line fail to match, silently
    // dropping the directive instead of classifying it as `Path`.
    static REPLACE_PATTERN: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
        Regex::new(r"^(\S+)\s+(?:(\S+)\s+)?=>\s+(\S+)(?:\s+(\S+))?").unwrap()
    });
    // Same guarantee as MODULE_PATTERN above.
    #[expect(clippy::unwrap_used, reason = "constant regex literal")]
    static EXCLUDE_PATTERN: std::sync::LazyLock<Regex> =
        std::sync::LazyLock::new(|| Regex::new(r"^(\S+)\s+(\S+)").unwrap());

    let mut block = GoBlock::None;
    let mut replacements = Replacements::default();
    let mut budget = deps_core::DependencyBudget::new(deps_core::MAX_DEPENDENCIES_PER_DOCUMENT);

    for (line_idx, line) in content.lines().enumerate() {
        let Some(line_offset) = line_table.line_start(line_idx) else {
            continue;
        };
        let line = &*unquote_tokens(line);
        let line_without_comment = strip_line_comment(line);
        let line_trimmed = line_without_comment.trim();

        read_header_directive(line_trimmed, &mut module_path, &mut go_version);

        if let Some(opened) = GoBlock::opened_by(line_trimmed) {
            block = opened;
            continue;
        }

        if block != GoBlock::None && line_trimmed.contains(')') {
            block = GoBlock::None;
            continue;
        }

        let requirement = read_requirement_line(
            line,
            line_without_comment,
            block,
            line_offset,
            content,
            &line_table,
        );
        match requirement {
            Some(Ok(dep)) => dependencies.extend(budget.admit(dep)),
            Some(Err(occurrence)) => {
                invalid_budget.record_with(&mut invalid_declarations, || occurrence);
            }
            None => {}
        }

        if let Some((operands, caps)) = block
            .operands(line_trimmed, GoBlock::Replace, "replace")
            .and_then(|operands| Some((operands, REPLACE_PATTERN.captures(operands)?)))
        {
            let module = &caps[1];
            let version = caps.get(2).map(|m| m.as_str());
            let Some(target) = caps.get(3) else {
                continue;
            };
            if let Some(dep) = parse_replace_line(
                line_without_comment,
                line_offset,
                module,
                version,
                target.as_str(),
                content,
                &line_table,
            ) && !budget.reject_if_exhausted()
            {
                let (replacement, oversized) = read_replacement(
                    &dep,
                    line,
                    operands,
                    target,
                    line_offset,
                    content,
                    &line_table,
                );
                if let Some(occurrence) = oversized {
                    invalid_budget.record_with(&mut invalid_declarations, || occurrence);
                }
                if let Some(dep) = budget.admit(dep) {
                    replacements.insert(&dep, replacement);
                    dependencies.push(dep);
                }
            }
        }

        if let Some(caps) = block
            .operands(line_trimmed, GoBlock::Exclude, "exclude")
            .and_then(|operands| EXCLUDE_PATTERN.captures(operands))
        {
            let module = &caps[1];
            let version = &caps[2];
            if let Some(dep) = parse_exclude_line(
                line_without_comment,
                line_offset,
                module,
                version,
                content,
                &line_table,
            ) && !budget.reject_if_exhausted()
                && let Some(dep) = budget.admit(dep)
            {
                replacements.exclude(&dep);
                dependencies.push(dep);
            }
        }
    }

    tracing::debug!(
        dependencies = %dependencies.len(),
        module = ?module_path,
        go_version = ?go_version,
        "Parsed go.mod successfully"
    );

    let go_config = crate::config::resolve_with_context(ctx);

    let workspace = gowork::replacements(doc_uri, ctx.process_env.gowork());
    let targets_in_effect = replacements.apply(&mut dependencies, &workspace);
    report_workspace_replacements(
        &dependencies,
        &workspace,
        &mut invalid_budget,
        &mut invalid_declarations,
    );

    let affected_ranges = route_sources(
        &mut dependencies,
        &replacements,
        targets_in_effect,
        &workspace,
        &go_config,
        &mut budget,
    );
    let (blocked_registries, rejected_registries) =
        goproxy_failure_occurrences(&go_config, &affected_ranges);

    GoParseResult {
        dependencies,
        module_path,
        go_version,
        uri: doc_uri.clone(),
        resolved_chains: go_config.resolved_chains(),
        blocked_registries,
        rejected_registries,
        dependency_truncation: budget.truncation(),
        invalid_declarations,
    }
}

/// The path on a `module` directive line, as written.
fn module_directive(line: &str) -> Option<&str> {
    // Compile-time-constant pattern; a malformed literal is a build-visible programmer error,
    // not attacker-influenceable input.
    #[expect(clippy::unwrap_used, reason = "constant regex literal")]
    static MODULE_PATTERN: std::sync::LazyLock<Regex> =
        std::sync::LazyLock::new(|| Regex::new(r"^\s*module\s+(\S+)").unwrap());
    MODULE_PATTERN
        .captures(line)
        .and_then(|caps| caps.get(1))
        .map(|path| path.as_str())
}

/// The module path a published `go.mod` declares; `None` when it has no single-line `module`
/// directive.
pub(crate) fn declared_module_path(go_mod: &str) -> Option<PackageName> {
    go_mod
        .lines()
        .find_map(module_directive)
        .map(|path| path.trim_matches(['"', '`']))
        .filter(|path| *path != "(")
        .map(PackageName::new)
}

/// Records the `module` and `go` directives.
fn read_header_directive(
    line: &str,
    module_path: &mut Option<String>,
    go_version: &mut Option<String>,
) {
    // Compile-time-constant pattern; a malformed literal is a build-visible programmer error.
    #[expect(clippy::unwrap_used, reason = "constant regex literal")]
    static GO_PATTERN: std::sync::LazyLock<Regex> =
        std::sync::LazyLock::new(|| Regex::new(r"^\s*go\s+(\S+)").unwrap());

    if let Some(path) = module_directive(line) {
        *module_path = Some(path.to_string());
    }
    if let Some(caps) = GO_PATTERN.captures(line) {
        *go_version = Some(caps[1].to_string());
    }
}

/// The `go.work` replacement of `dep`, which only a `require` can have.
fn workspace_target<'a>(
    workspace: &'a WorkReplacements,
    dep: &GoDependency,
) -> Option<&'a WorkTarget> {
    match dep.directive {
        GoDirective::Require | GoDirective::OverriddenRequire(_) => workspace.target_for(
            dep.module_path.as_str(),
            dep.version.as_ref().map(VersionReq::as_str),
        ),
        GoDirective::ReplaceTarget
        | GoDirective::WorkspaceTarget
        | GoDirective::Replace
        | GoDirective::Exclude
        | GoDirective::Retract => None,
    }
}

/// Reports each `require` that `go.work` replaces with a directory as not checked.
fn report_workspace_replacements(
    dependencies: &[GoDependency],
    workspace: &WorkReplacements,
    budget: &mut deps_core::InvalidDeclarationBudget,
    occurrences: &mut Vec<deps_core::InvalidDeclarationOccurrence>,
) {
    for dep in dependencies
        .iter()
        .filter(|dep| matches!(workspace_target(workspace, dep), Some(WorkTarget::Path(_))))
    {
        budget.record_with(occurrences, || deps_core::InvalidDeclarationOccurrence {
            range: dep.module_path_range,
            key: dep.module_path.as_str().to_owned(),
            reason: deps_core::InvalidDeclarationReason::ReplacedByWorkspace,
        });
    }
}

/// Resolves each entry's source and appends one entry per replacement target in effect.
///
/// Returns the module ranges of the entries that fell back to
/// [`DependencySource::CustomRegistry`]. Only those were affected by a blocked or rejected
/// `GOPROXY` chain: a `GOPRIVATE`-matched module bypasses `GOPROXY` and keeps resolving.
fn route_sources(
    dependencies: &mut Vec<GoDependency>,
    replacements: &Replacements,
    targets_in_effect: BTreeSet<usize>,
    workspace: &WorkReplacements,
    go_config: &GoEnvConfig,
    budget: &mut deps_core::DependencyBudget,
) -> Vec<Range> {
    let mut affected_ranges = Vec::new();
    let mut route = |dep: &mut GoDependency| {
        dep.source = go_config.resolve_source_for(dep.module_path.as_str());
        if matches!(dep.source, DependencySource::CustomRegistry { .. }) {
            affected_ranges.push(dep.module_path_range);
        }
    };
    let mut workspace_targets = Vec::new();
    for dep in dependencies.iter_mut() {
        match workspace_target(workspace, dep) {
            Some(WorkTarget::Path(path)) => {
                dep.source = DependencySource::Path { path: path.clone() };
            }
            Some(WorkTarget::Module { module, version }) => {
                route(dep);
                workspace_targets.push(GoDependency {
                    module_path: PackageName::new(module.as_str()),
                    module_path_range: dep.module_path_range,
                    version: Some(VersionReq::new(version.as_str())),
                    version_range: None,
                    directive: GoDirective::WorkspaceTarget,
                    indirect: dep.indirect,
                    source: DependencySource::Registry,
                    module_paths: None,
                });
            }
            None => match replacements.in_effect(dep) {
                Some((_, Replacement::Path(path_source))) => dep.source = path_source.clone(),
                Some((_, Replacement::Module(_))) | None => route(dep),
            },
        }
    }
    // A target is routed by its own module and never by another `replace`.
    let module_targets = targets_in_effect
        .into_iter()
        .filter_map(|index| replacements.module_target(index))
        .map(ModuleTarget::to_dependency);
    for mut dep in module_targets.chain(workspace_targets) {
        if budget.reject_if_exhausted() {
            continue;
        }
        route(&mut dep);
        dependencies.extend(budget.admit(dep));
    }
    affected_ranges
}

/// The right-hand side of one `replace` directive.
enum Replacement {
    /// A local directory, as the `Path` source it gives the replaced declarations (#1202).
    Path(DependencySource),
    /// Another module; `None` when the line names no version for it, which `go` rejects.
    Module(Option<ModuleTarget>),
}

/// The module and version a `replace` directive puts in place of another, with the ranges of
/// both right-hand tokens.
struct ModuleTarget {
    module: PackageName,
    module_range: Range,
    version: VersionReq,
    version_range: Range,
}

impl ModuleTarget {
    fn to_dependency(&self) -> GoDependency {
        GoDependency {
            module_path: self.module.clone(),
            module_path_range: self.module_range,
            version: Some(self.version.clone()),
            version_range: Some(self.version_range),
            directive: GoDirective::ReplaceTarget,
            indirect: false,
            source: DependencySource::Registry,
            module_paths: None,
        }
    }
}

/// The `replace` and `exclude` directives of one `go.mod`, to find what is in effect for a
/// declaration.
///
/// A `replace` naming a version replaces that version only and wins over one naming none, which
/// replaces every version. Of two directives for the same module and version the last one wins.
#[derive(Default)]
struct Replacements {
    /// In source order.
    directives: Vec<Replacement>,
    /// Index into `directives` per module and replaced version.
    by_module: HashMap<(PackageName, Option<VersionReq>), usize>,
    excluded: HashSet<(PackageName, VersionReq)>,
}

impl Replacements {
    /// Records the directive whose replaced side is `replaced`.
    fn insert(&mut self, replaced: &GoDependency, replacement: Replacement) {
        self.by_module.insert(
            (replaced.module_path.clone(), replaced.version.clone()),
            self.directives.len(),
        );
        self.directives.push(replacement);
    }

    fn exclude(&mut self, dep: &GoDependency) {
        if let Some(version) = &dep.version {
            self.excluded
                .insert((dep.module_path.clone(), version.clone()));
        }
    }

    fn excludes(&self, dep: &GoDependency) -> bool {
        dep.version.as_ref().is_some_and(|version| {
            self.excluded
                .contains(&(dep.module_path.clone(), version.clone()))
        })
    }

    fn lookup(
        &self,
        module: &PackageName,
        version: Option<&VersionReq>,
    ) -> Option<(usize, &Replacement)> {
        let index = *self.by_module.get(&(module.clone(), version.cloned()))?;
        Some((index, self.directives.get(index)?))
    }

    /// The directive in effect for the version `dep` declares. An excluded `require` is never
    /// selected, so only a directive covering every version applies to it.
    fn in_effect(&self, dep: &GoDependency) -> Option<(usize, &Replacement)> {
        let never_selected = matches!(
            dep.directive,
            GoDirective::Require | GoDirective::OverriddenRequire(_)
        ) && self.excludes(dep);
        dep.version
            .as_ref()
            .filter(|_| !never_selected)
            .and_then(|version| self.lookup(&dep.module_path, Some(version)))
            .or_else(|| self.lookup(&dep.module_path, None))
    }

    fn module_target(&self, index: usize) -> Option<&ModuleTarget> {
        match self.directives.get(index)? {
            Replacement::Module(target) => target.as_ref(),
            Replacement::Path(_) => None,
        }
    }

    /// Marks every `require` that an `exclude` or a module replacement overrides, and returns
    /// the directives whose target is in effect, in source order.
    fn apply(
        &self,
        dependencies: &mut [GoDependency],
        workspace: &WorkReplacements,
    ) -> BTreeSet<usize> {
        let mut targets = BTreeSet::new();
        for dep in dependencies
            .iter_mut()
            .filter(|dep| dep.directive == GoDirective::Require)
        {
            if self.excludes(dep) {
                dep.directive = GoDirective::OverriddenRequire(VersionOverride::Excluded);
            }
            // `go.work` overrides this file's replacements.
            if let Some(target) = workspace_target(workspace, dep) {
                if let WorkTarget::Module { module, version } = target {
                    dep.directive = GoDirective::OverriddenRequire(VersionOverride::Replaced {
                        module: module.as_str().into(),
                        version: version.as_str().into(),
                    });
                }
                continue;
            }
            if let Some((index, Replacement::Module(Some(target)))) = self.in_effect(dep) {
                dep.directive = GoDirective::OverriddenRequire(VersionOverride::Replaced {
                    module: target.module.clone(),
                    version: target.version.clone(),
                });
                targets.insert(index);
            }
        }
        targets
    }
}

/// Builds the blocked/rejected-registry occurrences for a `GOPROXY` that failed closed.
///
/// `GOPROXY` is one config-global setting, usually from the shell environment rather than from
/// `go.mod` (#1937), so the list opens with a synthetic occurrence at the document start —
/// which anchors the collapsed diagnostic there — followed by every affected module line. At
/// most one of the two vectors is non-empty: a blocked-host rejection wins over any other reason.
fn goproxy_failure_occurrences(
    go_config: &GoEnvConfig,
    affected_ranges: &[Range],
) -> (
    Vec<deps_core::BlockedRegistryOccurrence>,
    Vec<deps_core::RejectedRegistryOccurrence>,
) {
    let Some(source) = go_config.failed_goproxy_source() else {
        return (Vec::new(), Vec::new());
    };
    let declaration = match source {
        GoSettingSource::ProcessEnv => "GOPROXY (process environment)",
        GoSettingSource::GoenvFile => "GOPROXY ($GOENV file)",
        GoSettingSource::GorootEnv => "GOPROXY ($GOROOT/go.env file)",
    };
    if affected_ranges.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let ranges = std::iter::once(Range::default()).chain(affected_ranges.iter().copied());
    if let Some((host, raw)) = go_config.blocked_class() {
        let blocked = ranges
            .map(|range| deps_core::BlockedRegistryOccurrence {
                range,
                block: host,
                raw_value: raw.clone(),
                declaration_key: declaration.to_string(),
            })
            .collect();
        (blocked, Vec::new())
    } else if let Some((reason, raw)) = go_config.rejected_reason_for() {
        let rejected = ranges
            .map(|range| deps_core::RejectedRegistryOccurrence {
                range,
                reason,
                raw_value: raw.clone(),
                declaration_key: declaration.to_string(),
            })
            .collect();
        (Vec::new(), rejected)
    } else {
        (Vec::new(), Vec::new())
    }
}

/// Blanks the delimiters of quoted tokens (`"a/b"`, `` `a/b` ``), which `go.mod` and `go.work`
/// allow anywhere a bare word goes. Byte offsets are preserved. A token holding whitespace or a
/// backslash escape is left as written.
pub(crate) fn unquote_tokens(line: &str) -> Cow<'_, str> {
    let spans: Vec<(usize, usize)> = line
        .split_whitespace()
        .filter(|token| {
            ['"', '`'].into_iter().any(|quote| {
                token.len() > 2
                    && token.starts_with(quote)
                    && token.ends_with(quote)
                    && !token.contains('\\')
            })
        })
        .filter_map(|token| {
            let start = line.substr_range(token)?.start;
            Some((start, start + token.len() - 1))
        })
        .collect();
    if spans.is_empty() {
        return Cow::Borrowed(line);
    }
    let mut unquoted = line.to_owned();
    for (open, close) in spans {
        unquoted.replace_range(open..=open, " ");
        unquoted.replace_range(close..=close, " ");
    }
    Cow::Owned(unquoted)
}

/// Strips line comments from a line (everything after //).
///
/// Handles URL schemes (e.g., https://) to avoid stripping URL paths.
// `i` comes from `char_indices()`, always a char boundary.
pub(crate) fn strip_line_comment(line: &str) -> &str {
    let mut in_url = false;
    for (i, c) in line.char_indices() {
        #[expect(
            clippy::string_slice,
            reason = "`char_indices` offsets are char boundaries"
        )]
        let scheme = line[i..].starts_with("://");
        if c == ':' && scheme {
            in_url = true;
            continue;
        }
        if in_url && c.is_whitespace() {
            in_url = false;
        }
        #[expect(
            clippy::string_slice,
            reason = "`char_indices` offsets are char boundaries"
        )]
        let (code, tail) = (&line[..i], &line[i..]);
        if !in_url && tail.starts_with("//") {
            return code;
        }
    }
    line
}

/// Reads a line that declares, or sits where it should declare, a requirement: `Err` when it
/// names a module but no version.
fn read_requirement_line(
    line: &str,
    code: &str,
    block: GoBlock,
    line_offset: usize,
    content: &str,
    line_table: &LineOffsetTable,
) -> Option<std::result::Result<GoDependency, deps_core::InvalidDeclarationOccurrence>> {
    #[expect(clippy::unwrap_used, reason = "constant regex literal")]
    static REQUIRE_SINGLE: std::sync::LazyLock<Regex> =
        std::sync::LazyLock::new(|| Regex::new(r"^\s*require\s+(\S+)\s+(\S+)").unwrap());

    let in_require_block = match block {
        GoBlock::Require => true,
        GoBlock::None => false,
        GoBlock::Replace | GoBlock::Exclude => return None,
    };
    let trimmed = code.trim();
    let rest = trimmed
        .strip_prefix("require ")
        .or_else(|| in_require_block.then_some(trimmed));
    if rest.is_none() && !REQUIRE_SINGLE.is_match(trimmed) {
        return None;
    }
    let indirect = line.contains("// indirect");
    if let Some(dep) = parse_require_line(code, indirect, line_offset, content, line_table) {
        return Some(Ok(dep));
    }

    let module = rest?.split_whitespace().next()?;
    let start = line_offset + line.find(module)?;
    Some(Err(deps_core::InvalidDeclarationOccurrence {
        range: byte_span_to_range(content, line_table, start, start + module.len()),
        key: module.to_owned(),
        reason: deps_core::InvalidDeclarationReason::MalformedCoordinate,
    }))
}

/// Parses a single require line.
///
/// `line` must already have any trailing `//` comment stripped (see
/// [`strip_line_comment`]) — otherwise a comment-only directive on a line whose version was
/// deleted (e.g. `github.com/foo/bar // indirect`) can be misparsed as `[module, "//", ..]`,
/// setting `version` to the comment token itself (#1179). `indirect` is derived from the raw
/// (unstripped) line by the caller, since the `// indirect` marker lives in the comment this
/// function no longer sees.
///
/// #1379: a `require` line's version field is grammatically always exactly one
/// whitespace-delimited token — Go module paths and versions can never themselves contain
/// whitespace, and `line` has already had any trailing comment stripped — so any token(s)
/// remaining *after* the naive first-token split is proof the line's version slot was
/// overwritten by something `go.mod`-foreign, almost always an external-templating
/// placeholder left unexpanded (`{{ .NetVersion }}`, `<%= version %>`, ...). Security M1
/// (live-reproduced, same bug class as the original #1379 report): keying this decision on
/// "does the *first* token look like a real Go version" is unsound — a placeholder can itself
/// start with a `v`+digit-shaped fragment (`golang.org/x/net v0.{{ .Minor }}.0` naively
/// splits to first-token `"v0.{{"`, which passes a shape check untruncated-looking but is
/// still only a fragment). Whenever there is more than one token on the version side, this
/// unconditionally widens `version`/`version_range` to the entire rest of the line instead of
/// trusting the first token at all, so the full placeholder text is always captured — correctly
/// classified as unresolved by `GoFormatter`'s `RequirementResolution` overrides — and never
/// partially overwritten regardless of what the leading fragment happens to look like.
fn parse_require_line(
    line: &str,
    indirect: bool,
    line_start_offset: usize,
    content: &str,
    line_table: &LineOffsetTable,
) -> Option<GoDependency> {
    let parts: Vec<&str> = line.split_whitespace().collect();
    let (module_path, first_version_token, version_has_extra_tokens) = match parts.as_slice() {
        ["require", module, version, rest @ ..] => (*module, *version, !rest.is_empty()),
        ["require", ..] => return None,
        [module, version, rest @ ..] => (*module, *version, !rest.is_empty()),
        _ => return None,
    };

    let module_start = line.find(module_path)?;
    let module_offset = line_start_offset + module_start;
    let module_path_range = byte_span_to_range(
        content,
        line_table,
        module_offset,
        module_offset + module_path.len(),
    );

    let (version, version_start) = if version_has_extra_tokens {
        let after_module = module_start + module_path.len();
        let rest = line.get(after_module..)?;
        let trimmed_end = rest.trim_end();
        let version = trimmed_end.trim_start();
        if version.is_empty() {
            return None;
        }
        (version, after_module + (trimmed_end.len() - version.len()))
    } else {
        (first_version_token, line.find(first_version_token)?)
    };

    let version_offset = line_start_offset + version_start;
    let version_range = byte_span_to_range(
        content,
        line_table,
        version_offset,
        version_offset + version.len(),
    );

    Some(GoDependency {
        module_path: module_path.into(),
        module_path_range,
        version: Some(version.into()),
        version_range: Some(version_range),
        directive: GoDirective::Require,
        indirect,
        source: deps_core::parser::DependencySource::Registry,
        module_paths: None,
    })
}

/// Parses the replaced side of a replace directive line. `target` is the right-hand side of
/// `=>` (a module path or a filesystem path), used only to classify [`GoDependency::source`]
/// (#1202); a module target gets its own entry from [`parse_module_target`].
fn parse_replace_line(
    line: &str,
    line_start_offset: usize,
    module: &str,
    version: Option<&str>,
    target: &str,
    content: &str,
    line_table: &LineOffsetTable,
) -> Option<GoDependency> {
    let module_start = line.find(module)?;
    let module_offset = line_start_offset + module_start;
    let module_path_range = byte_span_to_range(
        content,
        line_table,
        module_offset,
        module_offset + module.len(),
    );

    let (version_str, version_range) = if let Some(ver) = version {
        let version_start = line.find(ver)?;
        let version_offset = line_start_offset + version_start;
        let range = byte_span_to_range(
            content,
            line_table,
            version_offset,
            version_offset + ver.len(),
        );
        (Some(ver.to_string()), Some(range))
    } else {
        (None, None)
    };

    let source = if is_filesystem_replace_target(target) {
        deps_core::parser::DependencySource::Path {
            path: target.to_string(),
        }
    } else {
        deps_core::parser::DependencySource::Registry
    };

    Some(GoDependency {
        module_path: module.into(),
        module_path_range,
        version: version_str.map(Into::into),
        version_range,
        directive: GoDirective::Replace,
        indirect: false,
        source,
        module_paths: None,
    })
}

/// Whether a `replace` directive's right-hand side names a local filesystem directory rather
/// than a module path — Go's own rule (`go help mod#Set`): a relative path beginning with
/// `./`/`../`, or an absolute path. Everything else is a module path, still resolved through
/// the normal proxy/registry chain. Delegates to the shared
/// [`deps_core::parser::looks_like_filesystem_path`] (code review #1202: this was previously
/// duplicated near-verbatim between `deps-go` and `deps-npm`) — that helper additionally
/// matches `~/`, wider than Go's own documented rule, but the wider match is still the safe
/// direction here: worst case a `replace` target Go itself would reject as invalid classifies
/// as `Path` (no network call) rather than `Registry` (a leak).
pub(crate) fn is_filesystem_replace_target(target: &str) -> bool {
    deps_core::parser::looks_like_filesystem_path(target)
}

/// Reads the right-hand side of the `replace` directive of `replaced`, with the warning for one
/// too long to keep whole. The warning names the right-hand side, which is what is not checked.
fn read_replacement(
    replaced: &GoDependency,
    line: &str,
    operands: &str,
    target: regex::Match<'_>,
    line_offset: usize,
    content: &str,
    line_table: &LineOffsetTable,
) -> (Replacement, Option<deps_core::InvalidDeclarationOccurrence>) {
    // `operands` is a subslice of `line`, so its offset rebases the captures.
    let Some(found) = line.substr_range(operands) else {
        return (Replacement::Module(None), None);
    };
    let offset = line_offset + found.start;
    let oversized = || {
        let right = operands
            .get(target.start()..)
            .unwrap_or_default()
            .trim_end();
        let key = right
            .get(..right.floor_char_boundary(MAX_MODULE_PATH_LENGTH))
            .unwrap_or_default();
        Some(deps_core::InvalidDeclarationOccurrence {
            range: byte_span_to_range(
                content,
                line_table,
                offset + target.start(),
                offset + target.start() + right.len(),
            ),
            key: key.to_owned(),
            reason: deps_core::InvalidDeclarationReason::UnsupportedValue,
        })
    };

    if is_filesystem_replace_target(target.as_str()) {
        let path = target.as_str();
        if path.len() <= MAX_REPLACE_PATH_LENGTH {
            return (Replacement::Path(replaced.source.clone()), None);
        }
        let cut = path.floor_char_boundary(MAX_REPLACE_PATH_LENGTH);
        let source = DependencySource::Path {
            path: path.get(..cut).unwrap_or_default().to_owned(),
        };
        return (Replacement::Path(source), oversized());
    }
    match parse_module_target(operands, target.range(), offset, content, line_table) {
        Ok(module) => (Replacement::Module(module), None),
        Err(OversizedTarget) => (Replacement::Module(None), oversized()),
    }
}

/// A `replace` target module path or version too long for any registry to accept.
struct OversizedTarget;

/// Reads the module target of a replace directive at `module` within `operands`, which start at
/// `offset` in `content`; `None` without a version. Offsets, not a text search: the target may
/// be spelled like the replaced module. As in [`parse_require_line`], everything after the
/// module is the version, so a placeholder is never captured in part (#1379).
///
/// # Errors
///
/// [`OversizedTarget`] when either token exceeds its registry limit: every `require` the target
/// covers holds a copy of both.
fn parse_module_target(
    operands: &str,
    module: std::ops::Range<usize>,
    offset: usize,
    content: &str,
    line_table: &LineOffsetTable,
) -> std::result::Result<Option<ModuleTarget>, OversizedTarget> {
    let Some(rest) = operands.get(module.end..) else {
        return Ok(None);
    };
    let version = rest.trim();
    if version.is_empty() {
        return Ok(None);
    }
    if module.len() > MAX_MODULE_PATH_LENGTH || version.len() > MAX_VERSION_LENGTH {
        return Err(OversizedTarget);
    }
    let Some(name) = operands.get(module.clone()) else {
        return Ok(None);
    };
    let version_start = module.end + (rest.len() - rest.trim_start().len());
    let range_of = |start: usize, len: usize| {
        byte_span_to_range(content, line_table, offset + start, offset + start + len)
    };
    Ok(Some(ModuleTarget {
        module: name.into(),
        module_range: range_of(module.start, module.len()),
        version: version.into(),
        version_range: range_of(version_start, version.len()),
    }))
}

/// Parses an exclude directive line.
fn parse_exclude_line(
    line: &str,
    line_start_offset: usize,
    module: &str,
    version: &str,
    content: &str,
    line_table: &LineOffsetTable,
) -> Option<GoDependency> {
    let module_start = line.find(module)?;
    let module_offset = line_start_offset + module_start;
    let module_path_range = byte_span_to_range(
        content,
        line_table,
        module_offset,
        module_offset + module.len(),
    );

    let version_start = line.find(version)?;
    let version_offset = line_start_offset + version_start;
    let version_range = byte_span_to_range(
        content,
        line_table,
        version_offset,
        version_offset + version.len(),
    );

    Some(GoDependency {
        module_path: module.into(),
        module_path_range,
        version: Some(version.into()),
        version_range: Some(version_range),
        directive: GoDirective::Exclude,
        indirect: false,
        source: deps_core::parser::DependencySource::Registry,
        module_paths: None,
    })
}

deps_core::impl_parse_result!(
    GoParseResult,
    GoDependency {
        dependencies: dependencies,
        uri: uri,
        dependency_truncation: dependency_truncation,
        blocked_registries: blocked_registries,
        rejected_registries: rejected_registries,
        invalid_declarations: invalid_declarations,
    }
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_quoted_tokens_are_unquoted_with_their_offsets() {
        let content = "module \"example.com/app\"\n\nrequire \"github.com/gin-gonic/gin\" v1.9.0\n\
                       require (\n\t`golang.org/x/net` \"v0.1.0\" // indirect\n)\n";
        let uri = deps_core::test_util::test_uri("/test/go.mod");
        let result = parse_go_mod(content, &uri);

        let names: Vec<_> = result
            .dependencies
            .iter()
            .map(|dep| dep.module_path.as_str())
            .collect();
        assert_eq!(names, ["github.com/gin-gonic/gin", "golang.org/x/net"]);
        assert_eq!(result.module_path.as_deref(), Some("example.com/app"));
        assert_eq!(result.dependencies[0].module_path_range.start.character, 9);
        assert!(result.invalid_declarations.is_empty());
    }

    /// Parses `go_mod` next to a `go.work` that uses it and holds `replaces`.
    fn parse_in_workspace(go_mod: &str, replaces: &str) -> GoParseResult {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("go.work"), format!("use .\n{replaces}")).unwrap();
        let uri = url::Url::from_file_path(root.path().join("go.mod")).unwrap();
        parse_go_mod(go_mod, &uri)
    }

    #[test]
    fn test_require_replaced_by_go_work_is_overridden() {
        let result = parse_in_workspace(
            "require (\n\ta.example/m v1.0.0\n\ta.example/p v1.0.0\n\ta.example/v v2.0.0\n)\n\
             replace a.example/m => a.example/fork v1.1.0\n",
            "replace a.example/m => a.example/other v1.2.0\n\
             replace a.example/p => ../p\n\
             replace a.example/v v1.0.0 => ../v\n",
        );
        let require = |name: &str| {
            result
                .dependencies
                .iter()
                .find(|dep| {
                    dep.module_path.as_str() == name && dep.directive != GoDirective::Replace
                })
                .unwrap()
        };
        assert_eq!(
            require("a.example/m").directive,
            GoDirective::OverriddenRequire(VersionOverride::Replaced {
                module: "a.example/other".into(),
                version: "v1.2.0".into(),
            })
        );
        std::assert_matches!(require("a.example/p").source, DependencySource::Path { .. });
        assert_eq!(require("a.example/v").directive, GoDirective::Require);
        assert!(
            result
                .dependencies
                .iter()
                .all(|dep| dep.directive != GoDirective::ReplaceTarget),
            "the go.mod replacement is overridden by go.work"
        );
        let flagged: Vec<_> = result
            .invalid_declarations
            .iter()
            .map(|occurrence| occurrence.key.as_str())
            .collect();
        assert_eq!(flagged, ["a.example/p"]);
    }

    /// #2518: the version the build uses is the one that gets checked.
    #[test]
    fn test_go_work_module_replacement_is_checked() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(
            root.path().join("go.work"),
            "use .\nreplace github.com/gin-gonic/gin => github.com/gin-gonic/gin v1.9.0\n",
        )
        .unwrap();
        let uri = url::Url::from_file_path(root.path().join("go.mod")).unwrap();
        let result = parse_go_mod(
            "module a\n\nrequire github.com/gin-gonic/gin v1.10.0\nrequire golang.org/x/net v0.1.0\n",
            &uri,
        );

        assert!(result.invalid_declarations.is_empty());
        let [require, _, target] = result.dependencies.as_slice() else {
            panic!("expected one target entry: {:?}", result.dependencies);
        };
        assert_eq!(target.directive, GoDirective::WorkspaceTarget);
        assert_eq!(target.module_path.as_str(), "github.com/gin-gonic/gin");
        assert_eq!(
            target.version.as_ref().map(VersionReq::as_str),
            Some("v1.9.0")
        );
        assert_eq!(target.module_path_range, require.module_path_range);
        assert_eq!(target.version_range, None);
        assert_eq!(
            deps_core::Dependency::rewrite_restriction(target),
            Some(deps_core::RewriteRestriction::WorkspaceReplacement)
        );
    }
    fn test_uri() -> Url {
        Url::parse("file:///test/go.mod").unwrap()
    }

    #[test]
    fn test_parse_single_require() {
        let content = r"module example.com/myapp

go 1.21

require github.com/gin-gonic/gin v1.9.1
";
        let result = parse_go_mod(content, &test_uri());
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(
            result.dependencies[0].module_path,
            "github.com/gin-gonic/gin"
        );
        assert_eq!(
            result.dependencies[0]
                .version
                .as_ref()
                .map(deps_core::VersionReq::as_str),
            Some("v1.9.1")
        );
        assert!(!result.dependencies[0].indirect);
    }

    /// #1379 regression: a `text/template`-style `{{ .Var }}` placeholder in a `require`
    /// line's version field must be captured whole, not truncated to its first
    /// whitespace-delimited fragment (`"{{"`) — the pre-fix behavior, which produced a
    /// 2-byte `version_range` landing mid-placeholder and corrupted the file on any rewrite
    /// (`golang.org/x/net v0.59.0 .NetVersion }}`).
    #[test]
    fn test_parse_require_mustache_placeholder_captures_full_text_not_first_token() {
        let content = "require golang.org/x/net {{ .NetVersion }}\n";
        let result = parse_go_mod(content, &test_uri());
        assert_eq!(result.dependencies.len(), 1);
        let dep = &result.dependencies[0];
        assert_eq!(dep.module_path, "golang.org/x/net");
        assert_eq!(
            dep.version.as_ref().map(deps_core::VersionReq::as_str),
            Some("{{ .NetVersion }}")
        );
        let range = dep.version_range.expect("version_range must be set");
        assert_eq!(range.start.character, 25);
        assert_eq!(range.end.character, 42);
    }

    /// #1379: the same widening must apply inside a `require ( ... )` block, not just the
    /// single-line form.
    #[test]
    fn test_parse_require_block_mustache_placeholder_captures_full_text() {
        let content = "require (\n\tgolang.org/x/net {{ .NetVersion }}\n)\n";
        let result = parse_go_mod(content, &test_uri());
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(
            result.dependencies[0]
                .version
                .as_ref()
                .map(deps_core::VersionReq::as_str),
            Some("{{ .NetVersion }}")
        );
    }

    /// A version field with no extra tokens after it (the ordinary, well-formed case) must
    /// still take the fast, unwidened path — the widening only fires when there is more than
    /// one whitespace-delimited token on the version side of the line.
    #[test]
    fn test_parse_require_ordinary_pseudo_version_unaffected_by_widening() {
        let content = "require golang.org/x/crypto v0.0.0-20191109021931-daa7c04131f5\n";
        let result = parse_go_mod(content, &test_uri());
        assert_eq!(
            result.dependencies[0]
                .version
                .as_ref()
                .map(deps_core::VersionReq::as_str),
            Some("v0.0.0-20191109021931-daa7c04131f5")
        );
    }

    /// Security M1 regression (live-reproduced): a placeholder embedded *inside* a token that
    /// itself starts with a `v`+digit shape must still be widened to the full text, not just
    /// its leading fragment — `golang.org/x/net v0.{{ .Minor }}.0` naively splits its first
    /// version-side token as `"v0.{{"`, which looks superficially version-shaped but is only
    /// a fragment; the fix keys the widen decision on "are there extra tokens on the version
    /// side" instead of "does the first token look like a version", so this must never
    /// truncate to `"v0.{{"` and a real (non-dry-run) rewrite must never corrupt the file.
    #[test]
    fn test_parse_require_placeholder_embedded_in_version_shaped_token_widens_fully() {
        let content = "require golang.org/x/net v0.{{ .Minor }}.0\n";
        let result = parse_go_mod(content, &test_uri());
        assert_eq!(result.dependencies.len(), 1);
        let dep = &result.dependencies[0];
        assert_eq!(dep.module_path, "golang.org/x/net");
        assert_eq!(
            dep.version.as_ref().map(deps_core::VersionReq::as_str),
            Some("v0.{{ .Minor }}.0")
        );
    }

    /// `%VAR%`/`@VAR@` never contain internal whitespace, so a `v`-digit-prefixed token
    /// embedding one (`v0.%Minor%.0`) is captured whole even on the fast, unwidened path —
    /// this pins that the fix doesn't regress the (already-correct) no-whitespace forms.
    /// `<%= %>` does typically carry internal whitespace, so `v0.<%= Minor %>.0` DOES exercise
    /// the same widening path as the `{{ }}` case above — proving the fix isn't specific to
    /// Mustache/Go-template syntax.
    #[test]
    fn test_parse_require_placeholder_embedded_in_version_shaped_token_other_forms() {
        for (content, expected) in [
            ("require golang.org/x/net v0.%Minor%.0\n", "v0.%Minor%.0"),
            ("require golang.org/x/net v0.@Minor@.0\n", "v0.@Minor@.0"),
            (
                "require golang.org/x/net v0.<%= Minor %>.0\n",
                "v0.<%= Minor %>.0",
            ),
        ] {
            let result = parse_go_mod(content, &test_uri());
            assert_eq!(
                result.dependencies[0]
                    .version
                    .as_ref()
                    .map(deps_core::VersionReq::as_str),
                Some(expected),
                "content: {content:?}"
            );
        }
    }

    #[test]
    fn test_parse_module_directive() {
        let content = "module example.com/myapp\n";
        let result = parse_go_mod(content, &test_uri());
        assert_eq!(result.module_path, Some("example.com/myapp".to_string()));
    }

    #[test]
    fn test_parse_go_version() {
        let content = "go 1.21\n";
        let result = parse_go_mod(content, &test_uri());
        assert_eq!(result.go_version, Some("1.21".to_string()));
    }

    #[test]
    fn test_parse_require_block() {
        let content = r"require (
    github.com/gin-gonic/gin v1.9.1
    golang.org/x/crypto v0.17.0 // indirect
)
";
        let result = parse_go_mod(content, &test_uri());
        assert_eq!(result.dependencies.len(), 2);
        assert!(!result.dependencies[0].indirect);
        assert!(result.dependencies[1].indirect);
    }

    #[test]
    fn test_parse_replace_directive() {
        let content = "replace github.com/old/module => github.com/new/module v1.2.3\n";
        let result = parse_go_mod(content, &test_uri());
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].directive, GoDirective::Replace);
        assert_eq!(result.dependencies[0].module_path, "github.com/old/module");
    }

    /// #1202: a filesystem `replace` target (no version, relative `./` path) must classify
    /// as `Path`, and must survive the `GOPROXY`/`GOPRIVATE` resolution pass unchanged — a
    /// local module must never be sent to a registry.
    #[test]
    fn test_parse_replace_directive_to_local_path() {
        let content = "replace github.com/acme/secretmod => ./local/secretmod\n";
        let result = parse_go_mod(content, &test_uri());
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].directive, GoDirective::Replace);
        assert_eq!(
            result.dependencies[0].module_path,
            "github.com/acme/secretmod"
        );
        assert_eq!(
            result.dependencies[0].source,
            deps_core::parser::DependencySource::Path {
                path: "./local/secretmod".into(),
            }
        );
    }

    #[test]
    fn test_parse_replace_directive_to_absolute_path() {
        let content = "replace github.com/acme/secretmod => /abs/local/secretmod\n";
        let result = parse_go_mod(content, &test_uri());
        assert_eq!(
            result.dependencies[0].source,
            deps_core::parser::DependencySource::Path {
                path: "/abs/local/secretmod".into(),
            }
        );
    }

    /// C1 (critic, #1202): the issue's own primary repro — a `require` line for a module
    /// that a filesystem `replace` directive also targets. Both the `Require` and the
    /// `Replace` entries share `module_path`, and both must classify as `Path`; without the
    /// cross-directive propagation, the `Require` entry stayed `Registry` and still leaked to
    /// `proxy.golang.org`/OSV/a public pkg.go.dev hover link.
    #[test]
    fn test_replace_to_local_path_also_reclassifies_the_require_entry() {
        let content = "module example.com/myapp\n\nrequire github.com/acme/secretmod v1.0.0\n\nreplace github.com/acme/secretmod => ./local/secretmod\n";
        let result = parse_go_mod(content, &test_uri());

        let require = result
            .dependencies
            .iter()
            .find(|dep| dep.directive == GoDirective::Require)
            .expect("fixture must contain a require entry");
        let replace = result
            .dependencies
            .iter()
            .find(|dep| dep.directive == GoDirective::Replace)
            .expect("fixture must contain a replace entry");

        let expected = deps_core::parser::DependencySource::Path {
            path: "./local/secretmod".into(),
        };
        assert_eq!(
            require.source, expected,
            "the require entry sharing the replaced module path must also classify as Path"
        );
        assert_eq!(replace.source, expected);
    }

    /// The source of every `require` entry, in order, as `true` for a filesystem path.
    fn required_from_path(content: &str) -> Vec<bool> {
        parse_go_mod(content, &test_uri())
            .dependencies
            .iter()
            .filter(|dep| {
                matches!(
                    dep.directive,
                    GoDirective::Require | GoDirective::OverriddenRequire(_)
                )
            })
            .map(|dep| matches!(dep.source, deps_core::parser::DependencySource::Path { .. }))
            .collect()
    }

    #[test]
    fn test_versioned_replace_applies_to_that_required_version_only() {
        for (required, replaced, from_path) in [
            ("v1.7.0", "v1.7.0", true),
            ("v1.7.0", "v1.6.3", false),
            ("v2.0.0+incompatible", "v2.0.0+incompatible", true),
            ("v2.0.0+incompatible", "v2.0.0", false),
            (
                "v0.0.0-20191109021931-daa7c04131f5",
                "v0.0.0-20191109021931-daa7c04131f5",
                true,
            ),
            (
                "v0.0.0-20191109021931-daa7c04131f5",
                "v0.0.0-20200101000000-abcdefabcdef",
                false,
            ),
        ] {
            let content = format!(
                "require example.com/mod {required}\n\nreplace example.com/mod {replaced} => ../local\n"
            );
            assert_eq!(
                required_from_path(&content),
                [from_path],
                "require {required}, replace {replaced}"
            );
        }
    }

    /// A versioned `replace` wins over an unversioned one for its version.
    #[test]
    fn test_versioned_and_unversioned_replace_of_one_module() {
        for (content, from_path) in [
            (
                "require example.com/mod v1.7.0\n\nreplace example.com/mod => ../local\n",
                true,
            ),
            (
                "require example.com/mod v1.7.0\n\nreplace (\n\texample.com/mod => ../local\n\texample.com/mod v1.7.0 => example.com/fork v1.7.1\n)\n",
                false,
            ),
            (
                "require example.com/mod v1.7.0\n\nreplace (\n\texample.com/mod => example.com/fork v1.7.1\n\texample.com/mod v1.7.0 => ../local\n)\n",
                true,
            ),
            (
                "require example.com/mod v1.7.0\n\nreplace (\n\texample.com/mod v1.6.3 => ../local\n\texample.com/mod => example.com/fork v1.7.1\n)\n",
                false,
            ),
        ] {
            assert_eq!(required_from_path(content), [from_path], "{content}");
        }
    }

    /// An excluded version is never selected, so a `replace` naming it has no effect on the
    /// `require`, neither on its directive nor on its source.
    #[test]
    fn test_excluded_require_ignores_the_replace_of_its_version() {
        for (unversioned, expected) in [
            (
                "replace example.com/mod => example.com/fork v1.7.1\n",
                VersionOverride::Replaced {
                    module: "example.com/fork".into(),
                    version: "v1.7.1".into(),
                },
            ),
            ("", VersionOverride::Excluded),
        ] {
            let content = format!(
                "require example.com/mod v1.7.0\n\nexclude example.com/mod v1.7.0\n\n\
                 replace example.com/mod v1.7.0 => ../local\n{unversioned}"
            );
            let result = parse_go_mod(&content, &test_uri());
            let require = &result.dependencies[0];

            assert_eq!(
                require.directive,
                GoDirective::OverriddenRequire(expected),
                "{content}"
            );
            assert_eq!(require.source, DependencySource::Registry, "{content}");
        }
    }

    #[test]
    fn test_dead_and_filesystem_replaces_emit_no_target() {
        for replace in [
            "replace example.com/a v0.9.0 => example.com/t v2.0.0",
            "replace example.com/unused => example.com/t v2.0.0",
            "replace example.com/a => ../local",
        ] {
            let content = format!("require example.com/a v1.0.0\n\n{replace}\n");
            let result = parse_go_mod(&content, &test_uri());
            assert!(
                result
                    .dependencies
                    .iter()
                    .all(|dep| dep.directive != GoDirective::ReplaceTarget),
                "{replace}"
            );
        }
    }

    /// Every covered `require` copies the target, so an unbounded one is not applied; the
    /// directive is reported instead.
    #[test]
    fn test_oversized_replace_target_is_not_copied_into_requires() {
        let long = "a".repeat(100_000);
        for replace in [
            format!("replace example.com/a => example.com/{long} v1.0.0"),
            format!("replace example.com/a => example.com/t v1.0.0-{long}"),
        ] {
            let content = format!(
                "{replace}
{}",
                "require example.com/a v1.0.0\n".repeat(100)
            );
            let result = parse_go_mod(&content, &test_uri());

            assert!(
                result.dependencies.iter().all(|dep| matches!(
                    dep.directive,
                    GoDirective::Replace | GoDirective::Require
                ))
            );
            let [invalid] = result.invalid_declarations.as_slice() else {
                panic!("{:?}", result.invalid_declarations);
            };
            let right = replace.split_once("=> ").unwrap().1;
            assert!(right.starts_with(&invalid.key), "{}", invalid.key);
            assert!(invalid.key.len() <= MAX_MODULE_PATH_LENGTH);
            assert_eq!(
                invalid.range.start.character as usize,
                replace.find(right).unwrap()
            );
            assert_eq!(invalid.range.end.character as usize, replace.len());
            assert_eq!(
                invalid.reason,
                deps_core::InvalidDeclarationReason::UnsupportedValue
            );
        }
    }

    /// `go` rejects a module replacement without a version, so it is not applied.
    #[test]
    fn test_replace_target_without_version_leaves_the_require_judged() {
        let content = "require example.com/a v1.0.0\n\nreplace example.com/a => example.com/t\n";
        let result = parse_go_mod(content, &test_uri());

        let directives: Vec<_> = result
            .dependencies
            .iter()
            .map(|dep| dep.directive.clone())
            .collect();
        assert_eq!(directives, [GoDirective::Require, GoDirective::Replace]);
        assert!(result.invalid_declarations.is_empty());
    }

    /// Each bound is the longest value still kept whole.
    #[test]
    fn test_replace_target_bounds_are_inclusive() {
        let of_len =
            |prefix: &str, len: usize| format!("{prefix}{}", "a".repeat(len - prefix.len()));
        for (target, within) in [
            (
                format!("{} v1.0.0", of_len("example.com/", MAX_MODULE_PATH_LENGTH)),
                true,
            ),
            (
                format!(
                    "{} v1.0.0",
                    of_len("example.com/", MAX_MODULE_PATH_LENGTH + 1)
                ),
                false,
            ),
            (
                format!("example.com/t {}", of_len("v1.0.0-", MAX_VERSION_LENGTH)),
                true,
            ),
            (
                format!(
                    "example.com/t {}",
                    of_len("v1.0.0-", MAX_VERSION_LENGTH + 1)
                ),
                false,
            ),
            (of_len("./", MAX_REPLACE_PATH_LENGTH), true),
            (of_len("./", MAX_REPLACE_PATH_LENGTH + 1), false),
        ] {
            let content =
                format!("require example.com/a v1.0.0\n\nreplace example.com/a => {target}\n");
            let result = parse_go_mod(&content, &test_uri());

            assert_eq!(
                result.invalid_declarations.is_empty(),
                within,
                "{} bytes",
                target.len()
            );
        }
    }

    #[test]
    fn test_oversized_replace_path_is_cut_short_and_still_applies() {
        let content = format!(
            "replace example.com/a => ./{}\n{}",
            "é".repeat(100_000),
            "require example.com/a v1.0.0\n".repeat(100)
        );
        let result = parse_go_mod(&content, &test_uri());

        assert_eq!(result.invalid_declarations.len(), 1);
        for require in result
            .dependencies
            .iter()
            .filter(|dep| dep.directive == GoDirective::Require)
        {
            let DependencySource::Path { path } = &require.source else {
                panic!("{:?}", require.source);
            };
            assert!(path.len() <= MAX_REPLACE_PATH_LENGTH);
        }
    }

    /// A target the budget drops is not routed, so a failed `GOPROXY` is not reported on it.
    #[test]
    fn test_dropped_replace_target_records_no_registry_occurrence() {
        let limit = deps_core::MAX_DEPENDENCIES_PER_DOCUMENT;
        let mut content = String::from("replace example.com/m0 => example.com/t v2.0.0\n");
        for index in 0..limit - 1 {
            content.push_str(&format!("require example.com/m{index} v1.0.0\n"));
        }
        let ctx = GoParseContext::new(
            std::sync::Arc::new(deps_core::net_policy::RegistryAccessPolicy::default()),
            std::sync::Arc::new(crate::config::GoEnvCache::new()),
            None,
            std::sync::Arc::new(crate::config::GoProcessEnv::from_env(
                &deps_core::net_policy::MapEnv::new()
                    .with_var("GOPROXY", "http://insecure.example"),
            )),
        );
        let result = parse_go_mod_with_context(&content, &test_uri(), &ctx);

        let target_start = content.find("example.com/t").unwrap() as u32;
        assert!(!result.rejected_registries.is_empty());
        assert!(result.rejected_registries.iter().all(|occurrence| {
            (
                occurrence.range.start.line,
                occurrence.range.start.character,
            ) != (0, target_start)
        }));
    }

    /// As in a `require` line (#1379), a target version is never captured in part.
    #[test]
    fn test_replace_target_placeholder_version_is_captured_whole() {
        let content = "require example.com/a v1.0.0\n\n\
replace example.com/a => example.com/t v0.{{ .Minor }}.0 // note\n";
        let result = parse_go_mod(content, &test_uri());
        let target = result
            .dependencies
            .iter()
            .find(|dep| dep.directive == GoDirective::ReplaceTarget)
            .unwrap();

        assert_eq!(target.version, Some("v0.{{ .Minor }}.0".into()));
        let range = target.version_range.unwrap();
        let line = content.lines().nth(2).unwrap();
        assert_eq!(
            line.get(range.start.character as usize..range.end.character as usize),
            Some("v0.{{ .Minor }}.0")
        );
    }

    /// Targets count against the document's dependency budget and truncation is reported.
    #[test]
    fn test_replace_targets_are_bound_by_the_dependency_budget() {
        let limit = deps_core::MAX_DEPENDENCIES_PER_DOCUMENT;
        let mut content = String::from("replace example.com/m0 => example.com/t v2.0.0\n");
        for index in 0..limit - 1 {
            content.push_str(&format!("require example.com/m{index} v1.0.0\n"));
        }
        content.push_str("require example.com/last v1.0.0\n");

        let result = parse_go_mod(&content, &test_uri());

        assert_eq!(result.dependencies.len(), limit);
        assert!(result.dependency_truncation.is_some());
        assert!(
            result
                .dependencies
                .iter()
                .all(|dep| dep.directive != GoDirective::ReplaceTarget)
        );
    }

    /// A module->module replace (no local path involved) must keep resolving through the
    /// normal registry chain — only the filesystem form is exempt.
    #[test]
    fn test_parse_replace_directive_to_module_stays_registry() {
        let content = "replace github.com/old/module => github.com/new/module v1.2.3\n";
        let result = parse_go_mod(content, &test_uri());
        assert_eq!(
            result.dependencies[0].source,
            deps_core::parser::DependencySource::Registry
        );
    }

    #[test]
    fn test_parse_exclude_directive() {
        let content = "exclude github.com/bad/module v0.1.0\n";
        let result = parse_go_mod(content, &test_uri());
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].directive, GoDirective::Exclude);
        assert_eq!(result.dependencies[0].module_path, "github.com/bad/module");
        assert_eq!(
            result.dependencies[0]
                .version
                .as_ref()
                .map(deps_core::VersionReq::as_str),
            Some("v0.1.0")
        );
    }

    #[test]
    fn test_parse_pseudo_version() {
        let content = "require golang.org/x/crypto v0.0.0-20191109021931-daa7c04131f5\n";
        let result = parse_go_mod(content, &test_uri());
        assert_eq!(
            result.dependencies[0].version,
            Some(deps_core::VersionReq::new(
                "v0.0.0-20191109021931-daa7c04131f5"
            ))
        );
    }

    #[test]
    fn test_position_tracking() {
        let content = "require github.com/gin-gonic/gin v1.9.1";
        let result = parse_go_mod(content, &test_uri());
        let dep = &result.dependencies[0];

        assert_eq!(dep.module_path_range.start.line, 0);
        assert!(dep.version_range.is_some());
    }

    #[test]
    fn test_empty_file() {
        let content = "";
        let result = parse_go_mod(content, &test_uri());
        assert_eq!(result.dependencies.len(), 0);
        assert_eq!(result.module_path, None);
        assert_eq!(result.go_version, None);
    }

    #[test]
    fn test_comments_stripped() {
        let content =
            "// This is a comment\nrequire github.com/pkg/errors v0.9.1 // inline comment\n";
        let result = parse_go_mod(content, &test_uri());
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].module_path, "github.com/pkg/errors");
    }

    #[test]
    fn test_complex_go_mod() {
        let content = r"module example.com/myapp

go 1.21

require (
    github.com/gin-gonic/gin v1.9.1
    golang.org/x/crypto v0.17.0 // indirect
)

replace github.com/old/module => github.com/new/module v1.2.3

exclude github.com/bad/module v0.1.0
";
        let result = parse_go_mod(content, &test_uri());
        assert_eq!(result.dependencies.len(), 4);
        assert_eq!(result.module_path, Some("example.com/myapp".to_string()));
        assert_eq!(result.go_version, Some("1.21".to_string()));

        let require_deps: Vec<_> = result
            .dependencies
            .iter()
            .filter(|d| d.directive == GoDirective::Require)
            .collect();
        assert_eq!(require_deps.len(), 2);

        let replace_deps: Vec<_> = result
            .dependencies
            .iter()
            .filter(|d| d.directive == GoDirective::Replace)
            .collect();
        assert_eq!(replace_deps.len(), 1);

        let exclude_deps: Vec<_> = result
            .dependencies
            .iter()
            .filter(|d| d.directive == GoDirective::Exclude)
            .collect();
        assert_eq!(exclude_deps.len(), 1);
    }

    #[test]
    fn test_position_tracking_no_trailing_newline() {
        let content = "require github.com/gin-gonic/gin v1.9.1";
        let result = parse_go_mod(content, &test_uri());
        let dep = &result.dependencies[0];

        assert_eq!(dep.module_path_range.start.character, 8);
        assert_eq!(dep.module_path_range.end.character, 32);
        assert_eq!(dep.version_range.as_ref().unwrap().start.character, 33);
        assert_eq!(dep.version_range.as_ref().unwrap().end.character, 39);
    }

    #[test]
    fn test_parse_complex_go_mod() {
        let content = r"module example.com/myapp

go 1.21

require (
    github.com/gin-gonic/gin v1.9.1
    golang.org/x/crypto v0.17.0 // indirect
)

replace github.com/old/module => github.com/new/module v1.2.3

exclude github.com/bad/module v0.1.0
";
        let result = parse_go_mod(content, &test_uri());

        assert_eq!(result.module_path, Some("example.com/myapp".to_string()));
        assert_eq!(result.go_version, Some("1.21".to_string()));

        assert_eq!(result.dependencies.len(), 4);

        let gin = &result.dependencies[0];
        assert_eq!(gin.module_path, "github.com/gin-gonic/gin");
        assert_eq!(
            gin.version.as_ref().map(deps_core::VersionReq::as_str),
            Some("v1.9.1")
        );
        assert_eq!(gin.directive, GoDirective::Require);
        assert!(!gin.indirect);

        let crypto = &result.dependencies[1];
        assert_eq!(crypto.module_path, "golang.org/x/crypto");
        assert_eq!(
            crypto.version.as_ref().map(deps_core::VersionReq::as_str),
            Some("v0.17.0")
        );
        assert_eq!(crypto.directive, GoDirective::Require);
        assert!(crypto.indirect);

        let replace = &result.dependencies[2];
        assert_eq!(replace.module_path, "github.com/old/module");
        assert_eq!(replace.version, None);
        assert_eq!(replace.directive, GoDirective::Replace);

        let exclude = &result.dependencies[3];
        assert_eq!(exclude.module_path, "github.com/bad/module");
        assert_eq!(
            exclude.version.as_ref().map(deps_core::VersionReq::as_str),
            Some("v0.1.0")
        );
        assert_eq!(exclude.directive, GoDirective::Exclude);
    }

    /// #1179: a require-block line whose version was deleted but a directive comment remains
    /// must not have the comment's `//` token misparsed as the version. Also covers the more
    /// common real-world case (impl-critic M1) of a fully commented-out require entry, where the
    /// old behavior misparsed `module_path = "//"` / `version` from the comment body itself.
    #[test]
    fn test_require_block_line_missing_version_with_comment_yields_no_dependency() {
        let content = "require (\n\tgithub.com/foo/bar // indirect\n\t// github.com/foo/bar v1.0.0\n\t// TODO check this\n)\n";
        let result = parse_go_mod(content, &test_uri());
        assert_eq!(result.dependencies.len(), 0);
    }

    /// #1179 follow-up: a `replace` directive followed by a trailing comment must still parse
    /// the correct module/version, exercising the same `line_without_comment` call site as the
    /// require-block fix.
    #[test]
    fn test_parse_replace_directive_with_trailing_comment() {
        let content = "replace github.com/old/module => github.com/new/module v1.2.3 // pinned\n";
        let result = parse_go_mod(content, &test_uri());
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].directive, GoDirective::Replace);
        assert_eq!(result.dependencies[0].module_path, "github.com/old/module");
    }

    /// #1179 follow-up: an `exclude` directive followed by a trailing comment must still parse
    /// the correct module/version, exercising the same `line_without_comment` call site as the
    /// require-block fix.
    #[test]
    fn test_parse_exclude_directive_with_trailing_comment() {
        let content = "exclude github.com/bad/module v0.1.0 // known vulnerability\n";
        let result = parse_go_mod(content, &test_uri());
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].directive, GoDirective::Exclude);
        assert_eq!(result.dependencies[0].module_path, "github.com/bad/module");
        assert_eq!(
            result.dependencies[0]
                .version
                .as_ref()
                .map(deps_core::VersionReq::as_str),
            Some("v0.1.0")
        );
    }

    #[test]
    fn test_strip_line_comment_with_url() {
        let line = "replace github.com/old => https://github.com/new // comment";
        let stripped = strip_line_comment(line);
        assert_eq!(
            stripped,
            "replace github.com/old => https://github.com/new "
        );
    }

    /// Integration test (issue #559 follow-up): the full parse -> resolve -> `register_alternate`
    /// -> `fetch_versions` path, exercised end-to-end against a real fixture `$GOENV` file
    /// via [`GoParseContext::goenv_path`] rather than the real host environment.
    #[tokio::test]
    async fn test_integration_parse_resolve_register_alternate_get_versions() {
        use crate::registry::GoRegistry;
        use deps_core::net_policy::{RegistryAccessPolicy, WorkspaceRegistryAccess};
        use deps_core::{FreshnessSettings, HttpCache, Registry};
        use std::sync::Arc;

        let mut alt_server = mockito::Server::new_async().await;
        alt_server
            .mock("GET", "/github.com/gin-gonic/gin/@v/list")
            .with_status(200)
            .with_body("v1.9.1\n")
            .create_async()
            .await;

        let dir = tempfile::tempdir().unwrap();
        let goenv_path = dir.path().join("env");
        std::fs::write(
            &goenv_path,
            format!("GOPROXY={},direct\n", alt_server.url()),
        )
        .unwrap();

        let cache = Arc::new(HttpCache::new());
        cache.set_registry_policy(WorkspaceRegistryAccess::All);
        let ctx = GoParseContext {
            policy: Arc::new(RegistryAccessPolicy::new(WorkspaceRegistryAccess::All)),
            goenv_path: Some(deps_core::config_trust::OperatorPath::for_test(goenv_path)),
            ..Default::default()
        };

        let content = "module example.com/myapp\n\nrequire github.com/gin-gonic/gin v1.9.0\n";
        let result = parse_go_mod_with_context(content, &test_uri(), &ctx);
        assert_eq!(result.resolved_chains.len(), 1);

        let registry = Arc::new(GoRegistry::new(Arc::clone(&cache)));
        for chain in &result.resolved_chains {
            GoRegistry::register_alternate(&registry, chain);
        }

        let source = result.dependencies[0].source.clone();
        let versions = registry
            .fetch_versions(deps_core::VersionQuery {
                name: &deps_core::PackageName::new("github.com/gin-gonic/gin"),
                source: &source,
                freshness: FreshnessSettings::default(),
                demand: deps_core::PublishTimeDemand::NotRequired,
                deadline: None,
            })
            .await
            .unwrap();
        assert_eq!(versions.len(), 1);
    }

    /// #958: a `GOPROXY` chain that fails closed to `CustomRegistry` because its sole hop is
    /// policy-blocked must surface via `ParseResult::blocked_registries`, not just a
    /// `tracing::warn!`.
    #[test]
    fn test_parse_go_mod_blocked_goproxy_populates_blocked_registries() {
        use crate::config::GoEnvCache;
        use deps_core::ParseResult as _;
        use deps_core::net_policy::{HostClass, RegistryAccessPolicy, WorkspaceRegistryAccess};
        use std::sync::Arc;

        let dir = tempfile::tempdir().unwrap();
        let goenv_path = dir.path().join("env");
        std::fs::write(&goenv_path, "GOPROXY=https://169.254.169.254\n").unwrap();

        let ctx = GoParseContext::new(
            Arc::new(RegistryAccessPolicy::new(WorkspaceRegistryAccess::Off)),
            Arc::new(GoEnvCache::new()),
            Some(deps_core::config_trust::OperatorPath::for_test(goenv_path)),
            Arc::new(crate::config::GoProcessEnv::default()),
        );

        let content = "module example.com/myapp\n\nrequire github.com/gin-gonic/gin v1.9.0\n";
        let result = parse_go_mod_with_context(content, &test_uri(), &ctx);

        assert_eq!(
            result.dependencies[0].source,
            deps_core::parser::DependencySource::CustomRegistry {
                url: "https://169.254.169.254".to_string(),
            }
        );

        let blocked = result.blocked_registries();
        assert_eq!(blocked.len(), 2);
        assert_eq!(blocked[0].range, Range::default());
        let occurrence = &blocked[1];
        assert_eq!(occurrence.range, result.dependencies[0].module_path_range);
        assert_eq!(occurrence.block.class(), HostClass::CloudMetadata);
        assert_eq!(occurrence.raw_value, "https://169.254.169.254");
        assert_eq!(occurrence.declaration_key, "GOPROXY ($GOENV file)");
    }

    /// #1438: a `GOPROXY` chain that fails closed to `CustomRegistry` because its sole hop is
    /// invalid for a reason *other* than a blocked host (a malformed URL here) must surface
    /// via `ParseResult::rejected_registries`, mirroring
    /// `test_parse_go_mod_blocked_goproxy_populates_blocked_registries` above.
    #[test]
    fn test_parse_go_mod_rejected_goproxy_populates_rejected_registries() {
        use crate::config::GoEnvCache;
        use deps_core::ParseResult as _;
        use deps_core::net_policy::{
            RegistryAccessPolicy, RegistryRejectionReason, WorkspaceRegistryAccess,
        };
        use std::sync::Arc;

        let dir = tempfile::tempdir().unwrap();
        let goenv_path = dir.path().join("env");
        std::fs::write(&goenv_path, "GOPROXY=not-a-valid-url\n").unwrap();

        let ctx = GoParseContext::new(
            Arc::new(RegistryAccessPolicy::new(WorkspaceRegistryAccess::All)),
            Arc::new(GoEnvCache::new()),
            Some(deps_core::config_trust::OperatorPath::for_test(goenv_path)),
            Arc::new(crate::config::GoProcessEnv::default()),
        );

        let content = "module example.com/myapp\n\nrequire github.com/gin-gonic/gin v1.9.0\n";
        let result = parse_go_mod_with_context(content, &test_uri(), &ctx);

        assert_eq!(
            result.dependencies[0].source,
            deps_core::parser::DependencySource::CustomRegistry {
                url: "not-a-valid-url".to_string(),
            }
        );
        assert!(
            result.blocked_registries().is_empty(),
            "this is not a BlockedHost rejection, so blocked_registries must stay empty"
        );

        let rejected = result.rejected_registries();
        assert_eq!(rejected.len(), 2);
        assert_eq!(rejected[0].range, Range::default());
        let occurrence = &rejected[1];
        assert_eq!(occurrence.range, result.dependencies[0].module_path_range);
        assert_eq!(occurrence.reason, RegistryRejectionReason::InvalidUrl);
        assert_eq!(occurrence.raw_value, "not-a-valid-url");
        assert_eq!(occurrence.declaration_key, "GOPROXY ($GOENV file)");
    }

    /// `GOPROXY` is one config-global declaration — every affected `require` line gets its own
    /// [`deps_core::BlockedRegistryOccurrence`], but all of them share the same declaration key
    /// so `deps_core::lsp_helpers::diagnostics::blocked_registry_diagnostics` groups and collapses
    /// them into one diagnostic with the other affected modules as `related_information`.
    #[test]
    fn test_parse_go_mod_blocked_goproxy_shares_declaration_key_across_dependencies() {
        use crate::config::GoEnvCache;
        use deps_core::ParseResult as _;
        use deps_core::net_policy::{RegistryAccessPolicy, WorkspaceRegistryAccess};
        use std::sync::Arc;

        let dir = tempfile::tempdir().unwrap();
        let goenv_path = dir.path().join("env");
        std::fs::write(&goenv_path, "GOPROXY=https://169.254.169.254\n").unwrap();

        let ctx = GoParseContext::new(
            Arc::new(RegistryAccessPolicy::new(WorkspaceRegistryAccess::Off)),
            Arc::new(GoEnvCache::new()),
            Some(deps_core::config_trust::OperatorPath::for_test(goenv_path)),
            Arc::new(crate::config::GoProcessEnv::default()),
        );

        let content = r"module example.com/myapp

require (
    github.com/gin-gonic/gin v1.9.1
    golang.org/x/crypto v0.17.0
)
";
        let result = parse_go_mod_with_context(content, &test_uri(), &ctx);
        let blocked = result.blocked_registries();
        assert_eq!(blocked.len(), 3);
        assert_eq!(blocked[0].range, Range::default());
        assert_eq!(blocked[1].range, result.dependencies[0].module_path_range);
        assert_eq!(blocked[2].range, result.dependencies[1].module_path_range);
        assert!(
            blocked
                .iter()
                .all(|occurrence| occurrence.declaration_key == "GOPROXY ($GOENV file)")
        );
    }

    /// #958: a `GOPRIVATE`-matched module bypasses `GOPROXY` entirely (routes to the `direct`
    /// chain), so it must never get a blocked-registry notice even while `GOPROXY` itself is
    /// failing closed for every other module.
    #[test]
    fn test_parse_go_mod_blocked_goproxy_excludes_goprivate_bypassed_dependency() {
        use crate::config::GoEnvCache;
        use deps_core::ParseResult as _;
        use deps_core::net_policy::{RegistryAccessPolicy, WorkspaceRegistryAccess};
        use std::sync::Arc;

        let dir = tempfile::tempdir().unwrap();
        let goenv_path = dir.path().join("env");
        std::fs::write(
            &goenv_path,
            "GOPROXY=https://169.254.169.254\nGOPRIVATE=git.mycorp.example/*\n",
        )
        .unwrap();

        let ctx = GoParseContext::new(
            Arc::new(RegistryAccessPolicy::new(WorkspaceRegistryAccess::Off)),
            Arc::new(GoEnvCache::new()),
            Some(deps_core::config_trust::OperatorPath::for_test(goenv_path)),
            Arc::new(crate::config::GoProcessEnv::default()),
        );

        let content =
            "module example.com/myapp\n\nrequire git.mycorp.example/internal/lib v1.0.0\n";
        let result = parse_go_mod_with_context(content, &test_uri(), &ctx);

        assert_eq!(
            result.dependencies[0].source,
            deps_core::parser::DependencySource::AlternateRegistry {
                index: crate::config::GOPRIVATE_CHAIN_KEY.to_string(),
                mirrors_public_registry: false,
            }
        );
        assert!(result.blocked_registries().is_empty());
    }

    /// #1937: a rejected process-environment `GOPROXY` is anchored at the document start and
    /// names the variable and its source, not an internal tag.
    #[test]
    fn test_parse_go_mod_rejected_env_goproxy_names_variable_at_document_start() {
        use crate::config::{GoEnvCache, GoProcessEnv};
        use deps_core::net_policy::{MapEnv, RegistryAccessPolicy};
        use std::sync::Arc;

        let env = MapEnv::new().with_var("GOPROXY", "https://user:pw@proxy.example.com");
        let ctx = GoParseContext::new(
            Arc::new(RegistryAccessPolicy::default()),
            Arc::new(GoEnvCache::new()),
            None,
            Arc::new(GoProcessEnv::from_env(&env)),
        );
        let content = "module example.com/myapp\n\nrequire github.com/pkg/errors v0.9.1\n";
        let result = parse_go_mod_with_context(content, &test_uri(), &ctx);

        assert_eq!(result.rejected_registries.len(), 2);
        assert_eq!(result.rejected_registries[0].range, Range::default());
        assert!(
            result
                .rejected_registries
                .iter()
                .all(|o| o.declaration_key == "GOPROXY (process environment)")
        );
    }

    /// #1937: a rejected `GOPROXY` that no module fell back to (all `GOPRIVATE`, or no `require`
    /// lines at all) produces no occurrence, hence no diagnostic.
    #[test]
    fn test_parse_go_mod_rejected_goproxy_without_affected_module_reports_nothing() {
        use crate::config::{GoEnvCache, GoProcessEnv};
        use deps_core::net_policy::{MapEnv, RegistryAccessPolicy};
        use std::sync::Arc;

        let env = MapEnv::new()
            .with_var("GOPROXY", "https://user:pw@proxy.example.com")
            .with_var("GOPRIVATE", "git.mycorp.example/*");
        let ctx = GoParseContext::new(
            Arc::new(RegistryAccessPolicy::default()),
            Arc::new(GoEnvCache::new()),
            None,
            Arc::new(GoProcessEnv::from_env(&env)),
        );
        for content in [
            "module example.com/myapp\n\nrequire git.mycorp.example/internal/lib v1.0.0\n",
            "module example.com/myapp\n",
        ] {
            let result = parse_go_mod_with_context(content, &test_uri(), &ctx);
            assert!(result.rejected_registries.is_empty());
            assert!(result.blocked_registries.is_empty());
        }
    }

    /// #1897: a module matching an exported `GOPRIVATE` routes to the terminal bypass chain
    /// (no proxy request, hence no lookup-miss finding) with no `$GOENV` file at all.
    #[test]
    fn test_parse_go_mod_env_goprivate_module_routes_to_bypass_chain() {
        use crate::config::{GoEnvCache, GoProcessEnv};
        use deps_core::net_policy::{MapEnv, RegistryAccessPolicy};
        use std::sync::Arc;

        let env = MapEnv::new().with_var("GOPRIVATE", "git.mycorp.example/*");
        let ctx = GoParseContext::new(
            Arc::new(RegistryAccessPolicy::default()),
            Arc::new(GoEnvCache::new()),
            None,
            Arc::new(GoProcessEnv::from_env(&env)),
        );

        let content = "module example.com/myapp\n\nrequire (\n    git.mycorp.example/internal/lib v1.0.0\n    github.com/gin-gonic/gin v1.9.1\n)\n";
        let result = parse_go_mod_with_context(content, &test_uri(), &ctx);

        assert_eq!(
            result.dependencies[0].source,
            deps_core::parser::DependencySource::AlternateRegistry {
                index: crate::config::GOPRIVATE_CHAIN_KEY.to_string(),
                mirrors_public_registry: false,
            }
        );
        assert_eq!(
            result.dependencies[1].source,
            deps_core::parser::DependencySource::Registry
        );
        assert_eq!(result.resolved_chains.len(), 1);
    }

    /// #1897: with an exported `GOPROXY`, a checksum-verified public module stays OSV/deps.dev
    /// eligible while a `GOPRIVATE` module does not.
    #[test]
    fn test_parse_go_mod_env_goproxy_keeps_public_modules_public_content() {
        use crate::config::{GoEnvCache, GoProcessEnv};
        use crate::formatter::GoFormatter;
        use deps_core::lsp_helpers::DependencyFormatter as _;
        use deps_core::net_policy::{MapEnv, RegistryAccessPolicy};
        use std::sync::Arc;

        let env = MapEnv::new()
            .with_var("GOPROXY", "https://goproxy.mycorp.example")
            .with_var("GOPRIVATE", "git.mycorp.example/*");
        let ctx = GoParseContext::new(
            Arc::new(RegistryAccessPolicy::default()),
            Arc::new(GoEnvCache::new()),
            None,
            Arc::new(GoProcessEnv::from_env(&env)),
        );

        let content = "module example.com/myapp\n\nrequire (\n    git.mycorp.example/internal/lib v1.0.0\n    github.com/gin-gonic/gin v1.9.1\n)\n";
        let result = parse_go_mod_with_context(content, &test_uri(), &ctx);

        assert!(
            GoFormatter
                .public_content(&result.dependencies[0])
                .is_none()
        );
        assert!(
            GoFormatter
                .public_content(&result.dependencies[1])
                .is_some()
        );
    }

    use deps_core::test_util::reported;

    #[test]
    fn test_require_without_a_version_is_reported() {
        let result = parse_go_mod(
            "module m\n\nrequire (\n\tgithub.com/a/b\n\n\tgithub.com/c/d v1.0.0\n)\nrequire github.com/e/f\n",
            &test_uri(),
        );

        assert_eq!(result.dependencies.len(), 1);
        let keys: Vec<_> = reported(&result).into_iter().map(|(key, _)| key).collect();
        assert_eq!(keys, ["github.com/a/b", "github.com/e/f"]);
    }

    #[test]
    fn test_block_entries_have_the_ranges_of_their_own_line() {
        let content = "module m\n\nreplace (\n\texample.com/a v1.0.0 => example.com/b v1.1.0 // why\n)\nexclude(\n\texample.com/c v0.2.0\n)\n";
        let result = parse_go_mod(content, &test_uri());

        let [replace, exclude] = result.dependencies.as_slice() else {
            panic!("expected two entries: {:?}", result.dependencies);
        };
        assert_eq!(replace.directive, GoDirective::Replace);
        assert_eq!(replace.module_path.as_str(), "example.com/a");
        assert_eq!(replace.module_path_range.start.line, 3);
        assert_eq!(replace.module_path_range.start.character, 1);
        assert_eq!(exclude.directive, GoDirective::Exclude);
        assert_eq!(exclude.module_path_range.start.line, 6);
        assert!(result.invalid_declarations.is_empty());
    }

    #[test]
    fn test_one_line_empty_block_does_not_stay_open() {
        for opening in ["require ()", "replace ()", "exclude ( )"] {
            let content = format!("{opening}\nrequire example.com/b v1.0.0\n");
            let result = parse_go_mod(&content, &test_uri());

            let [dependency] = result.dependencies.as_slice() else {
                panic!("{opening}: {:?}", result.dependencies);
            };
            assert_eq!(dependency.directive, GoDirective::Require, "{opening}");
            assert_eq!(dependency.module_path.as_str(), "example.com/b");
            assert!(result.invalid_declarations.is_empty(), "{opening}");
        }
    }

    #[test]
    fn test_directives_resume_after_a_block_closes() {
        let content = "replace (\n\texample.com/a => ../a\n)\nrequire example.com/b v1.0.0\nexclude example.com/c v0.1.0\n";
        let result = parse_go_mod(content, &test_uri());

        let directives: Vec<_> = result
            .dependencies
            .iter()
            .map(|d| d.directive.clone())
            .collect();
        assert_eq!(
            directives,
            [
                GoDirective::Replace,
                GoDirective::Require,
                GoDirective::Exclude
            ]
        );
    }

    /// Module path range, version range and invalid-declaration ranges of a parse.
    fn parsed_ranges(content: &str) -> (Vec<(Range, Option<Range>)>, Vec<Range>) {
        let result = parse_go_mod(content, &test_uri());
        (
            result
                .dependencies
                .iter()
                .map(|dep| (dep.module_path_range, dep.version_range))
                .collect(),
            result
                .invalid_declarations
                .iter()
                .map(|occurrence| occurrence.range)
                .collect(),
        )
    }

    /// #2210: CRLF line endings must not shift any range.
    #[test]
    fn test_crlf_ranges_match_lf_ranges() {
        let fixtures = [
            "module m\n\ngo 1.22\n\nrequire github.com/pkg/errors v0.8.0\n",
            "module m\n\nrequire (\n\texample.com/a v1.0.0\n\texample.com/broken\n\texample.com/b v1.0.0 // indirect\n)\n\nreplace (\n\texample.com/a v1.0.0 => example.com/c v1.1.0\n)\n\nexclude (\n\texample.com/d v0.1.0\n)\nrequire example.com/e v1.0.0",
        ];
        for lf in fixtures {
            let crlf = lf.replace('\n', "\r\n");
            let mixed = lf.replacen('\n', "\r\n", 3);
            let expected = parsed_ranges(lf);
            assert!(!expected.0.is_empty());
            assert_eq!(parsed_ranges(&crlf), expected, "CRLF: {lf:?}");
            assert_eq!(parsed_ranges(&mixed), expected, "mixed: {lf:?}");
        }
    }

    #[test]
    fn test_crlf_version_range_covers_the_version() {
        let content = "module m\r\n\r\ngo 1.22\r\n\r\nrequire github.com/pkg/errors v0.8.0\r\n";
        let result = parse_go_mod(content, &test_uri());
        let range = result.dependencies[0].version_range.unwrap();

        assert_eq!((range.start.line, range.start.character), (4, 30));
        assert_eq!((range.end.line, range.end.character), (4, 36));
    }

    #[test]
    fn reads_the_module_directive_of_a_published_go_mod() {
        let cases = [
            (
                "module github.com/sirupsen/logrus\n\ngo 1.13\n",
                Some("github.com/sirupsen/logrus"),
            ),
            (
                "// Deprecated: moved.\nmodule \"example.com/q\" // why\n",
                Some("example.com/q"),
            ),
            ("module (\n\texample.com/q\n)\n", None),
            ("go 1.13\n", None),
        ];
        for (go_mod, expected) in cases {
            assert_eq!(
                super::declared_module_path(go_mod),
                expected.map(PackageName::new),
                "{go_mod}"
            );
        }
    }
}
