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
use crate::types::{GoDependency, GoDirective};
use deps_core::lsp_helpers::{LineOffsetTable, byte_span_to_range};
use deps_core::parser::DependencySource;
use deps_core::position::Range;
use deps_core::{Result, VersionReq};
use regex::Regex;
use std::collections::HashMap;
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
    /// `require` lines that name no version (#2181), read by
    /// [`deps_core::ParseResult::invalid_declarations`].
    pub invalid_declarations: Vec<deps_core::InvalidDeclarationOccurrence>,
}

/// Parses a go.mod file and extracts all dependencies with positions, using a fresh, default
/// [`GoParseContext`].
///
/// No live `$GOENV` policy handle — every dependency resolves to plain
/// [`deps_core::parser::DependencySource::Registry`], byte-identical to pre-#519 behavior.
/// Production parsing goes through [`parse_go_mod_with_context`] instead.
///
/// # Errors
///
/// Infallible by construction: unrecognized lines are skipped rather than erroring.
/// Returns [`Result`] only to match the shared parser signature every ecosystem implements.
pub fn parse_go_mod(content: &str, doc_uri: &Url) -> Result<GoParseResult> {
    parse_go_mod_with_context(content, doc_uri, &GoParseContext::default())
}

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
/// # Errors
///
/// Same as [`parse_go_mod`].
pub fn parse_go_mod_with_context(
    content: &str,
    doc_uri: &Url,
    ctx: &GoParseContext,
) -> Result<GoParseResult> {
    tracing::debug!(uri = ?doc_uri, "Parsing go.mod file");

    let line_table = LineOffsetTable::new(content);
    let mut dependencies = Vec::with_capacity(50);
    let mut module_path = None;
    let mut go_version = None;
    let mut invalid_declarations = Vec::new();
    let mut invalid_budget =
        deps_core::DependencyBudget::new(deps_core::MAX_DEPENDENCIES_PER_DOCUMENT);

    // Compile-time-constant patterns; a malformed literal is a build-visible programmer
    // error, not attacker-influenceable input.
    #[expect(clippy::unwrap_used, reason = "constant regex literal")]
    static MODULE_PATTERN: std::sync::LazyLock<Regex> =
        std::sync::LazyLock::new(|| Regex::new(r"^\s*module\s+(\S+)").unwrap());
    // Same guarantee as MODULE_PATTERN above.
    #[expect(clippy::unwrap_used, reason = "constant regex literal")]
    static GO_PATTERN: std::sync::LazyLock<Regex> =
        std::sync::LazyLock::new(|| Regex::new(r"^\s*go\s+(\S+)").unwrap());
    // Same guarantee as MODULE_PATTERN above.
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
    let mut budget = deps_core::DependencyBudget::new(deps_core::MAX_DEPENDENCIES_PER_DOCUMENT);

    for (line_idx, line) in content.lines().enumerate() {
        let Some(line_offset) = line_table.line_start(line_idx) else {
            continue;
        };
        let line_without_comment = strip_line_comment(line);
        let line_trimmed = line_without_comment.trim();

        if let Some(caps) = MODULE_PATTERN.captures(line_trimmed) {
            module_path = Some(caps[1].to_string());
        }

        if let Some(caps) = GO_PATTERN.captures(line_trimmed) {
            go_version = Some(caps[1].to_string());
        }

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
            Some(Ok(dep)) if budget.allow() => dependencies.push(dep),
            Some(Err(occurrence)) if invalid_budget.allow() => {
                invalid_declarations.push(occurrence);
            }
            _ => {}
        }

        if let Some(caps) = block
            .operands(line_trimmed, GoBlock::Replace, "replace")
            .and_then(|operands| REPLACE_PATTERN.captures(operands))
        {
            let module = &caps[1];
            let version = caps.get(2).map(|m| m.as_str());
            let target = &caps[3];
            if let Some(dep) = parse_replace_line(
                line_without_comment,
                line_offset,
                module,
                version,
                target,
                content,
                &line_table,
            ) && budget.allow()
            {
                dependencies.push(dep);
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
            ) && budget.allow()
            {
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

    let replacements = Replacements::new(&dependencies);

    // Only a dependency that actually fell back to `CustomRegistry` was affected by the
    // blocked/rejected chain — a `GOPRIVATE`-matched module bypasses `GOPROXY` entirely and
    // keeps resolving via `AlternateRegistry`, so it must not be listed.
    let mut affected_ranges = Vec::new();
    for dep in &mut dependencies {
        if let Some(path_source) = replacements.path_source(dep) {
            dep.source = path_source;
            continue;
        }
        dep.source = go_config.resolve_source_for(dep.module_path.as_str());
        if matches!(
            dep.source,
            deps_core::parser::DependencySource::CustomRegistry { .. }
        ) {
            affected_ranges.push(dep.module_path_range);
        }
    }
    let (blocked_registries, rejected_registries) =
        goproxy_failure_occurrences(&go_config, &affected_ranges);

    Ok(GoParseResult {
        dependencies,
        module_path,
        go_version,
        uri: doc_uri.clone(),
        resolved_chains: go_config.resolved_chains(),
        blocked_registries,
        rejected_registries,
        dependency_truncation: budget.truncation(),
        invalid_declarations,
    })
}

/// The `replace` directives of one `go.mod`, to find the one in effect for a declaration.
///
/// A directive naming a version replaces that version only and wins over one naming none, which
/// replaces every version. A filesystem target's `Path` source then applies to each declaration
/// of the replaced version, not just to the `replace` entry (#1202). Of two directives for the
/// same module and version the last one wins.
struct Replacements {
    /// Per module and replaced version; `None` as a value is a replacement by another module.
    by_module: HashMap<(String, Option<VersionReq>), Option<DependencySource>>,
}

impl Replacements {
    fn new(dependencies: &[GoDependency]) -> Self {
        let by_module = dependencies
            .iter()
            .filter(|dep| dep.directive == GoDirective::Replace)
            .map(|dep| {
                let path =
                    matches!(dep.source, DependencySource::Path { .. }).then(|| dep.source.clone());
                (
                    (dep.module_path.as_str().to_string(), dep.version.clone()),
                    path,
                )
            })
            .collect();
        Self { by_module }
    }

    /// The `Path` source `dep` takes from the directive in effect for its version, if any.
    fn path_source(&self, dep: &GoDependency) -> Option<DependencySource> {
        let module = dep.module_path.as_str().to_string();
        self.by_module
            .get(&(module.clone(), dep.version.clone()))
            .or_else(|| self.by_module.get(&(module, None)))
            .cloned()
            .flatten()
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

/// Strips line comments from a line (everything after //).
///
/// Handles URL schemes (e.g., https://) to avoid stripping URL paths.
// `i` comes from `char_indices()`, always a char boundary.
#[allow(clippy::string_slice)]
fn strip_line_comment(line: &str) -> &str {
    let mut in_url = false;
    for (i, c) in line.char_indices() {
        if c == ':' && line[i..].starts_with("://") {
            in_url = true;
            continue;
        }
        if in_url && c.is_whitespace() {
            in_url = false;
        }
        if !in_url && line[i..].starts_with("//") {
            return &line[..i];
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
    })
}

/// Parses a replace directive line. `target` is the right-hand side of `=>` (a module path or
/// a filesystem path) — used only to classify [`GoDependency::source`] (#1202), never stored
/// as this entry's own `module_path`/`version` (those stay the *replaced* module's identity,
/// matching this function's pre-existing behavior).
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
fn is_filesystem_replace_target(target: &str) -> bool {
    deps_core::parser::looks_like_filesystem_path(target)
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
    fn test_uri() -> Url {
        Url::parse("file:///test/go.mod").unwrap()
    }

    #[test]
    fn test_parse_single_require() {
        let content = r"module example.com/myapp

go 1.21

require github.com/gin-gonic/gin v1.9.1
";
        let result = parse_go_mod(content, &test_uri()).unwrap();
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
        let result = parse_go_mod(content, &test_uri()).unwrap();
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
        let result = parse_go_mod(content, &test_uri()).unwrap();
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
        let result = parse_go_mod(content, &test_uri()).unwrap();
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
        let result = parse_go_mod(content, &test_uri()).unwrap();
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
            let result = parse_go_mod(content, &test_uri()).unwrap();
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
        let result = parse_go_mod(content, &test_uri()).unwrap();
        assert_eq!(result.module_path, Some("example.com/myapp".to_string()));
    }

    #[test]
    fn test_parse_go_version() {
        let content = "go 1.21\n";
        let result = parse_go_mod(content, &test_uri()).unwrap();
        assert_eq!(result.go_version, Some("1.21".to_string()));
    }

    #[test]
    fn test_parse_require_block() {
        let content = r"require (
    github.com/gin-gonic/gin v1.9.1
    golang.org/x/crypto v0.17.0 // indirect
)
";
        let result = parse_go_mod(content, &test_uri()).unwrap();
        assert_eq!(result.dependencies.len(), 2);
        assert!(!result.dependencies[0].indirect);
        assert!(result.dependencies[1].indirect);
    }

    #[test]
    fn test_parse_replace_directive() {
        let content = "replace github.com/old/module => github.com/new/module v1.2.3\n";
        let result = parse_go_mod(content, &test_uri()).unwrap();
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
        let result = parse_go_mod(content, &test_uri()).unwrap();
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
        let result = parse_go_mod(content, &test_uri()).unwrap();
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
        let result = parse_go_mod(content, &test_uri()).unwrap();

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
            .unwrap()
            .dependencies
            .iter()
            .filter(|dep| dep.directive == GoDirective::Require)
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

    /// A module->module replace (no local path involved) must keep resolving through the
    /// normal registry chain — only the filesystem form is exempt.
    #[test]
    fn test_parse_replace_directive_to_module_stays_registry() {
        let content = "replace github.com/old/module => github.com/new/module v1.2.3\n";
        let result = parse_go_mod(content, &test_uri()).unwrap();
        assert_eq!(
            result.dependencies[0].source,
            deps_core::parser::DependencySource::Registry
        );
    }

    #[test]
    fn test_parse_exclude_directive() {
        let content = "exclude github.com/bad/module v0.1.0\n";
        let result = parse_go_mod(content, &test_uri()).unwrap();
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
        let result = parse_go_mod(content, &test_uri()).unwrap();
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
        let result = parse_go_mod(content, &test_uri()).unwrap();
        let dep = &result.dependencies[0];

        assert_eq!(dep.module_path_range.start.line, 0);
        assert!(dep.version_range.is_some());
    }

    #[test]
    fn test_empty_file() {
        let content = "";
        let result = parse_go_mod(content, &test_uri()).unwrap();
        assert_eq!(result.dependencies.len(), 0);
        assert_eq!(result.module_path, None);
        assert_eq!(result.go_version, None);
    }

    #[test]
    fn test_comments_stripped() {
        let content =
            "// This is a comment\nrequire github.com/pkg/errors v0.9.1 // inline comment\n";
        let result = parse_go_mod(content, &test_uri()).unwrap();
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
        let result = parse_go_mod(content, &test_uri()).unwrap();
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
        let result = parse_go_mod(content, &test_uri()).unwrap();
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
        let result = parse_go_mod(content, &test_uri()).unwrap();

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
        let result = parse_go_mod(content, &test_uri()).unwrap();
        assert_eq!(result.dependencies.len(), 0);
    }

    /// #1179 follow-up: a `replace` directive followed by a trailing comment must still parse
    /// the correct module/version, exercising the same `line_without_comment` call site as the
    /// require-block fix.
    #[test]
    fn test_parse_replace_directive_with_trailing_comment() {
        let content = "replace github.com/old/module => github.com/new/module v1.2.3 // pinned\n";
        let result = parse_go_mod(content, &test_uri()).unwrap();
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
        let result = parse_go_mod(content, &test_uri()).unwrap();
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
    /// -> `get_versions_from` path, exercised end-to-end against a real fixture `$GOENV` file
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
        let result = parse_go_mod_with_context(content, &test_uri(), &ctx).unwrap();
        assert_eq!(result.resolved_chains.len(), 1);

        let registry = Arc::new(GoRegistry::new(Arc::clone(&cache)));
        for chain in &result.resolved_chains {
            GoRegistry::register_alternate(&registry, chain);
        }

        let source = result.dependencies[0].source.clone();
        let versions = registry
            .get_versions_from(
                &deps_core::PackageName::new("github.com/gin-gonic/gin"),
                &source,
                FreshnessSettings::default(),
            )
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
        let result = parse_go_mod_with_context(content, &test_uri(), &ctx).unwrap();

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
        let result = parse_go_mod_with_context(content, &test_uri(), &ctx).unwrap();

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
        let result = parse_go_mod_with_context(content, &test_uri(), &ctx).unwrap();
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
        let result = parse_go_mod_with_context(content, &test_uri(), &ctx).unwrap();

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
        let result = parse_go_mod_with_context(content, &test_uri(), &ctx).unwrap();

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
            let result = parse_go_mod_with_context(content, &test_uri(), &ctx).unwrap();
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
        let result = parse_go_mod_with_context(content, &test_uri(), &ctx).unwrap();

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
        let result = parse_go_mod_with_context(content, &test_uri(), &ctx).unwrap();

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

    fn reported(
        result: &impl deps_core::ParseResult,
    ) -> Vec<(String, deps_core::InvalidDeclarationReason)> {
        deps_core::ParseResult::invalid_declarations(result)
            .into_iter()
            .map(|occurrence| (occurrence.key, occurrence.reason))
            .collect()
    }

    #[test]
    fn test_require_without_a_version_is_reported() {
        let result = parse_go_mod(
            "module m\n\nrequire (\n\tgithub.com/a/b\n\n\tgithub.com/c/d v1.0.0\n)\nrequire github.com/e/f\n",
            &test_uri(),
        )
        .unwrap();

        assert_eq!(result.dependencies.len(), 1);
        let keys: Vec<_> = reported(&result).into_iter().map(|(key, _)| key).collect();
        assert_eq!(keys, ["github.com/a/b", "github.com/e/f"]);
    }

    #[test]
    fn test_block_entries_have_the_ranges_of_their_own_line() {
        let content = "module m\n\nreplace (\n\texample.com/a v1.0.0 => example.com/b v1.1.0 // why\n)\nexclude(\n\texample.com/c v0.2.0\n)\n";
        let result = parse_go_mod(content, &test_uri()).unwrap();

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
            let result = parse_go_mod(&content, &test_uri()).unwrap();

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
        let result = parse_go_mod(content, &test_uri()).unwrap();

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
        let result = parse_go_mod(content, &test_uri()).unwrap();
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
        let result = parse_go_mod(content, &test_uri()).unwrap();
        let range = result.dependencies[0].version_range.unwrap();

        assert_eq!((range.start.line, range.start.character), (4, 30));
        assert_eq!((range.end.line, range.end.character), (4, 36));
    }
}
