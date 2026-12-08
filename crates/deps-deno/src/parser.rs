//! `deno.json` / `deno.jsonc` parser using `jsonc-parser`'s AST (D6).
//!
//! Plain JSON is a strict subset of JSONC, so both `deno.json` and `deno.jsonc` share this
//! single code path. Reading positions straight off the AST (rather than a text search) is
//! required here specifically because Deno import maps routinely point several aliases at the
//! identical specifier value — a find-first-occurrence text search would hand every such alias
//! the same source position, corrupting hover/inlay-hint/code-action targeting. `deps-npm` and
//! `deps-composer` since #613 also read positions off this same `jsonc-parser` AST (via
//! `deps_core::json_ast`), for the equally AST-shaped duplicate-key and nested-value bugs their
//! own manifests can hit — this module's `find_last_prop` reuse of that shared helper is the
//! overlap between the two designs; the value-oriented parsing below (specifier scheme
//! detection, escape guards) is Deno-specific and has no equivalent there.

use crate::specifier::{Scheme, parse_specifier};
use crate::types::{DenoDependency, DenoDependencySection};
use deps_core::json_ast::find_last_prop;
use deps_core::lsp_helpers::{LineOffsetTable, byte_span_to_range};
use deps_core::net_policy::RegistryAccessPolicy;
use deps_core::{PackageName, Result, VersionReq};
use jsonc_parser::ast::{Object, ObjectProp, StringLit, Value};
use jsonc_parser::common::Ranged;
use std::borrow::Cow;
use std::collections::HashSet;
use std::sync::Arc;
use url::Url;

/// `.npmrc`-resolution context for [`parse_deno_json_with_context`]'s `npm:`-scheme
/// classification (#1212).
///
/// Mirrors the subset of `deps_npm::config::NpmParseContext` this crate actually needs — no
/// `CatalogDefinitionCache` equivalent, since Deno has no pnpm-catalog concept.
///
/// `deps_engine::setup::register_ecosystems` constructs one of these sharing the exact same
/// `Arc<RegistryAccessPolicy>`/`Arc<NpmConfigCache>` handles it hands to `NpmEcosystem`'s own
/// [`deps_npm::config::NpmParseContext`], so a `.npmrc` file ancestor-walked once for a
/// `package.json` parse is reused, not re-read from disk, for a `deno.json` in the same
/// workspace (and vice versa).
#[non_exhaustive]
#[derive(Debug, Clone, Default)]
pub struct DenoParseContext {
    /// Gates every workspace-declared alternate registry this parse's `.npmrc` resolution
    /// constructs.
    pub policy: Arc<RegistryAccessPolicy>,
    /// Memoizes each distinct `.npmrc` file's raw, unvalidated contents across every parse
    /// that reads it — shared with `deps-npm`'s own cache instance in production (see this
    /// type's own doc).
    pub config_cache: Arc<deps_npm::config::NpmConfigCache>,
}

impl DenoParseContext {
    /// Constructs a `DenoParseContext` from its two required fields.
    ///
    /// Needed because [`Self`] is `#[non_exhaustive]`: a struct literal only works inside
    /// this crate, so every other crate must go through this constructor instead.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::net_policy::RegistryAccessPolicy;
    /// use deps_deno::parser::DenoParseContext;
    /// use deps_npm::config::NpmConfigCache;
    /// use std::sync::Arc;
    ///
    /// let ctx = DenoParseContext::new(
    ///     Arc::new(RegistryAccessPolicy::default()),
    ///     Arc::new(NpmConfigCache::new()),
    /// );
    /// assert!(Arc::strong_count(&ctx.policy) >= 1);
    /// ```
    #[must_use]
    pub const fn new(
        policy: Arc<RegistryAccessPolicy>,
        config_cache: Arc<deps_npm::config::NpmConfigCache>,
    ) -> Self {
        Self {
            policy,
            config_cache,
        }
    }

    /// Constructs a context sharing `policy` with a fresh, private `.npmrc` memoization cache
    /// (impl-critic #1 follow-up to #1212's S5 fix).
    ///
    /// For a caller that needs to thread a live policy through without itself depending on
    /// `deps-npm` — `deps_engine::setup::register_ecosystems`'s deno-without-npm build
    /// configuration (`#[cfg(all(feature = "deno", not(feature = "npm")))]`) cannot name
    /// `deps_npm::config::NpmConfigCache` directly there, since `deps-engine`'s own `deps-npm`
    /// dependency is optional and gated behind its *own* `npm` feature, which is off in that
    /// configuration — `deps-deno` itself always depends on `deps-npm` unconditionally
    /// (`DenoRegistry` delegates `npm:` specifiers to it), so this constructor can build the
    /// cache internally where the type is always nameable.
    ///
    /// # Examples
    ///
    /// ```
    /// use deps_core::net_policy::RegistryAccessPolicy;
    /// use deps_deno::parser::DenoParseContext;
    /// use std::sync::Arc;
    ///
    /// let ctx = DenoParseContext::with_policy(Arc::new(RegistryAccessPolicy::default()));
    /// assert!(Arc::strong_count(&ctx.policy) >= 1);
    /// ```
    #[must_use]
    pub fn with_policy(policy: Arc<RegistryAccessPolicy>) -> Self {
        Self::new(policy, Arc::new(deps_npm::config::NpmConfigCache::new()))
    }
}

/// Result of parsing a `deno.json`/`deno.jsonc` file.
#[non_exhaustive]
#[derive(Debug)]
pub struct DenoParseResult {
    /// All dependencies found in the `imports` and `scopes` maps.
    pub dependencies: Vec<DenoDependency>,
    /// Document URI.
    pub uri: Url,
    /// `Some((kept, total))` once the manifest declared more dependencies than
    /// `deps_core::MAX_DEPENDENCIES_PER_DOCUMENT` (#796).
    pub dependency_truncation: Option<deps_core::DependencyTruncation>,
    /// `imports` entries that are not a usable value or a malformed `jsr:`/`npm:` specifier
    /// (#2181) and `imports`/`scopes` values that are not objects (#2204), read by
    /// [`deps_core::ParseResult::invalid_declarations`].
    pub invalid_declarations: Vec<deps_core::InvalidDeclarationOccurrence>,
    /// Every `.npmrc`-resolved alternate registry index an `npm:`-scheme import classified
    /// against (#1227) — the `deno.json` counterpart of
    /// `deps_npm::parser::NpmParseResult::resolved_registries`. Consumed by
    /// `DenoEcosystem::parse`, which registers each one on the shared
    /// [`crate::registry::DenoRegistry`] via
    /// [`crate::registry::DenoRegistry::register_alternate_npm`] so a later
    /// `AlternateRegistry`-sourced fetch actually has a client to route through, instead of
    /// failing closed to `PackageNotFound` for every request.
    pub resolved_registries: Vec<deps_npm::config::DeclaredNpmRegistry>,
}

deps_core::impl_parse_result!(
    DenoParseResult,
    DenoDependency {
        dependencies: dependencies,
        uri: uri,
        dependency_truncation: dependency_truncation,
        invalid_declarations: invalid_declarations,
    }
);

/// Parses a `deno.json`/`deno.jsonc` file and extracts all `imports` and `scopes` entries
/// with positions.
///
/// # Errors
///
/// Returns an error if the content is not valid JSON/JSONC (malformed syntax, unclosed
/// block comment, stray brace), or if the parsed AST nests deeper than
/// [`deps_core::MAX_JSON_NESTING_DEPTH`] — the file is then not recognized as a Deno
/// manifest and degrades gracefully (spec §6), matching every other ecosystem's
/// parse-failure behavior.
///
/// # Examples
///
/// ```no_run
/// use deps_deno::parser::parse_deno_json;
/// use url::Url;
///
/// let json = r#"{
///   "imports": {
///     "@std/fs": "jsr:@std/fs@^1.0"
///   }
/// }"#;
/// let uri = Url::from_file_path("/project/deno.json").unwrap();
///
/// let result = parse_deno_json(json, &uri).unwrap();
/// assert_eq!(result.dependencies.len(), 1);
/// assert_eq!(result.dependencies[0].name, "jsr:@std/fs");
/// ```
pub fn parse_deno_json(content: &str, uri: &Url) -> Result<DenoParseResult> {
    parse_deno_json_with_context(content, uri, &DenoParseContext::default())
}

/// Parses a `deno.json`/`deno.jsonc` file using `ctx`'s cached `.npmrc` resolution (#1212).
///
/// Classifies `npm:`-scheme imports against `ctx`'s cache instead of [`parse_deno_json`]'s
/// fresh, non-persistent one — the production path, used by
/// [`crate::ecosystem::DenoEcosystem::with_context`] so a `.npmrc` walked once for this
/// workspace is reused across every reparse, and shared with `deps-npm`'s own cache instance
/// when `deps_engine::setup::register_ecosystems` wires both up.
///
/// # Errors
///
/// Same as [`parse_deno_json`].
///
/// # Examples
///
/// ```no_run
/// use deps_deno::parser::{DenoParseContext, parse_deno_json_with_context};
/// use url::Url;
///
/// let json = r#"{
///   "imports": {
///     "@std/fs": "jsr:@std/fs@^1.0"
///   }
/// }"#;
/// let uri = Url::from_file_path("/project/deno.json").unwrap();
/// let ctx = DenoParseContext::default();
///
/// let result = parse_deno_json_with_context(json, &uri, &ctx).unwrap();
/// assert_eq!(result.dependencies.len(), 1);
/// assert_eq!(result.dependencies[0].name, "jsr:@std/fs");
/// ```
pub fn parse_deno_json_with_context(
    content: &str,
    uri: &Url,
    ctx: &DenoParseContext,
) -> Result<DenoParseResult> {
    let root = deps_core::json_ast::parse_jsonc_ast_checked(content, "deno.json")?;

    let line_table = LineOffsetTable::new(content);
    let mut dependencies = Vec::new();
    let mut invalid_declarations = Vec::new();
    let mut budget = deps_core::DependencyBudget::new(deps_core::MAX_DEPENDENCIES_PER_DOCUMENT);

    if let Some(Value::Object(root)) = root {
        let mut collector = Collector {
            content,
            line_table: &line_table,
            dependencies: &mut dependencies,
            invalid: &mut invalid_declarations,
            invalid_budget: deps_core::InvalidDeclarationBudget::new(
                deps_core::MAX_DEPENDENCIES_PER_DOCUMENT,
            ),
            budget: &mut budget,
        };
        if let Some(prop) = find_last_prop(&root, "imports")
            && let Some(imports) = collector.object(prop)
        {
            collector.collect(imports, DenoDependencySection::Imports);
        }
        if let Some(prop) = find_last_prop(&root, "scopes")
            && let Some(scopes) = collector.object(prop)
        {
            let mut seen_scopes = HashSet::new();
            let unique: Vec<_> = scopes
                .properties
                .iter()
                .rev()
                .filter(|scope| seen_scopes.insert(scope.name.as_str().to_string()))
                .collect();
            for scope in unique.into_iter().rev() {
                if let Some(imports) = collector.object(scope) {
                    collector.collect(imports, DenoDependencySection::Scopes);
                }
            }
        }
    }

    let resolved_registries = classify_npm_imports(&mut dependencies, uri, ctx);

    Ok(DenoParseResult {
        dependencies,
        uri: uri.clone(),
        dependency_truncation: budget.truncation(),
        invalid_declarations,
        resolved_registries,
    })
}

/// Reclassifies every `npm:`-scheme dependency whose scope resolves, through the same
/// `.npmrc` hierarchy `deps-npm` reads, to something other than the default public registry
/// (#1202) — Deno reads `.npmrc` for `npm:` specifier registry configuration exactly like
/// Node/npm do, so a manifest declaring `@corp:registry=https://npm.corp.internal` for a
/// `npm:@corp/pkg` import must not send that private package's name to npmjs.com.
///
/// Reuses `deps_npm::config::resolve`/`NpmConfig::resolve_source_for` directly rather than
/// re-implementing `.npmrc` parsing here — `deps-deno` already depends on `deps-npm` for the
/// shared `npm:` name grammar (issue #654 S3), and this is the same SSRF-gated, fail-closed
/// resolution path `deps-npm`'s own parser uses, not a lighter reimplementation of it.
///
/// `ctx`'s policy/config-cache handles are threaded through from [`DenoParseContext`] (#1212)
/// rather than constructed fresh here — in production, `deps_engine::setup::register_ecosystems`
/// shares the exact same handles `NpmEcosystem` reads, so a `.npmrc` walked once for this
/// workspace is reused across every reparse and both ecosystems, and a real server-side
/// policy that allows workspace registries applies identically whether the `npm:` scope entry
/// is read from a `package.json` or a `deno.json`.
///
/// Returns every alternate registry index resolved along the way (#1227), for the caller to
/// register on [`crate::registry::DenoRegistry`] — without that registration, a dependency
/// classified here as `AlternateRegistry` would later fail closed to `PackageNotFound` at
/// fetch time (no client registered for its index), the same shape of bug the classification
/// itself fixed.
fn classify_npm_imports(
    dependencies: &mut [DenoDependency],
    uri: &Url,
    ctx: &DenoParseContext,
) -> Vec<deps_npm::config::DeclaredNpmRegistry> {
    let Some(manifest_dir) = deps_core::lockfile::resolve_manifest_file_path(uri)
        .and_then(|path| path.parent().map(std::path::Path::to_path_buf))
    else {
        return Vec::new();
    };
    if !dependencies.iter().any(|dep| {
        matches!(
            crate::specifier::split_scheme(dep.name.as_str()),
            Some((crate::specifier::Scheme::Npm, _))
        )
    }) {
        return Vec::new();
    }

    let npm_config = deps_npm::config::resolve(&manifest_dir, &ctx.config_cache, &ctx.policy);

    for dep in dependencies {
        let Some((crate::specifier::Scheme::Npm, bare_name)) =
            crate::specifier::split_scheme(dep.name.as_str())
        else {
            continue;
        };
        let (source, entry) = npm_config.resolve_for(&PackageName::new(bare_name));
        if !matches!(source, deps_core::parser::DependencySource::Registry) {
            dep.source = source;
            dep.registry_entry = entry;
        }
    }

    npm_config.resolved_registries()
}

/// The shared state of one document's `imports` and `scopes` walk.
struct Collector<'a> {
    content: &'a str,
    line_table: &'a LineOffsetTable,
    dependencies: &'a mut Vec<DenoDependency>,
    invalid: &'a mut Vec<deps_core::InvalidDeclarationOccurrence>,
    invalid_budget: deps_core::InvalidDeclarationBudget,
    budget: &'a mut deps_core::DependencyBudget,
}

impl Collector<'_> {
    /// The map `prop` holds; a non-`null` non-object is recorded as invalid (#2204).
    fn object<'p, 'v>(&mut self, prop: &'p ObjectProp<'v>) -> Option<&'p Object<'v>> {
        match &prop.value {
            Value::Object(object) => Some(object),
            Value::NullKeyword(_) => None,
            Value::StringLit(_) | Value::NumberLit(_) | Value::BooleanLit(_) | Value::Array(_) => {
                let name = prop.name.range();
                let range = byte_span_to_range(self.content, self.line_table, name.start, name.end);
                self.invalid_budget.record_with(self.invalid, || {
                    deps_core::InvalidDeclarationOccurrence {
                        range,
                        key: prop.name.as_str().to_owned(),
                        reason: deps_core::InvalidDeclarationReason::UnsupportedValue,
                    }
                });
                None
            }
        }
    }

    /// Builds a [`DenoDependency`] for every entry of one specifier map, applying
    /// last-alias-wins deduplication (S6) so a map with two entries for the same alias
    /// produces exactly one dependency, positioned at the *last* occurrence.
    fn collect(&mut self, imports: &Object<'_>, section: DenoDependencySection) {
        let (content, line_table) = (self.content, self.line_table);
        let mut seen_aliases = HashSet::new();
        let mut collected = Vec::new();
        let first_invalid = self.invalid.len();

        // Walk in reverse (last occurrence first) so the first alias we see for a given key
        // is the one that wins; earlier (source-order) duplicates are then skipped.
        for prop in imports.properties.iter().rev() {
            let alias = prop.name.as_str();
            if !seen_aliases.insert(alias.to_string()) {
                continue;
            }
            let reason = match &prop.value {
                // A `null` import deliberately blocks resolution, so it is not a declaration.
                Value::NullKeyword(_) => continue,
                Value::StringLit(value_lit) => {
                    if self.budget.reject_if_exhausted() {
                        continue;
                    }
                    if let Some(dep) = build_dependency(value_lit, content, line_table, section) {
                        collected.extend(self.budget.admit(dep));
                        continue;
                    }
                    // A URL, a path or a bare alias is not a malformed registry dependency; a
                    // bare `npm:/` names no package.
                    if crate::specifier::split_scheme(&value_lit.value).is_none_or(|(_, rest)| {
                        rest.strip_prefix('/').is_some_and(|path| !path.is_empty())
                    }) {
                        continue;
                    }
                    deps_core::InvalidDeclarationReason::MalformedCoordinate
                }
                _ => deps_core::InvalidDeclarationReason::UnsupportedValue,
            };
            self.invalid_budget.record_with(self.invalid, || {
                deps_core::InvalidDeclarationOccurrence {
                    range: byte_span_to_range(
                        content,
                        line_table,
                        prop.range.start,
                        prop.range.end,
                    ),
                    key: alias.to_string(),
                    reason,
                }
            });
        }

        // Restore source order for the surviving (deduplicated) entries.
        collected.reverse();
        self.dependencies.extend(collected);
        if let Some(added) = self.invalid.get_mut(first_invalid..) {
            added.reverse();
        }
    }
}

/// An `npm:` dist-tag floats with the registry, so it is checked for existence only (#2461),
/// as in `package.json`. JSR has no dist-tags.
fn requirement(scheme: Scheme, written: String) -> VersionReq {
    if scheme == Scheme::Npm && deps_npm::parser::is_dist_tag(&written) {
        VersionReq::new("*")
    } else {
        VersionReq::new(written)
    }
}

/// Builds a [`DenoDependency`] from one `imports` value's string literal, or `None` if the
/// value is neither a recognized `jsr:`/`npm:` specifier nor a syntactically incomplete,
/// still-being-typed one (D7 — e.g. `http://`, `file:`, a bare alias — silently skipped,
/// same as an unparseable entry in any other ecosystem).
// `partial_range` comes from `partial_name_range`, itself built from ASCII-find-derived
// offsets, so it is always a char-boundary range.
fn build_dependency(
    value_lit: &StringLit,
    content: &str,
    line_table: &LineOffsetTable,
    section: DenoDependencySection,
) -> Option<DenoDependency> {
    let raw_value = value_lit.value.as_ref();

    // S5 escape guard: `value_lit.range` covers the whole literal *including* its
    // surrounding quotes. Byte-arithmetic from that range into offsets relative to the
    // *unescaped* value is only sound when no unescaping happened — exactly when
    // `value_lit.value` is `Cow::Borrowed` (a direct slice of the source). Deno specifiers
    // never legitimately need escapes, so this is a correctness fail-safe: an escaped
    // value only degrades to the inner-span fallback (no `version_range`) when it fully
    // parses; a partial/in-progress escaped value (#310) is skipped entirely rather than
    // guessing at an unsound byte range for it.
    if let Cow::Owned(_) = &value_lit.value {
        let parsed = parse_specifier(raw_value)?;
        tracing::debug!(
            "deno.json: import value contains escape sequences, skipping precise position tracking"
        );
        let inner_start = value_lit.range.start + 1;
        let inner_end = value_lit.range.end.saturating_sub(1);
        return Some(DenoDependency {
            name: PackageName::new(parsed.name),
            name_range: byte_span_to_range(content, line_table, inner_start, inner_end),
            version_req: parsed
                .version_req
                .map(|written| requirement(parsed.scheme, written)),
            version_range: None,
            section,
            source: deps_core::parser::DependencySource::Registry,
            registry_entry: None,
        });
    }

    // The literal's inner (unquoted) text starts right after its opening quote.
    let value_start = value_lit.range.start + 1;

    if let Some(parsed) = parse_specifier(raw_value) {
        let name_range = byte_span_to_range(
            content,
            line_table,
            value_start + parsed.name_range.start,
            value_start + parsed.name_range.end,
        );
        let version_range = parsed.version_range.map(|r| {
            byte_span_to_range(
                content,
                line_table,
                value_start + r.start,
                value_start + r.end,
            )
        });

        return Some(DenoDependency {
            name: PackageName::new(parsed.name),
            name_range,
            version_req: parsed
                .version_req
                .map(|written| requirement(parsed.scheme, written)),
            version_range,
            section,
            source: deps_core::parser::DependencySource::Registry,
            registry_entry: None,
        });
    }

    // #310: a syntactically incomplete but still in-progress jsr:/npm: specifier ("jsr:",
    // "jsr:@", "jsr:@std", "jsr:@std/", ...) — `parse_specifier` correctly rejects these
    // (not yet a valid, routable name), but a `Dependency` must still exist here for
    // `detect_completion_context` to have a range to fire `PackageName` completion
    // against. This mirrors `deps-npm`'s parser, which always builds a `Dependency` from a
    // `dependencies` object key regardless of scope completeness (`deps-npm/src/parser.rs`)
    // — validity is deferred to `DenoFormatter::validate_package_name`'s diagnostic, not
    // gated at parse time.
    let partial_range = crate::specifier::partial_name_range(raw_value)?;
    let name_range = byte_span_to_range(
        content,
        line_table,
        value_start + partial_range.start,
        value_start + partial_range.end,
    );

    Some(DenoDependency {
        #[expect(
            clippy::string_slice,
            reason = "`partial_range` was computed on `raw_value` at ASCII delimiters"
        )]
        name: PackageName::new(&raw_value[partial_range]),
        name_range,
        version_req: None,
        version_range: None,
        section,
        source: deps_core::parser::DependencySource::Registry,
        registry_entry: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    use deps_core::DepsError;
    use std::assert_matches;

    fn test_uri() -> Url {
        deps_core::test_util::test_uri("/test/deno.json")
    }

    #[test]
    fn test_parse_simple_jsr_import() {
        let json = r#"{
  "imports": {
    "@std/fs": "jsr:@std/fs@^1.0"
  }
}"#;

        let result = parse_deno_json(json, &test_uri()).unwrap();
        assert_eq!(result.dependencies.len(), 1);

        let dep = &result.dependencies[0];
        assert_eq!(dep.name, "jsr:@std/fs");
        assert_eq!(dep.version_req, Some("^1.0".into()));
        assert_matches!(dep.section, DenoDependencySection::Imports);
    }

    #[test]
    fn test_parse_npm_import() {
        let json = r#"{
  "imports": {
    "react": "npm:react@^18"
  }
}"#;

        let result = parse_deno_json(json, &test_uri()).unwrap();
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name, "npm:react");
        assert_eq!(result.dependencies[0].version_req, Some("^18".into()));
    }

    #[test]
    fn test_parse_mixed_jsr_and_npm() {
        let json = r#"{
  "imports": {
    "@std/fs": "jsr:@std/fs@^1.0",
    "react": "npm:react@^18",
    "preact": "npm:preact@^10"
  }
}"#;

        let result = parse_deno_json(json, &test_uri()).unwrap();
        assert_eq!(result.dependencies.len(), 3);
        assert!(result.dependencies.iter().any(|d| d.name == "jsr:@std/fs"));
        assert!(result.dependencies.iter().any(|d| d.name == "npm:react"));
        assert!(result.dependencies.iter().any(|d| d.name == "npm:preact"));
    }

    #[test]
    fn test_parse_empty_imports() {
        let json = r#"{"imports": {}}"#;
        let result = parse_deno_json(json, &test_uri()).unwrap();
        assert!(result.dependencies.is_empty());
    }

    #[test]
    fn test_parse_no_imports_key() {
        let json = r#"{"name": "my-app"}"#;
        let result = parse_deno_json(json, &test_uri()).unwrap();
        assert!(result.dependencies.is_empty());
    }

    #[test]
    fn test_parse_unsupported_specifier_silently_skipped() {
        let json = r#"{
  "imports": {
    "@std/fs": "jsr:@std/fs@^1.0",
    "legacy": "https://deno.land/x/legacy/mod.ts",
    "local": "./local.ts"
  }
}"#;

        let result = parse_deno_json(json, &test_uri()).unwrap();
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name, "jsr:@std/fs");
    }

    #[test]
    fn test_parse_invalid_json_errors() {
        let json = "{ imports: not valid json !!!";
        let result = parse_deno_json(json, &test_uri());
        assert_matches!(
            result,
            Err(DepsError::ParseError { file_type, .. }) if file_type == "deno.json"
        );
    }

    #[test]
    fn test_parse_jsonc_comments_tolerated() {
        let jsonc = r#"{
  // line comment
  "imports": {
    /* block comment */
    "@std/fs": "jsr:@std/fs@^1.0"
  }
}"#;

        let result = parse_deno_json(jsonc, &test_uri()).unwrap();
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name, "jsr:@std/fs");
    }

    #[test]
    fn test_duplicate_alias_keys_last_wins() {
        // S6: jsonc-parser's `Vec<ObjectProp>` does not dedupe like serde_json::Map does.
        let json = r#"{
  "imports": {
    "@std/fs": "jsr:@std/fs@^1.0",
    "@std/fs": "jsr:@std/fs@^2.0"
  }
}"#;

        let result = parse_deno_json(json, &test_uri()).unwrap();
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].version_req, Some("^2.0".into()));
        // The surviving dependency's position must be the *last* occurrence's line.
        assert_eq!(result.dependencies[0].name_range.start.line, 3);
    }

    #[test]
    fn test_two_aliases_same_specifier_get_distinct_positions() {
        // The core reason D6 uses the AST rather than deps-npm's text-search pattern:
        // two different aliases mapping to the identical specifier value must not collapse
        // onto the same source position.
        let json = r#"{
  "imports": {
    "@std/fs": "jsr:@std/fs@^1.0",
    "@std/fs/": "jsr:@std/fs@^1.0"
  }
}"#;

        let result = parse_deno_json(json, &test_uri()).unwrap();
        assert_eq!(result.dependencies.len(), 2);
        let lines: Vec<u32> = result
            .dependencies
            .iter()
            .map(|d| d.name_range.start.line)
            .collect();
        assert_ne!(lines[0], lines[1]);
    }

    #[test]
    fn test_empty_version_after_at_produces_a_version_range() {
        // S7, exercised through the full parser: the completion path relies on
        // `version_range` being `Some` (an empty span) right after the user types '@'.
        let json = r#"{"imports": {"@std/fs": "jsr:@std/fs@"}}"#;
        let result = parse_deno_json(json, &test_uri()).unwrap();
        assert_eq!(result.dependencies.len(), 1);
        let dep = &result.dependencies[0];
        assert_eq!(dep.version_req, Some(String::new().into()));
        let range = dep.version_range.expect("version_range must be Some");
        assert_eq!(range.start, range.end);
    }

    #[test]
    fn test_scoped_npm_import() {
        let json = r#"{"imports": {"node-types": "npm:@types/node@^20"}}"#;
        let result = parse_deno_json(json, &test_uri()).unwrap();
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name, "npm:@types/node");
        assert_eq!(result.dependencies[0].version_req, Some("^20".into()));
    }

    #[test]
    fn test_escaped_specifier_falls_back_to_inner_span_with_no_version_range() {
        // S5 escape-guard fail-safe: a JSON `\uXXXX` escape inside the value (unescaping
        // to the character '1' here) means `value_lit.value` is `Cow::Owned`, so
        // byte-offset arithmetic into the raw *source* text is unsound for anything
        // narrower than the whole literal. `name`/`version_req` still come from the
        // already-unescaped value (jsonc-parser did that work); only position tracking
        // degrades to the inner-span fallback with no `version_range`.
        let json_escape = "\\u0031"; // a JSON \uXXXX escape unescaping to the character '1'
        let raw_value = format!("jsr:@std/fs@{json_escape}.0"); // raw source text, escape included
        let json = format!(r#"{{"imports": {{"@std/fs": "{raw_value}"}}}}"#);
        let result = parse_deno_json(&json, &test_uri()).unwrap();
        assert_eq!(result.dependencies.len(), 1);

        let dep = &result.dependencies[0];
        assert_eq!(dep.name, "jsr:@std/fs");
        assert_eq!(dep.version_req, Some("1.0".into()));
        assert!(dep.version_range.is_none());

        // name_range widens to the raw literal's inner span (excluding quotes) — the
        // whole escaped value text, not just the name portion, and never the whole
        // literal *including* quotes (which would let a later edit delete them).
        let value_start_byte = json.find(&format!("\"{raw_value}\"")).unwrap() + 1;
        let value_end_byte = value_start_byte + raw_value.len();

        assert_eq!(dep.name_range.start.line, 0);
        assert_eq!(dep.name_range.start.character, value_start_byte as u32);
        assert_eq!(dep.name_range.end.character, value_end_byte as u32);
    }

    // --- #310: partial jsr:/npm: specifiers still produce a completion-eligible Dependency ---

    #[test]
    fn test_partial_jsr_bare_scheme_produces_dependency_with_no_version() {
        let json = r#"{"imports": {"@std/fs": "jsr:"}}"#;
        let result = parse_deno_json(json, &test_uri()).unwrap();
        assert_eq!(result.dependencies.len(), 1);
        let dep = &result.dependencies[0];
        assert_eq!(dep.name, "jsr:");
        assert_eq!(dep.version_req, None);
        assert_eq!(dep.version_range, None);
    }

    #[test]
    fn test_partial_jsr_scope_started_produces_dependency() {
        let json = r#"{"imports": {"@std/fs": "jsr:@"}}"#;
        let result = parse_deno_json(json, &test_uri()).unwrap();
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name, "jsr:@");
    }

    #[test]
    fn test_partial_jsr_scope_in_progress_produces_dependency() {
        let json = r#"{"imports": {"@std/fs": "jsr:@std"}}"#;
        let result = parse_deno_json(json, &test_uri()).unwrap();
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name, "jsr:@std");
    }

    #[test]
    fn test_partial_jsr_trailing_slash_produces_dependency() {
        let json = r#"{"imports": {"@std/fs": "jsr:@std/"}}"#;
        let result = parse_deno_json(json, &test_uri()).unwrap();
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name, "jsr:@std/");
    }

    #[test]
    fn test_partial_specifier_name_range_covers_the_typed_text() {
        // The completion path relies on `name_range` spanning exactly the typed text (no
        // quotes) so `detect_completion_context` can extract the right prefix.
        let json = r#"{"imports": {"@std/fs": "jsr:@std/"}}"#;
        let result = parse_deno_json(json, &test_uri()).unwrap();
        let dep = &result.dependencies[0];
        let value_start = json.find(r#""jsr:@std/""#).unwrap() + 1;
        assert_eq!(dep.name_range.start.character, value_start as u32);
        assert_eq!(
            dep.name_range.end.character,
            (value_start + "jsr:@std/".len()) as u32
        );
    }

    #[test]
    fn test_permanently_malformed_empty_scope_still_skipped() {
        // "jsr:@/pkg" is not a partial state (no scope prefix to complete against) --
        // must remain silently skipped, same as before #310.
        let json = r#"{"imports": {"@std/fs": "jsr:@/pkg"}}"#;
        let result = parse_deno_json(json, &test_uri()).unwrap();
        assert!(result.dependencies.is_empty());
    }

    #[test]
    fn test_unsupported_scheme_still_skipped_not_treated_as_partial() {
        let json = r#"{"imports": {"legacy": "https://deno.land/x/legacy/mod.ts"}}"#;
        let result = parse_deno_json(json, &test_uri()).unwrap();
        assert!(result.dependencies.is_empty());
    }

    #[cfg(feature = "lsp-responses")]
    #[test]
    fn test_partial_specifier_end_to_end_completion_context_fires() {
        use deps_core::completion::{CompletionContext, detect_completion_context};

        for value in ["jsr:", "jsr:@", "jsr:@std", "jsr:@std/"] {
            let content = format!(r#"{{"imports": {{"@std/fs": "{value}"}}}}"#);
            let result = parse_deno_json(&content, &test_uri()).unwrap();
            assert_eq!(result.dependencies.len(), 1, "value: {value}");

            let name_range = result.dependencies[0].name_range;
            let cursor = name_range.end; // cursor right after the last typed character
            let context = detect_completion_context(&result, cursor.into(), &content);

            match context {
                CompletionContext::PackageName { prefix, .. } => {
                    assert_eq!(prefix, value, "value: {value}");
                }
                other => panic!("value {value}: expected PackageName context, got {other:?}"),
            }
        }
    }

    #[test]
    fn test_parse_deeply_nested_json_rejected_after_ast_parse() {
        // #618: a deeply nested deno.json must be rejected by the explicit AST nesting-depth
        // guard (deps_core::MAX_JSON_NESTING_DEPTH, tighter than jsonc-parser's own
        // internal 512-deep recursion cap) once it's been safely parsed, matching
        // deps-npm/deps-composer's own JSON depth bound (#617/#430) even though those two
        // apply it to raw text ahead of a strict-JSON `serde_json` parse, not JSONC.
        let depth = deps_core::MAX_JSON_NESTING_DEPTH + 1;
        let json = format!("{}1{}", "[".repeat(depth), "]".repeat(depth));
        let result = parse_deno_json(&json, &test_uri());
        assert_matches!(
            result,
            Err(DepsError::ParseError { file_type, .. }) if file_type == "deno.json"
        );
    }

    #[test]
    fn test_parse_beyond_jsonc_parser_native_cap_is_nesting_too_deep() {
        // #1905: 513 levels trips jsonc-parser's own cap before the AST depth guard runs.
        let depth = 513;
        let json = format!("{}1{}", "[".repeat(depth), "]".repeat(depth));
        let err = parse_deno_json(&json, &test_uri()).expect_err("must be rejected");
        assert_eq!(
            err.parse_failure_kind(),
            Some(deps_core::ParseFailureKind::NestingTooDeep)
        );
    }

    #[test]
    fn test_parse_syntax_error_is_malformed() {
        let err = parse_deno_json("{", &test_uri()).expect_err("must be rejected");
        assert_eq!(
            err.parse_failure_kind(),
            Some(deps_core::ParseFailureKind::Malformed)
        );
    }

    #[test]
    fn test_parse_nesting_at_max_depth_accepted() {
        let depth = deps_core::MAX_JSON_NESTING_DEPTH;
        let json = format!(
            r#"{{"imports": {{}}, "extra": {}1{}}}"#,
            "[".repeat(depth - 1),
            "]".repeat(depth - 1)
        );
        let result = parse_deno_json(&json, &test_uri());
        assert!(result.is_ok());
    }

    #[test]
    fn test_parse_comment_brackets_not_miscounted_as_nesting() {
        // impl-critic #618 S1: a byte-level scanner over raw source text would miscount
        // comment bracket characters as structural nesting; the AST-based check must ignore
        // them entirely, since a comment never produces an AST node.
        let over_max_bracket_count = deps_core::MAX_JSON_NESTING_DEPTH + 5;
        let comment_brackets = "[".repeat(over_max_bracket_count);
        let json = format!(
            r#"{{
  // {comment_brackets}
  "imports": {{
    "@std/fs": "jsr:@std/fs@^1.0"
  }}
}}"#
        );
        let result = parse_deno_json(&json, &test_uri()).unwrap();
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name, "jsr:@std/fs");
    }

    #[test]
    fn test_unclosed_block_comment_is_a_parse_error() {
        // deps-lsp testing gap: the only prior invalid-JSONC test used generic garbage
        // text, not the JSONC-specific failure mode the parser's own docs name.
        let jsonc = r#"{
  /* unclosed comment
  "imports": {
    "@std/fs": "jsr:@std/fs@^1.0"
  }
}"#;
        let result = parse_deno_json(jsonc, &test_uri());
        assert!(result.is_err());
    }

    fn registry_entry_of(npmrc: &str, import: &str) -> Option<deps_npm::types::NpmRegistryEntry> {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join(".npmrc"), npmrc).unwrap();
        let uri = Url::from_file_path(root.path().join("deno.json")).unwrap();
        let json = format!(r#"{{"imports": {{"dep": "{import}"}}}}"#);
        parse_deno_json(&json, &uri).unwrap().dependencies[0].registry_entry
    }

    /// #1965: the `.npmrc` entry that routed an `npm:` import is kept on the dependency.
    #[test]
    fn test_npm_import_records_registry_entry() {
        use deps_npm::types::NpmRegistryEntry;

        assert_eq!(
            registry_entry_of("registry=https://npm.acme.internal\n", "npm:lodash@4.17.15"),
            Some(NpmRegistryEntry::TopLevel)
        );
        assert_eq!(
            registry_entry_of(
                "@acme-corp:registry=https://npm.acme.internal\n",
                "npm:@acme-corp/pkg@^1.0.0"
            ),
            Some(NpmRegistryEntry::Scope)
        );
        assert_eq!(
            registry_entry_of(
                "registry=https://registry.npmjs.org/\n",
                "npm:lodash@4.17.15"
            ),
            None
        );
    }

    /// #1202: an `npm:` scoped import whose scope resolves, via `.npmrc`, to a non-default
    /// registry must classify as non-`Registry` — never sent to npmjs.com. Classifies as the
    /// fail-closed `CustomRegistry` (not the fetchable `AlternateRegistry`) because this call
    /// site resolves under the default [`deps_core::net_policy::RegistryAccessPolicy`]
    /// (public-only) — the same safe-by-default behavior `deps-npm` itself has when no
    /// workspace-registry-enabling policy is threaded in. `CustomRegistry` stays
    /// unconditionally unresolvable regardless of `resolves_alternate_registry` (#1227's
    /// override only widens `AlternateRegistry` handling, per `SourcePolicy::can_resolve_source`'s
    /// own doc), so `DenoFormatter::can_resolve_source` still correctly answers `false` here
    /// and no outbound request is made at all.
    #[test]
    fn test_npm_scoped_import_resolves_via_npmrc() {
        use deps_core::lsp_helpers::{PackageRendering, SourcePolicy};

        let root = tempfile::tempdir().unwrap();
        std::fs::write(
            root.path().join(".npmrc"),
            "@acme-corp:registry=https://npm.acme.internal\n",
        )
        .unwrap();
        let manifest_path = root.path().join("deno.json");
        let uri = Url::from_file_path(&manifest_path).unwrap();

        let json = r#"{"imports": {"secret": "npm:@acme-corp/secretpkg@^1.0.0"}}"#;
        let result = parse_deno_json(json, &uri).unwrap();

        let source = result.dependencies[0].source.clone();
        assert_eq!(
            source,
            deps_core::parser::DependencySource::CustomRegistry {
                url: "https://npm.acme.internal".to_string(),
            }
        );

        // M10 (critic): the opt-out reason on `ecosystem_conformance!`'s
        // `no_non_registry_fixture` field for this crate claims this test asserts the same
        // gate properties `assert_non_registry_source_yields_no_fetch` would — actually
        // calling the gates here (not just checking the raw `source` value) is what makes
        // that claim true rather than an overclaim.
        let formatter = crate::formatter::DenoFormatter;
        assert!(
            !formatter.can_resolve_source(&source),
            "a fail-closed CustomRegistry source must not be resolvable"
        );
        assert!(
            !formatter.source_is_public_registry_content(&source),
            "a fail-closed CustomRegistry source must never be public-registry content"
        );
        assert!(
            formatter.suppress_package_url(&source),
            "a fail-closed CustomRegistry source must suppress the public-registry hover link"
        );
    }

    /// #1953: a top-level `registry=` that is the public npm registry itself leaves an `npm:`
    /// import on plain `Registry` (so it is OSV-scanned as public content) and registers no
    /// alternate client; a non-public top-level `registry=` still does not.
    #[test]
    fn test_npm_import_under_top_level_public_registry_stays_public() {
        use deps_core::lsp_helpers::SourcePolicy;

        let json = r#"{"imports": {"lodash": "npm:lodash@^4.17.0"}}"#;
        let parse_with_npmrc = |npmrc: &str| {
            let root = tempfile::tempdir().unwrap();
            std::fs::write(root.path().join(".npmrc"), npmrc).unwrap();
            let uri = Url::from_file_path(root.path().join("deno.json")).unwrap();
            parse_deno_json(json, &uri).unwrap()
        };

        let formatter = crate::formatter::DenoFormatter;
        for npmrc in [
            "registry=https://registry.npmjs.org/\n",
            "registry=HTTPS://registry.npmjs.org:443\n",
        ] {
            let result = parse_with_npmrc(npmrc);
            let source = result.dependencies[0].source.clone();
            assert_eq!(
                source,
                deps_core::parser::DependencySource::Registry,
                "{npmrc:?}"
            );
            assert!(formatter.source_is_public_registry_content(&source));
            assert!(result.resolved_registries.is_empty());
        }

        for npmrc in [
            "registry=https://npm.acme.internal\n",
            "registry=https://registry.npmjs.org/?x=1\n",
        ] {
            let source = parse_with_npmrc(npmrc).dependencies[0].source.clone();
            assert_ne!(
                source,
                deps_core::parser::DependencySource::Registry,
                "{npmrc:?}"
            );
            assert!(!formatter.source_is_public_registry_content(&source));
        }
    }

    /// #1212: `parse_deno_json_with_context` must resolve against `ctx`'s own policy, not a
    /// hardcoded [`deps_core::net_policy::RegistryAccessPolicy::default`] — a
    /// `WorkspaceRegistryAccess::All` policy (the real server-side config a workspace can set)
    /// must resolve the same `.internal` scope entry [`test_npm_scoped_import_resolves_via_npmrc`]
    /// fails closed under the default policy, this time to a fetchable `AlternateRegistry`.
    /// Before this fix, `classify_npm_imports` always constructed its own default (public-only)
    /// policy internally, so this workspace-level permission never reached `deno.json` parsing
    /// at all, even though the identical `.npmrc` entry would resolve for a sibling
    /// `package.json` once `NpmEcosystem`'s own policy handle allowed it.
    #[test]
    fn test_parse_deno_json_with_context_uses_injected_policy_not_hardcoded_default() {
        use deps_core::net_policy::{RegistryAccessPolicy, WorkspaceRegistryAccess};

        let root = tempfile::tempdir().unwrap();
        std::fs::write(
            root.path().join(".npmrc"),
            "@acme-corp:registry=https://npm.acme.internal\n",
        )
        .unwrap();
        let manifest_path = root.path().join("deno.json");
        let uri = Url::from_file_path(&manifest_path).unwrap();
        let json = r#"{"imports": {"secret": "npm:@acme-corp/secretpkg@^1.0.0"}}"#;

        let ctx = DenoParseContext::new(
            Arc::new(RegistryAccessPolicy::with_allowlist(
                WorkspaceRegistryAccess::All,
                Arc::new(deps_core::net_policy::PrivateRegistryAllowlist::for_test(
                    &["npm.acme.internal"],
                )),
            )),
            Arc::new(deps_npm::config::NpmConfigCache::new()),
        );
        let result = parse_deno_json_with_context(json, &uri, &ctx).unwrap();

        assert_eq!(
            result.dependencies[0].source,
            deps_core::parser::DependencySource::AlternateRegistry {
                index: "https://npm.acme.internal".to_string(),
                mirrors_public_registry: false,
            },
            "an injected All-access policy must resolve the .internal scope entry, proving \
             ctx's own policy — not a hardcoded default — drives classification"
        );
    }

    /// #1212: two parses sharing the same [`DenoParseContext`] (thus the same
    /// `Arc<NpmConfigCache>`) must both classify correctly off one underlying `.npmrc` read —
    /// proving the shared cache is actually threaded through, not merely accepted and ignored.
    /// Test-coverage gap (tester follow-up to #1212): the earlier version of this test only
    /// re-read an *unchanged* `.npmrc` twice, which would pass identically even with a no-op
    /// cache (a correctness check, not a caching check). Proves genuine cache reuse instead by
    /// diffing `deps_core::fs_probe`'s process-global read counter (the same technique
    /// `deps-core`'s own `MtimeFileCache` cache-hit tests use): the first call must read
    /// `.npmrc` from disk once (priming the cache), and a second call sharing the same
    /// `DenoParseContext` must do zero additional reads — proving `ctx.config_cache` is
    /// genuinely threaded through `classify_npm_imports`, not accepted and silently ignored.
    #[test]
    fn test_parse_deno_json_with_context_shares_config_cache_across_calls() {
        use deps_core::net_policy::RegistryAccessPolicy;

        let root = tempfile::tempdir().unwrap();
        std::fs::write(
            root.path().join(".npmrc"),
            "@acme-corp:registry=https://npm.acme.internal\n",
        )
        .unwrap();
        let manifest_path = root.path().join("deno.json");
        let uri = Url::from_file_path(&manifest_path).unwrap();
        let json = r#"{"imports": {"secret": "npm:@acme-corp/secretpkg@^1.0.0"}}"#;

        let ctx = DenoParseContext::new(
            Arc::new(RegistryAccessPolicy::default()),
            Arc::new(deps_npm::config::NpmConfigCache::new()),
        );

        // Prime the cache — this first call must read `.npmrc` from disk.
        let (first, miss) = deps_core::fs_probe::measure(|| {
            parse_deno_json_with_context(json, &uri, &ctx).unwrap()
        });
        assert!(miss.reads > 0, "the priming parse must be counted");
        assert_eq!(
            first.dependencies[0].source,
            deps_core::parser::DependencySource::CustomRegistry {
                url: "https://npm.acme.internal".to_string(),
            }
        );

        let (second, probes) = deps_core::fs_probe::measure(|| {
            parse_deno_json_with_context(json, &uri, &ctx).unwrap()
        });

        assert_eq!(
            probes.reads, 0,
            "a second parse sharing the same DenoParseContext must do zero additional file \
             reads — the cache must be genuinely threaded through, not accepted and ignored"
        );
        assert_eq!(
            second.dependencies[0].source,
            deps_core::parser::DependencySource::CustomRegistry {
                url: "https://npm.acme.internal".to_string(),
            }
        );
    }

    /// A `jsr:` import never has an alternate-registry concept, and an `npm:` import with no
    /// matching `.npmrc` scope entry must stay `Registry` (NFR-005-equivalent: zero
    /// regression for the common case).
    #[test]
    fn test_no_npmrc_and_jsr_scheme_stay_registry() {
        let root = tempfile::tempdir().unwrap();
        let manifest_path = root.path().join("deno.json");
        let uri = Url::from_file_path(&manifest_path).unwrap();

        let json = r#"{"imports": {
            "@std/fs": "jsr:@std/fs@^1.0",
            "react": "npm:react@^18"
        }}"#;
        let result = parse_deno_json(json, &uri).unwrap();

        for dep in &result.dependencies {
            assert_eq!(dep.source, deps_core::parser::DependencySource::Registry);
        }
    }

    use deps_core::test_util::reported;

    #[test]
    fn test_unusable_imports_are_reported_but_non_registry_ones_are_not() {
        let result = parse_deno_json(
            r#"{"imports": {"a": 5, "b": "npm:@/x", "c": null, "d": "./local.ts", "e": "https://x.test/m.ts"}}"#,
            &deps_core::test_util::test_uri("/p/deno.json"),
        )
        .unwrap();

        assert_eq!(
            reported(&result),
            [
                (
                    "a".to_owned(),
                    deps_core::InvalidDeclarationReason::UnsupportedValue
                ),
                (
                    "b".to_owned(),
                    deps_core::InvalidDeclarationReason::MalformedCoordinate
                ),
            ]
        );
    }

    #[test]
    fn test_wrong_typed_sections_and_a_nameless_specifier_are_reported() {
        let parse = |content: &str| {
            parse_deno_json(content, &deps_core::test_util::test_uri("/p/deno.json")).unwrap()
        };
        let unsupported = deps_core::InvalidDeclarationReason::UnsupportedValue;

        assert_eq!(
            reported(&parse(r#"{"imports": [], "scopes": "x"}"#)),
            ["imports", "scopes"].map(|key| (key.to_owned(), unsupported))
        );
        assert!(reported(&parse(r#"{"imports": null, "scopes": {}}"#)).is_empty());
        assert_eq!(
            reported(&parse(r#"{"imports": {"broken": "npm:/"}}"#)),
            [(
                "broken".to_owned(),
                deps_core::InvalidDeclarationReason::MalformedCoordinate
            )]
        );
    }

    #[test]
    fn test_directory_mappings_of_a_registry_package_are_not_malformed() {
        let result = parse_deno_json(
            r#"{"imports": {"preact/": "npm:/preact@10/", "@std/": "jsr:/@std/fs@1/"}}"#,
            &deps_core::test_util::test_uri("/p/deno.json"),
        )
        .unwrap();

        assert_eq!(reported(&result), []);
    }

    /// #2461: a dist-tag is a wildcard, as in `package.json`.
    #[test]
    fn test_npm_dist_tag_is_a_wildcard() {
        let json = r#"{"imports": {"a": "npm:chalk@latest", "b": "npm:react@beta"}}"#;
        let result = parse_deno_json(json, &test_uri()).unwrap();
        for dep in &result.dependencies {
            assert_eq!(dep.version_req, Some("*".into()), "{:?}", dep.name);
        }
    }

    /// #2462: directory-form specifiers and `scopes` entries are checked.
    #[test]
    fn test_directory_imports_and_scopes_are_dependencies() {
        let json = r#"{
  "imports": {"express/": "npm:/express@4.0.0/"},
  "scopes": {
    "./vendor/": {"lodash": "npm:lodash@4.17.4", "bad": "jsr:@/x"},
    "./broken/": 1
  }
}"#;
        let result = parse_deno_json(json, &test_uri()).unwrap();
        let found: Vec<_> = result
            .dependencies
            .iter()
            .map(|dep| (dep.name.as_str(), dep.section))
            .collect();
        assert_eq!(
            found,
            [
                ("npm:express", DenoDependencySection::Imports),
                ("npm:lodash", DenoDependencySection::Scopes),
            ]
        );
        let keys: Vec<_> = result
            .invalid_declarations
            .iter()
            .map(|occurrence| occurrence.key.as_str())
            .collect();
        assert_eq!(keys, ["bad", "./broken/"]);
    }
}
