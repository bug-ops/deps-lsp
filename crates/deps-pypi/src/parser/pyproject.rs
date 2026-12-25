//! `pyproject.toml` parsing: PEP 621, PEP 735, Poetry, and PEP 517/518
//! build-system requires.

use super::{
    ParseResult, PypiParser, Segment, SourceMap, normalize_marker_string, span_start, span_to_range,
};
use crate::config::{IndexDeclaration, PackageRoute, PackageRule, PypiIndexConfig, RuleTarget};
use crate::error::Result;
use crate::types::{PypiDependency, PypiDependencySection, PypiDependencySource};
use deps_core::lsp_helpers::LineOffsetTable;
use deps_core::net_policy::RegistryAccessPolicy;
use deps_core::{
    BlockedRegistryOccurrence, InvalidDeclarationOccurrence, InvalidDeclarationReason,
    RejectedRegistryOccurrence, RewriteRestriction,
};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use toml_span::value::{Table, Value};
use url::Url;

/// Everything a `pyproject.toml` parse needs to resolve a dependency's PyPI index routing
/// (spec FR-002/003/005/006/007/013) — built once from the TOML tree's `[[tool.poetry.source]]`
/// and `[tool.uv.index]`/`[tool.uv.sources]` tables (see [`PypiParser::parse_content_with_policy`]),
/// then threaded through every dependency-parsing function below.
pub(super) struct IndexContext<'a> {
    /// Which TOML-table key spelling this manifest uses for dependency tables.
    pub(super) dialect: TableDialect,
    /// The primary/extras/named-source router (FR-005's chain rules).
    pub(super) config: &'a PypiIndexConfig,
    /// `[tool.uv.sources]` entries, keyed by dependency name (FR-013) — the uv analogue of
    /// Poetry's per-dependency `source = "<name>"` key.
    pub(super) uv_sources: &'a HashMap<String, UvSource>,
    /// Accumulates a [`BlockedRegistryOccurrence`] (#925) for every dependency
    /// [`Self::resolve`] routes through an entry blocked by the current
    /// `registries.workspace_registries` policy — a `RefCell` because `resolve` is called from
    /// several independent `parse_*` helpers (PEP 621/735, Poetry, build-system requires) that
    /// each only see their own local `Vec<PypiDependency>`, not one shared result accumulator.
    pub(super) blocked_registries: RefCell<Vec<BlockedRegistryOccurrence>>,
    /// [`Self::blocked_registries`]'s counterpart for every rejection reason *other* than a
    /// policy-blocked host (#1438).
    pub(super) rejected_registries: RefCell<Vec<RejectedRegistryOccurrence>>,
    /// Declarations no helper could turn into a dependency (#2181), behind a `RefCell` for the
    /// same reason as [`Self::blocked_registries`].
    pub(super) invalid_declarations: RefCell<Vec<InvalidDeclarationOccurrence>>,
}

/// What a `[tool.uv.sources]` entry says about its dependency.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum UvSource {
    /// `{ index = "<name>" }`, or a list whose entries all name that one declared index:
    /// resolved against it.
    Index(String),
    /// Any other entry (git, URL, path, workspace, several indexes): the dependency does not
    /// come from an index this manifest binds it to, so it is not looked up in any.
    Elsewhere,
}

/// The key spellings that differ between Poetry's and pipenv's dependency tables, which
/// otherwise share one entry shape (a version string or an inline table).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TableDialect {
    /// `pyproject.toml` `[tool.poetry.*dependencies]`.
    Poetry,
    /// `Pipfile` `[packages]` / `[dev-packages]`.
    Pipfile,
}

impl TableDialect {
    const fn label(self) -> &'static str {
        match self {
            Self::Poetry => "Poetry",
            Self::Pipfile => "Pipfile",
        }
    }

    /// Key naming the `[[source]]` entry a dependency is pinned to.
    const fn named_source_key(self) -> &'static str {
        match self {
            Self::Poetry => "source",
            Self::Pipfile => "index",
        }
    }

    /// Key holding the git revision.
    const fn git_ref_key(self) -> &'static str {
        match self {
            Self::Poetry => "rev",
            Self::Pipfile => "ref",
        }
    }

    /// Key holding a direct archive URL.
    const fn url_key(self) -> &'static str {
        match self {
            Self::Poetry => "url",
            Self::Pipfile => "file",
        }
    }
}

impl IndexContext<'_> {
    /// Reads the section `name` of `table` as `shape`, reporting it at its key when it is
    /// present with another type.
    pub(super) fn section<'t, 'de, T>(
        &self,
        table: &'t Table<'de>,
        name: &str,
        shape: impl FnOnce(&'t Value<'de>) -> Option<T>,
        content: &str,
        line_table: &LineOffsetTable,
    ) -> Option<T> {
        let (key, value) = table.get_key_value(name)?;
        let section = shape(value);
        if section.is_none() {
            self.record_wrong_section(key, content, line_table);
        }
        section
    }

    /// Reports a wrong-typed section under the invalid-declaration cap, so a notice never
    /// displaces a dependency (#2222).
    fn record_wrong_section(
        &self,
        key: &toml_span::value::Key<'_>,
        content: &str,
        line_table: &LineOffsetTable,
    ) {
        self.record_invalid(
            span_to_range(content, line_table, key.span),
            &key.name,
            InvalidDeclarationReason::UnsupportedValue,
        );
    }

    /// Records a notice under the invalid-declaration cap, so notices never displace dependencies.
    fn record_invalid(
        &self,
        range: deps_core::position::Range,
        key: &str,
        reason: InvalidDeclarationReason,
    ) {
        let mut invalid = self.invalid_declarations.borrow_mut();
        if invalid.len() >= deps_core::MAX_DEPENDENCIES_PER_DOCUMENT {
            return;
        }
        invalid.push(InvalidDeclarationOccurrence {
            range,
            key: key.to_owned(),
            reason,
        });
    }

    /// Resolves `dep`'s source through `self.config`, **only** when `dep.source` is still the
    /// PEP 508-string-parser default `Registry` — a dependency already routed to Git/Path/Url
    /// (a direct reference) has no PyPI index concept and is left untouched.
    fn resolve(&self, dep: &mut PypiDependency) {
        if dep.source != PypiDependencySource::Registry {
            return;
        }
        let binding = match self.uv_sources.get(dep.name.as_str()) {
            Some(UvSource::Elsewhere) => {
                dep.source = PypiDependencySource::UnresolvedRepository;
                dep.index_declaration = IndexDeclaration::Replaces;
                return;
            }
            Some(UvSource::Index(index)) => Some(index.as_str()),
            None => None,
        };
        let route = self.route(dep.name.as_str(), binding, dep.name_range);
        dep.uv_index = binding.and_then(deps_core::native_cooldown::UvIndexLabel::new);
        (dep.source, dep.index_route) = (route.source, route.index_route);
        dep.index_declaration = route.declaration;
    }

    /// Routes the dependency `name` declared at `name_range`, recording an unusable index.
    fn route<'b>(
        &'b self,
        name: &str,
        binding: Option<&'b str>,
        name_range: deps_core::position::Range,
    ) -> PackageRoute<'b> {
        let route = self.config.route_package(name, binding);
        if route.uses_index {
            self.record_unusable_route(route.named, name_range);
        }
        route
    }

    /// Records the dependency at `name_range` as blocked or rejected when the index it routes
    /// to (`named`, or the primary/extras chain for `None`) is unusable.
    fn record_unusable_route(&self, named: Option<&str>, name_range: deps_core::position::Range) {
        if let Some(classification) = self.config.blocked_class_for(named) {
            self.blocked_registries
                .borrow_mut()
                .push(classification.into_occurrence(name_range));
        } else if let Some(classification) = self.config.rejected_reason_for(named) {
            self.rejected_registries
                .borrow_mut()
                .push(classification.into_occurrence(name_range));
        }
    }
}

impl PypiParser {
    /// Parse pyproject.toml content and extract all dependencies.
    ///
    /// Parses both PEP 621 and Poetry formats in a single pass.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - TOML is malformed
    /// - PEP 508 dependency specifications are invalid
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use deps_pypi::parser::PypiParser;
    /// # use url::Url;
    /// let parser = PypiParser::new();
    /// let content = std::fs::read_to_string("pyproject.toml").unwrap();
    /// let uri = Url::from_file_path("/project/pyproject.toml").unwrap();
    /// let result = parser.parse_content(&content, &uri).unwrap();
    /// ```
    pub fn parse_content(&self, content: &str, uri: &Url) -> Result<ParseResult> {
        self.parse_content_with_policy(content, uri, &RegistryAccessPolicy::default())
    }

    /// Like [`Self::parse_content`], but resolves `[[tool.poetry.source]]`/
    /// `[tool.uv.index]`/`[tool.uv.sources]` index declarations (spec FR-002/003/005–007/013)
    /// against `policy` rather than the default (`public_only`) — the production entry point
    /// `PypiEcosystem` calls, threading through its own live `RegistryAccessPolicy` handle.
    ///
    /// # Errors
    ///
    /// Same as [`Self::parse_content`].
    pub fn parse_content_with_policy(
        &self,
        content: &str,
        uri: &Url,
        policy: &RegistryAccessPolicy,
    ) -> Result<ParseResult> {
        let doc = parse_toml_document(content)?;

        let line_table = LineOffsetTable::new(content);
        let mut dependencies = Vec::new();
        // Shared across every section below (#796) — the ceiling is per-document, not
        // per-section.
        let mut budget = deps_core::DependencyBudget::new(deps_core::MAX_DEPENDENCIES_PER_DOCUMENT);

        let root_table = match doc.as_table() {
            Some(t) => t,
            None => {
                return Ok(ParseResult {
                    dynamic_watches: Vec::new(),
                    unread_index_sources: Vec::new(),
                    dependencies,
                    workspace_root: None,
                    uri: uri.clone(),
                    document_links: Vec::new(),
                    resolved_chains: Vec::new(),
                    blocked_registries: Vec::new(),
                    rejected_registries: Vec::new(),
                    dependency_truncation: budget.truncation(),
                    invalid_declarations: Vec::new(),
                });
            }
        };

        // Index declarations are resolved from the full TOML tree up front — unlike
        // requirements.txt's line-oriented two-pass parse, a TOML document has no
        // "position relative to a dependency" concept at all, so this single pass over
        // `tool.poetry`/`tool.uv` before any dependency is parsed already gives every
        // dependency function the fully-collected config (spec FR-007/FR-013).
        let mut config = PypiIndexConfig::new();
        let mut uv_sources: HashMap<String, UvSource> = HashMap::new();
        if let Some(tool_table) = get_table(root_table, "tool") {
            if let Some(poetry) = get_table(tool_table, "poetry") {
                collect_poetry_sources(poetry, &mut config, policy);
            }
            if let Some(uv) = get_table(tool_table, "uv") {
                collect_uv_indexes(uv, &mut config, policy);
                collect_uv_flat_sources(uv, &mut config);
                collect_uv_mistyped_keys(uv, &mut config);
                collect_uv_sources(uv, &config, &mut uv_sources);
            }
            if let Some(pdm) = get_table(tool_table, "pdm") {
                collect_pdm_sources(pdm, &mut config, policy);
            }
        }
        let ctx = IndexContext {
            dialect: TableDialect::Poetry,
            config: &config,
            uv_sources: &uv_sources,
            blocked_registries: RefCell::new(Vec::new()),
            rejected_registries: RefCell::new(Vec::new()),
            invalid_declarations: RefCell::new(Vec::new()),
        };

        // PEP 517/518
        if let Some(build_system) = get_table(root_table, "build-system") {
            dependencies.extend(self.parse_build_system_requires(
                build_system,
                content,
                &line_table,
                &ctx,
                &mut budget,
            ));
        }

        if let Some(project) = get_table(root_table, "project") {
            dependencies.extend(self.parse_pep621_dependencies(
                project,
                content,
                &line_table,
                &ctx,
                &mut budget,
            ));
            dependencies.extend(self.parse_pep621_optional_dependencies(
                project,
                content,
                &line_table,
                &ctx,
                &mut budget,
            ));
        }

        // PEP 735
        if let Some(dep_groups) = ctx.section(
            root_table,
            "dependency-groups",
            Value::as_table,
            content,
            &line_table,
        ) {
            dependencies.extend(self.parse_dependency_groups(
                dep_groups,
                content,
                &line_table,
                &ctx,
                &mut budget,
            ));
        }

        if let Some(tool_table) = get_table(root_table, "tool")
            && let Some(poetry) = get_table(tool_table, "poetry")
        {
            dependencies.extend(self.parse_poetry_dependencies(
                poetry,
                content,
                &line_table,
                &ctx,
                &mut budget,
            ));
            dependencies.extend(self.parse_poetry_groups(
                poetry,
                content,
                &line_table,
                &ctx,
                &mut budget,
            ));
        }

        Ok(ParseResult {
            dynamic_watches: Vec::new(),
            unread_index_sources: Vec::new(),
            dependencies,
            workspace_root: None,
            uri: uri.clone(),
            document_links: Vec::new(),
            resolved_chains: config.resolved_chains(),
            blocked_registries: ctx.blocked_registries.into_inner(),
            rejected_registries: ctx.rejected_registries.into_inner(),
            dependency_truncation: budget.truncation(),
            invalid_declarations: ctx.invalid_declarations.into_inner(),
        })
    }

    /// Parse PEP 517/518 `[build-system]` requires array.
    ///
    /// Always succeeds: a malformed individual requirement is recorded as an invalid
    /// declaration rather than propagated.
    fn parse_build_system_requires(
        &self,
        build_system: &Table<'_>,
        content: &str,
        line_table: &LineOffsetTable,
        ctx: &IndexContext<'_>,
        budget: &mut deps_core::DependencyBudget,
    ) -> Vec<PypiDependency> {
        let Some(requires) = ctx.section(
            build_system,
            "requires",
            Value::as_array,
            content,
            line_table,
        ) else {
            return Vec::new();
        };

        let array = RequirementArray {
            values: requires,
            key: "requires",
            section: PypiDependencySection::BuildSystem,
        };
        self.parse_requirement_array(&array, content, line_table, ctx, budget)
    }

    /// Parse PEP 621 `[project.dependencies]` array.
    ///
    /// Always succeeds: a malformed individual requirement is recorded as an invalid
    /// declaration rather than propagated.
    fn parse_pep621_dependencies(
        &self,
        project: &Table<'_>,
        content: &str,
        line_table: &LineOffsetTable,
        ctx: &IndexContext<'_>,
        budget: &mut deps_core::DependencyBudget,
    ) -> Vec<PypiDependency> {
        let Some(requirements) = ctx.section(
            project,
            "dependencies",
            Value::as_array,
            content,
            line_table,
        ) else {
            return Vec::new();
        };

        let array = RequirementArray {
            values: requirements,
            key: "dependencies",
            section: PypiDependencySection::Dependencies,
        };
        self.parse_requirement_array(&array, content, line_table, ctx, budget)
    }

    /// Parse PEP 621 `[project.optional-dependencies]` tables.
    ///
    /// Always succeeds: a malformed individual requirement is recorded as an invalid
    /// declaration rather than propagated.
    fn parse_pep621_optional_dependencies(
        &self,
        project: &Table<'_>,
        content: &str,
        line_table: &LineOffsetTable,
        ctx: &IndexContext<'_>,
        budget: &mut deps_core::DependencyBudget,
    ) -> Vec<PypiDependency> {
        let Some(groups) = ctx.section(
            project,
            "optional-dependencies",
            Value::as_table,
            content,
            line_table,
        ) else {
            return Vec::new();
        };

        let mut dependencies = Vec::new();
        for (group_key, group_val) in groups {
            let Some(values) = group_val.as_array() else {
                ctx.record_wrong_section(group_key, content, line_table);
                continue;
            };
            let array = RequirementArray {
                values,
                key: &group_key.name,
                section: PypiDependencySection::OptionalDependencies {
                    group: group_key.name.to_string(),
                },
            };
            dependencies
                .extend(self.parse_requirement_array(&array, content, line_table, ctx, budget));
        }

        dependencies
    }

    /// Parse PEP 735 `[dependency-groups]` tables.
    ///
    /// Format: `[dependency-groups]` with named groups containing arrays of PEP 508 requirements.
    /// Example:
    /// ```toml
    /// [dependency-groups]
    /// dev = ["pytest>=8.0", "mypy>=1.0"]
    /// test = ["pytest>=8.0", "pytest-cov>=4.0"]
    /// ```
    ///
    /// Always succeeds: a malformed individual requirement is recorded as an invalid
    /// declaration rather than propagated.
    fn parse_dependency_groups(
        &self,
        dep_groups: &Table<'_>,
        content: &str,
        line_table: &LineOffsetTable,
        ctx: &IndexContext<'_>,
        budget: &mut deps_core::DependencyBudget,
    ) -> Vec<PypiDependency> {
        let mut dependencies = Vec::new();

        for (group_key, group_val) in dep_groups {
            let Some(values) = group_val.as_array() else {
                ctx.record_wrong_section(group_key, content, line_table);
                continue;
            };
            let array = RequirementArray {
                values,
                key: &group_key.name,
                section: PypiDependencySection::DependencyGroup {
                    group: group_key.name.to_string(),
                },
            };
            dependencies
                .extend(self.parse_requirement_array(&array, content, line_table, ctx, budget));
        }

        dependencies
    }

    /// Parses one array of PEP 508 requirement strings.
    fn parse_requirement_array(
        &self,
        array: &RequirementArray<'_>,
        content: &str,
        line_table: &LineOffsetTable,
        ctx: &IndexContext<'_>,
        budget: &mut deps_core::DependencyBudget,
    ) -> Vec<PypiDependency> {
        let mut dependencies = Vec::new();

        for value in array.values {
            // Over-cap entries are skipped unparsed; below the cap an entry takes a slot only
            // once it parses as a valid dependency (#2283, #2310).
            if budget.reject_if_exhausted() {
                continue;
            }
            let Some(dep_str) = value.as_str() else {
                if !is_include_group(&array.section, value) {
                    ctx.record_invalid(
                        span_to_range(content, line_table, value.span),
                        array.key,
                        InvalidDeclarationReason::UnsupportedValue,
                    );
                }
                continue;
            };
            match self.parse_pep508_requirement(
                dep_str,
                Some(SourceMap::new(&[Segment {
                    logical: 0,
                    physical: value.span.start,
                }])),
                content,
                line_table,
            ) {
                Ok(mut dep) => {
                    dep.section = array.section.clone();
                    ctx.resolve(&mut dep);
                    dependencies.extend(budget.admit(dep));
                }
                Err(e) => {
                    tracing::warn!(
                        "Failed to parse dependency '{}': {}",
                        super::truncate_for_log(dep_str),
                        e.reason_for_log()
                    );
                    if !has_context_placeholder(dep_str) {
                        ctx.record_invalid(
                            span_to_range(content, line_table, value.span),
                            super::invalid_requirement_key(dep_str),
                            super::invalid_requirement_reason(&e),
                        );
                    }
                }
            }
        }

        dependencies
    }

    /// Parse Poetry `[tool.poetry.dependencies]` table.
    ///
    /// Always succeeds: a malformed individual dependency is logged and skipped rather
    /// than propagated.
    fn parse_poetry_dependencies(
        &self,
        poetry: &Table<'_>,
        content: &str,
        line_table: &LineOffsetTable,
        ctx: &IndexContext<'_>,
        budget: &mut deps_core::DependencyBudget,
    ) -> Vec<PypiDependency> {
        let Some(deps_table) =
            ctx.section(poetry, "dependencies", Value::as_table, content, line_table)
        else {
            return Vec::new();
        };

        // The `python` key is the interpreter constraint, not a package.
        self.parse_dependency_table(
            deps_table.iter().filter(|(key, _)| key.name != "python"),
            &PypiDependencySection::PoetryDependencies,
            content,
            line_table,
            ctx,
            budget,
        )
    }

    /// Parse Poetry `[tool.poetry.group.*.dependencies]` tables.
    ///
    /// Always succeeds: a malformed individual dependency is logged and skipped rather
    /// than propagated.
    fn parse_poetry_groups(
        &self,
        poetry: &Table<'_>,
        content: &str,
        line_table: &LineOffsetTable,
        ctx: &IndexContext<'_>,
        budget: &mut deps_core::DependencyBudget,
    ) -> Vec<PypiDependency> {
        let Some(groups_table) = ctx.section(poetry, "group", Value::as_table, content, line_table)
        else {
            return Vec::new();
        };

        let mut dependencies = Vec::new();
        for (group_name_key, group_val) in groups_table {
            let Some(group) = group_val.as_table() else {
                ctx.record_wrong_section(group_name_key, content, line_table);
                continue;
            };
            let Some(deps_table) =
                ctx.section(group, "dependencies", Value::as_table, content, line_table)
            else {
                continue;
            };
            dependencies.extend(self.parse_dependency_table(
                deps_table,
                &PypiDependencySection::PoetryGroup {
                    group: group_name_key.name.to_string(),
                },
                content,
                line_table,
                ctx,
                budget,
            ));
        }
        dependencies
    }

    /// Parses every entry of one TOML dependency table into dependencies tagged `section`.
    ///
    /// Shared by Poetry's dependency/group tables and Pipfile's `[packages]`/`[dev-packages]`;
    /// `ctx.dialect` selects the key spellings. A malformed entry is logged and skipped.
    /// Poetry's multiple-constraints form yields one dependency per constraint, each under the
    /// same name range and restricted from bulk rewrites (#2196).
    pub(super) fn parse_dependency_table<'t>(
        &self,
        entries: impl IntoIterator<Item = (&'t toml_span::value::Key<'t>, &'t Value<'t>)>,
        section: &PypiDependencySection,
        content: &str,
        line_table: &LineOffsetTable,
        ctx: &IndexContext<'_>,
        budget: &mut deps_core::DependencyBudget,
    ) -> Vec<PypiDependency> {
        let mut dependencies = Vec::new();
        for (name_key, value) in entries {
            let name = &name_key.name;
            let (declarations, rewrite_restriction) = match multiple_constraints(ctx.dialect, value)
            {
                Some(elements) => (elements, Some(RewriteRestriction::OneOfMultipleConstraints)),
                None => (std::slice::from_ref(value), None),
            };

            for declaration in declarations {
                if budget.reject_if_exhausted() {
                    continue;
                }
                let position = span_start(content, line_table, name_key.span);
                match self.parse_table_dependency(
                    name,
                    declaration,
                    Some(position),
                    content,
                    line_table,
                    ctx,
                ) {
                    Ok(mut dep) => {
                        dep.section = section.clone();
                        if rewrite_restriction.is_some() {
                            dep.version_range =
                                constraint_version_range(declaration, content, line_table);
                            dep.rewrite_restriction = rewrite_restriction;
                        }
                        dependencies.extend(budget.admit(dep));
                    }
                    Err(e) => {
                        tracing::warn!(
                            "Failed to parse {} dependency '{}': {}",
                            ctx.dialect.label(),
                            super::truncate_for_log(name),
                            e.reason_for_log()
                        );
                        ctx.record_invalid(
                            span_to_range(content, line_table, name_key.span),
                            name,
                            super::invalid_requirement_reason(&e),
                        );
                    }
                }
            }
        }
        dependencies
    }

    /// Parse a Poetry or Pipfile dependency (can be string or table).
    ///
    /// Examples:
    /// - String: `requests = "^2.28.0"`
    /// - String with marker: `requests = "^2.28.0; sys_platform == 'win32'"`
    /// - Table: `flask = { version = "^3.0", extras = ["async"] }`
    // `value_span` offsets come from toml-span (always char boundaries); the `find(';')`
    // index is ASCII, so both slice bounds are always char boundaries.
    fn parse_table_dependency(
        &self,
        name: &str,
        value: &Value<'_>,
        base_position: Option<deps_core::position::Position>,
        content: &str,
        line_table: &LineOffsetTable,
        ctx: &IndexContext<'_>,
    ) -> Result<PypiDependency> {
        use deps_core::position::{Position, Range};

        let name_range = base_position.map_or_default(|pos| {
            Range::new(
                pos,
                Position::new(pos.line, pos.character + name.len() as u32),
            )
        });

        // Simple string version, optionally followed by a `; <marker>` suffix
        // mirroring PEP 508 syntax (not standard Poetry, but handled defensively).
        if let Some(raw_value) = value.as_str() {
            let value_span = value.span;
            #[expect(
                clippy::string_slice,
                reason = "a TOML value span lies on char boundaries of `content`"
            )]
            let source_slice = &content[value_span.start..value_span.end];

            let (version_str, raw_marker) = match raw_value.find(';') {
                #[expect(clippy::string_slice, reason = "`idx` is the offset of the ASCII `;`")]
                Some(idx) => (&raw_value[..idx], Some(&raw_value[idx + 1..])),
                None => (raw_value, None),
            };

            // Locate the split independently in the *source* slice: `;` is
            // never produced by TOML escape decoding, so this byte offset is
            // safe for range math even when the decoded string's length
            // diverges from the source (e.g. `\"` escapes in the marker).
            // Deriving both ranges from `value_span` here (rather than
            // `name.len()` arithmetic) also makes them correct regardless of
            // spacing around `=` or whether the key itself is quoted.
            let source_semicolon = source_slice.find(';');
            let version_end_byte =
                value_span.start + source_semicolon.unwrap_or(source_slice.len());
            let version_range = Some(span_to_range(
                content,
                line_table,
                toml_span::Span::new(value_span.start, version_end_byte),
            ));

            let (markers, markers_range) = match (raw_marker, source_semicolon) {
                (Some(marker), Some(src_idx)) => match normalize_marker_string(marker) {
                    Some(normalized) => {
                        let marker_span =
                            toml_span::Span::new(value_span.start + src_idx + 1, value_span.end);
                        (
                            Some(normalized),
                            Some(span_to_range(content, line_table, marker_span)),
                        )
                    }
                    None => (None, None),
                },
                _ => (None, None),
            };

            // String-form Poetry dependencies have no `source =` key of their own — resolve
            // through the primary/extras chain only (FR-002/003/005), same as a plain PEP
            // 621/requirements.txt dependency.
            let route = ctx.route(name, None, name_range);
            return Ok(PypiDependency {
                name: name.into(),
                name_range,
                version_req: Some(version_str.trim().into()),
                version_range,
                extras: Vec::new(),
                extras_range: None,
                markers,
                markers_range,
                section: PypiDependencySection::PoetryDependencies,
                source: route.source,
                index_route: route.index_route,
                index_declaration: route.declaration,
                native_cooldown: None,
                uv_index: None,
                rewrite_restriction: None,
                spacing: crate::types::SpecifierSpacing::default(),
            });
        }

        if let Some(table) = value.as_table() {
            let version_value = table.get("version").filter(|v| v.as_str().is_some());
            let version_req = version_value.and_then(|v| v.as_str()).map(String::from);
            let version_range = version_value.map(|v| span_to_range(content, line_table, v.span));
            let extras = table
                .get("extras")
                .and_then(|e| e.as_array())
                .map_or_default(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect()
                });

            let markers_value = table.get("markers").filter(|v| v.as_str().is_some());
            let markers = markers_value
                .and_then(|m| m.as_str())
                .and_then(normalize_marker_string);
            let markers_range = markers_value
                .filter(|_| markers.is_some())
                .map(|v| span_to_range(content, line_table, v.span));

            let named_source = table
                .get(ctx.dialect.named_source_key())
                .and_then(|s| s.as_str());
            let (source, index_route, index_declaration) = if table.contains_key("git") {
                let git = PypiDependencySource::Git {
                    url: table
                        .get("git")
                        .and_then(|g| g.as_str())
                        .unwrap_or("")
                        .to_string(),
                    rev: table
                        .get(ctx.dialect.git_ref_key())
                        .and_then(|r| r.as_str())
                        .map(String::from),
                };
                (git, None, ctx.config.declaration_for(named_source))
            } else if table.contains_key("path") {
                let path = PypiDependencySource::Path {
                    path: table
                        .get("path")
                        .and_then(|p| p.as_str())
                        .unwrap_or("")
                        .to_string(),
                };
                (path, None, ctx.config.declaration_for(named_source))
            } else if table.contains_key(ctx.dialect.url_key()) {
                let url = PypiDependencySource::Url {
                    url: table
                        .get(ctx.dialect.url_key())
                        .and_then(|u| u.as_str())
                        .unwrap_or("")
                        .to_string(),
                };
                (url, None, ctx.config.declaration_for(named_source))
            } else {
                // FR-007: a `source = "<name>"` key routes to that named Poetry source;
                // absent, the dependency routes through the primary/extras chain like any
                // other plain dependency.
                let route = ctx.route(name, named_source, name_range);
                (route.source, route.index_route, route.declaration)
            };

            return Ok(PypiDependency {
                name: name.into(),
                name_range,
                version_req: version_req.map(Into::into),
                version_range,
                extras,
                extras_range: None,
                markers,
                markers_range,
                section: PypiDependencySection::PoetryDependencies,
                source,
                index_route,
                index_declaration,
                native_cooldown: None,
                uv_index: None,
                rewrite_restriction: None,
                spacing: crate::types::SpecifierSpacing::default(),
            });
        }

        // `name` redacted here — `UnsupportedFormat`'s message is shown verbatim (#1228).
        Err(crate::error::PypiError::unsupported_format(format!(
            "Unsupported {} dependency format for '{}'",
            ctx.dialect.label(),
            super::truncate_for_log(name)
        )))
    }
}

/// One array of requirement strings and the section its dependencies belong to.
struct RequirementArray<'a> {
    values: &'a [Value<'a>],
    /// Names the array in a notice about an element that is not a string.
    key: &'a str,
    section: PypiDependencySection,
}

/// Whether `requirement` carries a placeholder a build backend expands before reading it
/// (Hatch's `{root:uri}`, PDM's `${PROJECT_ROOT}`).
fn has_context_placeholder(requirement: &str) -> bool {
    requirement
        .split_once('{')
        .is_some_and(|(_, rest)| rest.contains('}'))
}

/// Whether `value` is a PEP 735 `{ include-group = "..." }` reference, which names another
/// group rather than a requirement.
fn is_include_group(section: &PypiDependencySection, value: &Value<'_>) -> bool {
    matches!(section, PypiDependencySection::DependencyGroup { .. })
        && value
            .as_table()
            .is_some_and(|table| table.contains_key("include-group"))
}

/// The constraints of Poetry's multiple-constraints form (a non-empty array of tables, one per
/// environment), `None` for every other value.
fn multiple_constraints<'t, 'de>(
    dialect: TableDialect,
    value: &'t Value<'de>,
) -> Option<&'t [Value<'de>]> {
    if !matches!(dialect, TableDialect::Poetry) {
        return None;
    }
    value
        .as_array()
        .map(Vec::as_slice)
        .filter(|items| !items.is_empty() && items.iter().all(|item| item.as_table().is_some()))
}

/// Span of the `version` string inside one constraint table.
fn constraint_version_range(
    constraint: &Value<'_>,
    content: &str,
    line_table: &LineOffsetTable,
) -> Option<deps_core::position::Range> {
    let version = constraint.as_table()?.get("version")?;
    version.as_str()?;
    Some(span_to_range(content, line_table, version.span))
}

/// Parses `content` as TOML under the shared nesting-depth guard.
///
/// `toml_span::Error::Display` echoes raw key/table names (see `PypiError::reason_for_log`'s
/// doc), so the message is redacted here (#1228 M5).
pub(super) fn parse_toml_document(content: &str) -> Result<Value<'_>> {
    deps_core::parse_toml_checked(content).map_err(|e| crate::error::PypiError::TomlParseError {
        message: super::truncate_for_log(&e.to_string()).into_owned(),
        kind: e.kind(),
    })
}

/// Get a nested table value by key from a toml-span Table.
fn get_table<'a>(table: &'a Table<'a>, key: &str) -> Option<&'a Table<'a>> {
    table.get(key)?.as_table()
}

/// Parses `[[tool.poetry.source]]` entries (`name`, `url`, `priority`) into `config` (spec
/// FR-007). Every entry — **including** an `explicit`-priority one — is registered as a named
/// source, reachable via a dependency's own `source = "<name>"` key, regardless of priority.
/// Additionally routed into `config`'s primary/extras chain per the corrected priority
/// mapping (plan.md's decision table, verified live against current Poetry documentation):
/// `primary`/`default`/**no `priority` key at all** -> primary; `supplemental`/`secondary` ->
/// extras; `explicit` -> named source only, never auto-included in the chain. An entry
/// missing `name` or `url` is skipped outright — there is nothing to register it under.
fn collect_poetry_sources(
    poetry: &Table<'_>,
    config: &mut PypiIndexConfig,
    policy: &RegistryAccessPolicy,
) {
    let Some(sources) = poetry.get("source").and_then(Value::as_array) else {
        return;
    };

    for entry in sources {
        let Some(table) = entry.as_table() else {
            continue;
        };
        let priority = table.get("priority").and_then(Value::as_str);
        // The built-in PyPI source carries no `url`, so it is noted before the entry is skipped.
        if priority != Some("explicit") {
            config.declare_without_index(IndexDeclaration::Public);
        }
        let Some(name) = table.get("name").and_then(Value::as_str) else {
            continue;
        };
        let Some(url) = table.get("url").and_then(Value::as_str) else {
            continue;
        };

        let resolved = crate::config::resolve_entry(url, policy);
        config.add_named_source_resolved(name.to_string(), resolved.clone());

        match priority {
            None | Some("primary" | "default") => config.set_primary_resolved(resolved),
            Some("supplemental" | "secondary") => config.add_extra_resolved(resolved),
            Some(_) => {} // "explicit" or any other value: named-source only
        }
    }
}

/// What a `[tool.uv]` index URL is to the chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UvIndexRole {
    /// Replaces the public index.
    Default,
    /// Is asked besides it.
    Extra,
    /// Is asked only for the dependencies bound to it by name.
    Explicit,
}

/// One index URL a `[tool.uv]` table names.
struct UvIndex<'a> {
    url: &'a str,
    name: Option<&'a str>,
    role: UvIndexRole,
}

/// The indexes of `[tool.uv]` in the order they join the chain: `index-url` first, so that a
/// `default = true` entry of `[tool.uv.index]` wins, then the `[tool.uv.index]` entries, then
/// `extra-index-url`. An entry without a `url` is skipped.
fn uv_indexes<'a>(uv: &'a Table<'_>) -> impl Iterator<Item = UvIndex<'a>> {
    let unnamed = |url, role| UvIndex {
        url,
        name: None,
        role,
    };
    let primary = uv
        .get("index-url")
        .and_then(Value::as_str)
        .map(move |url| unnamed(url, UvIndexRole::Default));
    let entries = uv.get("index").and_then(Value::as_array);
    let entries = entries.into_iter().flatten().filter_map(|entry| {
        let table = entry.as_table()?;
        let flag = |key| table.get(key).and_then(Value::as_bool) == Some(true);
        let role = if flag("explicit") {
            UvIndexRole::Explicit
        } else if flag("default") {
            UvIndexRole::Default
        } else {
            UvIndexRole::Extra
        };
        Some(UvIndex {
            url: table.get("url").and_then(Value::as_str)?,
            name: table.get("name").and_then(Value::as_str),
            role,
        })
    });
    let extras = uv.get("extra-index-url").and_then(Value::as_array);
    let extras = extras
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(move |url| unnamed(url, UvIndexRole::Extra));
    primary.into_iter().chain(entries).chain(extras)
}

/// `[tool.uv] no-index` and `find-links` take packages from elsewhere without naming an index,
/// and `[tool.uv.pip]` sets sources for `uv pip` only.
fn collect_uv_flat_sources(uv: &Table<'_>, config: &mut PypiIndexConfig) {
    let no_index = |table: &Table<'_>| table.get("no-index").and_then(Value::as_bool) == Some(true);
    if no_index(uv) || get_table(uv, "pip").is_some_and(no_index) {
        config.disable_index();
    }
    let flat = |table: &Table<'_>| {
        if table.get("no-index").and_then(Value::as_bool) == Some(true) {
            IndexDeclaration::Replaces
        } else if table.get("find-links").is_some() {
            IndexDeclaration::Adds
        } else {
            IndexDeclaration::Silent
        }
    };
    let pip = get_table(uv, "pip").map_or(IndexDeclaration::Silent, |pip| {
        let primary = pip.get("index-url").map(|url| {
            url.as_str().map_or(
                IndexDeclaration::Replaces,
                IndexDeclaration::in_place_of_default,
            )
        });
        let extras = pip.get("extra-index-url").map(|urls| {
            urls.as_array().map_or(IndexDeclaration::Adds, |urls| {
                urls.iter()
                    .map(|url| {
                        url.as_str()
                            .map_or(IndexDeclaration::Adds, IndexDeclaration::beside_default)
                    })
                    .max()
                    .unwrap_or_default()
            })
        });
        primary.into_iter().chain(extras).fold(flat(pip), Ord::max)
    });
    config.declare_without_index(flat(uv).max(pip));
}

/// An index key of another type than uv expects is a declaration: what it was meant to name is
/// unknown.
fn collect_uv_mistyped_keys(uv: &Table<'_>, config: &mut PypiIndexConfig) {
    let string = |value: &Value<'_>| value.as_str().is_some();
    let list_of = |value: &Value<'_>, entry: &dyn Fn(&Value<'_>) -> bool| {
        value
            .as_array()
            .is_some_and(|entries| entries.iter().all(entry))
    };
    let index_entry = |value: &Value<'_>| {
        value
            .as_table()
            .is_some_and(|index| index.get("url").is_some_and(string))
    };
    let flag = |table: &Table<'_>| {
        table
            .get("no-index")
            .is_none_or(|value| value.as_bool().is_some())
    };
    let well_typed = uv.get("index-url").is_none_or(string)
        && uv
            .get("extra-index-url")
            .is_none_or(|value| list_of(value, &string))
        && uv
            .get("index")
            .is_none_or(|value| list_of(value, &index_entry))
        && uv
            .get("sources")
            .is_none_or(|value| value.as_table().is_some())
        && uv
            .get("pip")
            .is_none_or(|value| value.as_table().is_some_and(flag))
        && flag(uv);
    if !well_typed {
        config.declare_without_index(IndexDeclaration::Replaces);
    }
}

/// Parses `[[tool.pdm.source]]`: the source named `pypi` replaces the public index, every
/// other one adds to it. A `find_links` source is a page of files rather than an index. A
/// source's `include_packages` and `exclude_packages` say which names it serves.
fn collect_pdm_sources(
    pdm: &Table<'_>,
    config: &mut PypiIndexConfig,
    policy: &RegistryAccessPolicy,
) {
    let sources = pdm.get("source").and_then(Value::as_array);
    for table in sources.into_iter().flatten().filter_map(Value::as_table) {
        let name = table.get("name").and_then(Value::as_str);
        if table.get("type").and_then(Value::as_str) == Some("find_links") {
            config.declare_without_index(IndexDeclaration::Adds);
            add_package_rule(table, config, RuleTarget::FindLinks);
            continue;
        }
        let Some(url) = table.get("url").and_then(Value::as_str) else {
            // PDM takes the URL of such a source from its own configuration, by name.
            let target = if name == Some("pypi") {
                RuleTarget::Public
            } else {
                RuleTarget::FindLinks
            };
            add_package_rule(table, config, target);
            continue;
        };
        let resolved = crate::config::resolve_entry(url, policy);
        let public = resolved
            .as_ref()
            .is_ok_and(crate::registry::is_public_registry_url);
        let target = if public {
            RuleTarget::Public
        } else {
            // A source without a name cannot be bound to, so its packages are not looked up.
            name.map_or(RuleTarget::FindLinks, |name| {
                config.add_named_source_resolved(name.to_string(), resolved.clone());
                RuleTarget::Named(name.to_string())
            })
        };
        add_package_rule(table, config, target);
        if name == Some("pypi") {
            config.set_primary_resolved(resolved);
        } else {
            config.add_extra_resolved(resolved);
        }
    }
}

/// Records the package rule of a PDM source that has one.
fn add_package_rule(table: &Table<'_>, config: &mut PypiIndexConfig, target: RuleTarget) {
    let patterns = |key: &str| {
        let values = table.get(key).and_then(Value::as_array);
        values.into_iter().flatten().filter_map(Value::as_str)
    };
    let has_rule = ["include_packages", "exclude_packages"]
        .iter()
        .any(|key| table.get(*key).is_some());
    if has_rule {
        config.add_package_rule(PackageRule::new(
            patterns("include_packages"),
            patterns("exclude_packages"),
            target,
        ));
    }
}

/// Registers the indexes of `[tool.uv]` (spec FR-013). Every named entry is a named source,
/// reachable via `[tool.uv.sources] <dep> = { index = "<name>" }` ([`collect_uv_sources`]),
/// whatever its flags, verified live against `docs.astral.sh/uv/concepts/indexes/`. A default
/// index is the chain's last-resort tail hop, **never** `config.primary`: a pure-uv config
/// never populates that slot, always routing through the FR-005(b) shape instead.
fn collect_uv_indexes(uv: &Table<'_>, config: &mut PypiIndexConfig, policy: &RegistryAccessPolicy) {
    for UvIndex { url, name, role } in uv_indexes(uv) {
        let resolved = crate::config::resolve_entry(url, policy);
        // Validator finding S4: keyed by the PEP 503-normalized name, not the raw TOML
        // value — `[tool.uv.sources] { index = "<name>" }` bindings are matched against this
        // same normalized form in `collect_uv_sources` below, so a casing/separator
        // difference between the two declarations (`Flask-SQLAlchemy` vs `flask-sqlalchemy`)
        // no longer silently fails the binding.
        if let Some(name) = name {
            config.add_named_source_resolved(crate::name::normalize(name), resolved.clone());
        }
        match role {
            UvIndexRole::Default => config.set_tail_hop_resolved(resolved),
            UvIndexRole::Extra => config.add_extra_resolved(resolved),
            UvIndexRole::Explicit => {}
        }
    }
}

/// Parses `[tool.uv.sources]` into `uv_sources`, keyed by dependency name (spec FR-013). A
/// `{ index = "<name>" }` entry is the uv analogue of Poetry's per-dependency
/// `source = "<name>"` key.
fn collect_uv_sources(
    uv: &Table<'_>,
    config: &PypiIndexConfig,
    uv_sources: &mut HashMap<String, UvSource>,
) {
    let Some(sources) = uv.get("sources").and_then(Value::as_table) else {
        return;
    };

    for (dep_key, value) in sources {
        // Validator finding S4: both sides normalized per PEP 503 — the dependency-name
        // key (so it matches `dep.name.as_str()`, itself already PEP 508-normalized —
        // see `PypiDependency::name`'s own doc) and the target index name (so it matches
        // `collect_uv_indexes`'s normalized `named_sources` key above). Without this, a
        // casing/separator mismatch between `[tool.uv.sources]`'s own key and the actual
        // parsed dependency name would silently miss the binding, falling through to
        // `resolve_source_for(None)` — for a file with no other index declared, that
        // resolves to plain `pypi.org`, exactly the leak this feature exists to prevent.
        let name = crate::name::normalize(&dep_key.name);
        let index = match value.as_array() {
            Some(entries) => single_uv_index(entries).filter(|index| config.declares_source(index)),
            None => uv_index_of(value),
        };
        match index {
            Some(index) => {
                uv_sources.insert(name, UvSource::Index(index));
            }
            // Another spelling of the name may hold the index binding, which must survive.
            None => {
                uv_sources.entry(name).or_insert(UvSource::Elsewhere);
            }
        }
    }
}

/// What a `[tool.uv]` table declares about every dependency, and the normalized names its
/// `sources` bind: what a workspace root says about its members.
pub(crate) fn uv_index_declarations(uv: &Table<'_>) -> (IndexDeclaration, HashSet<String>) {
    // The URLs are not resolved: what is declared does not depend on the policy, and the parse
    // that queries an index reports what it refuses.
    let mut config = PypiIndexConfig::new();
    collect_uv_flat_sources(uv, &mut config);
    collect_uv_mistyped_keys(uv, &mut config);
    let mut sources = HashMap::new();
    collect_uv_sources(uv, &config, &mut sources);
    let declared = uv_indexes(uv)
        .filter_map(|index| match index.role {
            UvIndexRole::Default => Some(IndexDeclaration::in_place_of_default(index.url)),
            UvIndexRole::Extra => Some(IndexDeclaration::beside_default(index.url)),
            UvIndexRole::Explicit => None,
        })
        .fold(config.declaration_for(None), Ord::max);
    (declared, sources.into_keys().collect())
}

/// The normalized index name a `[tool.uv.sources]` entry binds to.
fn uv_index_of(entry: &Value<'_>) -> Option<String> {
    let index = entry.as_table()?.get("index")?.as_str()?;
    Some(crate::name::normalize(index))
}

/// The index every entry of a list-form source names, when all of them name the same one.
fn single_uv_index(entries: &[Value<'_>]) -> Option<String> {
    let mut indexes = entries.iter().map(uv_index_of);
    let first = indexes.next()??;
    indexes
        .all(|index| index.as_ref() == Some(&first))
        .then_some(first)
}

#[cfg(test)]
// Fixtures are single-line ASCII literals with hand-computed byte offsets.
#[expect(
    clippy::string_slice,
    reason = "test code slicing ASCII fixtures at known offsets"
)]
mod tests {
    use super::super::{MAX_MARKER_LEN, marker_too_deep};
    use super::*;
    use crate::error::PypiError;
    use deps_core::position::{Position, Range};
    use std::assert_matches;

    #[test]
    fn workspace_declarations_resolve_no_url() {
        let document = deps_core::parse_toml_checked(
            "index-url = \"https://10.0.0.1/simple\"\nextra-index-url = [\"not a url\"]\n",
        )
        .unwrap();
        let uv = document.as_table().unwrap();

        let mut declares = IndexDeclaration::Silent;
        let log = deps_core::test_util::capture_tracing_output(|| {
            declares = uv_index_declarations(uv).0;
        });

        assert_eq!(declares, IndexDeclaration::Replaces);
        assert_eq!(log, "");
    }

    fn test_uri() -> Url {
        deps_core::test_util::test_uri("/test/pyproject.toml")
    }

    #[test]
    fn test_parse_content_rejects_excessive_nesting() {
        // Well past MAX_TOML_NESTING_DEPTH (64) and toml-span's native limit (128);
        // the pre-scan rejects it first, so it is what's exercised here.
        let content = format!("a = {}1{}", "[".repeat(300), "]".repeat(300));
        let parser = PypiParser::new();
        let result = parser.parse_content(&content, &test_uri());
        assert_matches!(
            result,
            Err(PypiError::TomlParseError {
                kind: deps_core::ParseFailureKind::NestingTooDeep,
                ..
            })
        );
    }

    /// Regression for #1228 M5: `toml_span::Error::Display` (unlike its own `ErrorKind::Display`,
    /// a fixed kebab-case label with no payload) echoes a duplicate table's name verbatim —
    /// a redefined table header shaped like a credential-bearing URL must not survive into
    /// `TomlParseError`'s `message`.
    #[test]
    fn test_parse_content_redacts_credential_in_duplicate_table_error() {
        let content = r#"
["https://svcacct:ghp_SUPERSECRETTOKEN123@pypi.internal.corp/x"]
a = 1
["https://svcacct:ghp_SUPERSECRETTOKEN123@pypi.internal.corp/x"]
b = 2
"#;
        let parser = PypiParser::new();
        let result = parser.parse_content(content, &test_uri());
        let Err(PypiError::TomlParseError { message, .. }) = result else {
            panic!("expected TomlParseError, got: {result:?}");
        };
        assert!(
            !message.contains("ghp_SUPERSECRETTOKEN123") && !message.contains("svcacct"),
            "credential in the duplicate table name must not survive: {message:?}"
        );
        assert!(
            message.contains("pypi.internal.corp"),
            "host should stay visible for diagnosability: {message:?}"
        );
    }

    #[test]
    fn test_parse_pep621_dependencies() {
        let content = r#"
[project]
dependencies = [
    "requests>=2.28.0",
    "flask[async]>=3.0",
]
"#;

        let parser = PypiParser::new();
        let result = parser.parse_content(content, &test_uri()).unwrap();
        let deps = &result.dependencies;

        assert_eq!(deps.len(), 2);
        assert_eq!(deps[0].name, "requests");
        assert_eq!(
            deps[0]
                .version_req
                .as_ref()
                .map(deps_core::VersionReq::as_str),
            Some(">=2.28.0")
        );
        assert_matches!(deps[0].section, PypiDependencySection::Dependencies);

        assert_eq!(deps[1].name, "flask");
        assert_eq!(deps[1].extras, vec!["async"]);
    }

    #[test]
    fn test_parse_pep621_optional_dependencies() {
        let content = r#"
[project.optional-dependencies]
dev = ["pytest>=7.0", "mypy>=1.0"]
docs = ["sphinx>=5.0"]
"#;

        let parser = PypiParser::new();
        let result = parser.parse_content(content, &test_uri()).unwrap();
        let deps = &result.dependencies;

        assert_eq!(deps.len(), 3);

        let dev_deps: Vec<_> = deps.iter().filter(|d| {
            matches!(&d.section, PypiDependencySection::OptionalDependencies { group } if group == "dev")
        }).collect();
        assert_eq!(dev_deps.len(), 2);

        let docs_deps: Vec<_> = deps.iter().filter(|d| {
            matches!(&d.section, PypiDependencySection::OptionalDependencies { group } if group == "docs")
        }).collect();
        assert_eq!(docs_deps.len(), 1);
    }

    #[test]
    fn test_parse_poetry_dependencies() {
        let content = r#"
[tool.poetry.dependencies]
python = "^3.9"
requests = "^2.28.0"
"#;

        let parser = PypiParser::new();
        let result = parser.parse_content(content, &test_uri()).unwrap();
        let deps = &result.dependencies;

        assert_eq!(deps.len(), 1);
        assert_eq!(deps[0].name, "requests");
        assert_matches!(deps[0].section, PypiDependencySection::PoetryDependencies);
    }

    #[test]
    fn test_parse_poetry_groups() {
        let content = r#"
[tool.poetry.group.dev.dependencies]
pytest = "^7.0"
mypy = "^1.0"

[tool.poetry.group.docs.dependencies]
sphinx = "^5.0"
"#;

        let parser = PypiParser::new();
        let result = parser.parse_content(content, &test_uri()).unwrap();
        let deps = &result.dependencies;

        assert_eq!(deps.len(), 3);

        let dev_deps: Vec<_> = deps.iter().filter(|d| {
            matches!(&d.section, PypiDependencySection::PoetryGroup { group } if group == "dev")
        }).collect();
        assert_eq!(dev_deps.len(), 2);

        let docs_deps: Vec<_> = deps.iter().filter(|d| {
            matches!(&d.section, PypiDependencySection::PoetryGroup { group } if group == "docs")
        }).collect();
        assert_eq!(docs_deps.len(), 1);
    }

    #[test]
    fn test_parse_pep735_dependency_groups() {
        let content = r#"
[dependency-groups]
dev = ["pytest>=8.0", "mypy>=1.0", "ruff>=0.8"]
test = ["pytest>=8.0", "pytest-cov>=4.0"]
"#;

        let parser = PypiParser::new();
        let result = parser.parse_content(content, &test_uri()).unwrap();
        let deps = &result.dependencies;

        assert_eq!(deps.len(), 5);

        let dev_deps: Vec<_> = deps
            .iter()
            .filter(|d| {
                matches!(&d.section, PypiDependencySection::DependencyGroup { group } if group == "dev")
            })
            .collect();
        assert_eq!(dev_deps.len(), 3);

        let test_deps: Vec<_> = deps
            .iter()
            .filter(|d| {
                matches!(&d.section, PypiDependencySection::DependencyGroup { group } if group == "test")
            })
            .collect();
        assert_eq!(test_deps.len(), 2);

        assert!(dev_deps.iter().any(|d| d.name == "pytest"));
        assert!(dev_deps.iter().any(|d| d.name == "mypy"));
        assert!(dev_deps.iter().any(|d| d.name == "ruff"));
    }

    #[test]
    fn test_parse_pep508_with_markers() {
        let content = r#"
[project]
dependencies = [
    "numpy>=1.24; python_version>='3.9'",
]
"#;

        let parser = PypiParser::new();
        let result = parser.parse_content(content, &test_uri()).unwrap();
        let deps = &result.dependencies;

        assert_eq!(deps.len(), 1);
        assert_eq!(deps[0].name, "numpy");
        // pep508_rs's marker algebra canonicalizes `python_version` comparisons
        // into `python_full_version` form when serializing back to a string.
        assert_eq!(
            deps[0].markers,
            Some("python_full_version >= '3.9'".to_string())
        );
    }

    #[test]
    fn test_parse_pep508_without_markers() {
        let content = r#"
[project]
dependencies = [
    "requests>=2.28.0",
]
"#;

        let parser = PypiParser::new();
        let result = parser.parse_content(content, &test_uri()).unwrap();
        let deps = &result.dependencies;

        assert_eq!(deps.len(), 1);
        assert_eq!(deps[0].name, "requests");
        assert_eq!(deps[0].markers, None);
    }

    #[test]
    fn test_parse_pep508_with_compound_marker() {
        let content = r#"
[project]
dependencies = [
    "colorama>=0.4; sys_platform == 'win32' and python_version >= '3.8'",
]
"#;

        let parser = PypiParser::new();
        let result = parser.parse_content(content, &test_uri()).unwrap();
        let deps = &result.dependencies;

        assert_eq!(deps.len(), 1);
        assert_eq!(deps[0].name, "colorama");
        assert_eq!(
            deps[0].markers,
            Some("python_full_version >= '3.8' and sys_platform == 'win32'".to_string())
        );
    }

    #[test]
    fn test_parse_mixed_formats() {
        let content = r#"
[project]
dependencies = ["requests>=2.28.0"]

[tool.poetry.dependencies]
python = "^3.9"
flask = "^3.0"
"#;

        let parser = PypiParser::new();
        let result = parser.parse_content(content, &test_uri()).unwrap();
        let deps = &result.dependencies;

        assert_eq!(deps.len(), 2);

        let pep621_deps: Vec<_> = deps
            .iter()
            .filter(|d| matches!(d.section, PypiDependencySection::Dependencies))
            .collect();
        assert_eq!(pep621_deps.len(), 1);

        let poetry_deps: Vec<_> = deps
            .iter()
            .filter(|d| matches!(d.section, PypiDependencySection::PoetryDependencies))
            .collect();
        assert_eq!(poetry_deps.len(), 1);
    }

    /// #1374 regression: a PEP 621 `dependencies = [...]` entry carrying an unresolved
    /// `$VAR`/`${VAR}`-style external-templating placeholder (`envsubst`, CI templating) in
    /// its version slot already fails `pep508_rs`'s PEP 440 dependency-specifier parsing —
    /// `${REQ}` is not a valid version — so `parse_pep621_dependencies` logs and skips the
    /// whole entry (see that method's `Err` arm) rather than producing a dependency with
    /// `version_requirement: Some("${REQ}")`. Locks this already-correct behavior in place:
    /// `PypiFormatter`'s new `requirement_contains_template_placeholder` guard
    /// (`formatter::format_version_replacing`/`requirement_is_unresolved`) exists for the
    /// `[tool.poetry.dependencies]` table form, which has no such upstream validation — this
    /// PEP 621 array form must stay unaffected by that guard's addition.
    #[test]
    fn test_parse_pep621_dollar_placeholder_requirement_is_skipped() {
        let content = r#"
[project]
dependencies = ["requests==${REQ}", "flask>=3.0"]
"#;

        let parser = PypiParser::new();
        let result = parser.parse_content(content, &test_uri()).unwrap();
        let deps = &result.dependencies;

        assert_eq!(
            deps.len(),
            1,
            "the ${{REQ}} entry must be skipped, not parsed"
        );
        assert_eq!(deps[0].name, "flask");
    }

    #[test]
    fn test_parse_invalid_toml() {
        let content = "invalid toml {{{";
        let parser = PypiParser::new();
        let result = parser.parse_content(content, &test_uri());

        assert!(result.is_err());
        assert_matches!(result.unwrap_err(), PypiError::TomlParseError { .. });
    }

    #[test]
    fn test_parse_empty_dependencies() {
        let content = r#"
[project]
name = "test"
"#;

        let parser = PypiParser::new();
        let result = parser.parse_content(content, &test_uri()).unwrap();
        let deps = &result.dependencies;

        assert_eq!(deps.len(), 0);
    }

    #[test]
    fn test_position_tracking_pep735() {
        let content = r#"[dependency-groups]
dev = ["pytest>=8.0", "mypy>=1.0"]
"#;

        let parser = PypiParser::new();
        let result = parser.parse_content(content, &test_uri()).unwrap();
        let deps = &result.dependencies;

        assert_eq!(deps.len(), 2);

        // Check pytest>=8.0 position
        let pytest = deps.iter().find(|d| d.name == "pytest").unwrap();
        // Line 1 (0-indexed), character should be at 'p' (position 8 after `dev = ["`)
        assert_eq!(pytest.name_range.start.line, 1);
        assert_eq!(pytest.name_range.start.character, 8);
        // Version range should point to >=8.0
        assert!(pytest.version_range.is_some());
        let version_range = pytest.version_range.unwrap();
        assert_eq!(version_range.start.line, 1);
        // pytest is 6 chars, so version starts at 8 + 6 = 14
        assert_eq!(version_range.start.character, 14);
        // >=8.0 is 5 chars, so version ends at 14 + 5 = 19
        assert_eq!(version_range.end.character, 19);

        // Check mypy>=1.0 position
        let mypy = deps.iter().find(|d| d.name == "mypy").unwrap();
        assert_eq!(mypy.name_range.start.line, 1);
        // mypy starts after `dev = ["pytest>=8.0", "` = position 23
        // dev = ["pytest>=8.0", " = 22 chars, then position 22 is ", position 23 is m
        assert_eq!(mypy.name_range.start.character, 23);
        assert!(mypy.version_range.is_some());
        let version_range = mypy.version_range.unwrap();
        // mypy is 4 chars, so version starts at 23 + 4 = 27
        assert_eq!(version_range.start.character, 27);
        // >=1.0 is 5 chars, so version ends at 27 + 5 = 32
        assert_eq!(version_range.end.character, 32);
    }

    #[test]
    fn test_version_range_position_without_space() {
        // Bug: pep508 normalizes ">=1.7,<2.0" to ">=1.7, <2.0" (adds space)
        // Version range end must use original string length, not normalized
        let content = r#"[dependency-groups]
dev = [
    "maturin>=1.7,<2.0",
]
"#;
        // Line 0: [dependency-groups]
        // Line 1: dev = [
        // Line 2:     "maturin>=1.7,<2.0",
        //             ^    ^         ^
        //             5    12        22 (end of version, before closing quote)

        let parser = PypiParser::new();
        let result = parser.parse_content(content, &test_uri()).unwrap();
        let maturin = &result.dependencies[0];

        let version_range = maturin.version_range.unwrap();
        assert_eq!(version_range.start.line, 2);
        assert_eq!(version_range.start.character, 12); // after "maturin"
        assert_eq!(version_range.end.line, 2);
        assert_eq!(version_range.end.character, 22); // ">=1.7,<2.0" = 10 chars
    }

    #[test]
    fn test_version_range_position_with_space() {
        // With space in original - should also work correctly
        let content = r#"[dependency-groups]
dev = [
    "maturin>=1.7, <2.0",
]
"#;
        // ">=1.7, <2.0" = 11 chars, end at 12 + 11 = 23

        let parser = PypiParser::new();
        let result = parser.parse_content(content, &test_uri()).unwrap();
        let maturin = &result.dependencies[0];

        let version_range = maturin.version_range.unwrap();
        assert_eq!(version_range.start.character, 12);
        assert_eq!(version_range.end.character, 23);
    }

    #[test]
    fn test_poetry_inline_table_version_has_range() {
        let content = "[tool.poetry.dependencies]\nrequests = { version = \"2.0.0\", extras = [\"socks\"] }\n";
        let result = PypiParser::new()
            .parse_content(content, &test_uri())
            .unwrap();
        let requests = &result.dependencies[0];
        let range = requests.version_range.expect("inline-table version range");
        assert_eq!(range.start.line, 1);
        assert_eq!(range.start.character, 24);
        assert_eq!(range.end.character, 29);
    }

    #[test]
    fn test_poetry_inline_table_without_version_has_no_range() {
        let content =
            "[tool.poetry.dependencies]\nmypkg = { git = \"https://example.com/x.git\" }\n";
        let result = PypiParser::new()
            .parse_content(content, &test_uri())
            .unwrap();
        assert!(result.dependencies[0].version_range.is_none());
    }

    #[test]
    fn test_position_tracking_with_extras() {
        let content = r#"[project]
dependencies = ["flask[async]>=3.0"]
"#;

        let parser = PypiParser::new();
        let result = parser.parse_content(content, &test_uri()).unwrap();
        let deps = &result.dependencies;

        assert_eq!(deps.len(), 1);

        let flask = &deps[0];
        assert_eq!(flask.name, "flask");
        assert_eq!(flask.extras, vec!["async"]);

        // Version range should account for extras
        assert!(flask.version_range.is_some());
        let version_range = flask.version_range.unwrap();
        // dependencies = [" is 17 chars, flask starts at char 17
        // flask is 5 chars, [async] is 7 chars, so version starts at 17 + 5 + 7 = 29
        assert_eq!(version_range.start.character, 29);
    }

    #[test]
    fn test_parse_pep621_with_comments() {
        let toml = r#"
[project]
name = "test"
dependencies = [
    "django>=4.0",  # Web framework
    # "old-package>=1.0",  # Commented out
    "requests>=2.0",
]
"#;
        let parser = PypiParser::new();
        let result = parser.parse_content(toml, &test_uri()).unwrap();
        let deps = &result.dependencies;
        assert_eq!(deps.len(), 2);
        assert_eq!(deps[0].name, "django");
        assert_eq!(deps[1].name, "requests");
    }

    #[test]
    fn test_parse_poetry_with_python_constraint() {
        let toml = r#"
[tool.poetry]
name = "test"

[tool.poetry.dependencies]
python = "^3.9"
django = "^4.0"
"#;
        let parser = PypiParser::new();
        let result = parser.parse_content(toml, &test_uri()).unwrap();
        let deps = &result.dependencies;
        assert_eq!(deps.len(), 1);
        assert_eq!(deps[0].name, "django");
    }

    #[test]
    fn test_parse_pep508_with_platform_marker() {
        let toml = r#"
[project]
dependencies = [
    "pywin32>=1.0; sys_platform == 'win32'",
    "django>=4.0",
]
"#;
        let parser = PypiParser::new();
        let result = parser.parse_content(toml, &test_uri()).unwrap();
        let deps = &result.dependencies;
        assert_eq!(deps.len(), 2);
        assert_eq!(deps[0].name, "pywin32");
        assert_eq!(deps[1].name, "django");
    }

    #[test]
    fn test_parse_poetry_with_multiple_constraints() {
        let toml = r#"
[tool.poetry.dependencies]
django = { version = "^4.0", python = "^3.9" }
"#;
        let parser = PypiParser::new();
        let result = parser.parse_content(toml, &test_uri()).unwrap();
        let deps = &result.dependencies;
        // Poetry table-style with python constraints may not be fully parsed yet
        if !deps.is_empty() {
            assert_eq!(deps[0].name, "django");
            assert_eq!(
                deps[0]
                    .version_req
                    .as_ref()
                    .map(deps_core::VersionReq::as_str),
                Some("^4.0")
            );
        }
    }

    #[test]
    fn test_parse_poetry_multiple_constraints_yields_one_restricted_dependency_each() {
        use deps_core::Dependency;

        let toml = r#"
[tool.poetry.dependencies]
foo = [
  { version = "<=1.9", python = "^3.8" },
  { version = "^2.0", python = ">=3.10" },
]
bar = "^1.0"
"#;
        let result = PypiParser::new().parse_content(toml, &test_uri()).unwrap();

        let foo: Vec<_> = result
            .dependencies
            .iter()
            .filter(|dep| dep.name == "foo")
            .collect();
        let requirements: Vec<_> = foo
            .iter()
            .map(|dep| {
                let range = dep.version_range.expect("each constraint has its span");
                let line = toml.lines().nth(range.start.line as usize).unwrap();
                &line[range.start.character as usize..range.end.character as usize]
            })
            .collect();
        assert_eq!(requirements, ["<=1.9", "^2.0"]);
        assert_eq!(foo[0].name_range, foo[1].name_range);
        assert!(
            foo.iter().all(|dep| dep.rewrite_restriction()
                == Some(RewriteRestriction::OneOfMultipleConstraints))
        );
        assert!(
            result
                .dependencies
                .iter()
                .filter(|dep| dep.name == "bar")
                .all(|dep| dep.rewrite_restriction().is_none())
        );
        assert!(result.invalid_declarations.is_empty());
    }

    #[test]
    fn test_wrong_typed_sections_are_reported_at_their_bare_key() {
        let reported = |toml: &str| {
            let result = PypiParser::new().parse_content(toml, &test_uri()).unwrap();
            assert!(result.dependencies.is_empty(), "{toml}");
            result
                .invalid_declarations
                .into_iter()
                .map(|occurrence| occurrence.key)
                .collect::<Vec<_>>()
        };

        for (toml, key) in [
            ("[build-system]\nrequires = \"setuptools\"\n", "requires"),
            ("[project]\ndependencies = \"requests\"\n", "dependencies"),
            (
                "[project]\noptional-dependencies = 1\n",
                "optional-dependencies",
            ),
            ("[project.optional-dependencies]\ndocs = 1\n", "docs"),
            ("dependency-groups = []\n", "dependency-groups"),
            ("[dependency-groups]\ntest = \"pytest\"\n", "test"),
            ("[tool.poetry]\ndependencies = []\n", "dependencies"),
            ("[tool.poetry]\ngroup = 1\n", "group"),
            ("[tool.poetry.group]\ndev = 1\n", "dev"),
            (
                "[tool.poetry.group.dev]\ndependencies = 1\n",
                "dependencies",
            ),
        ] {
            assert_eq!(reported(toml), [key], "{toml}");
        }
    }

    #[test]
    fn test_parse_pep621_with_git_url() {
        let toml = r#"
[project]
dependencies = [
    "mylib @ git+https://github.com/user/mylib.git@main",
    "django>=4.0",
]
"#;
        let parser = PypiParser::new();
        let result = parser.parse_content(toml, &test_uri()).unwrap();
        let deps = &result.dependencies;
        assert_eq!(deps.len(), 2);
        assert_eq!(deps[0].name, "mylib");
        assert_matches!(deps[0].source, PypiDependencySource::Git { .. });
        assert_eq!(deps[1].name, "django");
    }

    #[test]
    fn test_parse_empty_optional_dependencies_table() {
        let toml = r#"
[project]
dependencies = ["django>=4.0"]

[project.optional-dependencies]
"#;
        let parser = PypiParser::new();
        let result = parser.parse_content(toml, &test_uri()).unwrap();
        let deps = &result.dependencies;
        assert_eq!(deps.len(), 1);
        assert_eq!(deps[0].name, "django");
    }

    #[test]
    fn test_parse_whitespace_only_dependency() {
        let toml = r#"
[project]
dependencies = [
    "django>=4.0",
    "   ",
    "requests>=2.0",
]
"#;
        let parser = PypiParser::new();
        let result = parser.parse_content(toml, &test_uri()).unwrap();
        let deps = &result.dependencies;
        assert_eq!(deps.len(), 2);
    }

    #[test]
    fn test_parse_version_with_wildcard() {
        let toml = r#"
[project]
dependencies = [
    "django==4.*",
]
"#;
        let parser = PypiParser::new();
        let result = parser.parse_content(toml, &test_uri()).unwrap();
        let deps = &result.dependencies;
        assert_eq!(deps.len(), 1);
        assert_eq!(
            deps[0]
                .version_req
                .as_ref()
                .map(deps_core::VersionReq::as_str),
            Some("==4.*")
        );
    }

    #[test]
    fn test_parse_poetry_path_dependency() {
        let toml = r#"
[tool.poetry.dependencies]
mylib = { path = "../mylib" }
django = "^4.0"
"#;
        let parser = PypiParser::new();
        let result = parser.parse_content(toml, &test_uri()).unwrap();
        let deps = &result.dependencies;
        // Poetry path dependencies may not be fully parsed yet
        let django_dep = deps.iter().find(|d| d.name == "django");
        assert!(django_dep.is_some());
    }

    #[test]
    fn test_parse_pep735_with_includes() {
        let toml = r#"
[dependency-groups]
test = [
    { include-group = "dev" },
    "pytest>=7.0",
]
dev = [
    "ruff>=0.1",
]
"#;
        let parser = PypiParser::new();
        let result = parser.parse_content(toml, &test_uri()).unwrap();
        let deps = &result.dependencies;
        assert!(deps.len() >= 2);
        assert!(deps.iter().any(|d| d.name == "pytest"));
        assert!(deps.iter().any(|d| d.name == "ruff"));
    }

    #[test]
    fn test_parse_complex_version_specifier() {
        let toml = r#"
[project]
dependencies = [
    "django>=4.0,<5.0,!=4.0.1",
]
"#;
        let parser = PypiParser::new();
        let result = parser.parse_content(toml, &test_uri()).unwrap();
        let deps = &result.dependencies;
        assert_eq!(deps.len(), 1);
        assert_eq!(deps[0].name, "django");
        assert!(deps[0].version_req.is_some());
    }

    #[test]
    fn test_parse_no_project_section() {
        let toml = r#"
[tool.my-custom-tool]
config = "value"
"#;
        let parser = PypiParser::new();
        let result = parser.parse_content(toml, &test_uri()).unwrap();
        let deps = &result.dependencies;
        assert_eq!(deps.len(), 0);
    }

    #[test]
    fn test_parse_build_system_requires() {
        let toml = r#"
[build-system]
requires = ["setuptools>=61.0", "wheel", "maturin>=1.7,<2.0"]
build-backend = "setuptools.build_meta"
"#;
        let parser = PypiParser::new();
        let result = parser.parse_content(toml, &test_uri()).unwrap();
        let deps = &result.dependencies;

        assert_eq!(deps.len(), 3);
        assert!(
            deps.iter()
                .all(|d| matches!(d.section, PypiDependencySection::BuildSystem))
        );

        let setuptools = deps.iter().find(|d| d.name == "setuptools").unwrap();
        assert_eq!(
            setuptools
                .version_req
                .as_ref()
                .map(deps_core::VersionReq::as_str),
            Some(">=61.0")
        );

        let maturin = deps.iter().find(|d| d.name == "maturin").unwrap();
        assert_eq!(
            maturin
                .version_req
                .as_ref()
                .map(deps_core::VersionReq::as_str),
            Some(">=1.7, <2.0")
        );

        // wheel has no version constraint
        let wheel = deps.iter().find(|d| d.name == "wheel").unwrap();
        assert_eq!(wheel.version_req, None);
    }

    #[test]
    fn test_parse_duplicate_dependency_positions() {
        let toml = r#"[build-system]
requires = ["maturin>=1.7,<2.0"]

[dependency-groups]
dev = ["maturin>=1.7,<2.0"]
"#;
        let parser = PypiParser::new();
        let result = parser.parse_content(toml, &test_uri()).unwrap();
        let deps = &result.dependencies;

        assert_eq!(deps.len(), 2);

        let build_system_maturin = deps
            .iter()
            .find(|d| matches!(d.section, PypiDependencySection::BuildSystem))
            .unwrap();
        assert_eq!(build_system_maturin.name_range.start.line, 1);

        let dep_group_maturin = deps
            .iter()
            .find(|d| matches!(d.section, PypiDependencySection::DependencyGroup { .. }))
            .unwrap();
        assert_eq!(dep_group_maturin.name_range.start.line, 4);
    }

    #[test]
    fn test_version_range_for_code_actions() {
        let toml = r#"[dependency-groups]
dev = ["pytest-cov>=4.0,<8.0"]
"#;
        // Line 0: [dependency-groups]
        // Line 1: dev = ["pytest-cov>=4.0,<8.0"]
        //               ^          ^         ^
        //               8          18        28 (positions)
        //               name_start version_start version_end

        let parser = PypiParser::new();
        let result = parser.parse_content(toml, &test_uri()).unwrap();
        let deps = &result.dependencies;

        assert_eq!(deps.len(), 1);
        let dep = &deps[0];

        assert_eq!(dep.name, "pytest-cov");
        assert_eq!(dep.name_range.start.line, 1);
        assert_eq!(dep.name_range.start.character, 8); // after `dev = ["`

        let version_range = dep.version_range.expect("version_range should be set");
        assert_eq!(version_range.start.line, 1);
        // pytest-cov is 10 chars, so version starts at 8 + 10 = 18
        assert_eq!(version_range.start.character, 18);
        // >=4.0,<8.0 is 10 chars, so version ends at 18 + 10 = 28
        assert_eq!(version_range.end.character, 28);

        let cursor_on_version = Position::new(1, 20);
        assert!(
            cursor_on_version.character >= version_range.start.character
                && cursor_on_version.character < version_range.end.character,
            "cursor at {} should be within version_range {}..{}",
            cursor_on_version.character,
            version_range.start.character,
            version_range.end.character
        );
    }

    #[test]
    fn test_version_range_with_space_before_specifier() {
        let toml = r#"[dependency-groups]
dev = ["pytest-cov >=4.0,<8.0"]
"#;
        // Line 1: dev = ["pytest-cov >=4.0,<8.0"]
        //               ^           ^         ^
        //               8           19        29 (positions)
        //               name_start  version   version_end

        let parser = PypiParser::new();
        let result = parser.parse_content(toml, &test_uri()).unwrap();
        let deps = &result.dependencies;

        assert_eq!(deps.len(), 1);
        let dep = &deps[0];

        // Version range should cover exactly ">=4.0,<8.0", not the leading
        // whitespace: `start_offset` is derived by scanning for the first
        // specifier character, not from `name.len()` arithmetic (§6.2).
        let version_range = dep.version_range.expect("version_range should be set");
        assert_eq!(version_range.start.line, 1);
        // pytest-cov is 10 chars plus 1 space, so version starts at 8 + 11 = 19
        assert_eq!(version_range.start.character, 19);
        // ">=4.0,<8.0" is 10 chars, so version ends at 19 + 10 = 29
        assert_eq!(version_range.end.character, 29);

        let cursor_on_version = Position::new(1, 21);
        assert!(
            cursor_on_version.character >= version_range.start.character
                && cursor_on_version.character < version_range.end.character,
            "cursor at {} should be within version_range {}..{}",
            cursor_on_version.character,
            version_range.start.character,
            version_range.end.character
        );
    }

    /// Converts an LSP UTF-16 code-unit offset within `line` to a byte offset.
    fn utf16_offset_to_byte(line: &str, utf16_offset: u32) -> usize {
        let mut utf16_count = 0u32;
        for (byte_idx, ch) in line.char_indices() {
            if utf16_count >= utf16_offset {
                return byte_idx;
            }
            utf16_count += ch.len_utf16() as u32;
        }
        line.len()
    }

    /// Extracts the text a single-line `Range` covers, for asserting on
    /// exact marker/version spans without hand-computing offsets. `Range`
    /// characters are UTF-16 code units per the LSP spec, so this converts
    /// through byte offsets rather than indexing `line` directly (which would
    /// panic, or silently misbehave, on non-ASCII content).
    fn slice_range(content: &str, range: Range) -> String {
        assert_eq!(
            range.start.line, range.end.line,
            "helper only supports single-line ranges"
        );
        let line = content.lines().nth(range.start.line as usize).unwrap();
        let start = utf16_offset_to_byte(line, range.start.character);
        let end = utf16_offset_to_byte(line, range.end.character);
        line[start..end].to_string()
    }

    #[test]
    fn test_pep621_markers_range_covers_marker_text() {
        let toml = r#"[project]
dependencies = [
    "numpy>=1.24; python_version>='3.9'",
]
"#;
        let parser = PypiParser::new();
        let result = parser.parse_content(toml, &test_uri()).unwrap();
        let deps = &result.dependencies;

        assert_eq!(deps.len(), 1);
        let dep = &deps[0];
        assert_eq!(
            dep.markers,
            Some("python_full_version >= '3.9'".to_string())
        );

        // Range starts right after `;`, so it includes the following space.
        let markers_range = dep.markers_range.expect("markers_range should be set");
        assert_eq!(slice_range(toml, markers_range), " python_version>='3.9'");
    }

    #[test]
    fn test_pep621_without_markers_has_no_markers_range() {
        let toml = r#"[project]
dependencies = ["requests>=2.28.0"]
"#;
        let parser = PypiParser::new();
        let result = parser.parse_content(toml, &test_uri()).unwrap();
        let deps = &result.dependencies;

        assert_eq!(deps.len(), 1);
        assert_eq!(deps[0].markers, None);
        assert_eq!(deps[0].markers_range, None);
    }

    #[test]
    fn test_pep621_version_range_excludes_marker_text() {
        // Regression test: version_range is the sole TextEdit range for the
        // "update version" code action. If it overlapped markers_range,
        // accepting that quick-fix would delete the marker from the file.
        let toml = r#"[project]
dependencies = [
    "numpy>=1.24; python_version>='3.9'",
]
"#;
        let parser = PypiParser::new();
        let result = parser.parse_content(toml, &test_uri()).unwrap();
        let dep = &result.dependencies[0];

        let version_range = dep.version_range.expect("version_range should be set");
        assert_eq!(slice_range(toml, version_range), ">=1.24");

        let markers_range = dep.markers_range.expect("markers_range should be set");
        assert!(version_range.end.character <= markers_range.start.character);
    }

    #[test]
    fn test_poetry_table_form_markers_normalized() {
        let toml = r#"[tool.poetry.dependencies]
django = { version = "^4.0", markers = "python_version >= \"3.8\"" }
"#;
        let parser = PypiParser::new();
        let result = parser.parse_content(toml, &test_uri()).unwrap();
        let deps = &result.dependencies;

        assert_eq!(deps.len(), 1);
        let dep = &deps[0];
        assert_eq!(dep.name, "django");
        // pep508_rs canonicalizes python_version comparisons to python_full_version.
        assert_eq!(
            dep.markers,
            Some("python_full_version >= '3.8'".to_string())
        );

        let markers_range = dep.markers_range.expect("markers_range should be set");
        assert_eq!(
            slice_range(toml, markers_range),
            "python_version >= \\\"3.8\\\""
        );
    }

    #[test]
    fn test_poetry_table_form_invalid_markers_falls_back_to_raw() {
        let toml = r#"[tool.poetry.dependencies]
django = { version = "^4.0", markers = "not a valid marker (((" }
"#;
        let parser = PypiParser::new();
        let result = parser.parse_content(toml, &test_uri()).unwrap();
        let deps = &result.dependencies;

        assert_eq!(deps.len(), 1);
        let dep = &deps[0];
        // Unparseable text that also isn't marker-shaped (no recognized
        // marker variable token) is dropped rather than preserved verbatim.
        assert_eq!(dep.markers, None);
        assert_eq!(dep.markers_range, None);
    }

    #[test]
    fn test_poetry_table_form_unbalanced_parens_rejected() {
        let toml = r#"[tool.poetry.dependencies]
django = { version = "^4.0", markers = "os_name == 'a' (((" }
"#;
        let parser = PypiParser::new();
        let result = parser.parse_content(toml, &test_uri()).unwrap();
        let dep = &result.dependencies[0];

        // Text that references a real marker variable but has unbalanced
        // trailing parens no longer decomposes into the grammar's
        // `marker_atom := '(' marker_expr ')' | marker_clause` production, so
        // it's dropped rather than preserved (the grammar validator now
        // checks paren balance, unlike the earlier per-operand adjacency
        // check it replaced).
        assert_eq!(dep.markers, None);
        assert_eq!(dep.markers_range, None);
    }

    #[test]
    fn test_poetry_table_form_trivially_true_marker_becomes_none() {
        // Matches the PEP 621 path: a marker that normalizes to always-true
        // has no string form and is indistinguishable from no marker at all.
        let toml = r#"[tool.poetry.dependencies]
django = { version = "^4.0", markers = "os_name == 'a' or os_name != 'a'" }
"#;
        let parser = PypiParser::new();
        let result = parser.parse_content(toml, &test_uri()).unwrap();
        let dep = &result.dependencies[0];

        assert_eq!(dep.markers, None);
        assert_eq!(dep.markers_range, None);
    }

    #[test]
    fn test_poetry_table_form_empty_markers_becomes_none() {
        let toml = r#"[tool.poetry.dependencies]
django = { version = "^4.0", markers = "   " }
"#;
        let parser = PypiParser::new();
        let result = parser.parse_content(toml, &test_uri()).unwrap();
        let dep = &result.dependencies[0];

        assert_eq!(dep.markers, None);
        assert_eq!(dep.markers_range, None);
    }

    #[test]
    fn test_poetry_table_form_oversized_marker_skips_normalization() {
        let long_marker: String = "os_name == 'a' or ".repeat(200) + "os_name == 'a'";
        assert!(long_marker.len() > MAX_MARKER_LEN);
        let toml = format!(
            "[tool.poetry.dependencies]\ndjango = {{ version = \"^4.0\", markers = \"{long_marker}\" }}\n"
        );
        let parser = PypiParser::new();
        let result = parser.parse_content(&toml, &test_uri()).unwrap();
        let dep = &result.dependencies[0];

        // Falls back to raw text rather than being handed to pep508_rs's
        // unbounded recursive-descent parser.
        assert_eq!(dep.markers, Some(long_marker));
        assert!(dep.markers_range.is_some());
    }

    #[test]
    fn test_poetry_table_form_without_markers_key_has_no_markers() {
        let toml = r#"[tool.poetry.dependencies]
django = { version = "^4.0" }
"#;
        let parser = PypiParser::new();
        let result = parser.parse_content(toml, &test_uri()).unwrap();
        let deps = &result.dependencies;

        assert_eq!(deps.len(), 1);
        assert_eq!(deps[0].markers, None);
        assert_eq!(deps[0].markers_range, None);
    }

    #[test]
    fn test_poetry_string_form_without_marker_stays_none() {
        let toml = r#"[tool.poetry.dependencies]
requests = "^2.28.0"
"#;
        let parser = PypiParser::new();
        let result = parser.parse_content(toml, &test_uri()).unwrap();
        let deps = &result.dependencies;

        assert_eq!(deps.len(), 1);
        let dep = &deps[0];
        assert_eq!(
            dep.version_req.as_ref().map(deps_core::VersionReq::as_str),
            Some("^2.28.0")
        );
        assert_eq!(dep.markers, None);
        assert_eq!(dep.markers_range, None);
    }

    #[test]
    fn test_poetry_string_form_with_marker_suffix_normalized() {
        let toml = "[tool.poetry.dependencies]\nrequests = \"^2.28.0; python_version >= '3.8'\"\n";
        let parser = PypiParser::new();
        let result = parser.parse_content(toml, &test_uri()).unwrap();
        let deps = &result.dependencies;

        assert_eq!(deps.len(), 1);
        let dep = &deps[0];
        assert_eq!(dep.name, "requests");
        // The marker suffix is split out of version_req and normalized.
        assert_eq!(
            dep.version_req.as_ref().map(deps_core::VersionReq::as_str),
            Some("^2.28.0")
        );
        assert_eq!(
            dep.markers,
            Some("python_full_version >= '3.8'".to_string())
        );

        let version_range = dep.version_range.expect("version_range should be set");
        assert_eq!(slice_range(toml, version_range), "^2.28.0");

        // Range starts right after `;`, so it includes the following space.
        let markers_range = dep.markers_range.expect("markers_range should be set");
        assert_eq!(slice_range(toml, markers_range), " python_version >= '3.8'");
    }

    #[test]
    fn test_poetry_string_form_with_invalid_marker_suffix_falls_back_to_raw() {
        let toml = "[tool.poetry.dependencies]\nrequests = \"^2.28.0; not a valid marker (((\"\n";
        let parser = PypiParser::new();
        let result = parser.parse_content(toml, &test_uri()).unwrap();
        let deps = &result.dependencies;

        assert_eq!(deps.len(), 1);
        let dep = &deps[0];
        assert_eq!(
            dep.version_req.as_ref().map(deps_core::VersionReq::as_str),
            Some("^2.28.0")
        );
        // Unparseable text that also isn't marker-shaped (no recognized
        // marker variable token) is dropped rather than preserved verbatim.
        assert_eq!(dep.markers, None);
        assert_eq!(dep.markers_range, None);
    }

    #[test]
    fn test_poetry_string_form_version_range_without_marker() {
        let toml = "[tool.poetry.dependencies]\nrequests = \"^2.28.0\"\n";
        let parser = PypiParser::new();
        let result = parser.parse_content(toml, &test_uri()).unwrap();
        let dep = &result.dependencies[0];

        let version_range = dep.version_range.expect("version_range should be set");
        assert_eq!(slice_range(toml, version_range), "^2.28.0");
    }

    #[test]
    fn test_poetry_string_form_empty_marker_after_semicolon() {
        let toml = "[tool.poetry.dependencies]\nrequests = \"^2.28.0;\"\n";
        let parser = PypiParser::new();
        let result = parser.parse_content(toml, &test_uri()).unwrap();
        let dep = &result.dependencies[0];

        assert_eq!(
            dep.version_req.as_ref().map(deps_core::VersionReq::as_str),
            Some("^2.28.0")
        );
        assert_eq!(dep.markers, None);
        assert_eq!(dep.markers_range, None);
    }

    #[test]
    fn test_poetry_string_form_no_space_around_equals() {
        // value.span-based range derivation must not depend on `name.len()`
        // arithmetic assuming a fixed ` = "` layout.
        let toml = "[tool.poetry.dependencies]\nrequests=\"^2.28.0; python_version >= '3.8'\"\n";
        let parser = PypiParser::new();
        let result = parser.parse_content(toml, &test_uri()).unwrap();
        let dep = &result.dependencies[0];

        assert_eq!(dep.name, "requests");
        assert_eq!(
            dep.version_req.as_ref().map(deps_core::VersionReq::as_str),
            Some("^2.28.0")
        );
        assert_eq!(
            dep.markers,
            Some("python_full_version >= '3.8'".to_string())
        );

        let version_range = dep.version_range.expect("version_range should be set");
        assert_eq!(slice_range(toml, version_range), "^2.28.0");
        let markers_range = dep.markers_range.expect("markers_range should be set");
        assert_eq!(slice_range(toml, markers_range), " python_version >= '3.8'");
    }

    #[test]
    fn test_poetry_string_form_quoted_key() {
        let toml =
            "[tool.poetry.dependencies]\n\"requests\" = \"^2.28.0; python_version >= '3.8'\"\n";
        let parser = PypiParser::new();
        let result = parser.parse_content(toml, &test_uri()).unwrap();
        let dep = &result.dependencies[0];

        assert_eq!(dep.name, "requests");
        assert_eq!(
            dep.version_req.as_ref().map(deps_core::VersionReq::as_str),
            Some("^2.28.0")
        );

        let version_range = dep.version_range.expect("version_range should be set");
        assert_eq!(slice_range(toml, version_range), "^2.28.0");
        let markers_range = dep.markers_range.expect("markers_range should be set");
        assert_eq!(slice_range(toml, markers_range), " python_version >= '3.8'");
    }

    #[test]
    fn test_poetry_string_form_marker_with_escaped_quotes() {
        // TOML decodes `\"` to `"`, so the decoded string's byte length
        // diverges from the source; range math must not desync from this.
        let toml =
            "[tool.poetry.dependencies]\nrequests = \"^2.28.0; python_version >= \\\"3.8\\\"\"\n";
        let parser = PypiParser::new();
        let result = parser.parse_content(toml, &test_uri()).unwrap();
        let dep = &result.dependencies[0];

        assert_eq!(
            dep.version_req.as_ref().map(deps_core::VersionReq::as_str),
            Some("^2.28.0")
        );
        assert_eq!(
            dep.markers,
            Some("python_full_version >= '3.8'".to_string())
        );

        let version_range = dep.version_range.expect("version_range should be set");
        assert_eq!(slice_range(toml, version_range), "^2.28.0");
    }

    #[test]
    fn test_poetry_string_form_marker_with_non_ascii() {
        // Byte offsets must be converted to UTF-16 code units (the LSP
        // Position unit) via the line table, not added to Position::character
        // directly.
        let toml = "[tool.poetry.dependencies]\nrequests = \"^2.28.0; os_name == 'ПРИВЕТ🚀'\"\n";
        let parser = PypiParser::new();
        let result = parser.parse_content(toml, &test_uri()).unwrap();
        let dep = &result.dependencies[0];

        assert_eq!(
            dep.version_req.as_ref().map(deps_core::VersionReq::as_str),
            Some("^2.28.0")
        );

        let version_range = dep.version_range.expect("version_range should be set");
        assert_eq!(slice_range(toml, version_range), "^2.28.0");

        let line = toml.lines().nth(1).unwrap();
        let line_utf16_len = line.encode_utf16().count() as u32;
        let markers_range = dep.markers_range.expect("markers_range should be set");
        assert!(markers_range.end.character <= line_utf16_len);
        assert_eq!(slice_range(toml, markers_range), " os_name == 'ПРИВЕТ🚀'");
    }

    #[test]
    fn test_poetry_string_form_oversized_marker_skips_normalization() {
        let long_marker: String = "os_name == 'a' or ".repeat(200) + "os_name == 'a'";
        assert!(long_marker.len() > MAX_MARKER_LEN);
        let toml = format!("[tool.poetry.dependencies]\nrequests = \"^2.28.0; {long_marker}\"\n");
        let parser = PypiParser::new();
        let result = parser.parse_content(&toml, &test_uri()).unwrap();
        let dep = &result.dependencies[0];

        assert_eq!(
            dep.version_req.as_ref().map(deps_core::VersionReq::as_str),
            Some("^2.28.0")
        );
        assert_eq!(dep.markers, Some(long_marker));
        assert!(dep.markers_range.is_some());
    }

    #[test]
    fn test_pep621_oversized_marker_skips_normalization() {
        let long_marker: String = "os_name == 'a' or ".repeat(200) + "os_name == 'a'";
        assert!(long_marker.len() > MAX_MARKER_LEN);
        let toml = format!("[project]\ndependencies = [\n    \"numpy>=1.24; {long_marker}\",\n]\n");
        let parser = PypiParser::new();
        let result = parser.parse_content(&toml, &test_uri()).unwrap();
        let dep = &result.dependencies[0];

        assert_eq!(dep.name, "numpy");
        assert_eq!(
            dep.version_req.as_ref().map(deps_core::VersionReq::as_str),
            Some(">=1.24")
        );
        // Skips normalization (would blow the stack in pep508_rs's parser)
        // but preserves the raw marker text rather than dropping it.
        assert_eq!(dep.markers, Some(long_marker));
        assert!(dep.markers_range.is_some());
    }

    #[test]
    fn test_pep621_oversized_extras_list_rejected_fast() {
        // Regression test for #229: `pep508_rs` 0.9.2 parses an extras list
        // in O(n²). Before the length cap, a single requirement this size
        // would take on the order of seconds to parse (extrapolating the
        // measured quadratic growth); with the cap it is rejected in O(1)
        // and the rest of the manifest still parses normally.
        let parser = PypiParser::new();
        let result = deps_core::test_util::scaling::assert_scaling(
            "oversized extras dependency rejection",
            deps_core::test_util::scaling::ExpectedGrowth::Linear,
            500_000, // ~1 MiB extras list
            |pairs| {
                let requirement = format!("pkg[{}]==1.0", "a,".repeat(pairs));
                assert!(requirement.len() > super::super::MAX_REQUIREMENT_LEN);
                format!(
                    "[project]\ndependencies = [\n    \"{requirement}\",\n    \"good-pkg==2.0\",\n]\n"
                )
            },
            |toml| parser.parse_content(toml, &test_uri()).unwrap(),
        );

        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name, "good-pkg");
    }

    #[test]
    fn test_pep621_oversized_marker_beyond_total_cap_still_survives() {
        // Regression test for critic finding S1: the length cap must measure
        // only the pre-marker (name/extras/version) portion, not the whole
        // requirement string including the marker. This requirement's
        // pre-marker portion ("numpy>=1.24") is tiny, but the marker alone
        // pushes the total past MAX_REQUIREMENT_LEN — it must still be kept,
        // with the marker falling back to raw text via the pre-existing
        // MAX_MARKER_LEN guard, not dropped by the new cap.
        let long_marker: String = "os_name == 'a' or ".repeat(230) + "os_name == 'a'";
        assert!(long_marker.len() > MAX_MARKER_LEN);
        let toml = format!("[project]\ndependencies = [\n    \"numpy>=1.24; {long_marker}\",\n]\n");
        assert!(
            "numpy>=1.24".len() < super::super::MAX_REQUIREMENT_LEN,
            "pre-marker portion must stay under the cap"
        );
        assert!(
            format!("numpy>=1.24; {long_marker}").len() > super::super::MAX_REQUIREMENT_LEN,
            "total requirement (incl. marker) must exceed the cap for this test to be meaningful"
        );
        let parser = PypiParser::new();
        let result = parser.parse_content(&toml, &test_uri()).unwrap();

        assert_eq!(result.dependencies.len(), 1);
        let dep = &result.dependencies[0];
        assert_eq!(dep.name, "numpy");
        assert_eq!(
            dep.version_req.as_ref().map(deps_core::VersionReq::as_str),
            Some(">=1.24")
        );
        assert_eq!(dep.markers, Some(long_marker));
    }

    #[test]
    fn test_pep621_deeply_nested_marker_under_length_cap_skips_normalization() {
        // Regression test for #146: a marker packs ~1 paren pair per 2 bytes,
        // so nesting depth can exceed MAX_MARKER_DEPTH while the marker text
        // stays well under MAX_MARKER_LEN. Must not overflow the stack in
        // pep508_rs's unbounded recursive-descent parser.
        let depth = 1000;
        let nested_marker = format!("{}os_name == 'a'{}", "(".repeat(depth), ")".repeat(depth));
        assert!(nested_marker.len() < MAX_MARKER_LEN);
        let toml =
            format!("[project]\ndependencies = [\n    \"numpy>=1.24; {nested_marker}\",\n]\n");
        let parser = PypiParser::new();
        let result = parser.parse_content(&toml, &test_uri()).unwrap();
        let dep = &result.dependencies[0];

        assert_eq!(dep.name, "numpy");
        assert_eq!(
            dep.version_req.as_ref().map(deps_core::VersionReq::as_str),
            Some(">=1.24")
        );
        assert_eq!(dep.markers, Some(nested_marker));
        assert!(dep.markers_range.is_some());
    }

    #[test]
    fn test_poetry_table_form_deeply_nested_marker_skips_normalization() {
        // Same attack via the Poetry `markers` key, which goes through
        // `normalize_marker_string` rather than `parse_pep508_requirement`.
        let depth = 1000;
        let nested_marker = format!("{}os_name == 'a'{}", "(".repeat(depth), ")".repeat(depth));
        assert!(nested_marker.len() < MAX_MARKER_LEN);
        let toml = format!(
            "[tool.poetry.dependencies]\ndjango = {{ version = \"^4.0\", markers = \"{nested_marker}\" }}\n"
        );
        let parser = PypiParser::new();
        let result = parser.parse_content(&toml, &test_uri()).unwrap();
        let dep = &result.dependencies[0];

        assert_eq!(dep.markers, Some(nested_marker));
        assert!(dep.markers_range.is_some());
    }

    #[test]
    fn test_pep621_marker_depth_bypass_via_quoted_parens_falls_back() {
        // Regression test for the quote-bypass gap: pep508_rs's own tokenizer
        // treats `(`/`)` inside a quoted marker value as opaque (marker/parse.rs
        // uses `take_while(|c| c != quotation_mark)`, no escape handling), so a
        // scanner that counted parens unconditionally could be tricked into
        // never observing real nesting depth. Each level here opens one real
        // `(` but also embeds a `)` inside a quoted extra value; a quote-unaware
        // scanner treats that `)` as closing the level's own `(`, capping the
        // observed depth at 1 forever while the real recursive-descent parser
        // keeps recursing one level per iteration.
        let levels = 60;
        let mut marker = String::new();
        for _ in 0..levels {
            marker.push_str("(extra==')'and ");
        }
        marker.push_str("extra=='a'");
        for _ in 0..levels {
            marker.push(')');
        }
        assert!(marker.len() < MAX_MARKER_LEN);
        assert!(marker_too_deep(&marker));

        let toml = format!("[project]\ndependencies = [\n    \"numpy>=1.24; {marker}\",\n]\n");
        let parser = PypiParser::new();
        let result = parser.parse_content(&toml, &test_uri()).unwrap();
        let dep = &result.dependencies[0];

        assert_eq!(dep.name, "numpy");
        assert_eq!(
            dep.version_req.as_ref().map(deps_core::VersionReq::as_str),
            Some(">=1.24")
        );
        // Routed through the raw fallback rather than handed to pep508_rs.
        assert_eq!(dep.markers, Some(marker));
        assert!(dep.markers_range.is_some());
    }

    #[test]
    fn test_pep621_reasonably_nested_marker_still_normalizes() {
        // Legitimate markers nest a handful of levels at most; these must
        // still be parsed and normalized, not routed to the raw fallback.
        let toml = r#"[project]
dependencies = [
    "numpy>=1.24; (os_name == 'a' and sys_platform == 'b') or os_name == 'c'",
]
"#;
        let parser = PypiParser::new();
        let result = parser.parse_content(toml, &test_uri()).unwrap();
        let dep = &result.dependencies[0];

        assert_eq!(dep.name, "numpy");
        let markers = dep.markers.as_ref().expect("marker should normalize");
        assert!(markers.contains("os_name"));
        assert!(markers.contains("sys_platform"));
    }

    #[test]
    fn test_pep621_marker_extras_bracket_injection_rejected() {
        // Regression test for #261: a `;` landing before an oversized
        // extras/version tail (rather than before an actual marker) used to
        // have that whole tail — `[...]==1.0`, not a marker expression at
        // all — stored verbatim on `markers` via the length-cap bypass in
        // #146, then rendered into hover.
        let huge_extras = "a".repeat(60_000);
        let toml = format!("[project]\ndependencies = [\n    \"pkg;[{huge_extras}]==1.0\",\n]\n");
        let parser = PypiParser::new();
        let result = parser.parse_content(&toml, &test_uri()).unwrap();
        let dep = &result.dependencies[0];

        assert_eq!(dep.name, "pkg");
        assert_eq!(dep.version_req, None);
        assert_eq!(dep.markers, None);
        assert_eq!(dep.markers_range, None);
    }

    #[test]
    fn test_poetry_table_form_oversized_non_marker_text_rejected() {
        // Same #261 gap via the Poetry `markers` key, which goes through
        // `normalize_marker_string` rather than `parse_pep508_requirement`:
        // oversized text with no marker-like shape must not be retained.
        let garbage = "[".to_string() + &"x".repeat(60_000) + "]";
        assert!(garbage.len() > MAX_MARKER_LEN);
        let toml = format!(
            "[tool.poetry.dependencies]\ndjango = {{ version = \"^4.0\", markers = \"{garbage}\" }}\n"
        );
        let parser = PypiParser::new();
        let result = parser.parse_content(&toml, &test_uri()).unwrap();
        let dep = &result.dependencies[0];

        assert_eq!(dep.markers, None);
        assert_eq!(dep.markers_range, None);
    }

    #[test]
    fn test_pep621_marker_keyword_repeated_without_separators_rejected() {
        // Regression test for the substring-only `looks_like_marker` bypass:
        // a marker variable name repeated with no separators contains
        // "extra" as a substring but tokenizes as one giant unrecognized
        // identifier, not a real reference to the `extra` marker variable.
        let garbage = "extra".repeat(1600);
        assert!(garbage.len() > MAX_MARKER_LEN);
        let toml = format!("[project]\ndependencies = [\n    \"pkg; {garbage}\",\n]\n");
        let parser = PypiParser::new();
        let result = parser.parse_content(&toml, &test_uri()).unwrap();
        let dep = &result.dependencies[0];

        assert_eq!(dep.name, "pkg");
        assert_eq!(dep.markers, None);
        assert_eq!(dep.markers_range, None);
    }

    #[test]
    fn test_pep621_marker_keyword_padded_with_unquoted_garbage_rejected() {
        // Regression test for the substring-only `looks_like_marker` bypass:
        // a real marker variable followed by an unquoted run of filler bytes
        // used to pass (keyword present as a substring, all bytes in the
        // allowed character set); the filler is not a quoted string literal,
        // a known identifier, or an operator, so it must now be rejected.
        let filler = "A".repeat(5000);
        let raw_marker = format!("python_version <{filler}>");
        assert!(raw_marker.len() > MAX_MARKER_LEN);
        let toml = format!("[project]\ndependencies = [\n    \"pkg; {raw_marker}\",\n]\n");
        let parser = PypiParser::new();
        let result = parser.parse_content(&toml, &test_uri()).unwrap();
        let dep = &result.dependencies[0];

        assert_eq!(dep.name, "pkg");
        assert_eq!(dep.markers, None);
        assert_eq!(dep.markers_range, None);
    }

    #[test]
    fn test_poetry_table_form_oversized_garbage_under_length_cap_rejected() {
        // Regression test for M2: text under MAX_MARKER_LEN that fails to
        // parse used to be retained unconditionally via the `MarkerTree::
        // from_str` error path, which had no shape validation of its own —
        // identical garbage was kept or dropped purely on whether it crossed
        // MAX_MARKER_LEN, not on whether it looked like a marker at all.
        let garbage = format!("[{}]==1.0", "a".repeat(1980));
        assert!(garbage.len() < MAX_MARKER_LEN);
        let toml = format!(
            "[tool.poetry.dependencies]\ndjango = {{ version = \"^4.0\", markers = \"{garbage}\" }}\n"
        );
        let parser = PypiParser::new();
        let result = parser.parse_content(&toml, &test_uri()).unwrap();
        let dep = &result.dependencies[0];

        assert_eq!(dep.markers, None);
        assert_eq!(dep.markers_range, None);
    }

    #[test]
    fn test_pep621_marker_repeated_token_no_operator_rejected() {
        // Regression test for the reviewer's residual #261 bypass: bare
        // whitespace-separated repetition of a recognized marker variable,
        // with no comparison operator anywhere, used to still tokenize as
        // "marker-shaped" (at least one recognized token present) and be
        // retained verbatim.
        let garbage = "python_version ".repeat(500);
        assert!(garbage.len() > MAX_MARKER_LEN);
        let toml = format!("[project]\ndependencies = [\n    \"pkg; {garbage}\",\n]\n");
        let parser = PypiParser::new();
        let result = parser.parse_content(&toml, &test_uri()).unwrap();
        let dep = &result.dependencies[0];

        assert_eq!(dep.name, "pkg");
        assert_eq!(dep.markers, None);
        assert_eq!(dep.markers_range, None);
    }

    #[test]
    fn test_pep621_marker_and_joined_repeated_token_no_operator_rejected() {
        // Same bypass shape, joined by `and` instead of bare whitespace —
        // still no comparison operator anywhere in the text.
        let garbage = "python_version and ".repeat(400) + "python_version";
        assert!(garbage.len() > MAX_MARKER_LEN);
        let toml = format!("[project]\ndependencies = [\n    \"pkg; {garbage}\",\n]\n");
        let parser = PypiParser::new();
        let result = parser.parse_content(&toml, &test_uri()).unwrap();
        let dep = &result.dependencies[0];

        assert_eq!(dep.name, "pkg");
        assert_eq!(dep.markers, None);
        assert_eq!(dep.markers_range, None);
    }

    #[test]
    fn test_poetry_table_form_repeated_token_no_operator_rejected() {
        // Same bypass shape via the Poetry `markers` key, which goes through
        // `normalize_marker_string` rather than `parse_pep508_requirement`.
        let garbage = "python_version ".repeat(500);
        assert!(garbage.len() > MAX_MARKER_LEN);
        let toml = format!(
            "[tool.poetry.dependencies]\ndjango = {{ version = \"^4.0\", markers = \"{garbage}\" }}\n"
        );
        let parser = PypiParser::new();
        let result = parser.parse_content(&toml, &test_uri()).unwrap();
        let dep = &result.dependencies[0];

        assert_eq!(dep.markers, None);
        assert_eq!(dep.markers_range, None);
    }

    #[test]
    fn test_pep621_marker_chained_comparison_rejected() {
        // Regression test for the reviewer's round-3 #261 bypass: chained
        // comparisons share one operand across more than one clause
        // (`a == b == c == ...`). The per-operand adjacency check this
        // replaces treated every operand as valid ("touches an operator on
        // some side"), but PEP 508's grammar has no production for chaining
        // — `pep508_rs` itself rejects a short version of this shape
        // outright (confirmed: `pkg; python_version==python_version==
        // python_version` fails to parse at all).
        let chain = "python_version==".repeat(500) + "python_version";
        assert!(chain.len() > MAX_MARKER_LEN);
        let toml = format!("[project]\ndependencies = [\n    \"pkg; {chain}\",\n]\n");
        let parser = PypiParser::new();
        let result = parser.parse_content(&toml, &test_uri()).unwrap();
        let dep = &result.dependencies[0];

        assert_eq!(dep.name, "pkg");
        assert_eq!(dep.markers, None);
        assert_eq!(dep.markers_range, None);
    }

    #[test]
    fn test_pep621_marker_chained_in_rejected() {
        // Same bypass shape using `in` instead of `==`.
        let chain = "python_version in ".repeat(500) + "python_version";
        assert!(chain.len() > MAX_MARKER_LEN);
        let toml = format!("[project]\ndependencies = [\n    \"pkg; {chain}\",\n]\n");
        let parser = PypiParser::new();
        let result = parser.parse_content(&toml, &test_uri()).unwrap();
        let dep = &result.dependencies[0];

        assert_eq!(dep.name, "pkg");
        assert_eq!(dep.markers, None);
        assert_eq!(dep.markers_range, None);
    }

    #[test]
    fn test_poetry_table_form_chained_comparison_rejected() {
        // Same bypass shape via the Poetry `markers` key.
        let chain = "python_version==".repeat(500) + "python_version";
        assert!(chain.len() > MAX_MARKER_LEN);
        let toml = format!(
            "[tool.poetry.dependencies]\ndjango = {{ version = \"^4.0\", markers = \"{chain}\" }}\n"
        );
        let parser = PypiParser::new();
        let result = parser.parse_content(&toml, &test_uri()).unwrap();
        let dep = &result.dependencies[0];

        assert_eq!(dep.markers, None);
        assert_eq!(dep.markers_range, None);
    }

    #[test]
    fn test_pep621_oversized_in_operator_marker_still_normalizes() {
        // Legitimate use of the `in` operator must still be preserved
        // through the raw fallback once it's oversized enough to bypass
        // `pep508_rs`'s parser.
        let marker =
            "python_version in '3.8'".to_string() + &" or python_version in '3.8'".repeat(200);
        assert!(marker.len() > MAX_MARKER_LEN);
        let toml = format!("[project]\ndependencies = [\n    \"pkg; {marker}\",\n]\n");
        let parser = PypiParser::new();
        let result = parser.parse_content(&toml, &test_uri()).unwrap();
        let dep = &result.dependencies[0];

        assert_eq!(dep.name, "pkg");
        assert_eq!(dep.markers, Some(marker));
        assert!(dep.markers_range.is_some());
    }

    #[test]
    fn test_pep621_oversized_not_in_operator_marker_still_normalizes() {
        // Same as above for `not in`.
        let marker = "python_version not in '3.8'".to_string()
            + &" or python_version not in '3.8'".repeat(200);
        assert!(marker.len() > MAX_MARKER_LEN);
        let toml = format!("[project]\ndependencies = [\n    \"pkg; {marker}\",\n]\n");
        let parser = PypiParser::new();
        let result = parser.parse_content(&toml, &test_uri()).unwrap();
        let dep = &result.dependencies[0];

        assert_eq!(dep.name, "pkg");
        assert_eq!(dep.markers, Some(marker));
        assert!(dep.markers_range.is_some());
    }

    #[test]
    fn test_pep621_non_ascii_marker_literal_still_normalizes() {
        // Regression test for M3: a genuine, if oversized, marker whose
        // quoted string literal contains non-ASCII bytes must not be
        // rejected just because those bytes aren't ASCII — only unquoted
        // text is required to tokenize as known marker-grammar elements.
        let filler = "é".repeat(1500);
        let raw_marker = format!("platform_release == '{filler}' or python_version >= '3.8'");
        assert!(raw_marker.len() > MAX_MARKER_LEN);
        let toml = format!("[project]\ndependencies = [\n    \"pkg; {raw_marker}\",\n]\n");
        let parser = PypiParser::new();
        let result = parser.parse_content(&toml, &test_uri()).unwrap();
        let dep = &result.dependencies[0];

        assert_eq!(dep.name, "pkg");
        assert_eq!(dep.markers, Some(raw_marker));
        assert!(dep.markers_range.is_some());
    }

    // --- T004: Poetry [[tool.poetry.source]] + per-dependency source = (FR-007) ---

    fn parse_with_all_policy(content: &str) -> ParseResult {
        let policy = deps_core::net_policy::RegistryAccessPolicy::new(
            deps_core::net_policy::WorkspaceRegistryAccess::All,
        );
        PypiParser::new()
            .parse_content_with_policy(content, &test_uri(), &policy)
            .unwrap()
    }

    #[test]
    fn test_poetry_unlabeled_source_is_primary() {
        // No `priority` key at all -> primary (FR-007 corrected mapping), so every plain
        // dependency in the file routes through it.
        let content = r#"
[[tool.poetry.source]]
name = "internal"
url = "https://pypi.mycorp.example/simple"

[tool.poetry.dependencies]
requests = "^2.28.0"
"#;
        let result = parse_with_all_policy(content);
        let dep = result
            .dependencies
            .iter()
            .find(|d| d.name == "requests")
            .unwrap();
        assert_matches!(dep.source, PypiDependencySource::AlternateRegistry { .. });
    }

    /// #925 (mirrors `deps-cargo`'s
    /// `test_parse_registry_index_literal_blocked_by_policy_populates_blocked_registries`): a
    /// Poetry primary source blocked by the default `public_only` policy must populate
    /// `ParseResult::blocked_registries`, not just leave the dependency unresolved with no
    /// trace.
    #[test]
    fn test_poetry_primary_source_blocked_by_policy_populates_blocked_registries() {
        let content = r#"
[[tool.poetry.source]]
name = "internal"
url = "https://169.254.169.254/simple"

[tool.poetry.dependencies]
requests = "^2.28.0"
"#;
        let result = PypiParser::new()
            .parse_content(content, &test_uri()) // default policy is `public_only`
            .unwrap();
        let dep = result
            .dependencies
            .iter()
            .find(|d| d.name == "requests")
            .unwrap();
        assert_eq!(
            dep.source,
            PypiDependencySource::CustomRegistry {
                url: "https://169.254.169.254/simple".to_string(),
            },
            "a blocked source must stay unresolved, not silently become AlternateRegistry"
        );
        assert_eq!(result.blocked_registries.len(), 1);
        let occurrence = &result.blocked_registries[0];
        assert_eq!(occurrence.range, dep.name_range);
        assert_eq!(
            occurrence.block.class(),
            deps_core::net_policy::HostClass::CloudMetadata
        );
        assert_eq!(occurrence.raw_value, "https://169.254.169.254/simple");
        assert_eq!(occurrence.declaration_key, "primary");

        // #969 (impl-critic S2): assert through the trait method, not just the struct field —
        // `deps_core::impl_parse_result!` generates this override; a regression that silently
        // dropped the `blocked_registries:` arm would fall back to the trait's empty-`Vec`
        // default while leaving the struct field (asserted above) untouched, so a field-only
        // assertion would not catch it.
        let via_trait = deps_core::ParseResult::blocked_registries(&result);
        assert_eq!(via_trait.len(), 1);
        assert_eq!(via_trait[0].raw_value, "https://169.254.169.254/simple");
    }

    /// #1438: a Poetry primary source rejected for a reason *other* than a blocked host (an
    /// invalid URL here) must populate `ParseResult::rejected_registries`, mirroring
    /// `test_poetry_primary_source_blocked_by_policy_populates_blocked_registries` above.
    #[test]
    fn test_poetry_primary_source_invalid_populates_rejected_registries() {
        let content = r#"
[[tool.poetry.source]]
name = "internal"
url = "not-a-valid-url"

[tool.poetry.dependencies]
requests = "^2.28.0"
"#;
        let result = parse_with_all_policy(content);
        let dep = result
            .dependencies
            .iter()
            .find(|d| d.name == "requests")
            .unwrap();
        assert_eq!(
            dep.source,
            PypiDependencySource::CustomRegistry {
                url: "not-a-valid-url".to_string(),
            }
        );
        assert!(
            result.blocked_registries.is_empty(),
            "this is not a BlockedHost rejection, so blocked_registries must stay empty"
        );
        assert_eq!(result.rejected_registries.len(), 1);
        let occurrence = &result.rejected_registries[0];
        assert_eq!(occurrence.range, dep.name_range);
        assert_eq!(
            occurrence.reason,
            deps_core::net_policy::RegistryRejectionReason::InvalidUrl
        );
        assert_eq!(occurrence.raw_value, "not-a-valid-url");
        assert_eq!(occurrence.declaration_key, "primary");

        let via_trait = deps_core::ParseResult::rejected_registries(&result);
        assert_eq!(via_trait.len(), 1);
        assert_eq!(via_trait[0].raw_value, "not-a-valid-url");
    }

    /// Validator finding S3: two primary-priority Poetry sources must not silently pick an
    /// arbitrary (last-declared) one — the first registered wins, verified end-to-end via the
    /// registered chain's sole hop.
    #[test]
    fn test_poetry_multiple_primary_sources_keeps_first() {
        let content = r#"
[[tool.poetry.source]]
name = "first"
url = "https://first.example/simple"

[[tool.poetry.source]]
name = "second"
url = "https://second.example/simple"
priority = "primary"

[tool.poetry.dependencies]
requests = "^2.28.0"
"#;
        let result = parse_with_all_policy(content);
        let dep = result
            .dependencies
            .iter()
            .find(|d| d.name == "requests")
            .unwrap();
        let PypiDependencySource::AlternateRegistry { index, .. } = &dep.source else {
            panic!("expected AlternateRegistry, got {:?}", dep.source);
        };

        let chain = result
            .resolved_chains
            .iter()
            .find(|c| &c.key == index)
            .expect("chain must be registered");
        assert_eq!(chain.hops.len(), 1);
        assert_eq!(chain.hops[0].as_str(), "https://first.example/simple");
    }

    #[test]
    fn test_poetry_explicit_source_via_dependency_key() {
        let content = r#"
[[tool.poetry.source]]
name = "internal"
url = "https://pypi.mycorp.example/simple"
priority = "explicit"

[tool.poetry.dependencies]
flask = { version = "^3.0", source = "internal" }
requests = "^2.28.0"
"#;
        let result = parse_with_all_policy(content);
        let flask = result
            .dependencies
            .iter()
            .find(|d| d.name == "flask")
            .unwrap();
        assert_eq!(
            flask.source,
            PypiDependencySource::AlternateRegistry {
                index: "https://pypi.mycorp.example/simple".to_string(),
                mirrors_public_registry: false,
            }
        );

        // An `explicit`-priority source is never auto-included in the chain — an unrelated
        // dependency with no `source =` key stays plain `Registry`.
        let requests = result
            .dependencies
            .iter()
            .find(|d| d.name == "requests")
            .unwrap();
        assert_eq!(requests.source, PypiDependencySource::Registry);
    }

    /// #925 (tester coverage gap): the Poetry **table-form** `source = "<name>"` key resolves
    /// through a different code path than the string-form dependency tested by
    /// `test_poetry_primary_source_blocked_by_policy_populates_blocked_registries` above (this
    /// one calls `ctx.config.blocked_class_for(source_name)` directly in the table-format
    /// branch of `PypiParser::parse_table_dependency`, not through `IndexContext::resolve`) —
    /// a named source blocked by policy must populate `blocked_registries` here too, not just
    /// for the string-form/primary-chain path.
    #[test]
    fn test_poetry_table_form_named_source_blocked_by_policy_populates_blocked_registries() {
        let content = r#"
[[tool.poetry.source]]
name = "internal"
url = "https://169.254.169.254/simple"
priority = "explicit"

[tool.poetry.dependencies]
flask = { version = "^3.0", source = "internal" }
"#;
        let result = PypiParser::new()
            .parse_content(content, &test_uri()) // default policy is `public_only`
            .unwrap();
        let flask = result
            .dependencies
            .iter()
            .find(|d| d.name == "flask")
            .unwrap();
        assert_eq!(
            flask.source,
            PypiDependencySource::CustomRegistry {
                url: "https://169.254.169.254/simple".to_string(),
            },
            "a blocked named source must stay unresolved, not silently become AlternateRegistry"
        );
        assert_eq!(result.blocked_registries.len(), 1);
        let occurrence = &result.blocked_registries[0];
        assert_eq!(occurrence.range, flask.name_range);
        assert_eq!(
            occurrence.block.class(),
            deps_core::net_policy::HostClass::CloudMetadata
        );
        assert_eq!(occurrence.raw_value, "https://169.254.169.254/simple");
        assert_eq!(occurrence.declaration_key, "named:internal");
    }

    #[test]
    fn test_poetry_source_reference_with_no_matching_entry_fails_closed() {
        let content = r#"
[tool.poetry.dependencies]
flask = { version = "^3.0", source = "does-not-exist" }
"#;
        let result = parse_with_all_policy(content);
        assert_eq!(
            result.dependencies[0].source,
            PypiDependencySource::CustomRegistry {
                url: "does-not-exist".to_string(),
            }
        );
    }

    #[test]
    fn test_poetry_supplemental_priority_is_extra_not_primary() {
        let content = r#"
[[tool.poetry.source]]
name = "extra"
url = "https://extra.example/simple"
priority = "supplemental"

[tool.poetry.dependencies]
requests = "^2.28.0"
"#;
        let result = parse_with_all_policy(content);
        // No primary declared, but a supplemental source exists -> case (b): still routes
        // through an AlternateRegistry chain (extras + implicit public), not plain Registry.
        assert_matches!(
            result.dependencies[0].source,
            PypiDependencySource::AlternateRegistry { .. }
        );
    }

    // --- T005: uv [tool.uv.index] + [tool.uv.sources] (FR-013) ---

    #[test]
    fn test_uv_plain_entry_is_automatic_extra() {
        let content = r#"
[[tool.uv.index]]
name = "extra"
url = "https://extra.example/simple"

[project]
dependencies = ["requests>=2.28.0"]
"#;
        let result = parse_with_all_policy(content);
        assert_matches!(
            result.dependencies[0].source,
            PypiDependencySource::AlternateRegistry { .. }
        );
    }

    /// FR-013's corrected mapping: `default = true` is uv's lowest-priority, last-resort
    /// hop — checked *after* every non-default entry, and never populates `primary`. A
    /// package present on both a non-default entry and the `default` entry must resolve via
    /// the non-default one (asserted at the `PypiIndexConfig` level in `config.rs`; here we
    /// assert the parse-level contract: a pure-uv config never produces `CustomRegistry`'s
    /// primary-fail-closed shape, since `primary` is never populated).
    #[test]
    fn test_uv_default_entry_is_last_resort_not_primary() {
        let content = r#"
[[tool.uv.index]]
name = "non-default"
url = "https://non-default.example/simple"

[[tool.uv.index]]
name = "default-index"
url = "https://default.example/simple"
default = true

[project]
dependencies = ["requests>=2.28.0"]
"#;
        let result = parse_with_all_policy(content);
        // Both entries route through the same case-(b)-shaped chain (AlternateRegistry, not
        // CustomRegistry) — proving `default = true` did not populate `primary` (which would
        // make an invalid primary fail closed instead, a structurally different source).
        assert_matches!(
            result.dependencies[0].source,
            PypiDependencySource::AlternateRegistry { .. }
        );
    }

    #[test]
    fn test_uv_explicit_entry_named_source_only() {
        let content = r#"
[[tool.uv.index]]
name = "internal"
url = "https://pypi.mycorp.example/simple"
explicit = true

[tool.uv.sources]
mypkg = { index = "internal" }

[project]
dependencies = ["mypkg>=1.0.0", "requests>=2.28.0"]
"#;
        let result = parse_with_all_policy(content);
        let mypkg = result
            .dependencies
            .iter()
            .find(|d| d.name == "mypkg")
            .unwrap();
        assert_eq!(
            mypkg.source,
            PypiDependencySource::AlternateRegistry {
                index: "https://pypi.mycorp.example/simple".to_string(),
                mirrors_public_registry: false,
            }
        );

        // An `explicit` entry is never auto-included — an unrelated dependency stays plain
        // `Registry`.
        let requests = result
            .dependencies
            .iter()
            .find(|d| d.name == "requests")
            .unwrap();
        assert_eq!(requests.source, PypiDependencySource::Registry);
    }

    /// Validator finding S4: a casing/separator mismatch between `[tool.uv.index]`'s `name`
    /// and `[tool.uv.sources]`'s `index = "<name>"` value must not silently break the
    /// binding — both are matched PEP 503-normalized. Without this fix, `mypkg` would fall
    /// through to `resolve_source_for(None)` and, with no other index declared, resolve as
    /// plain `pypi.org` — the exact leak this feature exists to prevent for an `explicit`
    /// index a dependency is supposed to be routed to deliberately.
    #[test]
    fn test_uv_sources_index_binding_normalizes_name_mismatch() {
        let content = r#"
[[tool.uv.index]]
name = "Internal-Index"
url = "https://pypi.mycorp.example/simple"
explicit = true

[tool.uv.sources]
mypkg = { index = "internal_index" }

[project]
dependencies = ["mypkg>=1.0.0"]
"#;
        let result = parse_with_all_policy(content);
        let mypkg = result
            .dependencies
            .iter()
            .find(|d| d.name == "mypkg")
            .unwrap();
        assert_eq!(
            mypkg.source,
            PypiDependencySource::AlternateRegistry {
                index: "https://pypi.mycorp.example/simple".to_string(),
                mirrors_public_registry: false,
            }
        );
    }

    /// Same fix, verified against the dependency-name side of the binding: a casing mismatch
    /// between `[tool.uv.sources]`'s own TOML key and the actual normalized dependency name
    /// must not defeat the binding either.
    #[test]
    fn test_uv_sources_dependency_key_normalizes_name_mismatch() {
        let content = r#"
[[tool.uv.index]]
name = "internal"
url = "https://pypi.mycorp.example/simple"
explicit = true

[tool.uv.sources]
"Flask-SQLAlchemy" = { index = "internal" }

[project]
dependencies = ["flask-sqlalchemy>=1.0.0"]
"#;
        let result = parse_with_all_policy(content);
        let dep = result
            .dependencies
            .iter()
            .find(|d| d.name == "flask-sqlalchemy")
            .unwrap();
        assert_eq!(
            dep.source,
            PypiDependencySource::AlternateRegistry {
                index: "https://pypi.mycorp.example/simple".to_string(),
                mirrors_public_registry: false,
            }
        );
    }

    /// Two spellings of one dependency name, one bound to an index and one not: the binding
    /// holds whichever comes first.
    #[test]
    fn test_uv_sources_index_binding_survives_a_second_spelling() {
        const INDEX: &str = "{ index = \"corp\" }";
        const PATH: &str = "{ path = \"./x\" }";
        for (first, second) in [(INDEX, PATH), (PATH, INDEX)] {
            let content = format!(
                "[[tool.uv.index]]\nname = \"corp\"\nurl = \"https://pypi.mycorp.example/simple\"\nexplicit = true\n\n[tool.uv.sources]\nFoo = {first}\nfoo = {second}\n\n[project]\ndependencies = [\"foo>=1\"]\n"
            );

            let result = parse_with_all_policy(&content);

            assert_eq!(
                result.dependencies[0].source,
                PypiDependencySource::AlternateRegistry {
                    index: "https://pypi.mycorp.example/simple".to_string(),
                    mirrors_public_registry: false,
                },
                "{content}"
            );
        }
    }

    /// `[tool.uv.sources] { index = "<name>" }` also works for a non-`explicit` entry (FR-013
    /// says "works for both explicit and non-explicit named entries").
    #[test]
    fn test_uv_sources_index_binding_works_for_non_explicit_entry() {
        let content = r#"
[[tool.uv.index]]
name = "extra"
url = "https://extra.example/simple"

[tool.uv.sources]
mypkg = { index = "extra" }

[project]
dependencies = ["mypkg>=1.0.0"]
"#;
        let result = parse_with_all_policy(content);
        assert_eq!(
            result.dependencies[0].source,
            PypiDependencySource::AlternateRegistry {
                index: "https://extra.example/simple".to_string(),
                mirrors_public_registry: false,
            }
        );
    }

    /// Every other `[tool.uv.sources]` shape says the dependency does not come from an index,
    /// so it is not looked up in any.
    #[test]
    fn test_uv_sources_non_index_shapes_are_not_looked_up() {
        let content = r#"
[tool.uv.sources]
git-pkg = { git = "https://github.com/example/git-pkg" }
url-pkg = { url = "https://files.example/url-pkg.tar.gz" }
path-pkg = { path = "../path-pkg" }
workspace-pkg = { workspace = true }

[project]
dependencies = ["git-pkg>=1.0.0", "url-pkg>=1.0.0", "path-pkg>=1.0.0", "workspace-pkg>=1.0.0"]
"#;
        let result = parse_with_all_policy(content);
        assert_eq!(result.dependencies.len(), 4);
        for dep in &result.dependencies {
            assert_eq!(
                dep.source,
                PypiDependencySource::UnresolvedRepository,
                "{}",
                dep.name.as_str()
            );
            assert_eq!(dep.index_declaration, IndexDeclaration::Replaces);
        }
    }

    /// A list-form source binds only when all of its entries name one declared index.
    #[test]
    fn test_uv_sources_list_form_binds_a_single_declared_index() {
        const INDEXES: &str = "[[tool.uv.index]]\nname = \"a\"\nurl = \"https://a.example/simple\"\nexplicit = true\n\n[[tool.uv.index]]\nname = \"b\"\nurl = \"https://b.example/simple\"\nexplicit = true\n";
        let source = |entries: &str| {
            source_of_requests(&format!(
                "{INDEXES}\n[tool.uv.sources]\nrequests = [{entries}]\n"
            ))
        };

        assert_eq!(
            source("{ index = \"a\", marker = \"sys_platform == 'linux'\" }, { index = \"A\" }"),
            PypiDependencySource::AlternateRegistry {
                index: "https://a.example/simple".to_string(),
                mirrors_public_registry: false,
            }
        );
        for entries in [
            "{ index = \"a\" }, { index = \"b\" }",
            "{ index = \"a\" }, { git = \"https://host.invalid/r\" }",
            "{ index = \"undeclared\" }",
            "",
        ] {
            assert_eq!(
                source(entries),
                PypiDependencySource::UnresolvedRepository,
                "{entries}"
            );
        }
    }

    fn source_of_requests(tables: &str) -> PypiDependencySource {
        let content =
            format!("[project]\nname = \"p\"\ndependencies = [\"requests>=2\"]\n\n{tables}");
        parse_with_all_policy(&content)
            .dependencies
            .into_iter()
            .find(|d| d.name == "requests")
            .unwrap()
            .source
    }

    /// #2615: an index without a name, `[tool.uv] index-url` and PDM sources reroute.
    #[test]
    fn test_private_indexes_declared_in_project_files_are_not_lost() {
        for tables in [
            "[[tool.uv.index]]\nurl = \"https://pypi.corp.example/simple\"\ndefault = true",
            "[[tool.uv.index]]\nurl = \"https://pypi.corp.example/simple\"",
            "[tool.uv]\nindex-url = \"https://pypi.corp.example/simple\"",
            "[tool.uv]\nextra-index-url = [\"https://pypi.corp.example/simple\"]",
            "[[tool.pdm.source]]\nname = \"pypi\"\nurl = \"https://pypi.corp.example/simple\"",
            "[[tool.pdm.source]]\nname = \"corp\"\nurl = \"https://pypi.corp.example/simple\"",
        ] {
            assert_matches!(
                source_of_requests(tables),
                PypiDependencySource::AlternateRegistry { .. },
                "{tables}"
            );
        }
    }

    #[test]
    fn test_a_default_uv_index_wins_over_index_url() {
        let tables = "[tool.uv]\nindex-url = \"https://pypi.corp.example/simple\"\n\
                      [[tool.uv.index]]\nurl = \"https://pypi.org/simple\"\ndefault = true";

        assert_eq!(source_of_requests(tables), PypiDependencySource::Registry);
    }

    #[test]
    fn test_a_pdm_find_links_source_is_not_an_index() {
        let tables = "[[tool.pdm.source]]\nname = \"w\"\ntype = \"find_links\"\n\
                      url = \"https://wheels.corp.example/\"";

        assert_eq!(source_of_requests(tables), PypiDependencySource::Registry);
    }

    #[test]
    fn test_no_index_keeps_unbound_dependencies_off_the_public_index() {
        for tables in [
            "[tool.uv]\nno-index = true\nfind-links = [\"https://wheels.corp.example/\"]",
            "[tool.uv]\nno-index = true",
            "[tool.uv.pip]\nno-index = true",
            "[tool.uv]\nno-index = true\nextra-index-url = [\"https://pypi.corp.example/simple\"]",
        ] {
            assert_eq!(
                source_of_requests(tables),
                PypiDependencySource::UnresolvedRepository,
                "{tables}"
            );
        }
    }

    #[test]
    fn test_pdm_include_and_exclude_rules_decide_who_is_asked() {
        let find_links = "[[tool.pdm.source]]\nname = \"w\"\ntype = \"find_links\"\n\
                          url = \"https://wheels.corp.example/\"";
        let corp = "[[tool.pdm.source]]\nname = \"corp\"\n\
                    url = \"https://pypi.corp.example/simple\"";

        assert_eq!(
            source_of_requests(&format!("{find_links}\ninclude_packages = [\"Req*\"]")),
            PypiDependencySource::UnresolvedRepository
        );
        assert_eq!(
            source_of_requests(&format!("{find_links}\ninclude_packages = [\"other\"]")),
            PypiDependencySource::Registry
        );
        assert_matches!(
            source_of_requests(&format!("{corp}\ninclude_packages = [\"requests\"]")),
            PypiDependencySource::AlternateRegistry { ref index, .. }
                if index == "https://pypi.corp.example/simple"
        );
        assert_eq!(
            source_of_requests(
                "[[tool.pdm.source]]\nname = \"pypi\"\nurl = \"https://pypi.org/simple\"\n\
                 exclude_packages = [\"requests\"]"
            ),
            PypiDependencySource::UnresolvedRepository
        );
    }

    #[test]
    fn test_a_pdm_rule_applies_to_a_source_whose_url_is_configured_elsewhere() {
        for tables in [
            "[[tool.pdm.source]]\nname = \"corp\"\ninclude_packages = [\"requests\"]",
            "[[tool.pdm.source]]\nname = \"pypi\"\nexclude_packages = [\"requests\"]",
        ] {
            assert_eq!(
                source_of_requests(tables),
                PypiDependencySource::UnresolvedRepository,
                "{tables}"
            );
        }
        assert_eq!(
            source_of_requests(
                "[[tool.pdm.source]]\nname = \"corp\"\ninclude_packages = [\"other\"]"
            ),
            PypiDependencySource::Registry
        );
    }

    /// US-004: a `pyproject.toml` with no index declaration anywhere is unaffected —
    /// byte-identical to today's behavior.
    #[test]
    fn test_no_index_declaration_pyproject_is_plain_registry() {
        let content = r#"
[project]
dependencies = ["requests>=2.28.0"]

[tool.poetry.dependencies]
flask = "^3.0"
"#;
        let result = PypiParser::new()
            .parse_content(content, &test_uri())
            .unwrap();
        for dep in &result.dependencies {
            assert_eq!(dep.source, PypiDependencySource::Registry);
        }
    }

    /// Regression for #1228: a PEP 508 direct-reference URL's userinfo credential must
    /// never survive into the WARN emitted for a dependency whose leading name token
    /// fails `looks_like_valid_pep508_name` (a leading `-` here) — `truncate_for_log`
    /// used to bound only the logged string's *length*, never its content, so the raw
    /// requirement (credential included) was logged verbatim.
    #[test]
    fn test_leading_name_rejection_redacts_direct_reference_url_credential() {
        let content = r#"
[project]
dependencies = ["-mypkg @ https://svcacct:ghp_SUPERSECRETTOKEN123@pypi.internal.corp/simple/mypkg-1.0.tar.gz"]
"#;
        let log = deps_core::test_util::capture_tracing_output(|| {
            let result = PypiParser::new()
                .parse_content(content, &test_uri())
                .unwrap();
            assert!(result.dependencies.is_empty());
        });
        assert!(
            !log.contains("ghp_SUPERSECRETTOKEN123") && !log.contains("svcacct"),
            "credential must not survive into the log: {log:?}"
        );
        assert!(
            log.contains("pypi.internal.corp"),
            "host should stay visible for diagnosability: {log:?}"
        );
    }

    /// Regression for #1228: a credential carried in the URL's *query string* (not
    /// userinfo) must also be stripped — `redact_userinfo` alone preserves the query
    /// string verbatim, so `truncate_for_log` must route through
    /// `deps_core::net_policy::url_for_tracing` (which additionally truncates at the
    /// first `?`/`#`), not `redact_userinfo` directly.
    #[test]
    fn test_leading_name_rejection_redacts_direct_reference_url_query_token() {
        let content = r#"
[project]
dependencies = ["-mypkg @ https://pypi.internal.corp/simple/mypkg-1.0.tar.gz?token=ghp_SUPERSECRETTOKEN123"]
"#;
        let log = deps_core::test_util::capture_tracing_output(|| {
            let result = PypiParser::new()
                .parse_content(content, &test_uri())
                .unwrap();
            assert!(result.dependencies.is_empty());
        });
        assert!(
            !log.contains("ghp_SUPERSECRETTOKEN123"),
            "query-string credential must not survive into the log: {log:?}"
        );
        assert!(
            log.contains("pypi.internal.corp"),
            "host should stay visible for diagnosability: {log:?}"
        );
    }

    /// Regression for #1228 C1: `pep508_rs::Pep508Error::Display` echoes its raw input
    /// verbatim ("The input string so we can print it underlined"), so a requirement with a
    /// *valid* leading name that fails parsing *later* (an unterminated `[extras` clause here)
    /// takes a different branch than the leading-name pre-check — one that used to interpolate
    /// the raw `pep508_rs` error (`{}`/`{e}`) straight into the WARN, re-leaking the credential
    /// through the error text even though the adjacent value was already redacted. Now logged
    /// via `PypiError::reason_for_log`'s fixed category (see
    /// `test_credential_free_parse_failure_still_reports_a_useful_reason` for why that category
    /// isn't just `truncate_for_log`'s URL-credential redaction applied to the error text too).
    #[test]
    fn test_parse_failure_redacts_credential_embedded_in_pep508_error_display() {
        let content = r#"
[project]
dependencies = ["mypkg[ @ https://svcacct:ghp_SUPERSECRETTOKEN123@pypi.internal.corp/simple/mypkg-1.0.tar.gz"]
"#;
        let log = deps_core::test_util::capture_tracing_output(|| {
            let result = PypiParser::new()
                .parse_content(content, &test_uri())
                .unwrap();
            assert!(result.dependencies.is_empty());
        });
        assert!(
            !log.contains("ghp_SUPERSECRETTOKEN123") && !log.contains("svcacct"),
            "credential embedded in the pep508_rs error's Display must not survive: {log:?}"
        );
        assert!(
            log.contains("invalid PEP 508 syntax"),
            "the WARN should still say why parsing failed, not just redact into oblivion: {log:?}"
        );
        assert!(
            log.contains("pypi.internal.corp"),
            "host should stay visible for diagnosability: {log:?}"
        );
    }

    /// Regression for #1228 C2: a Poetry string dependency's `; <marker>` suffix is handed to
    /// `normalize_marker_string`, which used to log both the raw marker text and its
    /// `MarkerTree::from_str` error (also a `pep508_rs::Pep508Error`, unwrapped by `PypiError`
    /// at all here) with no redaction or truncation whatsoever.
    #[test]
    fn test_poetry_marker_parse_failure_redacts_credential() {
        let content = r#"
[tool.poetry.dependencies]
mypkg = "^1.0; https://svcacct:ghp_SUPERSECRETTOKEN123@pypi.internal.corp/x ==="
"#;
        let log = deps_core::test_util::capture_tracing_output(|| {
            let result = PypiParser::new()
                .parse_content(content, &test_uri())
                .unwrap();
            assert_eq!(result.dependencies.len(), 1);
            assert_eq!(result.dependencies[0].markers, None);
        });
        assert!(
            !log.contains("ghp_SUPERSECRETTOKEN123") && !log.contains("svcacct"),
            "credential embedded in the marker text or its parse error must not survive: {log:?}"
        );
        assert!(
            log.contains("pypi.internal.corp"),
            "host should stay visible for diagnosability: {log:?}"
        );
    }

    /// Regression for #1228 S1: a Poetry dependency's TOML *key* is attacker-controlled (TOML
    /// allows arbitrary quoted keys) and was logged raw — unbounded and unredacted — on an
    /// unsupported-format rejection.
    #[test]
    fn test_poetry_unsupported_format_redacts_key_shaped_as_url() {
        let content = r#"
[tool.poetry.dependencies]
"https://svcacct:ghp_SUPERSECRETTOKEN123@pypi.internal.corp/evil" = true
"#;
        let log = deps_core::test_util::capture_tracing_output(|| {
            let result = PypiParser::new()
                .parse_content(content, &test_uri())
                .unwrap();
            assert!(result.dependencies.is_empty());
        });
        assert!(
            !log.contains("ghp_SUPERSECRETTOKEN123") && !log.contains("svcacct"),
            "credential-shaped TOML key must not survive into the log: {log:?}"
        );
        assert!(
            log.contains("pypi.internal.corp"),
            "host should stay visible for diagnosability: {log:?}"
        );
    }

    /// Regression for #1228, critic round 2: an earlier fix ran the *error's own* `Display`
    /// text through `truncate_for_log`'s URL-credential redaction (the same helper used for the
    /// adjacent offending-value field) — safe against a real credential, but that redactor is
    /// tuned for URL-shaped values, not free-form prose, and over-triggers on an ordinary
    /// English sentence containing an unrelated `:`, collapsing the *entire* reason to `***`
    /// even when nothing in it was ever credential-shaped. This requirement has no `@`, no `:`
    /// in a credential position, and no URL anywhere — there is nothing to redact — so the WARN
    /// must still explain what was wrong instead of masking the reason unconditionally.
    #[test]
    fn test_credential_free_parse_failure_still_reports_a_useful_reason() {
        let content = r#"
[project]
dependencies = ["otherpkg >=< 2.0"]
"#;
        let log = deps_core::test_util::capture_tracing_output(|| {
            let result = PypiParser::new()
                .parse_content(content, &test_uri())
                .unwrap();
            assert!(result.dependencies.is_empty());
        });
        assert!(
            log.contains("invalid PEP 508 syntax"),
            "a credential-free malformed requirement must still get a real reason, not '***': {log:?}"
        );
        assert!(
            !log.contains("***"),
            "there is nothing here to redact — a bare '***' means real diagnostic text was lost: {log:?}"
        );
    }

    use deps_core::test_util::reported;

    #[test]
    fn test_unreadable_requirements_are_reported_but_include_group_is_not() {
        let result = PypiParser::new()
            .parse_content(
                "[project]\ndependencies = [\"bad name!\", 3, \"ok>=1\"]\n[dependency-groups]\ndev = [{ include-group = \"x\" }]\n[tool.poetry.dependencies]\nmulti = [{ version = \"1\" }]\nwrong = 4\n",
                &deps_core::test_util::test_uri("/p/pyproject.toml"),
            )
            .unwrap();

        let keys: Vec<_> = reported(&result).into_iter().map(|(key, _)| key).collect();
        assert_eq!(keys, ["bad", "dependencies", "wrong"]);
    }

    #[test]
    #[expect(
        clippy::literal_string_with_formatting_args,
        reason = "the braces are Hatch's own placeholder syntax"
    )]
    fn test_hatch_context_formatted_requirement_is_not_invalid() {
        let result = PypiParser::new()
            .parse_content(
                "[project]\ndependencies = [\"pkg @ {root:uri}/packages/pkg\"]\n",
                &deps_core::test_util::test_uri("/p/pyproject.toml"),
            )
            .unwrap();

        assert_eq!(reported(&result), []);
    }
}
