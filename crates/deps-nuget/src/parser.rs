//! Manifest parsers for `.csproj`/`.fsproj`/`.vbproj`, `Directory.Packages.props`, and
//! `packages.config`, with byte-accurate LSP position tracking.
//!
//! No element-count/scan-position bound is applied here (#698): the input is a local
//! manifest already capped by `deps-lsp`'s `MAX_FILE_SIZE` (10 MB) read path, unlike a
//! remote registry response.
//!
//! # Attribute byte spans
//!
//! NuGet carries its values in XML *attributes* (`Include="..."`, `Version="..."`), and
//! `quick-xml`'s `Attribute` exposes no span API. `Reader::from_str(content)` +
//! `reader.read_event()` yields values borrowed from `content` itself, so
//! [`str::substr_range`] locates them in O(1), immune to the false match a text scan would hit
//! on an MSBuild `Condition` whose value contains the literal text `Version="`. Switching the
//! reader to `read_event_into(&mut buf)` would make attributes borrow from the buffer, and
//! every range would collapse to the start of the file;
//! `test_attribute_byte_range_matches_source_bytes` guards against that.

use crate::types::{NuGetDependency, PackageManagement};
use deps_core::lsp_helpers::LineOffsetTable;
use deps_core::position::Range;
use deps_core::xml_bounds::ErrorDetail;
use deps_core::xml_text::{ElementText, FieldText, decode_references};
use deps_core::{DepsError, Result};
use quick_xml::Reader;
use quick_xml::events::{BytesStart, Event};
use url::Url;

/// Parsed result of a single manifest file (`.csproj`, `Directory.Packages.props`,
/// `packages.config`).
#[non_exhaustive]
#[derive(Debug)]
pub struct NuGetParseResult {
    /// Dependencies found in the manifest.
    pub dependencies: Vec<NuGetDependency>,
    /// URI of the manifest this result was parsed from.
    pub uri: Url,
    /// Every routing chain this manifest's resolved `NuGet.Config` implies (issue #523) — one
    /// per distinct `<packageSourceMapping>` hop-set, or the single plain accumulated chain
    /// when no mapping is declared. Registered against the shared `NuGetRegistry` by
    /// `NuGetEcosystem::parse_manifest`; empty when nothing is registrable (no config, or
    /// every dependency resolves to plain `Registry`/a fail-closed `CustomRegistry`).
    pub resolved_chains: Vec<crate::config::NuGetSourceChain>,
    /// Dependency lines whose `NuGet.Config` `<packageSources>`/`<packageSourceMapping>`
    /// resolution was blocked by the current `registries.workspace_registries` policy (#925,
    /// mirrors `deps_cargo::parser::CargoParseResult::blocked_registries`), where the
    /// declaration key (from [`crate::config::NuGetConfig::blocked_class_for`]) is the
    /// source's own declared `<add key>` name, distinguishing two independently declared
    /// sources even when they share a raw value. Surfaced by
    /// [`deps_core::lsp_helpers::generate_diagnostics_from_cache`] via
    /// [`Self::blocked_registries`]'s trait override as an informational diagnostic, so the
    /// block never degrades silently.
    pub blocked_registries: Vec<deps_core::BlockedRegistryOccurrence>,
    /// Dependency lines whose `NuGet.Config` `<packageSources>`/`<packageSourceMapping>`
    /// resolution was rejected for a reason other than a policy-blocked host (#1442, mirrors
    /// `deps_npm::parser::NpmParseResult::rejected_registries`) — an invalid URL, a non-https
    /// scheme, embedded userinfo, or a source with unread credentials, where the declaration
    /// key (from [`crate::config::NuGetConfig::rejected_reason_for`]) is the source's own
    /// declared `<add key>` name, matching [`Self::blocked_registries`]'s own key scheme.
    /// Surfaced by [`deps_core::lsp_helpers::generate_diagnostics_from_cache`] via
    /// [`Self::rejected_registries`]'s trait override as an informational diagnostic.
    pub rejected_registries: Vec<deps_core::RejectedRegistryOccurrence>,
    /// `Some((kept, total))` once the manifest declared more dependencies than
    /// `deps_core::MAX_DEPENDENCIES_PER_DOCUMENT` (#796).
    pub dependency_truncation: Option<deps_core::DependencyTruncation>,
    /// Package elements that name no package (#2181), read by
    /// [`deps_core::ParseResult::invalid_declarations`].
    pub invalid_declarations: Vec<deps_core::InvalidDeclarationOccurrence>,
    /// What `<ManagePackageVersionsCentrally>` in this manifest declares (`None` if omitted
    /// or unparseable).
    pub(crate) manage_package_versions_centrally: Option<PackageManagement>,
    /// Range of the root element's tag name, anchoring packages the manifest does not
    /// declare itself.
    pub(crate) root_range: Range,
    /// `<Import>` elements, followed by [`crate::imports::ImportCache::follow`] (#2496).
    pub(crate) imports: Vec<ImportElement>,
}

/// One `<Import Project="...">` of an MSBuild file.
#[derive(Debug, Clone)]
pub(crate) struct ImportElement {
    /// The `Project` value.
    pub(crate) project: ImportPath,
    /// Range of the element's tag name.
    pub(crate) range: Range,
    /// The import, or an enclosing element, may not apply.
    pub(crate) conditional: bool,
}

/// An `<Import>` path: decoded, or raw when a reference in it cannot be decoded.
#[derive(Debug, Clone)]
pub(crate) enum ImportPath {
    Decoded(String),
    Undecodable(String),
}

/// Upper bound on the `<Import>` elements kept per file.
const MAX_IMPORT_ELEMENTS: usize = 256;

/// The MSBuild item types that name a NuGet package (#2464).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum ItemKind {
    PackageReference,
    PackageVersion,
    GlobalPackageReference,
    PackageDownload,
}

impl ItemKind {
    const ALL: [Self; 4] = [
        Self::PackageReference,
        Self::PackageVersion,
        Self::GlobalPackageReference,
        Self::PackageDownload,
    ];

    const fn as_str(self) -> &'static str {
        match self {
            Self::PackageReference => "PackageReference",
            Self::PackageVersion => "PackageVersion",
            Self::GlobalPackageReference => "GlobalPackageReference",
            Self::PackageDownload => "PackageDownload",
        }
    }

    fn from_tag(tag: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|kind| name_is(tag, kind.as_str()))
    }
}

deps_core::impl_parse_result!(
    NuGetParseResult,
    NuGetDependency {
        dependencies: dependencies,
        uri: uri,
        dependency_truncation: dependency_truncation,
        blocked_registries: blocked_registries,
        rejected_registries: rejected_registries,
        invalid_declarations: invalid_declarations,
    }
);

/// Parses an MSBuild file (`.csproj`/`.fsproj`/`.vbproj`, `.props`, `.targets`), extracting
/// `PackageReference`, `PackageVersion`, `GlobalPackageReference` and `PackageDownload` items.
///
/// An `Include`/`Update` list (`A;B`) yields one dependency per name.
///
/// Supports both the attribute form (`Version="1.0"`) and the child-element metadata form
/// (`<Version>1.0</Version>`). Central package management entries (no `Version` attribute
/// or child) are emitted with `version_requirement: None` so hover/completion on the name
/// still works.
///
/// # Errors
///
/// Returns a [`DepsError::ParseError`] if `content` is not well-formed XML.
pub fn parse_project_file(content: &str, doc_uri: &Url) -> Result<NuGetParseResult> {
    parse_reference_elements(content, doc_uri)
}

/// Parses a `Directory.Packages.props` central package management file, extracting the same
/// item types as [`parse_project_file`].
///
/// # Errors
///
/// Same as [`parse_project_file`].
pub fn parse_directory_packages_props(content: &str, doc_uri: &Url) -> Result<NuGetParseResult> {
    parse_reference_elements(content, doc_uri)
}

/// Parses a legacy `packages.config` file, extracting `package` entries.
///
/// `packages.config` `version="..."` semantics are an **exact pin**, unlike the floor
/// semantics of a bare `PackageReference` `Version="..."`. That difference is normalized at
/// parse time into a bracketed exact range (`"1.0.0"` → `"[1.0.0]"`) so the existing interval
/// parser (`crate::version::satisfies`) handles it with no new formatter state.
///
/// # Errors
///
/// Same as [`parse_project_file`].
pub fn parse_packages_config(content: &str, doc_uri: &Url) -> Result<NuGetParseResult> {
    let line_table = LineOffsetTable::new(content);
    let mut reader = Reader::from_str(content);
    reader.config_mut().trim_text(true);

    let mut dependencies = Vec::new();
    let mut invalid_declarations = Vec::new();
    let mut invalid_budget =
        deps_core::InvalidDeclarationBudget::new(deps_core::MAX_DEPENDENCIES_PER_DOCUMENT);
    let mut budget = deps_core::DependencyBudget::new(deps_core::MAX_DEPENDENCIES_PER_DOCUMENT);

    loop {
        let event = reader
            .read_event()
            .map_err(|e| DepsError::parse_error("NuGet project file", &ErrorDetail(&e)))?;

        match event {
            Event::Empty(ref e) | Event::Start(ref e) if e.local_name().as_ref() == "package" => {
                match parse_package_element(content, &line_table, e) {
                    Ok(dep) => dependencies.extend(budget.admit(dep)),
                    Err(reason) => {
                        let tag = e.local_name();
                        invalid_budget.record_with(&mut invalid_declarations, || {
                            invalid_element(
                                content,
                                &line_table,
                                attribute_byte_range(content, tag.as_ref()),
                                tag.as_ref(),
                                reason,
                            )
                        });
                    }
                }
            }
            Event::Eof => break,
            _ => {}
        }
    }

    Ok(NuGetParseResult {
        dependencies,
        uri: doc_uri.clone(),
        resolved_chains: Vec::new(),
        blocked_registries: Vec::new(),
        rejected_registries: Vec::new(),
        dependency_truncation: budget.truncation(),
        invalid_declarations,
        manage_package_versions_centrally: None,
        root_range: Range::default(),
        imports: Vec::new(),
    })
}

/// True when `s` contains an unexpanded MSBuild reference: a property (`$(Name)`), an
/// item-metadata (`%(Name)`), or an item-list (`@(Name)`) reference. None of these are a
/// concrete value until MSBuild expands them, so wherever this is true a `version`/`Version`
/// string must degrade to "no requirement" rather than be treated as a real, checkable one —
/// used by both this module's parse-time degrade guards and
/// `crate::formatter::NuGetFormatter::requirement_is_placeholder` (whose default
/// `requirement_is_unresolved` delegates to it, #1380), so the same reference is never
/// partially recognized at one layer and not the other (#1355).
///
/// A false positive is not realistically possible: a literal `%` in an MSBuild string must be
/// escaped as `%25`, and none of `$`, `%`, `@` followed by `(` can appear in a real NuGet
/// version string.
pub(crate) fn is_msbuild_reference(s: &str) -> bool {
    s.contains("$(") || s.contains("%(") || s.contains("@(")
}

fn parse_package_element(
    content: &str,
    line_table: &LineOffsetTable,
    e: &BytesStart<'_>,
) -> std::result::Result<NuGetDependency, deps_core::InvalidDeclarationReason> {
    let mut name = None;
    let mut name_span = (0usize, 0usize);
    let mut version = None;
    let mut version_span = (0usize, 0usize);

    for attr in e.attributes().flatten() {
        match attr.key.local_name().as_ref() {
            "id" => {
                name_span = attribute_byte_range(content, &attr.value);
                name = Some(decode_references(&attr.value));
            }
            "version" => {
                version_span = attribute_byte_range(content, &attr.value);
                version = decode_references(&attr.value);
            }
            _ => {}
        }
    }

    let name = name
        .ok_or(deps_core::InvalidDeclarationReason::MissingCoordinate)?
        .ok_or(deps_core::InvalidDeclarationReason::MalformedCoordinate)?;
    let name_range = span_to_range(content, line_table, name_span);
    // An empty `version=""` attribute must degrade to "no requirement" like an unresolved
    // MSBuild reference does — left unguarded, it gets wrapped into `"[]"`, which
    // `crate::version::parse_range` now rejects as malformed (#821) rather than treating it
    // as an exact pin — but wrapping it at all would still turn "no version" into a
    // requirement string instead of being skipped by the empty-`VersionReq` guards downstream.
    let indirect_version = version
        .as_deref()
        .and_then(|v| indirect_version_at(content, version_span, v.trim()));
    let (version_requirement, version_range) = match version {
        Some(v) if !v.trim().is_empty() && !is_msbuild_reference(&v) => (
            Some(format!("[{}]", v.trim())),
            Some(span_to_range(content, line_table, version_span)),
        ),
        _ => (None, None),
    };

    Ok(NuGetDependency {
        name: name.into(),
        name_range,
        version_requirement: version_requirement.map(Into::into),
        version_range,
        source: deps_core::parser::DependencySource::Registry,
        feed_route: None,
        rewrite_restriction: None,
        version_site: crate::types::VersionSite::Literal,
        management: PackageManagement::Direct,
        indirect_version,
    })
}

/// Accumulator for a single `PackageReference`/`PackageVersion` entry being parsed.
struct DepAccum {
    kind: ItemKind,
    include: Option<NameAttr>,
    update: Option<NameAttr>,
    /// The `Remove` attribute value (a `;`-separated list of package names).
    remove: Option<String>,
    /// True inside `<ItemDefinitionGroup>` or `<Target>`, suppressing `MissingCoordinate` when
    /// nameless.
    in_metadata_scope: bool,
    /// The item, or any enclosing element, may not apply.
    has_condition: bool,
    version: Option<VersionField>,
    /// The `<Version>` children; they take precedence over the `Version` attribute.
    version_children: VersionChildren,
    version_override: Option<VersionField>,
    /// The `<VersionOverride>` children; unconditional overrides mask `Version` / `<Version>`.
    version_override_children: VersionChildren,
    /// The `<Version>` or `<VersionOverride>` child that is currently open.
    open_child: Option<OpenChild>,
    /// Element nesting depth below the item; only depth 0 children are item metadata.
    child_depth: usize,
    /// Byte span of the element's tag name, anchoring a notice about a nameless element.
    element_span: (usize, usize),
}

/// A decoded `Include`/`Update` value; `None` when a reference in it cannot be decoded.
type NameAttr = Option<(String, (usize, usize))>;

/// Which version-carrying child element is currently open inside a `PackageReference`/`PackageVersion`.
enum OpenChild {
    Version(OpenVersionChild),
    VersionOverride(OpenVersionChild),
}

impl OpenChild {
    fn text_mut(&mut self) -> &mut OpenVersionChild {
        match self {
            Self::Version(inner) | Self::VersionOverride(inner) => inner,
        }
    }
}

/// How one `<Version>` or `<VersionOverride>` child closed.
enum ChildOutcome {
    Text(FieldText),
    Empty,
    Undecodable,
}

/// A `<Version>` or `<VersionOverride>` child between its opening and closing tag.
struct OpenVersionChild {
    text: ElementText,
    conditional: bool,
}

impl OpenVersionChild {
    fn new(e: &BytesStart<'_>) -> Self {
        Self {
            text: ElementText::open(),
            conditional: has_condition(e),
        }
    }

    fn close(self) -> (bool, ChildOutcome) {
        let outcome = match self.text.close() {
            Some(Ok(text)) => ChildOutcome::Text(text),
            Some(Err(_)) => ChildOutcome::Undecodable,
            None => ChildOutcome::Empty,
        };
        (self.conditional, outcome)
    }
}

/// What an item's `<Version>` or `<VersionOverride>` element children add up to, in document order.
#[derive(Default)]
struct VersionChildren {
    any_conditional: bool,
    has_unconditional: bool,
    outcomes: Vec<ChildOutcome>,
}

impl VersionChildren {
    fn record(&mut self, conditional: bool, outcome: ChildOutcome) {
        self.any_conditional |= conditional;
        self.has_unconditional |= !conditional;
        self.outcomes.push(outcome);
    }

    fn is_empty(&self) -> bool {
        self.outcomes.is_empty()
    }
}

/// An item's version after combining its `Version` attribute and `<Version>` children.
enum VersionField {
    Absent,
    Unresolved,
    Text(String, (usize, usize)),
}

/// The versions an item may take, in document order.
///
/// MSBuild applies the attribute and then each child in document order, and a child carrying
/// a `Condition` may not apply. With several candidates and any conditional child no single
/// version is knowable, so every candidate stays a candidate (each is scanned for
/// vulnerabilities); otherwise the last child decides. An empty or undecodable candidate
/// stays one unresolved entry.
fn combine_version(
    attribute: Option<VersionField>,
    children: VersionChildren,
) -> Vec<VersionField> {
    let child_field = |outcome: ChildOutcome| match outcome {
        ChildOutcome::Text(text) => {
            let span = text.span();
            VersionField::Text(text.into_value(), span)
        }
        ChildOutcome::Empty | ChildOutcome::Undecodable => VersionField::Unresolved,
    };
    let candidates = children.outcomes.len() + usize::from(attribute.is_some());
    if children.any_conditional && candidates >= 2 {
        return attribute
            .into_iter()
            .chain(children.outcomes.into_iter().map(child_field))
            .collect();
    }
    let decided = match children.outcomes.into_iter().last() {
        Some(outcome) => child_field(outcome),
        None => attribute.unwrap_or(VersionField::Absent),
    };
    vec![decided]
}

/// MSBuild item types and metadata names are case-insensitive.
fn name_is(actual: &str, expected: &str) -> bool {
    actual.eq_ignore_ascii_case(expected)
}

/// Whether an element may keep its descendants from applying: it carries a `Condition`, or it
/// is a `When`/`Otherwise` branch or a `Target`.
fn is_conditional_scope(tag: &str, e: &BytesStart<'_>) -> bool {
    ["When", "Otherwise", "Target"]
        .iter()
        .any(|scope| name_is(tag, scope))
        || has_condition(e)
}

fn has_condition(e: &BytesStart<'_>) -> bool {
    e.attributes()
        .flatten()
        .any(|attr| attr.key.local_name().as_ref() == "Condition")
}

#[derive(Clone, Copy)]
enum ItemAction {
    Include,
    Update,
}

/// The entries of a `;`-separated MSBuild list, trimmed, each with its byte span.
///
/// A span narrows to its entry only when the source text is the value itself; otherwise every
/// entry keeps the whole attribute's span.
fn split_list(content: &str, value: &str, span: (usize, usize)) -> Vec<(String, (usize, usize))> {
    let literal = content.get(span.0..span.1).filter(|raw| *raw == value);
    literal
        .unwrap_or(value)
        .split(';')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(|entry| {
            let entry_span = literal
                .and_then(|_| content.substr_range(entry))
                .map_or(span, |range| (range.start, range.end));
            (entry.to_owned(), entry_span)
        })
        .collect()
}

/// Indices of the still-effective items of one package name.
#[derive(Default)]
struct ActiveItems {
    indices: Vec<usize>,
    /// Entries before this position already carry `OneOfMultipleConstraints`.
    marked_upto: usize,
}

impl ActiveItems {
    /// Marks the entries not yet marked as one of multiple constraints; returns how many.
    fn mark_pending(&mut self, dependencies: &mut [NuGetDependency]) -> usize {
        let mut marked = 0;
        for &idx in self.indices.iter().skip(self.marked_upto) {
            if let Some(dep) = dependencies.get_mut(idx) {
                dep.rewrite_restriction =
                    Some(deps_core::RewriteRestriction::OneOfMultipleConstraints);
                marked += 1;
            }
        }
        self.marked_upto = self.indices.len();
        marked
    }
}

/// A version that is exactly one `$(Name)`, resolved once the whole file is read.
struct PropertyReference {
    /// The case-folded property name.
    name: String,
    /// Range of the reference text.
    range: Range,
}

impl PropertyReference {
    /// `None` unless `version` is one plain reference: no concatenation, no property function.
    fn parse(version: &str, range: Range) -> Option<Self> {
        let name = version.strip_circumfix("$(", ")")?;
        let is_name = name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
        is_name.then(|| Self {
            name: name.to_ascii_lowercase(),
            range,
        })
    }
}

/// Collects what the elements of one MSBuild file declare, under the shared budget.
struct Collected<'a> {
    content: &'a str,
    line_table: &'a LineOffsetTable,
    dependencies: Vec<NuGetDependency>,
    /// Indices in `self.dependencies` of still-effective items per item type and case-folded
    /// NuGet package name.
    active_by_name: std::collections::HashMap<(ItemKind, String), ActiveItems>,
    /// Indices in `self.dependencies` dropped by an unconditional `Remove`.
    removed: std::collections::HashSet<usize>,
    invalid_declarations: Vec<deps_core::InvalidDeclarationOccurrence>,
    budget: deps_core::DependencyBudget,
    /// Separate from `budget`, so a notice never displaces a dependency.
    invalid_budget: deps_core::InvalidDeclarationBudget,
    /// Indices in `self.dependencies` whose version is a property reference.
    references: Vec<(usize, PropertyReference)>,
}

impl Collected<'_> {
    fn push(&mut self, accum: DepAccum) {
        if let Some(names) = &accum.remove {
            if !accum.has_condition {
                for name in names.split(';').map(str::trim) {
                    let key = (accum.kind, name.to_lowercase());
                    if let Some(active) = self.active_by_name.remove(&key) {
                        self.removed.extend(active.indices);
                    }
                }
            }
            return;
        }
        let (action, attr) = match (&accum.include, &accum.update) {
            (Some(attr), _) => (ItemAction::Include, attr),
            (None, Some(attr)) => (ItemAction::Update, attr),
            (None, None) => {
                if !accum.in_metadata_scope {
                    self.reject(
                        &accum,
                        deps_core::InvalidDeclarationReason::MissingCoordinate,
                    );
                }
                return;
            }
        };
        let Some((value, span)) = attr else {
            self.reject(
                &accum,
                deps_core::InvalidDeclarationReason::MalformedCoordinate,
            );
            return;
        };
        let names = split_list(self.content, value, *span);
        if names.is_empty() {
            self.reject(
                &accum,
                deps_core::InvalidDeclarationReason::MissingCoordinate,
            );
            return;
        }
        self.apply(action, names, accum);
    }

    fn reject(&mut self, accum: &DepAccum, reason: deps_core::InvalidDeclarationReason) {
        self.invalid_budget
            .record_with(&mut self.invalid_declarations, || {
                invalid_element(
                    self.content,
                    self.line_table,
                    accum.element_span,
                    accum.kind.as_str(),
                    reason,
                )
            });
    }

    fn apply(&mut self, action: ItemAction, names: Vec<(String, (usize, usize))>, accum: DepAccum) {
        let kind = accum.kind;
        let no_version_or_override = accum.version.is_none()
            && accum.version_children.is_empty()
            && accum.version_override.is_none()
            && accum.version_override_children.is_empty();
        if matches!(action, ItemAction::Update) && no_version_or_override {
            return;
        }

        let unconditional_override =
            accum.version_override.is_some() || accum.version_override_children.has_unconditional;
        let is_unconditional_update = !accum.has_condition
            && if unconditional_override {
                !accum.version_override_children.any_conditional
            } else {
                accum.version_override_children.is_empty()
                    && !accum.version_children.any_conditional
            };

        let (fields, force_multiple_constraints) = if unconditional_override {
            (
                combine_version(accum.version_override, accum.version_override_children),
                false,
            )
        } else if !accum.version_override_children.is_empty() {
            let mut fields = Vec::new();
            if accum.version.is_some() || !accum.version_children.is_empty() {
                fields.extend(combine_version(accum.version, accum.version_children));
            }
            fields.extend(combine_version(None, accum.version_override_children));
            (fields, true)
        } else {
            (
                combine_version(accum.version, accum.version_children),
                false,
            )
        };
        let fields = match kind {
            ItemKind::PackageDownload => split_download_versions(self.content, fields),
            ItemKind::PackageReference
            | ItemKind::PackageVersion
            | ItemKind::GlobalPackageReference => fields,
        };

        let shared_version = names.len() > 1;
        for (name, name_span) in names {
            let mut deps = finalize_dep(
                self.content,
                self.line_table,
                &name,
                name_span,
                &fields,
                force_multiple_constraints,
            );
            if shared_version {
                for (dep, _) in &mut deps {
                    dep.report_on_name();
                }
            }
            let key = (kind, name.to_lowercase());
            match action {
                ItemAction::Include => self.admit(key, deps),
                ItemAction::Update => self.update(key, deps, is_unconditional_update),
            }
        }
    }

    fn admit(&mut self, key: (ItemKind, String), deps: Vec<ParsedDependency>) {
        let active = self.active_by_name.entry(key).or_default();
        for (dep, reference) in deps {
            if let Some(dep) = self.budget.admit(dep) {
                let index = self.dependencies.len();
                active.indices.push(index);
                self.references
                    .extend(reference.map(|reference| (index, reference)));
                self.dependencies.push(dep);
            }
        }
    }

    fn update(
        &mut self,
        key: (ItemKind, String),
        mut deps: Vec<ParsedDependency>,
        is_unconditional: bool,
    ) {
        if is_unconditional {
            if let Some(prior) = self.active_by_name.remove(&key) {
                for idx in prior.indices {
                    if let Some(dep) = self.dependencies.get_mut(idx) {
                        dep.rewrite_restriction =
                            Some(deps_core::RewriteRestriction::VersionSelector);
                    }
                }
            }
            self.admit(key, deps);
        } else {
            self.active_by_name
                .entry(key.clone())
                .or_default()
                .mark_pending(&mut self.dependencies);
            for (dep, _) in &mut deps {
                dep.rewrite_restriction =
                    Some(deps_core::RewriteRestriction::OneOfMultipleConstraints);
            }
            self.admit(key.clone(), deps);
            if let Some(active) = self.active_by_name.get_mut(&key) {
                active.marked_upto = active.indices.len();
            }
        }
    }

    /// Fills in the value of every reference to a property `properties` knows.
    fn resolve_references(&mut self, properties: &PropertyTracker) {
        for (index, reference) in std::mem::take(&mut self.references) {
            if let Some(value) = properties.literal(&reference.name)
                && let Some(dep) = self.dependencies.get_mut(index)
            {
                dep.version_requirement = Some(value.into());
                dep.version_range = Some(reference.range);
                if dep.version_site == crate::types::VersionSite::Elsewhere {
                    dep.report_on_name();
                }
            }
        }
    }

    fn take_kept_dependencies(&mut self) -> Vec<NuGetDependency> {
        std::mem::take(&mut self.dependencies)
            .into_iter()
            .enumerate()
            .filter_map(|(idx, dep)| (!self.removed.contains(&idx)).then_some(dep))
            .collect()
    }
}

fn parse_central_management(raw: &str) -> Option<PackageManagement> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("true") {
        Some(PackageManagement::Central)
    } else if trimmed.eq_ignore_ascii_case("false") {
        Some(PackageManagement::Direct)
    } else {
        None
    }
}

/// Whether an element applies on every evaluation: neither it nor an ancestor carries a
/// `Condition` or is a `Target` or `Choose` branch.
#[derive(Clone, Copy)]
enum Applies {
    Always,
    Conditionally,
}

impl Applies {
    fn of(e: &BytesStart<'_>, in_conditional_scope: bool) -> Self {
        if in_conditional_scope || has_condition(e) {
            Self::Conditionally
        } else {
            Self::Always
        }
    }
}

/// What a file says about one property.
enum PropertyDefinition {
    /// Exactly one definition, which always applies and holds a plain literal.
    Literal(String),
    /// Anything else: the value depends on the evaluation.
    Unknown,
}

/// A property element being read.
struct OpenProperty {
    name: String,
    text: ElementText,
    applies: Applies,
    /// Elements open inside it; a value with markup is not a plain literal.
    depth: usize,
    has_markup: bool,
}

/// Tracks the properties the `<PropertyGroup>` blocks of one file define, among them
/// `<ManagePackageVersionsCentrally>`.
///
/// MSBuild property names are case-insensitive. A value is known only with exactly one
/// definition, which always applies and is a plain literal. A redefinition in an imported file
/// (`Directory.Packages.props`, `Directory.Build.targets`, or the project that imports a props
/// file) is not seen.
#[derive(Default)]
struct PropertyTracker {
    property_group_depth: usize,
    open: Option<OpenProperty>,
    definitions: std::collections::HashMap<String, PropertyDefinition>,
    manage_centrally: Option<PackageManagement>,
}

impl PropertyTracker {
    /// The item type `tag` declares; inside a `<PropertyGroup>` it only names a property.
    fn item_kind(&self, tag: &str) -> Option<ItemKind> {
        ItemKind::from_tag(tag).filter(|_| self.property_group_depth == 0)
    }

    /// The value of the property named `name` (case-folded), when it is known.
    fn literal(&self, name: &str) -> Option<&str> {
        match self.definitions.get(name)? {
            PropertyDefinition::Literal(value) => Some(value),
            PropertyDefinition::Unknown => None,
        }
    }

    fn define(&mut self, name: String, definition: PropertyDefinition) {
        self.definitions
            .entry(name)
            .and_modify(|existing| *existing = PropertyDefinition::Unknown)
            .or_insert(definition);
    }

    fn on_empty(&mut self, tag: &str) {
        if let Some(open) = self.open.as_mut() {
            open.has_markup = true;
        } else if self.property_group_depth > 0 {
            if name_is(tag, "ManagePackageVersionsCentrally") {
                self.manage_centrally = None;
            }
            self.define(tag.to_ascii_lowercase(), PropertyDefinition::Unknown);
        }
    }

    fn on_start(&mut self, tag: &str, applies: Applies) {
        if let Some(open) = self.open.as_mut() {
            open.depth += 1;
            open.has_markup = true;
        } else if name_is(tag, "PropertyGroup") {
            self.property_group_depth += 1;
        } else if self.property_group_depth > 0 {
            self.open = Some(OpenProperty {
                name: tag.to_ascii_lowercase(),
                text: ElementText::open(),
                applies,
                depth: 0,
                has_markup: false,
            });
        }
    }

    fn on_text(&mut self, content: &str, raw: &str) {
        if let Some(open) = self.open.as_mut() {
            open.text.push_fragment(content, raw, raw);
        }
    }

    fn on_general_ref(&mut self, raw: &str, start: usize, end: usize) {
        if let Some(open) = self.open.as_mut() {
            open.text.push_reference(raw, start, end);
        }
    }

    fn on_end(&mut self, tag: &str) {
        if let Some(open) = self.open.as_mut()
            && open.depth > 0
        {
            open.depth -= 1;
        } else if let Some(open) = self.open.take() {
            self.close(open);
        } else if name_is(tag, "PropertyGroup") {
            self.property_group_depth = self.property_group_depth.saturating_sub(1);
        }
    }

    fn close(&mut self, open: OpenProperty) {
        let value = open
            .text
            .close()
            .and_then(std::result::Result::ok)
            .map(FieldText::into_value);
        if open
            .name
            .eq_ignore_ascii_case("ManagePackageVersionsCentrally")
        {
            self.manage_centrally = value.as_deref().and_then(parse_central_management);
        }
        let literal = value
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty() && !is_msbuild_reference(value));
        let definition = match (open.applies, literal) {
            (Applies::Always, Some(value)) if !open.has_markup => {
                PropertyDefinition::Literal(value.to_owned())
            }
            (Applies::Always | Applies::Conditionally, _) => PropertyDefinition::Unknown,
        };
        self.define(open.name, definition);
    }
}

/// Extracts `<ManagePackageVersionsCentrally>` from a `Directory.Packages.props` file;
/// returns `None` if omitted, unparseable, or malformed XML.
pub(crate) fn parse_manage_package_versions_centrally(content: &str) -> Option<PackageManagement> {
    let mut reader = Reader::from_str(content);
    reader.config_mut().trim_text(true);
    let mut tracker = PropertyTracker::default();

    loop {
        let text_pos = reader.buffer_position();
        let event = reader.read_event().ok()?;
        match event {
            Event::Empty(ref e) => tracker.on_empty(e.local_name().as_ref()),
            // Only the last value counts here, whatever its condition.
            Event::Start(ref e) => {
                tracker.on_start(e.local_name().as_ref(), Applies::Conditionally);
            }
            Event::Text(ref e) => tracker.on_text(content, e.trim()),
            Event::CData(ref e) => tracker.on_text(content, e.trim()),
            Event::GeneralRef(ref e) => {
                let end = reader.buffer_position() as usize;
                tracker.on_general_ref(e.as_ref(), text_pos as usize, end);
            }
            Event::End(ref e) => tracker.on_end(e.local_name().as_ref()),
            Event::Eof => break,
            _ => {}
        }
    }

    tracker.manage_centrally
}

fn parse_reference_elements(content: &str, doc_uri: &Url) -> Result<NuGetParseResult> {
    let line_table = LineOffsetTable::new(content);
    let mut reader = Reader::from_str(content);
    reader.config_mut().trim_text(true);

    let mut current: Option<DepAccum> = None;
    let mut metadata_depth = 0usize;
    let mut scope_stack: Vec<bool> = Vec::new();
    let mut conditional_ancestors = 0usize;
    let mut properties = PropertyTracker::default();
    let mut collected = Collected {
        content,
        line_table: &line_table,
        dependencies: Vec::new(),
        active_by_name: std::collections::HashMap::new(),
        removed: std::collections::HashSet::new(),
        invalid_declarations: Vec::new(),
        budget: deps_core::DependencyBudget::new(deps_core::MAX_DEPENDENCIES_PER_DOCUMENT),
        invalid_budget: deps_core::InvalidDeclarationBudget::new(
            deps_core::MAX_DEPENDENCIES_PER_DOCUMENT,
        ),
        references: Vec::new(),
    };

    let mut imports = Vec::new();
    let mut root_range = None;

    loop {
        let text_pos = reader.buffer_position();
        let event = reader
            .read_event()
            .map_err(|e| DepsError::parse_error("NuGet project file", &ErrorDetail(&e)))?;

        root_range = root_range.or_else(|| tag_range(content, &line_table, &event));

        match event {
            Event::Empty(ref e) => {
                let local = e.local_name();
                if let Some(kind) = properties.item_kind(local.as_ref()) {
                    let mut accum = accum_from_attrs(content, e, kind);
                    accum.in_metadata_scope |= metadata_depth > 0;
                    accum.has_condition |= conditional_ancestors > 0;
                    collected.push(accum);
                } else if let Some(accum) = current.as_mut() {
                    if accum.child_depth == 0 {
                        if name_is(local.as_ref(), "Version") {
                            accum
                                .version_children
                                .record(has_condition(e), ChildOutcome::Empty);
                        } else if name_is(local.as_ref(), "VersionOverride") {
                            accum
                                .version_override_children
                                .record(has_condition(e), ChildOutcome::Empty);
                        }
                    }
                } else {
                    let conditional = conditional_ancestors > 0;
                    record_import(&mut imports, content, &line_table, e, conditional);
                    properties.on_empty(local.as_ref());
                }
            }
            Event::Start(ref e) => {
                let local = e.local_name();
                if is_metadata_scope(local.as_ref()) {
                    metadata_depth += 1;
                }
                if let Some(kind) = properties.item_kind(local.as_ref()) {
                    let mut accum = accum_from_attrs(content, e, kind);
                    accum.in_metadata_scope |= metadata_depth > 0;
                    accum.has_condition |= conditional_ancestors > 0;
                    current = Some(accum);
                } else if let Some(accum) = current.as_mut() {
                    if accum.child_depth == 0 {
                        if name_is(local.as_ref(), "Version") {
                            accum.open_child = Some(OpenChild::Version(OpenVersionChild::new(e)));
                        } else if name_is(local.as_ref(), "VersionOverride") {
                            accum.open_child =
                                Some(OpenChild::VersionOverride(OpenVersionChild::new(e)));
                        }
                    }
                    accum.child_depth += 1;
                } else {
                    let conditional = conditional_ancestors > 0;
                    record_import(&mut imports, content, &line_table, e, conditional);
                    properties.on_start(local.as_ref(), Applies::of(e, conditional));
                }
                let conditional = is_conditional_scope(local.as_ref(), e);
                scope_stack.push(conditional);
                conditional_ancestors += usize::from(conditional);
            }
            Event::Text(ref e) => {
                let raw = e.trim();
                if let Some(open) = open_version_child(&mut current) {
                    open.text.push_fragment(content, raw, raw);
                } else {
                    properties.on_text(content, raw);
                }
            }
            Event::CData(ref e) => {
                let raw = e.trim();
                if let Some(open) = open_version_child(&mut current) {
                    open.text.push_fragment(content, raw, raw);
                } else {
                    properties.on_text(content, raw);
                }
            }
            Event::GeneralRef(ref e) => {
                let end = reader.buffer_position() as usize;
                if let Some(open) = open_version_child(&mut current) {
                    open.text.push_reference(e.as_ref(), text_pos as usize, end);
                } else {
                    properties.on_general_ref(e.as_ref(), text_pos as usize, end);
                }
            }
            Event::End(ref e) => {
                let local = e.local_name();
                if scope_stack.pop() == Some(true) {
                    conditional_ancestors = conditional_ancestors.saturating_sub(1);
                }
                if is_metadata_scope(local.as_ref()) {
                    metadata_depth = metadata_depth.saturating_sub(1);
                }
                if let Some(accum) = current.as_mut() {
                    if accum.child_depth > 0 {
                        accum.child_depth -= 1;
                        if accum.child_depth == 0 {
                            close_metadata_child(accum, local.as_ref());
                        }
                    } else if ItemKind::from_tag(local.as_ref()) == Some(accum.kind)
                        && let Some(accum) = current.take()
                    {
                        collected.push(accum);
                    }
                } else {
                    properties.on_end(local.as_ref());
                }
            }
            Event::Eof => break,
            _ => {}
        }
    }

    collected.resolve_references(&properties);
    let dependencies = collected.take_kept_dependencies();
    Ok(NuGetParseResult {
        dependencies,
        uri: doc_uri.clone(),
        resolved_chains: Vec::new(),
        blocked_registries: Vec::new(),
        rejected_registries: Vec::new(),
        dependency_truncation: collected.budget.truncation(),
        invalid_declarations: collected.invalid_declarations,
        manage_package_versions_centrally: properties.manage_centrally,
        root_range: root_range.unwrap_or_default(),
        imports,
    })
}

/// The range of an opening tag's name.
fn tag_range(content: &str, line_table: &LineOffsetTable, event: &Event<'_>) -> Option<Range> {
    let (Event::Start(e) | Event::Empty(e)) = event else {
        return None;
    };
    let span = attribute_byte_range(content, e.local_name().as_ref());
    Some(span_to_range(content, line_table, span))
}

/// Records `e` when it imports a project file; an `Sdk` import names no workspace file.
fn record_import(
    imports: &mut Vec<ImportElement>,
    content: &str,
    line_table: &LineOffsetTable,
    e: &BytesStart<'_>,
    in_conditional_scope: bool,
) {
    let tag = e.local_name();
    if !name_is(tag.as_ref(), "Import") || imports.len() >= MAX_IMPORT_ELEMENTS {
        return;
    }
    let mut project = None;
    for attr in e.attributes().flatten() {
        match attr.key.local_name().as_ref() {
            "Project" => {
                project = Some(decode_references(&attr.value).map_or_else(
                    || ImportPath::Undecodable(attr.value.to_string()),
                    ImportPath::Decoded,
                ));
            }
            "Sdk" => return,
            _ => {}
        }
    }
    if let Some(project) = project {
        let span = attribute_byte_range(content, tag.as_ref());
        imports.push(ImportElement {
            project,
            range: span_to_range(content, line_table, span),
            conditional: in_conditional_scope || has_condition(e),
        });
    }
}

fn close_metadata_child(accum: &mut DepAccum, tag: &str) {
    if name_is(tag, "Version") && matches!(accum.open_child, Some(OpenChild::Version(_))) {
        if let Some(OpenChild::Version(open)) = accum.open_child.take() {
            let (conditional, outcome) = open.close();
            accum.version_children.record(conditional, outcome);
        }
    } else if name_is(tag, "VersionOverride")
        && matches!(accum.open_child, Some(OpenChild::VersionOverride(_)))
        && let Some(OpenChild::VersionOverride(open)) = accum.open_child.take()
    {
        let (conditional, outcome) = open.close();
        accum.version_override_children.record(conditional, outcome);
    }
}

fn open_version_child(current: &mut Option<DepAccum>) -> Option<&mut OpenVersionChild> {
    Some(current.as_mut()?.open_child.as_mut()?.text_mut())
}

fn accum_from_attrs(content: &str, e: &BytesStart<'_>, kind: ItemKind) -> DepAccum {
    let mut accum = DepAccum {
        kind,
        include: None,
        update: None,
        remove: None,
        in_metadata_scope: false,
        has_condition: false,
        version: None,
        version_children: VersionChildren::default(),
        version_override: None,
        version_override_children: VersionChildren::default(),
        open_child: None,
        child_depth: 0,
        element_span: attribute_byte_range(content, e.local_name().as_ref()),
    };
    for attr in e.attributes().flatten() {
        let span = || attribute_byte_range(content, &attr.value);
        let name = || decode_references(&attr.value).map(|value| (value, span()));
        let version = || {
            decode_references(&attr.value).map_or(VersionField::Unresolved, |value| {
                VersionField::Text(value, span())
            })
        };
        match attr.key.local_name().as_ref() {
            "Include" => accum.include = Some(name()),
            "Update" => accum.update = Some(name()),
            "Remove" => accum.remove = decode_references(&attr.value),
            "Condition" => accum.has_condition = true,
            key if name_is(key, "Version") => accum.version = Some(version()),
            key if name_is(key, "VersionOverride") => accum.version_override = Some(version()),
            _ => {}
        }
    }
    accum
}

/// `PackageDownload` takes a `;`-separated list of exact versions.
fn split_download_versions(content: &str, fields: Vec<VersionField>) -> Vec<VersionField> {
    fields
        .into_iter()
        .flat_map(|field| match field {
            VersionField::Text(value, span) if !is_msbuild_reference(&value) => {
                split_list(content, &value, span)
                    .into_iter()
                    .map(|(value, span)| VersionField::Text(value, span))
                    .collect()
            }
            other => vec![other],
        })
        .collect()
}

/// Containers whose item elements need no `Include`: they set metadata on items declared
/// elsewhere.
fn is_metadata_scope(tag: &str) -> bool {
    name_is(tag, "ItemDefinitionGroup") || name_is(tag, "Target")
}

/// A notice for a package element that names no readable package.
fn invalid_element(
    content: &str,
    line_table: &LineOffsetTable,
    element_span: (usize, usize),
    tag_name: &str,
    reason: deps_core::InvalidDeclarationReason,
) -> deps_core::InvalidDeclarationOccurrence {
    deps_core::InvalidDeclarationOccurrence {
        range: span_to_range(content, line_table, element_span),
        key: tag_name.to_owned(),
        reason,
    }
}

/// One dependency per usable version candidate, plus one unresolved dependency when any
/// candidate is empty, undecodable or an unresolvable MSBuild reference (or none was given).
/// The unresolved one is marked as a property reference when any such candidate is one, and
/// carries the reference to resolve when it stands for that one candidate alone.
fn finalize_dep(
    content: &str,
    line_table: &LineOffsetTable,
    name: &str,
    name_span: (usize, usize),
    fields: &[VersionField],
    force_multiple_constraints: bool,
) -> Vec<ParsedDependency> {
    let name_range = span_to_range(content, line_table, name_span);
    let resolved: Vec<VersionCandidate> = fields
        .iter()
        .map(|field| resolve_version_field(content, line_table, field))
        .collect();
    let (usable, unresolved): (Vec<_>, Vec<_>) = resolved
        .into_iter()
        .partition(|candidate| candidate.version.is_some());
    let unresolved = match <[VersionCandidate; 1]>::try_from(unresolved) {
        Ok([single]) => Some(single),
        Err(several) => (!several.is_empty()).then(|| VersionCandidate {
            indirect: several.into_iter().find_map(|candidate| candidate.indirect),
            ..VersionCandidate::default()
        }),
    };

    let candidates: Vec<_> = usable.into_iter().chain(unresolved).collect();
    let rewrite_restriction = (force_multiple_constraints || candidates.len() > 1)
        .then_some(deps_core::RewriteRestriction::OneOfMultipleConstraints);

    candidates
        .into_iter()
        .map(|candidate| {
            let dependency = NuGetDependency {
                name: name.into(),
                name_range,
                version_requirement: candidate.version.map(Into::into),
                version_range: candidate.range,
                source: deps_core::parser::DependencySource::Registry,
                feed_route: None,
                rewrite_restriction,
                version_site: crate::types::VersionSite::Literal,
                management: PackageManagement::Direct,
                indirect_version: candidate.indirect,
            };
            (dependency, candidate.reference)
        })
        .collect()
}

/// Unresolvable MSBuild reference expressions (`Version="$(SerilogVersion)"`,
/// `Version="%(Version)"`, `Version="@(PollyVer)"`), central package management entries (no
/// `Version` at all), and an empty/whitespace-only `Version=""` attribute all degrade to
/// `version_requirement: None` rather than a bogus or unresolved-looking requirement (spec
/// §3, deferred scope) — matching the `packages.config` path's `version=""` guard in
/// `parse_package_element` above. A property reference (`$(V)`) is still marked as such, so a
/// writer can tell it from a missing version; a plain one is resolved afterwards
/// ([`PropertyTracker`]).
fn resolve_version_field(
    content: &str,
    line_table: &LineOffsetTable,
    version: &VersionField,
) -> VersionCandidate {
    match version {
        VersionField::Text(v, span) if !v.trim().is_empty() && !is_msbuild_reference(v) => {
            let span = trimmed_span(content, *span, v.trim());
            VersionCandidate {
                version: Some(v.trim().to_string()),
                range: Some(span_to_range(content, line_table, span)),
                indirect: indirect_version_at(content, span, v.trim()),
                reference: None,
            }
        }
        VersionField::Text(v, span) if is_msbuild_reference(v) => {
            let span = trimmed_span(content, *span, v.trim());
            VersionCandidate {
                indirect: indirect_version_at(content, span, v.trim())
                    .filter(|indirect| *indirect == deps_core::IndirectVersion::Property),
                reference: PropertyReference::parse(
                    v.trim(),
                    span_to_range(content, line_table, span),
                ),
                ..VersionCandidate::default()
            }
        }
        _ => VersionCandidate::default(),
    }
}

/// Narrows `span` to `value` when only whitespace surrounds it in the source.
fn trimmed_span(content: &str, span: (usize, usize), value: &str) -> (usize, usize) {
    content
        .get(span.0..span.1)
        .map(str::trim)
        .filter(|raw| *raw == value)
        .and_then(|raw| content.substr_range(raw))
        .map_or(span, |range| (range.start, range.end))
}

/// What one version field declares.
#[derive(Default)]
struct VersionCandidate {
    version: Option<String>,
    range: Option<Range>,
    indirect: Option<deps_core::IndirectVersion>,
    reference: Option<PropertyReference>,
}

/// A dependency and the property reference still to resolve in it.
type ParsedDependency = (NuGetDependency, Option<PropertyReference>);

fn indirect_version_at(
    content: &str,
    span: (usize, usize),
    decoded: &str,
) -> Option<deps_core::IndirectVersion> {
    deps_core::IndirectVersion::classify(content.get(span.0..span.1)?.trim(), decoded)
}

/// Computes the byte offset range of an attribute's raw value slice within `content`.
///
/// Sound only when `raw` borrows directly from `content` (`Cow::Borrowed`), which holds for
/// `Reader::from_str` + `read_event()` per the module docs above. `checked_sub` guards
/// against that invariant being violated by a future reader-setup regression: release
/// builds have no overflow checks, so an unchecked subtraction would wrap silently into a
/// garbage offset instead of failing loudly — falling back to an empty `(0, 0)` range is
/// safe (worst case, a wrong/empty LSP range) where a wrapped `usize` is not.
fn attribute_byte_range(content: &str, raw: &str) -> (usize, usize) {
    content
        .substr_range(raw)
        .map_or_default(|range| (range.start, range.end))
}

/// Adapts a `(start, end)` byte-offset pair to [`deps_core::lsp_helpers::byte_span_to_range`].
fn span_to_range(content: &str, line_table: &LineOffsetTable, span: (usize, usize)) -> Range {
    deps_core::lsp_helpers::byte_span_to_range(content, line_table, span.0, span.1)
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::assert_matches;

    fn test_uri() -> Url {
        deps_core::test_util::test_uri("/test/App.csproj")
    }

    #[test]
    fn test_is_msbuild_reference_recognizes_all_three_forms() {
        assert!(is_msbuild_reference("$(SerilogVersion)"));
        assert!(is_msbuild_reference("%(Version)"));
        assert!(is_msbuild_reference("@(PollyVer)"));
        assert!(is_msbuild_reference("[$(MinVersion),$(MaxVersion))"));
        assert!(!is_msbuild_reference("13.0.3"));
        assert!(!is_msbuild_reference("[1.0,2.0)"));
        assert!(!is_msbuild_reference(""));
    }

    #[test]
    fn test_parse_attribute_form() {
        let xml = r#"<Project>
  <ItemGroup>
    <PackageReference Include="Newtonsoft.Json" Version="13.0.3" />
  </ItemGroup>
</Project>"#;
        let result = parse_project_file(xml, &test_uri()).unwrap();
        assert_eq!(result.dependencies.len(), 1);
        let dep = &result.dependencies[0];
        assert_eq!(dep.name, "Newtonsoft.Json");
        assert_eq!(dep.version_requirement, Some("13.0.3".into()));
        assert!(dep.version_range.is_some());
    }

    #[test]
    fn test_parse_child_element_form() {
        let xml = r#"<Project>
  <ItemGroup>
    <PackageReference Include="Serilog"><Version>3.1.1</Version></PackageReference>
  </ItemGroup>
</Project>"#;
        let result = parse_project_file(xml, &test_uri()).unwrap();
        assert_eq!(result.dependencies.len(), 1);
        let dep = &result.dependencies[0];
        assert_eq!(dep.name, "Serilog");
        assert_eq!(dep.version_requirement, Some("3.1.1".into()));
    }

    #[test]
    fn test_parse_child_element_form_multiline_whitespace() {
        // Whitespace-padded child-element form: `<Version>\n  3.1.1\n</Version>`.
        // decode_text() trims the extracted value regardless of surrounding whitespace
        // (matches deps-maven's identical text-node handling).
        let xml = "<Project><ItemGroup><PackageReference Include=\"Serilog\"><Version>\n      3.1.1\n    </Version></PackageReference></ItemGroup></Project>";
        let result = parse_project_file(xml, &test_uri()).unwrap();
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(
            result.dependencies[0].version_requirement,
            Some("3.1.1".into())
        );
    }

    /// #2286: a character reference splits the `<Version>` text into several events.
    #[test]
    fn test_parse_child_version_with_character_reference() {
        let xml = "<Project><ItemGroup><PackageReference Include=\"Newtonsoft.Json\"><Version>13.0&#46;1</Version></PackageReference></ItemGroup></Project>";
        let result = parse_project_file(xml, &test_uri()).unwrap();
        let dep = &result.dependencies[0];
        assert_eq!(dep.version_requirement, Some("13.0.1".into()));
        let range = dep.version_range.expect("version range");
        assert_eq!(range.start.character, 73);
        assert_eq!(range.end.character, 83);
    }

    fn child_version_csproj(version_markup: &str) -> String {
        format!(
            "<Project><ItemGroup><PackageReference Include=\"X\"><Version>{version_markup}</Version></PackageReference></ItemGroup></Project>"
        )
    }

    /// The text under the first dependency's version range; the markup is one line, so
    /// `Position::character` is a byte offset.
    fn version_span_text<'a>(xml: &'a str, dep: &NuGetDependency) -> &'a str {
        let range = dep.version_range.expect("version range");
        xml.get(range.start.character as usize..range.end.character as usize)
            .expect("span on char boundaries")
    }

    #[test]
    fn test_parse_child_version_with_cdata() {
        let xml = child_version_csproj("<![CDATA[1.2.3]]>");
        let result = parse_project_file(&xml, &test_uri()).unwrap();
        let dep = &result.dependencies[0];
        assert_eq!(dep.version_requirement, Some("1.2.3".into()));
        assert_eq!(version_span_text(&xml, dep), "1.2.3");
    }

    #[test]
    fn test_parse_child_version_with_predefined_entities() {
        let xml = child_version_csproj("&gt;=1.0&amp;&lt;2.0");
        let result = parse_project_file(&xml, &test_uri()).unwrap();
        let dep = &result.dependencies[0];
        assert_eq!(dep.version_requirement, Some(">=1.0&<2.0".into()));
        assert_eq!(version_span_text(&xml, dep), "&gt;=1.0&amp;&lt;2.0");
    }

    #[test]
    fn test_parse_child_version_with_reference_and_surrounding_whitespace() {
        let xml = child_version_csproj("   13.0&#46;1   ");
        let result = parse_project_file(&xml, &test_uri()).unwrap();
        let dep = &result.dependencies[0];
        assert_eq!(dep.version_requirement, Some("13.0.1".into()));
        assert_eq!(version_span_text(&xml, dep), "13.0&#46;1");
    }

    #[test]
    fn test_parse_child_version_with_text_cdata_and_reference_mixed() {
        let xml = child_version_csproj("1<![CDATA[.2]]>&#46;3");
        let result = parse_project_file(&xml, &test_uri()).unwrap();
        assert_eq!(
            result.dependencies[0].version_requirement,
            Some("1.2.3".into())
        );
    }

    /// #2286: the span text must never equal the decoded version, so `plan_dependency`'s
    /// literal-span gate (`NonLiteralSpan`) refuses to write over it.
    #[test]
    fn test_parse_child_version_with_reference_has_non_literal_span() {
        let xml = child_version_csproj("13.0&#46;1");
        let result = parse_project_file(&xml, &test_uri()).unwrap();
        let dep = &result.dependencies[0];
        let version = dep.version_requirement.as_ref().expect("version").as_str();
        assert_ne!(version_span_text(&xml, dep), version);
    }

    /// #2286: an entity that cannot be decoded must not yield a half-read version.
    #[test]
    fn test_parse_child_version_with_undecodable_entity_has_no_version() {
        let xml = "<Project><ItemGroup><PackageReference Include=\"X\"><Version>1.&nope;2</Version></PackageReference></ItemGroup></Project>";
        let result = parse_project_file(xml, &test_uri()).unwrap();
        assert_eq!(result.dependencies[0].version_requirement, None);
        assert!(result.dependencies[0].version_range.is_none());
    }

    /// #2298: the version the first dependency of a `tag` item resolves to.
    fn item_version(tag: &str, attrs: &str, body: &str) -> Option<String> {
        let xml = format!(
            "<Project><ItemGroup><{tag} Include=\"X\"{attrs}>{body}</{tag}></ItemGroup></Project>"
        );
        let parse = if tag == "PackageVersion" {
            parse_directory_packages_props
        } else {
            parse_project_file
        };
        let result = parse(&xml, &test_uri()).unwrap();
        assert_eq!(result.dependencies.len(), 1);
        result.dependencies[0]
            .version_requirement
            .as_ref()
            .map(ToString::to_string)
    }

    /// #2298: every dependency the single item resolves to, in document order.
    fn item_versions(tag: &str, attrs: &str, body: &str) -> Vec<Option<String>> {
        let xml = format!(
            "<Project><ItemGroup><{tag} Include=\"X\"{attrs}>{body}</{tag}></ItemGroup></Project>"
        );
        let parse = if tag == "PackageVersion" {
            parse_directory_packages_props
        } else {
            parse_project_file
        };
        parse(&xml, &test_uri())
            .unwrap()
            .dependencies
            .iter()
            .map(|dep| dep.version_requirement.as_ref().map(ToString::to_string))
            .collect()
    }

    fn texts(values: &[&str]) -> Vec<Option<String>> {
        values
            .iter()
            .map(|value| Some((*value).to_owned()))
            .collect()
    }

    const ITEM_TAGS: [&str; 2] = ["PackageReference", "PackageVersion"];

    #[test]
    fn test_two_unconditional_version_children_last_wins() {
        for tag in ITEM_TAGS {
            let body = "<Version>13.0.3</Version><Version>12.0.1</Version>";
            assert_eq!(item_version(tag, "", body), Some("12.0.1".into()), "{tag}");
            let body = "<Version>12.0.1</Version><Version>13.0.3</Version>";
            assert_eq!(item_version(tag, "", body), Some("13.0.3".into()), "{tag}");
        }
    }

    #[test]
    fn test_two_conditional_version_children_stay_candidates_in_document_order() {
        for tag in ITEM_TAGS {
            let first = "<Version Condition=\"'$(A)'=='1'\">13.0.3</Version>";
            let second = "<Version Condition=\"'$(A)'=='2'\">12.0.1</Version>";
            assert_eq!(
                item_versions(tag, "", &format!("{first}{second}")),
                texts(&["13.0.3", "12.0.1"]),
                "{tag}"
            );
            assert_eq!(
                item_versions(tag, "", &format!("{second}{first}")),
                texts(&["12.0.1", "13.0.3"]),
                "{tag}"
            );
        }
    }

    #[test]
    fn test_conditional_pair_yields_a_dependency_per_candidate_with_its_own_range() {
        let xml = "<Project><ItemGroup><PackageReference Include=\"X\"><Version Condition=\"A\">1.0.0</Version><Version Condition=\"B\">2.0.0</Version></PackageReference></ItemGroup></Project>";
        let result = parse_project_file(xml, &test_uri()).unwrap();
        assert_eq!(result.dependencies.len(), 2);
        for (dep, expected) in result.dependencies.iter().zip(["1.0.0", "2.0.0"]) {
            assert_eq!(dep.name, "X");
            assert_eq!(
                dep.version_requirement.as_ref().map(ToString::to_string),
                Some(expected.to_owned())
            );
            assert_eq!(version_span_text(xml, dep), expected);
        }
    }

    #[test]
    fn test_version_attribute_with_conditional_child_yields_both_candidates() {
        for tag in ITEM_TAGS {
            let body = "<Version Condition=\"A\">13.0.3</Version>";
            assert_eq!(
                item_versions(tag, " Version=\"12.0.1\"", body),
                texts(&["12.0.1", "13.0.3"]),
                "{tag}"
            );
        }
    }

    #[test]
    fn test_unconditional_then_conditional_child_yields_both_candidates() {
        for tag in ITEM_TAGS {
            let body = "<Version>13.0.3</Version><Version Condition=\"A\">12.0.1</Version>";
            assert_eq!(
                item_versions(tag, "", body),
                texts(&["13.0.3", "12.0.1"]),
                "{tag}"
            );
        }
    }

    #[test]
    fn test_conditional_then_unconditional_child_yields_both_candidates() {
        let body = "<Version Condition=\"A\">13.0.3</Version><Version>12.0.1</Version>";
        assert_eq!(
            item_versions("PackageReference", "", body),
            texts(&["13.0.3", "12.0.1"])
        );
    }

    /// #2298: an empty, undecodable or MSBuild-reference candidate stays one unresolved entry
    /// beside the readable candidates.
    #[test]
    fn test_unusable_candidates_collapse_into_one_unresolved_entry() {
        for tag in ITEM_TAGS {
            for unusable in [
                "<Version Condition=\"B\"/>",
                "<Version Condition=\"B\"></Version>",
                "<Version Condition=\"B\">1.&nope;2</Version>",
                "<Version Condition=\"B\">$(Pinned)</Version>",
            ] {
                let body = format!("<Version Condition=\"A\">13.0.3</Version>{unusable}{unusable}");
                assert_eq!(
                    item_versions(tag, "", &body),
                    vec![Some("13.0.3".to_owned()), None],
                    "{tag} {unusable}"
                );
            }
        }
    }

    #[test]
    fn test_only_unusable_conditional_candidates_give_a_single_unresolved_entry() {
        let body = "<Version Condition=\"A\"/><Version Condition=\"B\"></Version>";
        assert_eq!(item_versions("PackageReference", "", body), vec![None]);
    }

    #[test]
    fn test_candidate_sets_are_restricted_from_bulk_rewrites_and_single_versions_are_not() {
        use deps_core::{Dependency, RewriteRestriction};

        let restrictions = |tag: &str,
                            attrs: &str,
                            body: &str|
         -> Vec<Option<RewriteRestriction>> {
            let xml = format!(
                "<Project><ItemGroup><{tag} Include=\"X\"{attrs}>{body}</{tag}></ItemGroup></Project>"
            );
            let parse = if tag == "PackageVersion" {
                parse_directory_packages_props
            } else {
                parse_project_file
            };
            parse(&xml, &test_uri())
                .unwrap()
                .dependencies
                .iter()
                .map(Dependency::rewrite_restriction)
                .collect()
        };
        let pair =
            "<Version Condition=\"A\">1.0.0</Version><Version Condition=\"B\">2.0.0</Version>";
        let set = Some(RewriteRestriction::OneOfMultipleConstraints);
        for tag in ITEM_TAGS {
            assert_eq!(restrictions(tag, "", pair), vec![set, set], "{tag}");
            assert_eq!(
                restrictions(
                    tag,
                    " Version=\"1.0.0\"",
                    "<Version Condition=\"A\">2.0.0</Version>"
                ),
                vec![set, set],
                "{tag}"
            );
            assert_eq!(
                restrictions(tag, " Version=\"1.0.0\"", ""),
                vec![None],
                "{tag}"
            );
            assert_eq!(
                restrictions(tag, "", "<Version Condition=\"A\">1.0.0</Version>"),
                vec![None],
                "{tag}"
            );
        }
    }

    #[test]
    fn test_single_conditional_child_without_attribute_applies() {
        for tag in ITEM_TAGS {
            let body = "<Version Condition=\"A\">13.0.3</Version>";
            assert_eq!(item_version(tag, "", body), Some("13.0.3".into()), "{tag}");
        }
    }

    #[test]
    fn test_attribute_with_unconditional_child_takes_the_child() {
        for tag in ITEM_TAGS {
            let body = "<Version>13.0.3</Version>";
            assert_eq!(
                item_version(tag, " Version=\"12.0.1\"", body),
                Some("13.0.3".into()),
                "{tag}"
            );
        }
    }

    #[test]
    fn test_later_empty_child_clears_an_earlier_version() {
        for tag in ITEM_TAGS {
            for empty in ["<Version/>", "<Version></Version>", "<Version>  </Version>"] {
                let body = format!("<Version>13.0.3</Version>{empty}");
                assert_eq!(item_version(tag, "", &body), None, "{tag} {empty}");
            }
        }
    }

    #[test]
    fn test_later_undecodable_child_makes_the_item_unresolved() {
        for tag in ITEM_TAGS {
            let body = "<Version>13.0.3</Version><Version>1.&nope;2</Version>";
            assert_eq!(item_version(tag, "", body), None, "{tag}");
        }
    }

    #[test]
    fn test_earlier_empty_child_does_not_hide_a_later_version() {
        let body = "<Version/><Version>12.0.1</Version>";
        assert_eq!(
            item_version("PackageReference", "", body),
            Some("12.0.1".into())
        );
    }

    #[test]
    fn test_empty_child_with_attribute_is_unresolved() {
        let body = "<Version/>";
        assert_eq!(
            item_version("PackageReference", " Version=\"12.0.1\"", body),
            None
        );
    }

    /// #1243: `quick_xml`'s `IllFormed::MismatchedEndTag` embeds the raw tag-name text
    /// verbatim in its `Display` output, so a credential-shaped tag name must be redacted
    /// the same way `toml_span`/`yaml_rust2` parse errors already are (#1240/#1241).
    /// `parse_project_file` (`parse_reference_elements`) and `parse_packages_config` are
    /// independent call sites with their own `reader.read_event()` `map_err`, so each gets
    /// its own regression test below — see `test_parse_packages_config_mismatched_end_tag_error_redacts_credential`
    /// for the `parse_packages_config` coverage (#1243 M2).
    #[test]
    fn test_parse_mismatched_end_tag_error_redacts_credential() {
        let xml = "<root><https://svcacct:ghp_SUPERSECRETTOKEN123@pkg.internal.corp/x ></root>";

        let message = parse_project_file(xml, &test_uri())
            .unwrap_err()
            .to_string();
        assert!(!message.contains("ghp_SUPERSECRETTOKEN123"));
        assert!(!message.contains("svcacct"));
        assert!(message.contains("pkg.internal.corp"));
    }

    #[test]
    fn test_parse_mismatched_end_tag_error_benign_name_unchanged() {
        let xml = "<root><foo></bar></root>";

        // Derived from the raw quick-xml error, not hardcoded, so assert_eq! gates a
        // redaction regression (mirrors #1240 M5's convention).
        let mut reader = quick_xml::Reader::from_str(xml);
        reader.config_mut().trim_text(true);
        let raw_err = loop {
            match reader.read_event() {
                Ok(quick_xml::events::Event::Eof) => panic!("expected a parse error"),
                Ok(_) => {}
                Err(e) => break e,
            }
        };
        let expected = format!(
            "failed to parse NuGet project file: {}",
            ErrorDetail(&raw_err)
        );

        let message = parse_project_file(xml, &test_uri())
            .unwrap_err()
            .to_string();
        assert_eq!(message, expected);
    }

    #[test]
    fn test_parse_central_package_management_no_version() {
        let xml = r#"<Project>
  <ItemGroup>
    <PackageReference Include="Serilog" />
  </ItemGroup>
</Project>"#;
        let result = parse_project_file(xml, &test_uri()).unwrap();
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name, "Serilog");
        assert!(result.dependencies[0].version_requirement.is_none());
        assert!(result.dependencies[0].version_range.is_none());
    }

    #[test]
    fn test_parse_multiple_references() {
        let xml = r#"<Project>
  <ItemGroup>
    <PackageReference Include="A" Version="1.0.0" />
    <PackageReference Include="B" Version="2.0.0" />
  </ItemGroup>
</Project>"#;
        let result = parse_project_file(xml, &test_uri()).unwrap();
        assert_eq!(result.dependencies.len(), 2);
        assert_eq!(result.dependencies[0].name, "A");
        assert_eq!(result.dependencies[1].name, "B");
    }

    #[test]
    fn test_attribute_order_version_before_include() {
        let xml = r#"<Project><ItemGroup><PackageReference Version="1.2.3" Include="Foo" /></ItemGroup></Project>"#;
        let result = parse_project_file(xml, &test_uri()).unwrap();
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name, "Foo");
        assert_eq!(
            result.dependencies[0].version_requirement,
            Some("1.2.3".into())
        );
    }

    #[test]
    fn test_single_and_double_quotes() {
        let xml = r"<Project><ItemGroup><PackageReference Include='Foo' Version='1.0.0' /></ItemGroup></Project>";
        let result = parse_project_file(xml, &test_uri()).unwrap();
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name, "Foo");
        assert_eq!(
            result.dependencies[0].version_requirement,
            Some("1.0.0".into())
        );
    }

    #[test]
    fn test_whitespace_around_equals() {
        let xml = r#"<Project><ItemGroup><PackageReference Include = "Foo" Version = "1.0.0" /></ItemGroup></Project>"#;
        let result = parse_project_file(xml, &test_uri()).unwrap();
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name, "Foo");
        assert_eq!(
            result.dependencies[0].version_requirement,
            Some("1.0.0".into())
        );
    }

    #[test]
    fn test_self_closing_vs_paired_tags() {
        let self_closing = r#"<Project><ItemGroup><PackageReference Include="Foo" Version="1.0.0" /></ItemGroup></Project>"#;
        let paired = r#"<Project><ItemGroup><PackageReference Include="Foo" Version="1.0.0"></PackageReference></ItemGroup></Project>"#;

        let r1 = parse_project_file(self_closing, &test_uri()).unwrap();
        let r2 = parse_project_file(paired, &test_uri()).unwrap();

        assert_eq!(r1.dependencies.len(), 1);
        assert_eq!(r2.dependencies.len(), 1);
        assert_eq!(r1.dependencies[0].name, r2.dependencies[0].name);
        assert_eq!(
            r1.dependencies[0].version_requirement,
            r2.dependencies[0].version_requirement
        );
    }

    #[test]
    fn test_condition_attribute_with_literal_version_text() {
        // A `Condition` attribute value containing the literal text `Version="` would
        // false-match a naive text scan. The attribute-key-based parser must not be fooled.
        let xml = r#"<Project><ItemGroup><PackageReference Include="Foo" Condition="'$(Version)' == 'Version="9.9.9"'" Version="1.0.0" /></ItemGroup></Project>"#;
        let result = parse_project_file(xml, &test_uri()).unwrap();
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name, "Foo");
        assert_eq!(
            result.dependencies[0].version_requirement,
            Some("1.0.0".into())
        );
    }

    #[test]
    #[expect(clippy::string_slice, reason = "ASCII fixture literal")]
    fn test_attribute_byte_range_matches_source_bytes() {
        // Guards the reader-setup constraint: attribute values must borrow directly from
        // `content` (Reader::from_str + read_event()), not a scratch buffer, or this
        // pointer-arithmetic offset silently produces garbage ranges.
        let xml = r#"<PackageReference Include="Foo" Version="1.2.3" />"#;
        let mut reader = Reader::from_str(xml);
        let event = reader.read_event().unwrap();
        let Event::Empty(e) = event else {
            panic!("expected Empty event");
        };
        let mut checked = false;
        for attr in e.attributes().flatten() {
            if attr.key.local_name().as_ref() == "Version" {
                let (start, end) = attribute_byte_range(xml, &attr.value);
                assert_eq!(&xml[start..end], attr.value.as_ref());
                assert_eq!(&xml[start..end], "1.2.3");
                checked = true;
            }
        }
        assert!(
            checked,
            "Version attribute was never found — guarded assertions did not run"
        );
    }

    #[test]
    #[expect(clippy::string_slice, reason = "ASCII fixture literal")]
    fn test_attribute_byte_range_checked_sub_fallback_on_invariant_violation() {
        // Deterministically construct `raw` at a lower memory address than `content` by
        // slicing the same backing buffer in reverse order — this violates the "raw
        // borrows from content" invariant and must return the safe (0, 0) fallback instead
        // of wrapping.
        let buffer = "0123456789";
        let content = &buffer[5..];
        let raw = &buffer[0..3];
        assert_eq!(attribute_byte_range(content, raw), (0, 0));
    }

    #[test]
    fn test_directory_packages_props() {
        let xml = r#"<Project>
  <ItemGroup>
    <PackageVersion Include="Newtonsoft.Json" Version="13.0.3" />
  </ItemGroup>
</Project>"#;
        let uri = deps_core::test_util::test_uri("/test/Directory.Packages.props");
        let result = parse_directory_packages_props(xml, &uri).unwrap();
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name, "Newtonsoft.Json");
        assert_eq!(
            result.dependencies[0].version_requirement,
            Some("13.0.3".into())
        );
    }

    #[test]
    fn test_packages_config_normalizes_exact_pin() {
        let xml = r#"<packages>
  <package id="Newtonsoft.Json" version="13.0.3" targetFramework="net48" />
</packages>"#;
        let uri = deps_core::test_util::test_uri("/test/packages.config");
        let result = parse_packages_config(xml, &uri).unwrap();
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name, "Newtonsoft.Json");
        assert_eq!(
            result.dependencies[0].version_requirement,
            Some("[13.0.3]".into())
        );
    }

    #[test]
    fn test_packages_config_empty_version_degrades_to_none() {
        let xml = r#"<packages>
  <package id="Foo" version="" targetFramework="net48" />
</packages>"#;
        let uri = deps_core::test_util::test_uri("/test/packages.config");
        let result = parse_packages_config(xml, &uri).unwrap();
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name, "Foo");
        assert_eq!(result.dependencies[0].version_requirement, None);
        assert_eq!(result.dependencies[0].version_range, None);
    }

    /// M1: a whitespace-only `version` attribute must degrade to `None` the same as a
    /// truly empty one — otherwise it produces the bogus `"[   ]"` exact pin.
    #[test]
    fn test_packages_config_whitespace_only_version_degrades_to_none() {
        let xml = r#"<packages>
  <package id="Foo" version="   " targetFramework="net48" />
</packages>"#;
        let uri = deps_core::test_util::test_uri("/test/packages.config");
        let result = parse_packages_config(xml, &uri).unwrap();
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].version_requirement, None);
        assert_eq!(result.dependencies[0].version_range, None);
    }

    /// M11: a non-empty `version` attribute with leading/trailing whitespace must have
    /// that whitespace trimmed before being wrapped into the exact-pin syntax, or the
    /// stray spaces end up baked into `"[ 1.0.0 ]"` instead of `"[1.0.0]"`.
    #[test]
    fn test_packages_config_version_with_surrounding_whitespace_is_trimmed() {
        let xml = r#"<packages>
  <package id="Foo" version=" 1.0.0 " targetFramework="net48" />
</packages>"#;
        let uri = deps_core::test_util::test_uri("/test/packages.config");
        let result = parse_packages_config(xml, &uri).unwrap();
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(
            result.dependencies[0].version_requirement,
            Some("[1.0.0]".into())
        );
    }

    #[test]
    fn test_packages_config_multiple_packages() {
        let xml = r#"<packages>
  <package id="A" version="1.0.0" targetFramework="net48" />
  <package id="B" version="2.0.0" targetFramework="net48" />
</packages>"#;
        let uri = deps_core::test_util::test_uri("/test/packages.config");
        let result = parse_packages_config(xml, &uri).unwrap();
        assert_eq!(result.dependencies.len(), 2);
    }

    #[test]
    fn test_unresolved_msbuild_property_degrades_to_none() {
        let xml = r#"<Project><ItemGroup><PackageReference Include="Serilog" Version="$(SerilogVersion)" /></ItemGroup></Project>"#;
        let result = parse_project_file(xml, &test_uri()).unwrap();
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name, "Serilog");
        assert!(result.dependencies[0].version_requirement.is_none());
        assert!(result.dependencies[0].version_range.is_none());
    }

    /// The requirement of the one `PackageReference Version="$(V)"` under `properties`.
    fn referenced(properties: &str) -> Option<String> {
        let xml = format!(
            "<Project>{properties}<ItemGroup><PackageReference Include=\"A\" Version=\"$(V)\" />\
             </ItemGroup></Project>"
        );
        let result = parse_project_file(&xml, &test_uri()).unwrap();
        let dep = &result.dependencies[0];
        assert_eq!(
            dep.indirect_version,
            Some(deps_core::IndirectVersion::Property),
            "{properties}"
        );
        dep.version_requirement
            .as_ref()
            .map(|requirement| requirement.as_str().to_owned())
    }

    /// #2650: one unconditional literal definition is the value, whatever the casing.
    #[test]
    fn a_property_with_one_literal_definition_is_resolved() {
        for properties in [
            "<PropertyGroup><V>12.*</V></PropertyGroup>",
            "<PropertyGroup><v> 12.* </v></PropertyGroup>",
            "<PropertyGroup><V><![CDATA[12.*]]></V></PropertyGroup>",
            "<PropertyGroup><V>12&#46;*</V></PropertyGroup>",
        ] {
            assert_eq!(
                referenced(properties).as_deref(),
                Some("12.*"),
                "{properties}"
            );
        }
    }

    #[test]
    fn a_property_whose_value_depends_on_the_evaluation_stays_unresolved() {
        for properties in [
            "",
            "<PropertyGroup><V/></PropertyGroup>",
            "<PropertyGroup><V></V></PropertyGroup>",
            "<PropertyGroup><V>1.0</V><v>2.0</v></PropertyGroup>",
            "<PropertyGroup><V>1.0</V></PropertyGroup><PropertyGroup><V>2.0</V></PropertyGroup>",
            "<PropertyGroup><V Condition=\"'$(X)' == ''\">1.0</V></PropertyGroup>",
            "<PropertyGroup Condition=\"'$(X)' == ''\"><V>1.0</V></PropertyGroup>",
            "<Choose><When Condition=\"true\"><PropertyGroup><V>1.0</V></PropertyGroup></When></Choose>",
            "<Choose><Otherwise><PropertyGroup><V>1.0</V></PropertyGroup></Otherwise></Choose>",
            "<Target Name=\"T\"><PropertyGroup><V>1.0</V></PropertyGroup></Target>",
            "<PropertyGroup><V>$(W)</V></PropertyGroup>",
            "<PropertyGroup><V>@(W)</V></PropertyGroup>",
            "<PropertyGroup><V>%(W)</V></PropertyGroup>",
            "<PropertyGroup><V>1.<b/>0</V></PropertyGroup>",
            "<PropertyGroup><V><b>1.0</b></V></PropertyGroup>",
        ] {
            assert_eq!(referenced(properties), None, "{properties}");
        }
    }

    /// The reference span is what findings anchor on, also for a definition below the item.
    #[test]
    fn a_resolved_reference_keeps_the_reference_span() {
        let xml = "<Project><ItemGroup><PackageReference Include=\"A\" Version=\"$(V)\" />\
                   <PackageReference Include=\"B\" Version=\"$(V).1\" />\
                   <PackageReference Include=\"C;D\" Version=\"$(V)\" /></ItemGroup>\
                   <PropertyGroup><V>1.0</V></PropertyGroup></Project>";
        let result = parse_project_file(xml, &test_uri()).unwrap();
        let [a, b, c, d] = result.dependencies.as_slice() else {
            panic!("{:?}", result.dependencies);
        };
        let range = a.version_range.unwrap();
        assert_eq!(range.end.character - range.start.character, 4);
        assert_eq!(b.version_requirement, None);
        for shared in [c, d] {
            assert_eq!(shared.version_requirement, Some("1.0".into()));
            assert_eq!(shared.version_range, Some(shared.name_range));
        }
    }

    fn marks_of(version_xml: &str) -> Vec<(bool, Option<deps_core::IndirectVersion>)> {
        let xml = format!(
            r#"<Project><ItemGroup><PackageReference Include="Serilog">{version_xml}</PackageReference></ItemGroup></Project>"#
        );
        parse_project_file(&xml, &test_uri())
            .unwrap()
            .dependencies
            .iter()
            .map(|dep| {
                assert_eq!(
                    dep.version_requirement.is_some(),
                    dep.version_range.is_some()
                );
                (dep.version_requirement.is_some(), dep.indirect_version)
            })
            .collect()
    }

    #[test]
    fn test_unresolved_property_version_is_marked_as_property() {
        use deps_core::IndirectVersion::Property;
        for (version_xml, mark) in [
            ("<Version>$(V)</Version>", Some(Property)),
            ("<Version>[$(Min),2.0)</Version>", Some(Property)),
            ("<Version>%(V)</Version>", None),
            ("<Version>@(V)</Version>", None),
            ("<Version></Version>", None),
            ("", None),
        ] {
            assert_eq!(marks_of(version_xml), [(false, mark)], "{version_xml}");
        }
    }

    #[test]
    fn test_only_the_unresolved_candidate_is_marked_as_property() {
        assert_eq!(
            marks_of(r#"<Version>1.0.0</Version><Version Condition="'$(X)'=='1'">$(V)</Version>"#),
            [
                (true, None),
                (false, Some(deps_core::IndirectVersion::Property))
            ]
        );
    }

    /// #1417 regression: `deps_core::lsp_helpers::requirement_contains_template_placeholder`
    /// gained its own, independent `$(VAR)` recognition. `NuGetFormatter::requirement_is_placeholder`
    /// ORs that shared predicate with NuGet's own `is_msbuild_reference` guard, so both are
    /// reachable and both independently agree `$(VAR)` is unresolved here — but NuGet's parser
    /// degrades the requirement to `None` before either predicate is ever consulted (see
    /// `test_unresolved_msbuild_property_degrades_to_none` above), and `is_msbuild_reference`
    /// already natively recognized `$(VAR)` before this shared predicate did, so this asserts
    /// no regression, not a new dependency between the two guards.
    #[test]
    fn test_msbuild_property_unaffected_by_shared_dollar_paren_placeholder_extension() {
        assert!(is_msbuild_reference("$(NewtonsoftJsonVersion)"));
        assert!(
            deps_core::lsp_helpers::requirement_contains_template_placeholder(
                "$(NewtonsoftJsonVersion)"
            )
        );

        let xml = r#"<Project><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="$(NewtonsoftJsonVersion)" /></ItemGroup></Project>"#;
        let result = parse_project_file(xml, &test_uri()).unwrap();
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name, "Newtonsoft.Json");
        assert!(result.dependencies[0].version_requirement.is_none());
        assert!(result.dependencies[0].version_range.is_none());
    }

    /// Spec 070 / issue #1421 FR-005: the shared `$(...)`-branch grammar was widened to accept
    /// a hyphen in subsequent positions; `is_msbuild_reference`'s own unconditional substring
    /// check already tolerated both the hyphenated and dotted forms before and after that
    /// widening, so both must still degrade to `None` here, unaffected either way.
    #[test]
    fn test_msbuild_property_hyphenated_and_dotted_forms_unaffected_by_shared_grammar_widening() {
        assert!(is_msbuild_reference("$(Mod-VersionProp)"));
        assert!(is_msbuild_reference("$(A.VersionProp)"));
        assert!(
            deps_core::lsp_helpers::requirement_contains_template_placeholder("$(Mod-VersionProp)")
        );

        let xml = r#"<Project><ItemGroup>
  <PackageReference Include="HyphenPkg" Version="$(Mod-VersionProp)" />
  <PackageReference Include="DottedPkg" Version="$(A.VersionProp)" />
</ItemGroup></Project>"#;
        let result = parse_project_file(xml, &test_uri()).unwrap();
        assert_eq!(result.dependencies.len(), 2);
        for dep in &result.dependencies {
            assert!(dep.version_requirement.is_none());
            assert!(dep.version_range.is_none());
        }
    }

    /// #1355: `%(Version)` (MSBuild item-metadata syntax) must degrade to `None` the same as
    /// `$(PropertyName)` — before this fix it survived parsing as a real requirement string
    /// and could plan an incorrect version-rewrite edit, offer completions, and render a
    /// diagnostic (live-verified by impl-critic).
    #[test]
    fn test_unresolved_msbuild_item_metadata_degrades_to_none() {
        let xml = r#"<Project><ItemGroup><PackageReference Include="Polly" Version="%(Version)" /></ItemGroup></Project>"#;
        let result = parse_project_file(xml, &test_uri()).unwrap();
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name, "Polly");
        assert!(result.dependencies[0].version_requirement.is_none());
        assert!(result.dependencies[0].version_range.is_none());
    }

    /// #1355: `@(ItemList)` (MSBuild item-list reference) must degrade to `None` too — it has
    /// no bracket for `crate::version::parse_range`'s nested-bracket guard to trip on, so
    /// unguarded it parsed as a bogus bare-floor version (live-verified by impl-critic).
    #[test]
    fn test_unresolved_msbuild_item_list_degrades_to_none() {
        let xml = r#"<Project><ItemGroup><PackageReference Include="Polly" Version="@(PollyVer)" /></ItemGroup></Project>"#;
        let result = parse_project_file(xml, &test_uri()).unwrap();
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name, "Polly");
        assert!(result.dependencies[0].version_requirement.is_none());
        assert!(result.dependencies[0].version_range.is_none());
    }

    /// #1355: same degrade behavior via the `packages.config` parse path
    /// (`parse_package_element`'s inline guard, not `resolve_version_field`).
    #[test]
    fn test_packages_config_msbuild_item_metadata_degrades_to_none() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<packages>
  <package id="Polly" version="%(Version)" targetFramework="net48" />
</packages>"#;
        let uri = deps_core::test_util::test_uri("/test/packages.config");
        let result = parse_packages_config(xml, &uri).unwrap();
        assert_eq!(result.dependencies.len(), 1);
        assert!(result.dependencies[0].version_requirement.is_none());
        assert!(result.dependencies[0].version_range.is_none());
    }

    /// M2: `Version=""` on a `PackageReference` must degrade to `None`, aligning with the
    /// `packages.config` `version=""` guard instead of yielding `Some("")`.
    #[test]
    fn test_package_reference_empty_version_degrades_to_none() {
        let xml = r#"<Project><ItemGroup><PackageReference Include="Foo" Version="" /></ItemGroup></Project>"#;
        let result = parse_project_file(xml, &test_uri()).unwrap();
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(result.dependencies[0].name, "Foo");
        assert!(result.dependencies[0].version_requirement.is_none());
        assert!(result.dependencies[0].version_range.is_none());
    }

    /// M1/M2 sibling: whitespace-only `Version` must also degrade to `None`.
    #[test]
    fn test_package_reference_whitespace_only_version_degrades_to_none() {
        let xml = r#"<Project><ItemGroup><PackageReference Include="Foo" Version="   " /></ItemGroup></Project>"#;
        let result = parse_project_file(xml, &test_uri()).unwrap();
        assert_eq!(result.dependencies.len(), 1);
        assert!(result.dependencies[0].version_requirement.is_none());
        assert!(result.dependencies[0].version_range.is_none());
    }

    /// M11 sibling: same whitespace trimming for the `PackageReference`/central-package
    /// resolution path (`resolve_version_field`).
    #[test]
    fn test_package_reference_version_with_surrounding_whitespace_is_trimmed() {
        let xml = r#"<Project><ItemGroup><PackageReference Include="Foo" Version=" 1.0.0 " /></ItemGroup></Project>"#;
        let result = parse_project_file(xml, &test_uri()).unwrap();
        assert_eq!(result.dependencies.len(), 1);
        assert_eq!(
            result.dependencies[0].version_requirement,
            Some("1.0.0".into())
        );
    }

    #[test]
    fn test_empty_project() {
        let xml = "<Project></Project>";
        let result = parse_project_file(xml, &test_uri()).unwrap();
        assert!(result.dependencies.is_empty());
    }

    #[test]
    fn test_invalid_xml_errors() {
        let xml = r#"<Project attr="unclosed></Project>"#;
        let result = parse_project_file(xml, &test_uri());
        assert_matches!(
            result,
            Err(DepsError::ParseError { file_type, .. }) if file_type == "NuGet project file"
        );
    }

    #[test]
    fn test_packages_config_invalid_xml_errors() {
        let xml = r#"<packages attr="unclosed></packages>"#;
        let result = parse_packages_config(xml, &test_uri());
        assert_matches!(
            result,
            Err(DepsError::ParseError { file_type, .. }) if file_type == "NuGet project file"
        );
    }

    /// #1243 M2: `parse_packages_config` has its own `reader.read_event()` `map_err` site,
    /// independent of `parse_reference_elements`'s (covered by
    /// `test_parse_mismatched_end_tag_error_redacts_credential` above) — regressing this site
    /// alone would leave the rest of the suite green.
    #[test]
    fn test_parse_packages_config_mismatched_end_tag_error_redacts_credential() {
        let xml = "<root><https://svcacct:ghp_SUPERSECRETTOKEN123@pkg.internal.corp/x ></root>";

        let message = parse_packages_config(xml, &test_uri())
            .unwrap_err()
            .to_string();
        assert!(!message.contains("ghp_SUPERSECRETTOKEN123"));
        assert!(!message.contains("svcacct"));
        assert!(message.contains("pkg.internal.corp"));
    }

    #[test]
    fn test_parse_result_trait() {
        use deps_core::ParseResult;

        let xml = r#"<Project><ItemGroup><PackageReference Include="Foo" Version="1.0.0" /></ItemGroup></Project>"#;
        let result = parse_project_file(xml, &test_uri()).unwrap();
        assert_eq!(result.dependencies().len(), 1);
        assert!(result.workspace_root().is_none());
    }

    #[test]
    fn test_position_tracking() {
        let xml = "<Project>\n  <ItemGroup>\n    <PackageReference Include=\"Foo\" Version=\"1.0.0\" />\n  </ItemGroup>\n</Project>";
        let result = parse_project_file(xml, &test_uri()).unwrap();
        let dep = &result.dependencies[0];
        assert_eq!(dep.name_range.start.line, 2);
    }

    use deps_core::test_util::reported;

    #[test]
    fn test_package_elements_without_a_name_are_reported_but_amending_ones_are_not() {
        let result = parse_project_file(
            "<Project><ItemGroup><PackageReference Version=\"1\" /><PackageReference Remove=\"A\" /><PackageReference Update=\"B\" PrivateAssets=\"all\" /></ItemGroup></Project>",
            &deps_core::test_util::test_uri("/p/a.csproj"),
        )
        .unwrap();

        assert!(result.dependencies.is_empty());
        assert_eq!(
            reported(&result),
            [(
                "PackageReference".to_owned(),
                deps_core::InvalidDeclarationReason::MissingCoordinate
            )]
        );

        let result = parse_packages_config(
            "<packages><package version=\"1\" /></packages>",
            &deps_core::test_util::test_uri("/p/packages.config"),
        )
        .unwrap();
        assert_eq!(reported(&result).len(), 1);
    }

    #[test]
    fn test_nameless_items_that_define_metadata_are_not_invalid() {
        let result = parse_project_file(
            "<Project><ItemDefinitionGroup><PackageReference><PrivateAssets>all</PrivateAssets></PackageReference></ItemDefinitionGroup><Target Name=\"t\"><ItemGroup><PackageReference Version=\"1\" /></ItemGroup></Target></Project>",
            &deps_core::test_util::test_uri("/p/Directory.Build.props"),
        )
        .unwrap();
        assert_eq!(reported(&result), []);

        let result = parse_directory_packages_props(
            "<Project><ItemDefinitionGroup><PackageVersion><X>1</X></PackageVersion></ItemDefinitionGroup></Project>",
            &deps_core::test_util::test_uri("/p/Directory.Packages.props"),
        )
        .unwrap();
        assert_eq!(reported(&result), []);
    }

    #[test]
    fn test_version_override_child_unconditional_and_conditional_precedence() {
        let xml = r#"<Project><ItemGroup>
  <PackageReference Include="Alpha" Version="1.0.0"><VersionOverride>2.0.0</VersionOverride></PackageReference>
  <PackageReference Include="Beta" Version="1.0.0">
    <VersionOverride Condition="A">2.0.0</VersionOverride>
    <VersionOverride>3.0.0</VersionOverride>
  </PackageReference>
</ItemGroup></Project>"#;
        let res = parse_project_file(xml, &test_uri()).unwrap();
        assert_eq!(res.dependencies.len(), 3);
        assert_eq!(
            res.dependencies[0]
                .version_requirement
                .as_ref()
                .map(deps_core::VersionReq::as_str),
            Some("2.0.0")
        );
        assert!(res.dependencies[0].rewrite_restriction.is_none());
        assert_eq!(
            res.dependencies[1]
                .version_requirement
                .as_ref()
                .map(deps_core::VersionReq::as_str),
            Some("2.0.0")
        );
        assert_eq!(
            res.dependencies[2]
                .version_requirement
                .as_ref()
                .map(deps_core::VersionReq::as_str),
            Some("3.0.0")
        );
        assert_eq!(
            res.dependencies[1].rewrite_restriction,
            Some(deps_core::RewriteRestriction::OneOfMultipleConstraints)
        );
        assert_eq!(
            res.dependencies[2].rewrite_restriction,
            Some(deps_core::RewriteRestriction::OneOfMultipleConstraints)
        );
    }

    #[test]
    fn test_manage_package_versions_centrally_case_and_whitespace() {
        assert_eq!(
            parse_manage_package_versions_centrally(
                "<Project><PropertyGroup><ManagePackageVersionsCentrally> TrUe </ManagePackageVersionsCentrally></PropertyGroup></Project>"
            ),
            Some(PackageManagement::Central)
        );
        assert_eq!(
            parse_manage_package_versions_centrally(
                "<Project><PropertyGroup><ManagePackageVersionsCentrally>\n  FALSE\t</ManagePackageVersionsCentrally></PropertyGroup></Project>"
            ),
            Some(PackageManagement::Direct)
        );
        assert_eq!(
            parse_manage_package_versions_centrally("<Project><ItemGroup /></Project>"),
            None
        );
        assert_eq!(
            parse_manage_package_versions_centrally("<Project attr=\"unclosed"),
            None
        );
    }

    fn parse_names(xml: &str) -> Vec<(String, Option<String>)> {
        parse_project_file(xml, &test_uri())
            .unwrap()
            .dependencies
            .into_iter()
            .map(|d| {
                (
                    d.name.into_string(),
                    d.version_requirement
                        .map(deps_core::VersionReq::into_string),
                )
            })
            .collect()
    }

    #[test]
    fn test_unconditional_remove_drops_earlier_include() {
        let xml = r#"<Project><ItemGroup>
<PackageReference Include="Serilog" Version="2.10.0" />
<PackageReference Include="Other" Version="1.0.0" />
<PackageReference Remove="serilog" />
</ItemGroup></Project>"#;
        assert_eq!(
            parse_names(xml),
            vec![("Other".to_string(), Some("1.0.0".to_string()))]
        );
    }

    #[test]
    fn test_remove_list_drops_each_named_include() {
        let xml = r#"<Project><ItemGroup>
<PackageReference Include="A" Version="1.0.0" />
<PackageReference Include="B" Version="1.0.0" />
<PackageReference Remove="A;B" />
</ItemGroup></Project>"#;
        assert!(parse_names(xml).is_empty());
    }

    #[test]
    fn test_include_after_remove_stays_active() {
        let xml = r#"<Project><ItemGroup>
<PackageReference Include="A" Version="1.0.0" />
<PackageReference Remove="A" />
<PackageReference Include="A" Version="2.0.0" />
</ItemGroup></Project>"#;
        assert_eq!(
            parse_names(xml),
            vec![("A".to_string(), Some("2.0.0".to_string()))]
        );
    }

    #[test]
    fn test_conditional_remove_keeps_earlier_include() {
        let xml = r#"<Project><ItemGroup>
<PackageReference Include="A" Version="1.0.0" />
<PackageReference Remove="A" Condition="'$(X)' == 'y'" />
</ItemGroup></Project>"#;
        assert_eq!(
            parse_names(xml),
            vec![("A".to_string(), Some("1.0.0".to_string()))]
        );
    }

    #[test]
    fn test_mark_pending_work_is_linear() {
        const K: usize = 40;
        let dependency = || {
            let xml = r#"<Project><PackageReference Include="A" Version="1.0.0"/></Project>"#;
            parse_project_file(xml, &test_uri())
                .unwrap()
                .dependencies
                .remove(0)
        };
        let mut dependencies = vec![dependency()];
        let mut active = ActiveItems {
            indices: vec![0],
            marked_upto: 0,
        };
        let mut total = 0;
        for _ in 0..K {
            total += active.mark_pending(&mut dependencies);
            active.indices.push(dependencies.len());
            dependencies.push(dependency());
            active.marked_upto = active.indices.len();
        }
        assert_eq!(total, 1);
    }

    #[test]
    fn test_many_conditional_updates_mark_every_entry_once() {
        let mut xml =
            String::from(r#"<Project><ItemGroup><PackageReference Include="A" Version="1.0.0" />"#);
        for i in 0..50 {
            xml.push_str(&format!(
                r#"<PackageReference Update="A" Condition="'$(C)' == '{i}'" Version="2.{i}.0" />"#
            ));
        }
        xml.push_str("</ItemGroup></Project>");
        let result = parse_project_file(&xml, &test_uri()).unwrap();
        assert_eq!(result.dependencies.len(), 51);
        assert!(result.dependencies.iter().all(|d| {
            d.rewrite_restriction == Some(deps_core::RewriteRestriction::OneOfMultipleConstraints)
        }));
    }

    #[test]
    fn test_nested_version_element_is_not_item_version() {
        let xml = r#"<Project><ItemGroup>
<PackageReference Include="Newtonsoft.Json" Version="12.0.1">
  <Notes><Version>13.0.3</Version></Notes>
</PackageReference>
</ItemGroup></Project>"#;
        assert_eq!(
            parse_names(xml),
            vec![("Newtonsoft.Json".to_string(), Some("12.0.1".to_string()))]
        );
    }

    #[test]
    fn test_direct_version_child_after_nested_one_is_used() {
        let xml = r#"<Project><ItemGroup>
<PackageReference Include="A">
  <Notes><Version>9.9.9</Version></Notes>
  <Version>1.2.3</Version>
</PackageReference>
</ItemGroup></Project>"#;
        assert_eq!(
            parse_names(xml),
            vec![("A".to_string(), Some("1.2.3".to_string()))]
        );
    }

    #[test]
    fn test_lowercase_item_tag_is_parsed() {
        let xml = r#"<Project><ItemGroup>
<packagereference Include="Newtonsoft.Json" Version="12.0.1"/>
</ItemGroup></Project>"#;
        assert_eq!(
            parse_names(xml),
            vec![("Newtonsoft.Json".to_string(), Some("12.0.1".to_string()))]
        );
    }

    // MSBuild reserved item attributes (Include/Update/Remove/Condition) are matched
    // case-sensitively and a mis-cased one is a project error (dotnet/msbuild
    // ProjectParser.CheckMetadataAsAttributeName), so they must stay unrecognised here.
    #[test]
    fn test_lowercase_include_attribute_is_not_a_package_name() {
        let xml = r#"<Project><ItemGroup>
<PackageReference include="Newtonsoft.Json" Version="12.0.1"/>
</ItemGroup></Project>"#;
        assert_eq!(parse_names(xml), vec![]);
    }

    #[test]
    fn test_lowercase_remove_attribute_does_not_drop_earlier_include() {
        let xml = r#"<Project><ItemGroup>
<PackageReference Include="Serilog" Version="2.10.0" />
<PackageReference remove="Serilog" />
</ItemGroup></Project>"#;
        assert_eq!(
            parse_names(xml),
            vec![("Serilog".to_string(), Some("2.10.0".to_string()))]
        );
    }

    #[test]
    fn test_lowercase_update_attribute_does_not_override_version() {
        let xml = r#"<Project><ItemGroup>
<PackageReference Include="Serilog" Version="2.10.0" />
<PackageReference update="Serilog" Version="3.0.0" />
</ItemGroup></Project>"#;
        assert_eq!(
            parse_names(xml),
            vec![("Serilog".to_string(), Some("2.10.0".to_string()))]
        );
    }

    #[test]
    fn test_lowercase_version_attribute_is_parsed() {
        let xml = r#"<Project><ItemGroup>
<PackageReference Include="Newtonsoft.Json" version="12.0.1"/>
</ItemGroup></Project>"#;
        assert_eq!(
            parse_names(xml),
            vec![("Newtonsoft.Json".to_string(), Some("12.0.1".to_string()))]
        );
    }

    #[test]
    fn test_lowercase_version_child_element_is_parsed() {
        let xml = r#"<Project><ItemGroup>
<PackageReference Include="Newtonsoft.Json" Version="13.0.3"><version>12.0.1</version></PackageReference>
</ItemGroup></Project>"#;
        assert_eq!(
            parse_names(xml),
            vec![("Newtonsoft.Json".to_string(), Some("12.0.1".to_string()))]
        );
    }

    const NEWTONSOFT_INCLUDE: &str =
        r#"<ItemGroup><PackageReference Include="Newtonsoft.Json" Version="12.0.1"/></ItemGroup>"#;

    fn remove_in(wrapper_open: &str, wrapper_close: &str) -> Vec<(String, Option<String>)> {
        parse_names(&format!(
            r#"<Project>{NEWTONSOFT_INCLUDE}{wrapper_open}<ItemGroup><PackageReference Remove="Newtonsoft.Json"/></ItemGroup>{wrapper_close}</Project>"#
        ))
    }

    #[test]
    fn test_remove_under_conditional_scopes_keeps_earlier_include() {
        let kept = vec![("Newtonsoft.Json".to_string(), Some("12.0.1".to_string()))];
        assert_eq!(
            parse_names(&format!(
                r#"<Project>{NEWTONSOFT_INCLUDE}<ItemGroup Condition="'$(TargetFramework)' == 'net48'"><PackageReference Remove="Newtonsoft.Json"/></ItemGroup></Project>"#
            )),
            kept
        );
        assert_eq!(
            remove_in(
                r#"<Choose><When Condition="'$(X)' == 'y'">"#,
                "</When></Choose>"
            ),
            kept
        );
        assert_eq!(
            remove_in("<Choose><Otherwise>", "</Otherwise></Choose>"),
            kept
        );
        assert_eq!(remove_in("<Target Name=\"T\">", "</Target>"), kept);
        assert_eq!(
            remove_in(
                r#"<Choose><When Condition="a"><X Condition="b">"#,
                "</X></When></Choose>"
            ),
            kept
        );
    }

    #[test]
    fn test_remove_after_closed_conditional_scope_is_unconditional() {
        let xml = format!(
            r#"<Project>{NEWTONSOFT_INCLUDE}<ItemGroup Condition="a"></ItemGroup><ItemGroup><PackageReference Remove="Newtonsoft.Json"/></ItemGroup></Project>"#
        );
        assert!(parse_names(&xml).is_empty());
    }

    #[test]
    fn test_remove_in_unconditional_choose_free_group_still_drops_include() {
        assert!(remove_in("", "").is_empty());
    }

    fn entry(name: &str, version: &str) -> (String, Option<String>) {
        (name.to_owned(), Some(version.to_owned()))
    }

    #[test]
    fn test_include_list_is_split_and_trimmed() {
        let xml = r#"<Project><PackageReference Include=" Serilog ; Newtonsoft.Json;" Version=" 12.0.1 " /></Project>"#;
        let result = parse_project_file(xml, &test_uri()).unwrap();
        assert_eq!(
            parse_names(xml),
            [
                entry("Serilog", "12.0.1"),
                entry("Newtonsoft.Json", "12.0.1")
            ]
        );
        assert!(result.invalid_declarations.is_empty());
        let text =
            |range: Range| xml.get(range.start.character as usize..range.end.character as usize);
        for dep in &result.dependencies {
            assert_eq!(text(dep.name_range), Some(dep.name.as_str()));
            assert_eq!(dep.version_range, Some(dep.name_range));
        }

        let single = r#"<Project><PackageReference Include=" A " Version=" 12.0.1 " /></Project>"#;
        let dep = &parse_project_file(single, &test_uri())
            .unwrap()
            .dependencies[0];
        let range = dep.version_range.unwrap();
        assert_eq!(
            single.get(range.start.character as usize..range.end.character as usize),
            Some("12.0.1")
        );
    }

    #[test]
    fn test_global_package_reference_and_package_download_are_parsed() {
        let xml = r#"<Project><ItemGroup>
<PackageVersion Include="Newtonsoft.Json" Version="12.0.1" />
<GlobalPackageReference Include="log4net" Version="2.0.0" />
<packagedownload Include="NLog" Version="[4.0.0];[5.0.0]" />
</ItemGroup></Project>"#;
        assert_eq!(
            parse_names(xml),
            [
                entry("Newtonsoft.Json", "12.0.1"),
                entry("log4net", "2.0.0"),
                entry("NLog", "[4.0.0]"),
                entry("NLog", "[5.0.0]"),
            ]
        );
        let central = parse_directory_packages_props(xml, &test_uri()).unwrap();
        assert_eq!(central.dependencies.len(), 4);
    }

    #[test]
    fn test_property_named_like_an_item_is_not_an_item() {
        let xml = r#"<Project><propertygroup>
<PackageVersion>1.0.0</PackageVersion>
<PackageDownload />
</propertygroup><ItemGroup><PackageReference Include="A" Version="1.0" /></ItemGroup></Project>"#;
        let result = parse_project_file(xml, &test_uri()).unwrap();
        assert_eq!(parse_names(xml), [entry("A", "1.0")]);
        assert!(result.invalid_declarations.is_empty());
    }

    #[test]
    fn test_remove_only_drops_its_own_item_type() {
        let xml = r#"<Project><PackageVersion Include="A" Version="1.0" /><PackageReference Include="A" /><PackageReference Remove="A" /></Project>"#;
        assert_eq!(parse_names(xml), [entry("A", "1.0")]);
    }

    #[test]
    fn test_msbuild_property_and_scope_names_are_case_insensitive() {
        let xml = "<Project><propertygroup><managepackageversionscentrally>false</managepackageversionscentrally></propertygroup></Project>";
        assert_eq!(
            parse_manage_package_versions_centrally(xml),
            Some(PackageManagement::Direct)
        );

        for (open, close) in [
            ("<target Name=\"T\">", "</target>"),
            ("<choose><otherwise>", "</otherwise></choose>"),
        ] {
            assert_eq!(
                remove_in(open, close),
                [entry("Newtonsoft.Json", "12.0.1")],
                "{open}"
            );
        }
    }

    #[test]
    fn test_undecodable_attribute_values_fail_closed() {
        for attribute in ["Version", "VersionOverride"] {
            let xml = format!(
                r#"<Project><PackageReference Include="A" {attribute}="13.&nope;0" /></Project>"#
            );
            let result = parse_project_file(&xml, &test_uri()).unwrap();
            let dep = &result.dependencies[0];
            assert_eq!(dep.version_requirement, None, "{attribute}");
            assert_eq!(dep.version_range, None, "{attribute}");
        }

        let config = r#"<packages><package id="A" version="1.&nope;0" /><package id="B&nope;" version="1.0" /></packages>"#;
        let project = r#"<Project><PackageReference Include="B&nope;" Version="1.0" /></Project>"#;
        let from_config = parse_packages_config(config, &test_uri()).unwrap();
        assert_eq!(from_config.dependencies.len(), 1);
        assert_eq!(from_config.dependencies[0].version_requirement, None);
        let from_project = parse_project_file(project, &test_uri()).unwrap();
        assert!(from_project.dependencies.is_empty());
        for result in [from_config, from_project] {
            assert_eq!(
                result.invalid_declarations[0].reason,
                deps_core::InvalidDeclarationReason::MalformedCoordinate
            );
        }
    }
}
