# Step 4: Implement the Parser

Create manifest parser functions in `parser.rs` with **position tracking** (avoid struct wrappers
like the removed `CargoParser`/`BundlerParser` — expose a free `parse_{manifest}` function):

```rust
//! {Manifest} parser with position tracking.

use crate::types::{Ecosystem}Dependency;
use deps_core::dependency_cap::{
    DependencyBudget, DependencyTruncation, InvalidDeclarationBudget,
    MAX_DEPENDENCIES_PER_DOCUMENT,
};
use deps_core::ecosystem::InvalidDeclarationOccurrence;
use deps_core::lsp_helpers::LineOffsetTable;
use url::Url;

/// Parse result containing dependencies and metadata.
#[derive(Debug)]
pub struct {Ecosystem}ParseResult {
    pub dependencies: Vec<{Ecosystem}Dependency>,
    pub uri: Url,
    pub dependency_truncation: Option<DependencyTruncation>,
    pub invalid_declarations: Vec<InvalidDeclarationOccurrence>,
}

// Implements `ParseResult` and `TypedParseResult` (the pairing with the formatter's `Dep`).
// Optional fields follow fixed order: `workspace_root`, `dependency_truncation`,
// `blocked_registries`, `rejected_registries`, `invalid_declarations`, `dynamic_watched_paths`.
// Hand-write both traits only when the macro's optional fields do not fit.
deps_core::impl_parse_result!({Ecosystem}ParseResult, {Ecosystem}Dependency {
    dependencies: dependencies,
    uri: uri,
    dependency_truncation: dependency_truncation,
    invalid_declarations: invalid_declarations,
});

/// Parse manifest file and extract dependencies with positions.
/// Return `deps_core::Result<{Ecosystem}ParseResult>` if syntax errors fail parsing;
/// return `{Ecosystem}ParseResult` directly if parsing is infallible (like Go, Swift, and Gradle).
pub fn parse_{manifest}(content: &str, uri: &Url) -> deps_core::Result<{Ecosystem}ParseResult> {
    let line_table = LineOffsetTable::new(content);
    let mut budget = DependencyBudget::new(MAX_DEPENDENCIES_PER_DOCUMENT);
    let mut invalid_budget = InvalidDeclarationBudget::new(MAX_DEPENDENCIES_PER_DOCUMENT);
    let mut dependencies = Vec::new();
    let mut invalid_declarations = Vec::new();

    // Key requirements:
    // 1. Track byte offsets for every dependency name and version
    // 2. Convert offsets to LSP Position using line_table.byte_offset_to_position(content, offset)
    // 3. Check `budget.reject_if_exhausted()` before expensive parsing, and consume a slot with
    //    `budget.admit(dep)` only after building a valid dependency (never `allow()`, which was removed)
    // 4. Record malformed declarations via `invalid_budget.record_with(&mut invalid_declarations, ...)`
    let _ = (&line_table, &mut budget, &mut invalid_budget);

    Ok({Ecosystem}ParseResult {
        dependencies,
        uri: uri.clone(),
        dependency_truncation: budget.truncation(),
        invalid_declarations,
    })
}
```

> **Note:** Parsers whose format never returns a top-level parse error (`parse_go_mod`,
> `parse_package_swift`, and Gradle's `parse_groovy_dsl` / `parse_kotlin_dsl` / `parse_settings`)
> return `{Ecosystem}ParseResult` directly rather than `Result<{Ecosystem}ParseResult>`, and
> `TypedEcosystem::parse` wraps that result in `Ok(...)`.

## Budgets and Invalid Declarations

- **Never consume a dependency slot for an invalid entry.** Gate with
  `budget.reject_if_exhausted()`, build the dependency, and call `budget.admit(dep)`.
- **Report declarations you skip.** Collect them through a separate `InvalidDeclarationBudget` as
  `InvalidDeclarationOccurrence` items and wire `invalid_declarations: <field>` in
  `impl_parse_result!`. Users then see the
  [Skipped Invalid Declarations](../cross-ecosystem/version-diagnostics.md#skipped-invalid-declarations)
  warning in the editor and in `deps-cli check`.
- **Dynamic watches.** If parsing discovers paths that static `watched_configs()` globs should not
  cover (such as Gradle's `from(files(...))` catalogs or `apply from:` scripts), populate a
  `Vec<DynamicWatch>` field and pass `dynamic_watched_paths: <field>` to `impl_parse_result!`.
