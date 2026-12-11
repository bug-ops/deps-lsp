# Step 3: Define Types

Create ecosystem-specific types in `types.rs`. **Every public type must be prefixed with
`<Ecosystem>`** (e.g. `NpmDependency`, `NpmParseResult`, `NpmDependencySection` — not bare
`Dependency`, `ParseResult`, `DependencySection`), matching the convention every ecosystem
crate now follows (`deps-cargo` was the sole historical exception, fixed in #760).

```rust
//! Types for {Ecosystem} dependency management.

use tower_lsp_server::ls_types::Range;

pub use deps_core::parser::DependencySource;

/// A dependency from the manifest file.
#[derive(Debug, Clone)]
pub struct {Ecosystem}Dependency {
    /// Package name
    pub name: deps_core::PackageName,
    /// LSP range of the name in source
    pub name_range: Range,
    /// Version requirement (e.g., "^1.0", ">=2.0")
    pub version_req: Option<deps_core::VersionReq>,
    /// LSP range of version in source
    pub version_range: Option<Range>,
    /// Dependency source (registry, git, path)
    pub source: DependencySource,
    /// Dependency section (dependencies, dev, etc.)
    pub section: {Ecosystem}DependencySection,
}

/// Dependency section types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum {Ecosystem}DependencySection {
    Dependencies,
    DevDependencies,
    // Add ecosystem-specific sections
}

/// Version information from the registry.
#[derive(Debug, Clone)]
pub struct {Ecosystem}Version {
    pub version: deps_core::ConcreteVersion,
    pub yanked: bool,
    // Add ecosystem-specific fields
}

// Implement deps_core traits
impl deps_core::Dependency for {Ecosystem}Dependency {
    fn name(&self) -> &deps_core::PackageName {
        &self.name
    }

    fn name_range(&self) -> Range {
        self.name_range
    }

    fn version_requirement(&self) -> Option<&deps_core::VersionReq> {
        self.version_req.as_ref()
    }

    fn version_range(&self) -> Option<Range> {
        self.version_range
    }

    fn source(&self) -> DependencySource {
        self.source
    }
}

impl deps_core::Version for {Ecosystem}Version {
    fn version_string(&self) -> &deps_core::ConcreteVersion {
        &self.version
    }

    fn is_yanked(&self) -> bool {
        self.yanked
    }

    fn is_prerelease(&self) -> bool {
        // Implement based on ecosystem's prerelease conventions
        let version = self.version.as_str();
        version.contains('-') || version.contains("alpha") || version.contains("beta")
    }
}
```


The dependency type must also implement `deps_core::ProbeDependency`: `probe(name, source)` builds a
neutral dependency for cross-ecosystem guards, and `route_probes(name)` returns one probe per
registry, index or feed route the type can carry (the default is none; override it when the type
has a route field).

Additional `deps_core::Dependency` hooks you may need:

- `name_span(&self) -> NameSpan` — defaults to `NameSpan::Located(self.name_range())`; return
  `NameSpan::Synthetic` when the name position is synthetic (such as an entry expanded from a YAML
  alias, replacing the former `name_range_is_synthetic` boolean).
- `indirect_version(&self) -> Option<IndirectVersion>` — report `Property`, `CharacterReferences`,
  or `Alias` when the version text is not a plain literal, so diagnostics can explain why no quick
  fix is offered.
- `supports_single_file_rename(&self) -> bool` — defaults to `true`; return `false` when renaming
  a package in this file alone would desync another manifest (such as NuGet Central Package
  Management).
- `is_transitive(&self) -> bool` — defaults to `false`; return `true` for lock-file-only
  transitive pins anchored onto a direct declaration so they receive OSV checks without hover or
  non-vulnerability diagnostics.
