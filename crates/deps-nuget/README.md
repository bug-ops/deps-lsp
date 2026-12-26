# deps-nuget

[![Crates.io](https://img.shields.io/crates/v/deps-nuget)](https://crates.io/crates/deps-nuget)
[![docs.rs](https://img.shields.io/docsrs/deps-nuget)](https://docs.rs/deps-nuget)
[![CI](https://github.com/bug-ops/deps-lsp/actions/workflows/ci.yml/badge.svg)](https://github.com/bug-ops/deps-lsp/actions)
[![codecov](https://codecov.io/gh/bug-ops/deps-lsp/graph/badge.svg?token=S71PTINTGQ&component=deps-nuget)](https://codecov.io/gh/bug-ops/deps-lsp)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](../../LICENSE)

NuGet/.NET project file support for deps-lsp.

This crate is part of the [deps-lsp](https://github.com/bug-ops/deps-lsp) workspace. It provides NuGet/.NET ecosystem support including `.csproj`/`.fsproj`/`.vbproj`, `Directory.Packages.props`, `Directory.Build.props`/`.targets`, and `packages.config` parsing, `packages.lock.json` lock file support, and NuGet V3 registry integration, and implements `deps_core::Ecosystem`.

## Features

- **Documentation source** — the `nuspec` module reads a release's metadata for `deps-mcp`'s `library_docs`
- **XML parsing** — Parse `PackageReference` (`Include` and `Update`, attribute and child-element form, plus `VersionOverride` and unconditional `Remove` demotion), `PackageVersion`, `GlobalPackageReference`, `PackageDownload` and `packages.config` entries with byte-accurate position tracking via the `quick-xml` SAX reader
- **Import following** — literal relative and `$(MSBuildThisFileDirectory)` `.props`/`.targets` imports are checked; imports that cannot be followed are reported as not checked, and editing an imported file refreshes the importing project
- **Conditional versions** — with a conditional `<Version>` child and several candidates, every candidate is a dependency scanned for vulnerabilities; empty, undecodable or `$(Property)` candidates collapse into one "not checked" entry; without a conditional child the last `<Version>` decides; items with several candidates are flagged per candidate but never rewritten by bulk updates (use the per-position quick fix)
- **Package deprecation** — a deprecated latest version (registration `deprecation`) raises the package deprecation diagnostic, with a `Replace with` quick fix for nuget.org packages that name an alternate package
- **NuGet V3 registry** — Service index resolution, flat-container version listing, and `SearchQueryService` search (`semVerLevel=2.0.0`)
- **Version comparison** — 4-component NuGet versioning (`Major.Minor.Patch.Revision`), structural prerelease detection, interval range notation (`[1.0,2.0)`), and floating versions (`1.1.*`)
- **Central Package Management** — `Directory.Packages.props`-managed dependencies parse with no inline version, so hover/completion on the package name still work
- **Lock file support** — `packages.lock.json`, merged across target framework monikers (scanning every resolved version of a declared package and undeclared `Direct` entries), plus multi-project `packages.<project>.lock.json` resolved by the manifest's own project name
- **Release-freshness signal** — Per-version ages in hover/completion from the V3 registration hive, covering the newest ~8 versions of a package (see the [deps-lsp book](https://bug-ops.github.io/deps-lsp/ecosystems/nuget.html#release-freshness-coverage))
- **Unlisted-version marker** — Hover flags a delisted/pulled version with `*(unlisted)*` in "Recent versions", enriched from the V3 registration hive on the hover path only
- **License hover** — SPDX license for the resolved and latest version, flagging a "License changed" when they differ
- **Fallback completion** — Raw-text attribute-value extraction offers package-name completion even when the surrounding XML fails to parse
- **Private/custom feed resolution** — `NuGet.Config` `<packageSources>`/`<clear/>`/`<disabledPackageSources>`/`<packageSourceCredentials>`/`<packageSourceMapping>`, merged across every in-repo ancestor config file (your user-profile file stays in the user tier even when the walk reaches it), fail closed on a bad/disabled/credentialed entry rather than falling back to `api.nuget.org` (see the [deps-lsp book](https://bug-ops.github.io/deps-lsp/ecosystems/nuget.html#privatecustom-feeds))
- **Skipped-declaration warnings** — a malformed declaration or a wrong-typed dependency section is reported as a warning instead of being dropped silently

> [!IMPORTANT]
> Requires Rust 1.98 or later.

## Installation

```toml
[dependencies]
deps-nuget = "9.0"
```

## Usage

```rust
use deps_core::{
    DependencySource, FreshnessSettings, PackageName, PublishTimeDemand, Registry, VersionQuery,
};
use deps_nuget::{parse_project_file, NuGetRegistry};

let result = parse_project_file(content, &uri)?;
let registry = NuGetRegistry::new(cache);
let name = PackageName::new("Newtonsoft.Json");
let versions = registry
    .fetch_versions(VersionQuery {
        name: &name,
        source: &DependencySource::Registry,
        freshness: FreshnessSettings::Disabled,
        demand: PublishTimeDemand::NotRequired,
        deadline: None,
    })
    .await?;
```

## Supported manifest syntax

```xml
<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="Newtonsoft.Json" Version="13.0.3" />
    <PackageReference Include="Serilog">
      <Version>3.1.1</Version>
    </PackageReference>
  </ItemGroup>
</Project>
```

Central Package Management (`Directory.Packages.props`):

```xml
<Project>
  <ItemGroup>
    <PackageVersion Include="Newtonsoft.Json" Version="13.0.3" />
  </ItemGroup>
</Project>
```

Legacy `packages.config`:

```xml
<packages>
  <package id="Newtonsoft.Json" version="13.0.3" targetFramework="net48" />
</packages>
```

> [!NOTE]
> A bare version in `PackageReference` (e.g. `Version="6.1"`) is a floor, not an exact pin. `packages.config` versions are normalized to an exact-pin range at parse time, since they carry no range syntax of their own.

## License

[MIT](../../LICENSE)
