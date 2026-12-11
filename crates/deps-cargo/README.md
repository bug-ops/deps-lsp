# deps-cargo

[![Crates.io](https://img.shields.io/crates/v/deps-cargo)](https://crates.io/crates/deps-cargo)
[![docs.rs](https://img.shields.io/docsrs/deps-cargo)](https://docs.rs/deps-cargo)
[![CI](https://github.com/bug-ops/deps-lsp/actions/workflows/ci.yml/badge.svg)](https://github.com/bug-ops/deps-lsp/actions)
[![codecov](https://codecov.io/gh/bug-ops/deps-lsp/graph/badge.svg?token=S71PTINTGQ&component=deps-cargo)](https://codecov.io/gh/bug-ops/deps-lsp)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](../../LICENSE)

Cargo.toml support for deps-lsp.

This crate is part of the [deps-lsp](https://github.com/bug-ops/deps-lsp) workspace. It provides parsing and registry integration for the Rust/Cargo ecosystem and implements `deps_core::Ecosystem`.

## Features

- **TOML parsing** — Parse `Cargo.toml` with byte-accurate position tracking via `toml-span`
- **Lock file parsing** — Extract resolved versions from `Cargo.lock`
- **crates.io registry** — Sparse index client for version lookups and package metadata
- **Custom/private registries** — Resolves `registry = "<alias>"`/`registry-index = "<url>"` dependencies via `.cargo/config.toml`/`$CARGO_HOME/config.toml`, and `[source.crates-io] replace-with` sparse-index mirrors
- **Semver resolution** — Resolve `^`, `~`, `*`, and range specifiers against available versions; comparator requirements (`>=1.2, <2`) are no longer falsely reported outdated
- **Workspace support** — Handle `workspace.dependencies` inheritance and `version.workspace = true`
- **Target-specific dependencies** — Parse `[target.<cfg-expr-or-triple>.dependencies]`/`.dev-dependencies`/`.build-dependencies` tables, same as top-level ones
- **Git dependency refs** — `tag`/`branch`/`rev` keys on a git dependency populate `DependencySource::Git.rev`
- **License hover** — SPDX license for the resolved and latest version, flagging a "License changed" when they differ
- **Skipped-declaration warnings** — a malformed declaration or a wrong-typed dependency section is reported as a warning instead of being dropped silently

## Installation

```toml
[dependencies]
deps-cargo = "8.0"
```

> [!IMPORTANT]
> Requires Rust 1.98 or later.

## Usage

```rust
use deps_cargo::{parse_cargo_toml, CratesIoRegistry};
use deps_core::{
    DependencySource, FreshnessSettings, PackageName, PublishTimeDemand, Registry, VersionQuery,
};

let result = parse_cargo_toml(content, &uri)?;
let registry = CratesIoRegistry::new(cache);
let name = PackageName::new("serde");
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

## Benchmarks

```bash
cargo bench -p deps-cargo
```

Parsing performance: ~4 us for small files, ~55 us for large files (100+ dependencies).

## License

[MIT](../../LICENSE)
