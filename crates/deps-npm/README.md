# deps-npm

[![Crates.io](https://img.shields.io/crates/v/deps-npm)](https://crates.io/crates/deps-npm)
[![docs.rs](https://img.shields.io/docsrs/deps-npm)](https://docs.rs/deps-npm)
[![CI](https://github.com/bug-ops/deps-lsp/actions/workflows/ci.yml/badge.svg)](https://github.com/bug-ops/deps-lsp/actions)
[![codecov](https://codecov.io/gh/bug-ops/deps-lsp/graph/badge.svg?token=S71PTINTGQ&component=deps-npm)](https://codecov.io/gh/bug-ops/deps-lsp)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](../../LICENSE)

npm/package.json support for deps-lsp.

This crate is part of the [deps-lsp](https://github.com/bug-ops/deps-lsp) workspace. It provides parsing and registry integration for the npm ecosystem and implements `deps_core::Ecosystem`.

## Features

- **JSON parsing** — Parse `package.json` with position tracking for `dependencies`, `devDependencies`, and `peerDependencies`
- **Bun and Yarn catalogs** — `catalog:` references resolve against Bun's `catalog`/`catalogs` (top level or under `workspaces`, where `workspaces.*` replaces the top level as in Bun) in the root `package.json`, and Yarn's `catalog`/`catalogs` in `.yarnrc.yml`; the definition entries get the same findings and update actions (see the [deps-lsp book](https://bug-ops.github.io/deps-lsp/ecosystems/npm.html#bun-and-yarn-catalogs))
- **pnpm catalog entries** — Opening `pnpm-workspace.yaml` gives each `catalog:`/`catalogs.<name>:` entry the same hints, diagnostics, hover, completion and update code actions as a `package.json` dependency, with `catalog:` references in `package.json` pointing back at the entry (see the [deps-lsp book](https://bug-ops.github.io/deps-lsp/ecosystems/npm.html#editing-pnpm-workspaceyaml-catalog-entries))
- **Lock file parsing** — Extract resolved versions from `package-lock.json` (v2/v3) or, aggregated across every pnpm workspace importer, `pnpm-lock.yaml`, or `yarn.lock` (Yarn v1 and Berry), or `bun.lock` (Bun 1.2+); precedence is `package-lock.json`, then `pnpm-lock.yaml`, then `yarn.lock`, then `bun.lock`
- **npm registry** — Client for npm registry API with metadata caching
- **Custom/private registries** — Resolves project/user-tier `.npmrc` `registry=`/`@scope:registry=` overrides and registry environment variables (`npm_config_registry`, `YARN_NPM_REGISTRY_SERVER` and others) to live registry data, preferring a private route over a public one, failing closed on a bad entry instead of falling back to `registry.npmjs.org`; a `${VAR}` in a project-tier `.npmrc` registry value is rejected rather than expanded from the process environment
- **Node semver resolution** — Full `^`, `~`, `>=`, `<`, range, and tag specifier support, including `x`/`X`/`*` wildcard components and tilde/equals wildcard ranges; comparator ranges are no longer falsely reported outdated, and oversized or malformed ranges are rejected before parsing
- **Scoped packages** — Support for `@scope/package` format
- **License hover** — SPDX license for the resolved and latest version, flagging a "License changed" when they differ
- **Release-freshness signal** — Per-version ages in hover/completion, derived from a separately fetched, TTL'd full packument (the abbreviated packument used for the version list carries no publish dates; up to 96 MiB is read). The freshness cooldown dates releases from `registry.npmjs.org` and from registries your `~/.npmrc` declares, and holds a version whose publish time cannot be checked
- **Package-level deprecation diagnostic** — flags a package whose latest version carries npm's `deprecated` field
- **Skipped-declaration warnings** — a malformed declaration or a wrong-typed dependency section is reported as a warning instead of being dropped silently

## Installation

```toml
[dependencies]
deps-npm = "7.0"
```

> [!IMPORTANT]
> Requires Rust 1.98 or later.

## Usage

```rust
use deps_npm::{parse_package_json, NpmRegistry};

let dependencies = parse_package_json(content)?;
let registry = NpmRegistry::new(cache);
let versions = registry.get_versions("express").await?;
```

## Benchmarks

```bash
cargo bench -p deps-npm
```

Parsing performance: ~3 us for small files, ~45 us for monorepo package.json.

## License

[MIT](../../LICENSE)
