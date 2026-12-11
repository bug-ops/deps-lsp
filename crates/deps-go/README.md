# deps-go

[![Crates.io](https://img.shields.io/crates/v/deps-go)](https://crates.io/crates/deps-go)
[![docs.rs](https://img.shields.io/docsrs/deps-go)](https://docs.rs/deps-go)
[![CI](https://github.com/bug-ops/deps-lsp/actions/workflows/ci.yml/badge.svg)](https://github.com/bug-ops/deps-lsp/actions)
[![codecov](https://codecov.io/gh/bug-ops/deps-lsp/graph/badge.svg?token=S71PTINTGQ&component=deps-go)](https://codecov.io/gh/bug-ops/deps-lsp)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](../../LICENSE)

Go modules support for deps-lsp.

This crate is part of the [deps-lsp](https://github.com/bug-ops/deps-lsp) workspace. It provides parsing and registry integration for Go's module ecosystem and implements `deps_core::Ecosystem`.

## Features

- **go.mod parsing** — Parse all directives with byte-accurate position tracking
- **go.sum lock file** — Extract resolved versions from `go.sum`
- **Directive support** — Handle `require`, `replace`, `exclude`, and `retract` directives, in single-line and block form
- **Findings follow the build** — a module `replace` target is checked (and `go.work` module replacements are vulnerability-checked and reported as unchecked/skipped rather than rewritten), a replaced or excluded `require` is not judged, and bulk updates never rewrite replacement targets, `exclude` versions or the left side of `replace` (see the [deps-lsp book](https://bug-ops.github.io/deps-lsp/ecosystems/go.html#replace-and-exclude-which-version-is-checked))
- **`+incompatible` versions** — checked for advisories and outdatedness, and updated with the suffix kept; a `-rc.1+incompatible` pre-release is hidden from stable pins and pre-releases order below their release
- **Freshness cooldown** — publish dates come from `proxy.golang.org` only; a `latest` whose date cannot be checked is held
- **Skipped-declaration warnings** — a malformed declaration or a wrong-typed dependency section is reported as a warning instead of being dropped silently
- **Indirect dependencies** — Detect and mark `// indirect` annotations
- **Pseudo-versions** — Parse and validate the `v0.0.0-YYYYMMDDHHMMSS-hash` format
- **proxy.golang.org** — Fetch module versions from the Go module proxy
- **`GOPROXY`/`GOPRIVATE`/`GONOPROXY` support** — Honours the process environment and `$GOENV` with the go command's precedence (a non-empty process variable beats the file) and resolves a `GOPROXY` proxy chain (with `direct`/`off` sentinels) or a `GOPRIVATE`-matched module path to live registry data (or a fail-closed, no-data terminal hop for `direct`/`off`), failing closed on a bad hop instead of falling back to `proxy.golang.org`
- **Module path escaping** — Proper URL encoding for uppercase characters per Go spec
- **License hover** — SPDX license for the resolved and latest version, flagging a "License changed" when they differ

## Installation

```toml
[dependencies]
deps-go = "8.0"
```

> [!IMPORTANT]
> Requires Rust 1.98 or later.

## Usage

```rust
use deps_core::{
    DependencySource, FreshnessSettings, PackageName, PublishTimeDemand, Registry, VersionQuery,
};
use deps_go::{parse_go_mod, GoRegistry};

let dependencies = parse_go_mod(content, &uri).dependencies;
let registry = GoRegistry::new(cache);
let name = PackageName::new("github.com/gin-gonic/gin");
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

## Supported directives

### require

```go
require github.com/gin-gonic/gin v1.9.1
require (
    github.com/stretchr/testify v1.8.4
    golang.org/x/sync v0.5.0 // indirect
)
```

### replace

```go
replace github.com/old/module => github.com/new/module v1.0.0
replace github.com/local/module => ../local/module
```

### exclude

```go
exclude github.com/pkg/module v1.2.3
```

## Pseudo-version support

Handles Go's pseudo-version format for unreleased commits:

```
v0.0.0-20191109021931-daa7c04131f5
```

Extracts base version and timestamp for display.

## License

[MIT](../../LICENSE)
