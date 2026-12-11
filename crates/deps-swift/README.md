# deps-swift

[![Crates.io](https://img.shields.io/crates/v/deps-swift)](https://crates.io/crates/deps-swift)
[![docs.rs](https://img.shields.io/docsrs/deps-swift)](https://docs.rs/deps-swift)
[![CI](https://github.com/bug-ops/deps-lsp/actions/workflows/ci.yml/badge.svg)](https://github.com/bug-ops/deps-lsp/actions)
[![codecov](https://codecov.io/gh/bug-ops/deps-lsp/graph/badge.svg?token=S71PTINTGQ&component=deps-swift)](https://codecov.io/gh/bug-ops/deps-lsp)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](../../LICENSE)

Swift Package Manager support for deps-lsp.

This crate is part of the [deps-lsp](https://github.com/bug-ops/deps-lsp) workspace. It provides parsing and registry integration for the Swift/SPM ecosystem and implements `deps_core::Ecosystem`.

## Features

- **Regex-based parser** — Parse all 9 `.package()` call signatures without requiring a Swift toolchain, including labelled `exact:`/`branch:`/`revision:`/`name:` forms, trailing commas, a trailing `traits:` argument, scp-form/raw-string URLs, and `.package(id:)` registry dependencies
- **GitHub API registry** — Resolve versions from repository tags via the GitHub REST API
- **SE-0292 package registries** — Resolve `.package(id:)` dependencies through the registry their scope maps to in `registries.json` (project and user tiers), with `SWIFTPM_REGISTRY_TOKEN` or `SWIFTPM_REGISTRY_LOGIN`/`SWIFTPM_REGISTRY_PASSWORD` credentials. The single environment credential is sent to every registry URL declared in the user-level `registries.json`, including a public `[default]`, and never to a URL declared only by the project; this is stricter than released SwiftPM (see the [deps-lsp book](https://bug-ops.github.io/deps-lsp/ecosystems/swift.html#package-registries-se-0292))
- **SCM-to-registry replacement (opt-in)** — `registries.swift_scm_to_registry = "replace"` looks up eligible `url:` dependencies in the trusted user-level default registry (SE-0292 `identifiers`, credentials stripped from the URL), confirms the canonical GitHub repository name with one tags lookup before OSV scanning, and shows registry versions when exactly one identity matches; `"from_xcode"` follows Xcode's `IDEPackageDependencySCMToRegistryTransformation` default on macOS, read once in the background (restart after changing it in Xcode) (see the [deps-lsp book](https://bug-ops.github.io/deps-lsp/ecosystems/swift.html#replacing-source-control-with-a-registry-issue-1757))
- **Registry pagination, freshness and credentials** — Follows `Link rel="next"` pages of the release list, reads `publishedAt` for release freshness, and falls back to `SWIFTPM_NETRC_DATA` or `~/.netrc` credentials (plus the opt-in macOS `registries.swift_keychain_credentials`), bound to user-declared registries only (see the [deps-lsp book](https://bug-ops.github.io/deps-lsp/ecosystems/swift.html#package-registries-se-0292))
- **Lock file parsing** — Extract resolved versions from `Package.resolved`
- **All version forms** — `from`, `upToNextMajor`, `upToNextMinor`, `exact`, half-open range, closed range, `branch`, `revision`, `path`
- **GITHUB_TOKEN support** — Authenticated requests raise the rate limit from 60 to 5,000 requests/hour
- **License hover** — SPDX license for the resolved and latest version via background pre-fetch, flagging a "License changed" when they differ
- **Release-freshness signal (partial)** — `SwiftRegistry::fetch_versions` (invoked by the `Registry` trait impl when freshness rendering is enabled) attaches GitHub Release publish timestamps to tag-derived versions, memoized behind a TTL; requires `GITHUB_TOKEN` and covers only versions with a matching GitHub Release (see the [deps-lsp book](https://bug-ops.github.io/deps-lsp/ecosystems/swift.html#release-freshness-coverage-shared-with-github-actions))
- **Skipped-declaration warnings** — a malformed declaration or a wrong-typed dependency section is reported as a warning instead of being dropped silently

> [!TIP]
> Set `GITHUB_TOKEN` in your environment to avoid GitHub API rate limits when working with many Swift dependencies.

## Installation

```toml
[dependencies]
deps-swift = "8.0"
```

> [!IMPORTANT]
> Requires Rust 1.98 or later.

## Usage

```rust
use deps_core::{
    DependencySource, FreshnessSettings, PackageName, PublishTimeDemand, Registry, VersionQuery,
};
use deps_swift::{parse_package_swift, SwiftRegistry};

let result = parse_package_swift(content, &uri);
let registry = SwiftRegistry::new(cache);
let name = PackageName::new("apple/swift-nio");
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

## Supported Package.swift syntax

```swift
// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "MyPackage",
    dependencies: [
        // from (upToNextMajor implicit)
        .package(url: "https://github.com/apple/swift-nio.git", from: "2.65.0"),
        // explicit upToNextMajor
        .package(url: "https://github.com/vapor/vapor.git", .upToNextMajor(from: "4.99.0")),
        // upToNextMinor
        .package(url: "https://github.com/apple/swift-log.git", .upToNextMinor(from: "1.5.0")),
        // exact version
        .package(url: "https://github.com/nicklockwood/SwiftFormat.git", exact: "0.53.5"),
        // branch
        .package(url: "https://github.com/user/repo.git", branch: "main"),
        // path (local)
        .package(path: "../MyLocalPackage"),
    ]
)
```

## License

[MIT](../../LICENSE)
