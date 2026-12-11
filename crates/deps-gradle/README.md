# deps-gradle

[![Crates.io](https://img.shields.io/crates/v/deps-gradle)](https://crates.io/crates/deps-gradle)
[![docs.rs](https://img.shields.io/docsrs/deps-gradle)](https://docs.rs/deps-gradle)
[![CI](https://github.com/bug-ops/deps-lsp/actions/workflows/ci.yml/badge.svg)](https://github.com/bug-ops/deps-lsp/actions)
[![codecov](https://codecov.io/gh/bug-ops/deps-lsp/graph/badge.svg?token=S71PTINTGQ&component=deps-gradle)](https://codecov.io/gh/bug-ops/deps-lsp)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](../../LICENSE)

Gradle build system support for deps-lsp.

This crate is part of the [deps-lsp](https://github.com/bug-ops/deps-lsp) workspace. It provides parsing and registry integration for the Gradle ecosystem and implements `deps_core::Ecosystem`.

## Features

- **Version Catalog** — Parse any `*.versions.toml` catalog (e.g. `gradle/libs.versions.toml`) with `[versions]`, `[libraries]` (table and `"group:artifact[:version]"` short notation), and `[plugins]` sections, plus catalogs declared under another name in `settings.gradle(.kts)` (see the [deps-lsp book](https://bug-ops.github.io/deps-lsp/ecosystems/maven-gradle.html#version-catalogs-gradle))
- **Unreadable-entry warnings** — a malformed catalog entry is reported as a warning instead of being dropped silently
- **Kotlin DSL** — Parse `build.gradle.kts` dependency declarations
- **Groovy DSL** — Parse `build.gradle` dependency declarations
- **Lock file** — `gradle.lockfile` (dependency locking) supplies the in-use version, read from the manifest's own directory (a catalog in `<project>/gradle/` also checks the project root); `buildscript-gradle.lockfile` supplies the in-use version of `buildscript { }` classpath dependencies; when neither exists, the legacy `gradle/dependency-locks/<configuration>.lockfile` set is read instead (unreadable or truncated lock directories surface `WalkGaps` as failed lock loading)
- **Plugin versions & governance** — Checks `plugins { }` blocks of build and settings scripts (including `settings.gradle(.kts)` `pluginManagement`) and the catalog `[plugins]` section; honors `mavenContent` / repository content filters, keeps private dependencies off Maven Central, and fails closed on remote `apply from:` scripts (`registries.gradle_remote_scripts`) or unknown included-build layouts while dynamically watching declared catalogs, applied scripts, and `buildSrc`/`build-logic`
- **Multi-registry** — Resolves from Maven Central and Google Maven; the Gradle Plugin Portal is queried only for plugin markers (`<id>:<id>.gradle.plugin`)
- **Maven version comparison** — Full qualifier-aware comparison (`alpha`, `beta`, `RC`, `SNAPSHOT`)
- **Property/`version.ref` resolution** — Resolves `$name`/`${name}` and catalog `version.ref` values, each bounded to 1 KiB; columns are computed as UTF-16 offsets
- **Configuration awareness** — Recognises `implementation`, `api`, `testImplementation`, and other Gradle configurations
- **License hover** — SPDX license for the resolved and latest version via background pre-fetch; Maven Central POM free-text license names (e.g. "The Apache Software License, Version 2.0") are normalized to SPDX identifiers before comparison and `license_policy` evaluation
- **Release-freshness signal (partial)** — Per-version ages in hover/completion for Maven Central-resolved dependencies; unavailable for Google Maven and Gradle Plugin Portal artifacts, which have no date column (see the [deps-lsp book](https://bug-ops.github.io/deps-lsp/ecosystems/maven-gradle.html#release-freshness-coverage))

> [!NOTE]
> Registry integration reuses `deps_maven::MavenCentralRegistry`, built with `for_gradle`. Gradle dependencies use the `groupId:artifactId` identifier format.

## Installation

```toml
[dependencies]
deps-gradle = "8.0"
```

> [!IMPORTANT]
> Requires Rust 1.98 or later.

## Usage

```rust
use deps_gradle::{parse_gradle, GradleEcosystem};

let result = parse_gradle(content, &uri)?;
```

## Supported manifest formats

### Version Catalog (`*.versions.toml`)

```toml
[versions]
agp = "8.3.0"
kotlin = "1.9.22"

[libraries]
androidx-core-ktx = { group = "androidx.core", name = "core-ktx", version.ref = "agp" }
retrofit = { module = "com.squareup.retrofit2:retrofit", version = "2.9.0" }

[plugins]
android-application = { id = "com.android.application", version.ref = "agp" }
```

### Kotlin DSL (`build.gradle.kts`)

```kotlin
dependencies {
    implementation("com.squareup.retrofit2:retrofit:2.9.0")
    testImplementation("org.junit.jupiter:junit-jupiter:5.10.1")
}
```

### Groovy DSL (`build.gradle`)

```groovy
dependencies {
    implementation 'com.squareup.retrofit2:retrofit:2.9.0'
    testImplementation 'org.junit.jupiter:junit-jupiter:5.10.1'
}
```

## License

[MIT](../../LICENSE)
