# deps-maven

[![Crates.io](https://img.shields.io/crates/v/deps-maven)](https://crates.io/crates/deps-maven)
[![docs.rs](https://img.shields.io/docsrs/deps-maven)](https://docs.rs/deps-maven)
[![CI](https://github.com/bug-ops/deps-lsp/actions/workflows/ci.yml/badge.svg)](https://github.com/bug-ops/deps-lsp/actions)
[![codecov](https://codecov.io/gh/bug-ops/deps-lsp/graph/badge.svg?token=S71PTINTGQ&component=deps-maven)](https://codecov.io/gh/bug-ops/deps-lsp)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](../../LICENSE)

pom.xml support for deps-lsp.

This crate is part of the [deps-lsp](https://github.com/bug-ops/deps-lsp) workspace. It provides Maven/JVM ecosystem support including pom.xml parsing, dependency extraction, and Maven Central registry integration, and implements `deps_core::Ecosystem`.

## Features

- **Documentation source** — the `pom` module reads the published POM for `deps-mcp`'s `library_docs`
- **XML parsing** — Parse `pom.xml` with byte-accurate position tracking via the `quick-xml` SAX reader
- **Dependency sections** — Handle `<dependencies>`, `<dependencyManagement>`, `<parent>` coordinates (`${project.parent.*}` and `${pom.*}`), and `<build><plugins>` blocks, including plugin `<dependencies>`; a `<plugin>` without `<groupId>` is checked under `org.apache.maven.plugins`, and entity/CDATA coordinates are read
- **Skipped-declaration warnings** — a malformed declaration or a wrong-typed dependency section is reported as a warning instead of being dropped silently
- **Maven Central registry** — Solr API client for version lookups and artifact search (`MavenCentralRegistry::new` queries Maven Central only, without contacting the Gradle Plugin Portal)
- **Version comparison** — Maven version qualifier support (`alpha`, `beta`, `RC`, `SNAPSHOT`, `GA`)
- **Property resolution** — Resolve `${property}` placeholders defined in `<properties>`; each retained property value is bounded to 1 KiB, and an unresolved placeholder is never overwritten by a fix
- **Scope handling** — Recognise `compile`, `test`, `provided`, `runtime`, and `import` scopes
- **License hover** — SPDX license for the resolved and latest version, flagging a "License changed" when they differ
- **Release-freshness signal (partial)** — Per-version ages in hover/completion from Maven Central's directory listing; unavailable for Google Maven and Gradle Plugin Portal artifacts, which have no date column (see the [deps-lsp book](https://bug-ops.github.io/deps-lsp/ecosystems/maven-gradle.html#release-freshness-coverage))

## Installation

```toml
[dependencies]
deps-maven = "9.0"
```

> [!IMPORTANT]
> Requires Rust 1.98 or later.

## Usage

```rust
use deps_core::{
    DependencySource, FreshnessSettings, PackageName, PublishTimeDemand, Registry, VersionQuery,
};
use deps_maven::{parse_pom_xml, MavenCentralRegistry};

let result = parse_pom_xml(content, &uri)?;
let registry = MavenCentralRegistry::new(cache);
let name = PackageName::new("org.springframework:spring-core");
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

## Supported pom.xml syntax

```xml
<project>
  <properties>
    <spring.version>6.1.0</spring.version>
  </properties>

  <dependencies>
    <dependency>
      <groupId>org.springframework</groupId>
      <artifactId>spring-core</artifactId>
      <version>6.1.0</version>
    </dependency>
    <dependency>
      <groupId>junit</groupId>
      <artifactId>junit</artifactId>
      <version>4.13.2</version>
      <scope>test</scope>
    </dependency>
  </dependencies>

  <dependencyManagement>
    <dependencies>
      <dependency>
        <groupId>org.springframework.boot</groupId>
        <artifactId>spring-boot-dependencies</artifactId>
        <version>3.2.0</version>
        <type>pom</type>
        <scope>import</scope>
      </dependency>
    </dependencies>
  </dependencyManagement>

  <build>
    <plugins>
      <plugin>
        <groupId>org.apache.maven.plugins</groupId>
        <artifactId>maven-compiler-plugin</artifactId>
        <version>3.12.1</version>
      </plugin>
    </plugins>
  </build>
</project>
```

## License

[MIT](../../LICENSE)
