# Summary

[Introduction](introduction.md)

# Getting Started

- [Editor Setup](editor-setup.md)
- [Configuration](configuration.md)
- [deps-cli](cli.md)
- [MCP Server (deps-mcp)](mcp.md)
- [GitHub Action](github-action.md)

# Cross-Ecosystem Features

- [Overview](cross-ecosystem/index.md)
  - [Conventions](cross-ecosystem/conventions.md)
  - [Licensing](cross-ecosystem/licensing.md)
  - [Yanked Versions & Vulnerabilities](cross-ecosystem/yanked-and-vulnerabilities.md)
  - [Typosquat Detection](cross-ecosystem/typosquat-detection.md)
  - [deps.dev GOSSIP Signals](cross-ecosystem/gossip-signals.md)
  - [Version Diagnostics](cross-ecosystem/version-diagnostics.md)
  - [CI/CD Pinning](cross-ecosystem/ci-pinning.md)

# Ecosystem Reference

- [Overview](ecosystems/index.md)
  - [Cargo](ecosystems/cargo.md)
  - [npm](ecosystems/npm.md)
  - [PyPI](ecosystems/pypi.md)
  - [Go](ecosystems/go.md)
  - [Bundler](ecosystems/bundler.md)
  - [Dart](ecosystems/dart.md)
  - [Maven & Gradle](ecosystems/maven-gradle.md)
  - [Composer](ecosystems/composer.md)
  - [Swift](ecosystems/swift.md)
  - [NuGet](ecosystems/nuget.md)
  - [Deno](ecosystems/deno.md)
  - [GitHub Actions](ecosystems/github-actions.md)
  - [GitLab CI/CD](ecosystems/gitlab-ci.md)
  - [pre-commit](ecosystems/pre-commit.md)

# Architecture & Internals

- [Architecture Overview](architecture.md)
- [The deps-engine crate](engine.md)
- [API Documentation](api-docs.md)

# Contributing

- [Adding a New Ecosystem](contributing/index.md)
  - [Step 1: Create the Crate](contributing/step-1-crate.md)
  - [Step 2: Handle Errors](contributing/step-2-errors.md)
  - [Step 3: Define Types](contributing/step-3-types.md)
  - [Step 4: Implement the Parser](contributing/step-4-parser.md)
  - [Step 5: Implement the Registry Client](contributing/step-5-registry.md)
  - [Step 6: Implement the Ecosystem Trait](contributing/step-6-ecosystem-trait.md)
  - [Step 7: Implement the Lock File Provider](contributing/step-7-lockfile.md)
  - [Step 8: Implement the Formatter](contributing/step-8-formatter.md)
  - [Step 9: Create lib.rs](contributing/step-9-libr.md)
  - [Step 10: Register the Ecosystem](contributing/step-10-register.md)
  - [Step 11: Add Tests](contributing/step-11-tests.md)
  - [Checklist](contributing/checklist.md)
  - [Reference Implementations](contributing/reference-implementations.md)
  - [Key API Contracts](contributing/key-api-contracts.md)
  - [Templates](contributing/templates.md)
