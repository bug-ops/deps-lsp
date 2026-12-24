# deps-pypi

[![Crates.io](https://img.shields.io/crates/v/deps-pypi)](https://crates.io/crates/deps-pypi)
[![docs.rs](https://img.shields.io/docsrs/deps-pypi)](https://docs.rs/deps-pypi)
[![CI](https://github.com/bug-ops/deps-lsp/actions/workflows/ci.yml/badge.svg)](https://github.com/bug-ops/deps-lsp/actions)
[![codecov](https://codecov.io/gh/bug-ops/deps-lsp/graph/badge.svg?token=S71PTINTGQ&component=deps-pypi)](https://codecov.io/gh/bug-ops/deps-lsp)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](../../LICENSE)

PyPI/Python support for deps-lsp.

This crate is part of the [deps-lsp](https://github.com/bug-ops/deps-lsp) workspace. It provides parsing and registry integration for Python's PyPI ecosystem and implements `deps_core::Ecosystem`.

## Features

- **PEP 621** — Parse `[project.dependencies]` and `[project.optional-dependencies]`
- **PEP 735** — Parse `[dependency-groups]` (new standard)
- **Poetry** — Parse `[tool.poetry.dependencies]` and dependency groups; bare, caret and tilde requirements are matched as ranges and keep their shape when rewritten, and `||`/`|` unions, space-separated clauses, `=X` pins and multiple-constraint dependencies are checked but never rewritten by bulk updates
- **requirements.txt / constraints.txt** — Parse pip's line-oriented requirements file format (comments, backslash continuations, per-requirement options, hash-pinned entries, recognized pip options), reusing the same PEP 508 machinery as the TOML paths; also recognized under a `requirements/` directory (e.g. `requirements/base.txt`), and `-r`/`-c`/`--requirement`/`--constraint` targets are surfaced as clickable `documentLink`s
- **Quarantined, deprecated, and archived projects** — a PEP 792 `project-status` of `quarantined` surfaces as a non-suppressible `Error` diagnostic (`quarantined-package`), while `deprecated` or `archived` raises the package deprecation diagnostic
- **Manifests** — `pyproject.toml` (PEP 621, PEP 735, Poetry), `Pipfile` and `requirements*.txt`
- **Lock file parsing** — Extract resolved versions from `poetry.lock`, `uv.lock`, `pdm.lock` and `Pipfile.lock`
- **PEP 508 parsing** — Handle complex dependency specifications with extras and environment markers, normalized consistently across PEP 621, PEP 735, Poetry table/string syntaxes, and requirements.txt lines, and surfaced on `PypiDependency.markers`
- **PEP 440 versions** — Validate and compare Python version specifiers; `.devN` releases count as pre-releases, and a pin ahead of the latest release is kept unless yanked
- **PEP 503 name normalization** — One canonical normalizer (`name::normalize`) shared by registry lookups, the formatter, and lock file parsing
- **PyPI API client** — Fetch package metadata from the PyPI JSON API
- **Custom/private indexes** — Resolves `requirements.txt` `--index-url`/`--extra-index-url`, Poetry `[[tool.poetry.source]]`, and uv `[tool.uv.index]`/`[tool.uv.sources]` to live registry data, checking declared extras before the implicit `pypi.org` fallback. Indexes that serve only the PEP 503 HTML Simple API are supported; an S3 `AccessDenied` 403 is treated as a miss so the index chain continues, while a non-index HTML page (for example a sign-in page) halts the chain instead of falling through to `pypi.org`. Dependencies under `no-index`, taken off PyPI by PDM package rules, or with a non-index `[tool.uv.sources]` entry are not looked up
- **License hover** — SPDX license for the resolved and latest version, flagging a "License changed" when they differ
- **Package-name search** — Serves completion matches from a live, build-once, in-memory index of the PyPI Simple API (~882k names). Unranked (alphabetical/substring, no popularity signal — same approach as PyCharm's PyPI completion): a short prefix may not surface a well-known package if many alphabetically-earlier names share it, so keep typing to narrow the match
- **Skipped-declaration warnings** — a malformed declaration or a wrong-typed dependency section is reported as a warning instead of being dropped silently

## Installation

```toml
[dependencies]
deps-pypi = "8.0"
```

> [!IMPORTANT]
> Requires Rust 1.98 or later.

## Usage

```rust
use deps_core::{
    DependencySource, FreshnessSettings, PackageName, PublishTimeDemand, Registry, VersionQuery,
};
use deps_pypi::{PypiParser, PypiRegistry};
use url::Url;

let parser = PypiParser::new();
let uri = Url::from_file_path("/project/pyproject.toml").unwrap();
let result = parser.parse_content(content, &uri)?;

let registry = PypiRegistry::new(cache);
let name = PackageName::new("requests");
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

## Supported formats

### PEP 621 (standard)

```toml
[project]
dependencies = [
    "requests>=2.28.0,<3.0",
    "flask[async]>=3.0",
]

[project.optional-dependencies]
dev = ["pytest>=7.0", "mypy>=1.0"]
```

### PEP 735 (dependency groups)

```toml
[dependency-groups]
test = ["pytest>=7.0", "coverage"]
dev = [{include-group = "test"}, "mypy>=1.0"]
```

### Poetry

```toml
[tool.poetry.dependencies]
python = "^3.9"
requests = "^2.28.0"

[tool.poetry.group.dev.dependencies]
pytest = "^7.0"
```

### requirements.txt / constraints.txt

```text
requests==2.31.0
flask[async]>=3.0
numpy>=1.24; python_version >= '3.9'
-r base.txt
--index-url https://pypi.example.com/simple
```

Files matching `requirements*.txt`, `*-requirements.txt`, `*.requirements.txt`, or `constraints*.txt` — or any `.txt` file directly inside a `requirements/` directory — are routed here by filename pattern rather than a fixed name; a content heuristic keeps a prose file that happens to match (e.g. `product-requirements.txt`, or a docs file under an unrelated `requirements/` folder) from being treated as a manifest, with a stricter version of that heuristic for the directory-only match.

## Benchmarks

```bash
cargo bench -p deps-pypi
```

Parsing performance: ~5 us for PEP 621, ~8 us for Poetry format.

## License

[MIT](../../LICENSE)
