//! #2377 / #2372 end to end: a replace-public mirror (Bundler `source`, Composer disabled
//! `packagist.org`) and an additive PyPI extra index are reported as
//! `UnverifiedRegistrySource`, so `--fail-on unchecked` no longer passes silently, while
//! git/path forks stay silent.
//!
//! Drives the real parsers and formatters through `build_scan_targets`.

#![cfg(all(feature = "bundler", feature = "composer", feature = "pypi"))]
// #689: `clippy.toml`'s `allow-unwrap-in-tests` covers the `#[test]` function, not the setup
// helpers, which unwrap known-good fixtures.
#![expect(clippy::unwrap_used, reason = "test code")]

use std::collections::HashMap;

use deps_bundler::{BundlerFormatter, parse_gemfile};
use deps_composer::{ComposerFormatter, parse_composer_json};
use deps_core::lsp_helpers::DependencyFormatter;
use deps_core::osv::{ScanOutcome, SkipReason, vuln_key_for};
use deps_core::test_util::stub_document_with;
use deps_core::{EcosystemId, TypedParseResult};
use deps_engine::classify::osv::build_scan_targets;
use deps_pypi::PypiFormatter;
use deps_pypi::parser::PypiParser;
use url::Url;

/// What the OSV target builder did with one dependency.
#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    Scanned,
    Skipped(SkipReason),
}

fn verdicts<P, F>(parse_result: P, formatter: F, ecosystem: EcosystemId) -> HashMap<String, Verdict>
where
    P: TypedParseResult + 'static,
    F: DependencyFormatter<Dep = P::Dep> + 'static,
{
    let document = stub_document_with(parse_result, formatter, ecosystem);
    let (_targets, skipped) =
        build_scan_targets(document.as_ref(), &HashMap::new(), &HashMap::new());
    let mut verdicts = HashMap::new();
    document.for_each_formatted_dependency(&mut |bound| {
        let dep = bound.dependency();
        let key = vuln_key_for(dep, None, bound.formatter());
        let verdict = match skipped.get(&key) {
            Some(ScanOutcome::Skipped(reason)) => Verdict::Skipped(*reason),
            Some(other) => panic!("unexpected pre-scan outcome {other:?}"),
            None => Verdict::Scanned,
        };
        verdicts.insert(dep.name().as_str().to_owned(), verdict);
    });
    verdicts
}

fn gemfile_verdicts(gemfile: &str) -> HashMap<String, Verdict> {
    let uri = Url::parse("file:///project/Gemfile").unwrap();
    verdicts(
        parse_gemfile(gemfile, &uri).unwrap(),
        BundlerFormatter,
        EcosystemId::Bundler,
    )
}

fn composer_verdicts(composer_json: &str) -> HashMap<String, Verdict> {
    let uri = Url::parse("file:///project/composer.json").unwrap();
    verdicts(
        parse_composer_json(composer_json, &uri).unwrap(),
        ComposerFormatter,
        EcosystemId::Composer,
    )
}

const UNVERIFIED: Verdict = Verdict::Skipped(SkipReason::UnverifiedRegistrySource);

#[test]
fn bundler_public_source_is_scanned() {
    let verdicts = gemfile_verdicts("source \"https://rubygems.org\"\ngem \"rack\", \"2.0.0\"\n");
    assert_eq!(verdicts["rack"], Verdict::Scanned);
}

#[test]
fn bundler_global_mirror_source_is_reported() {
    let verdicts =
        gemfile_verdicts("source \"https://gems.ruby-china.com\"\ngem \"rack\", \"2.0.0\"\n");
    assert_eq!(verdicts["rack"], UNVERIFIED);
}

#[test]
fn bundler_per_gem_mirror_source_is_reported() {
    let verdicts = gemfile_verdicts(
        "source \"https://rubygems.org\"\ngem \"rack\", \"2.0.0\", source: \"https://gems.ruby-china.com\"\n",
    );
    assert_eq!(verdicts["rack"], UNVERIFIED);
}

#[test]
fn bundler_private_source_block_is_reported_as_private() {
    let verdicts = gemfile_verdicts(
        "source \"https://rubygems.org\"\nsource \"https://gems.corp.example\" do\n  gem \"corp-gem\", \"1.0.0\"\nend\ngem \"rack\", \"2.0.0\"\n",
    );
    assert_eq!(
        verdicts["corp-gem"],
        Verdict::Skipped(SkipReason::PrivateRegistrySource)
    );
    assert_eq!(verdicts["rack"], Verdict::Scanned);
}

#[test]
fn bundler_git_and_path_gems_stay_silent() {
    let verdicts = gemfile_verdicts(
        "source \"https://rubygems.org\"\ngem \"a\", git: \"https://example.com/a.git\"\ngem \"b\", path: \"../b\"\n",
    );
    let silent = Verdict::Skipped(SkipReason::NonRegistrySource);
    assert_eq!(verdicts["a"], silent);
    assert_eq!(verdicts["b"], silent);
}

#[test]
fn composer_with_packagist_is_scanned() {
    let verdicts = composer_verdicts(r#"{"require": {"guzzlehttp/guzzle": "7.4.0"}}"#);
    assert_eq!(verdicts["guzzlehttp/guzzle"], Verdict::Scanned);
}

#[test]
fn composer_disabled_packagist_mirror_is_reported() {
    let verdicts = composer_verdicts(
        r#"{"require": {"guzzlehttp/guzzle": "7.4.0"},
            "repositories": [
              {"type": "composer", "url": "https://mirrors.aliyun.com/composer/"},
              {"packagist.org": false}
            ]}"#,
    );
    assert_eq!(verdicts["guzzlehttp/guzzle"], UNVERIFIED);
}

#[test]
fn composer_disabled_packagist_with_only_vcs_repositories_is_reported_as_private() {
    let verdicts = composer_verdicts(
        r#"{"require": {"acme/internal": "1.0.0"},
            "repositories": [
              {"type": "vcs", "url": "https://repo.corp.example/acme/internal"},
              {"packagist.org": false}
            ]}"#,
    );
    assert_eq!(
        verdicts["acme/internal"],
        Verdict::Skipped(SkipReason::PrivateRegistrySource)
    );
}

#[test]
fn pypi_extra_index_url_is_reported() {
    let uri = Url::parse("file:///project/requirements.txt").unwrap();
    let result = PypiParser::new()
        .parse_requirements(
            "--extra-index-url https://download.pytorch.org/whl/cpu\njinja2==3.1.2\n",
            &uri,
            false,
        )
        .unwrap();
    let verdicts = verdicts(result, PypiFormatter, EcosystemId::Pypi);
    assert_eq!(verdicts["jinja2"], UNVERIFIED);
}
