//! #2588 / #2580 acceptance: the two Go capability contracts.
//!
//! `OsvNaming::osv_case_alias` names the lowercase spelling OSV.dev must also be asked about, and
//! `Registry::selects_by_requirement` says the Go registry does not evaluate a requirement.

#![expect(clippy::expect_used, reason = "test code")]

use std::sync::Arc;

use deps_core::lsp_helpers::OsvNaming;
use deps_core::osv::OsvPackageName;
use deps_core::{HttpCache, Registry};
use deps_go::{GoFormatter, GoRegistry};

fn alias(name: &str) -> Option<String> {
    let name = OsvPackageName::new(name).expect("non-empty name");
    GoFormatter
        .osv_case_alias(&name)
        .map(|alias| alias.as_str().to_owned())
}

#[test]
fn osv_case_alias_github_path_with_uppercase_is_lowercased() {
    assert_eq!(
        alias("github.com/Dgrijalva/jwt-go").as_deref(),
        Some("github.com/dgrijalva/jwt-go")
    );
    assert_eq!(
        alias("github.com/BurntSushi/toml").as_deref(),
        Some("github.com/burntsushi/toml")
    );
}

#[test]
fn osv_case_alias_is_none_without_uppercase_or_off_github() {
    for name in [
        "github.com/dgrijalva/jwt-go",
        "gitlab.com/Owner/Repo",
        "example.com/Upper/Case",
        "golang.org/x/net",
    ] {
        assert_eq!(alias(name), None, "{name}");
    }
}

#[test]
fn selects_by_requirement_go_registry_is_false() {
    let registry = GoRegistry::new(Arc::new(HttpCache::new()));

    assert!(!registry.selects_by_requirement());
}
