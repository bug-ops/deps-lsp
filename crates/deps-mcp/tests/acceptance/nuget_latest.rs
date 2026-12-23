//! Acceptance tests (tester-owned) for #2622: without `version`, `library_docs` serves the
//! latest *listed* NuGet release, within six requests.

#![expect(clippy::indexing_slicing, reason = "test code")]

use serde_json::{Value, json};

use crate::harness::{Reply, Server, Tree};
use crate::library_docs::{Mirror, NUGET_INDEX, docs, find, named};

const FLAT: &str = "/api.nuget.org/v3-flatcontainer/widget";
const REGISTRATION: &str = "/api.nuget.org/v3/registration/widget";

fn leaf(version: &str, listed: bool) -> Value {
    json!({"catalogEntry": {"version": version, "listed": listed}})
}

fn inline_page(versions: &[(&str, bool)]) -> Value {
    json!({
        "lower": versions.first().map(|v| v.0),
        "upper": versions.last().map(|v| v.0),
        "items": versions.iter().map(|(v, listed)| leaf(v, *listed)).collect::<Vec<_>>(),
    })
}

/// Publishes `pages`; an external page is served at its own URL, an inline one is embedded.
fn publish(mirror: &Mirror, pages: &[&[(&str, bool)]], external: bool) {
    let versions: Vec<&str> = pages.iter().flat_map(|p| p.iter().map(|v| v.0)).collect();
    mirror.ok("/api.nuget.org/v3/index.json", NUGET_INDEX).ok(
        &format!("{FLAT}/index.json"),
        json!({ "versions": versions }).to_string(),
    );
    let mut items = Vec::new();
    for (number, page) in pages.iter().enumerate() {
        let mut body = inline_page(page);
        if external {
            let path = format!("{REGISTRATION}/page{number}.json");
            let id = format!("https:/{path}");
            body["@id"] = json!(id);
            mirror.ok(&path, body.to_string());
            items.push(json!({"@id": id, "lower": body["lower"], "upper": body["upper"]}));
        } else {
            items.push(body);
        }
    }
    mirror.ok(
        &format!("{REGISTRATION}/index.json"),
        json!({ "items": items }).to_string(),
    );
    for version in versions {
        mirror
            .ok(
                &format!("{FLAT}/{version}/widget.nuspec"),
                format!(
                    "<?xml version=\"1.0\"?><package><metadata><id>Widget</id><version>{version}</version><readme>README.md</readme><description>d</description></metadata></package>"
                ),
            )
            .ok(&format!("{FLAT}/{version}/readme"), "# W\n\nnuget readme");
    }
}

fn latest(server: &mut Server) -> Reply {
    docs(server, json!({"ecosystem": "nuget", "package": "Widget"}))
}

#[track_caller]
fn assert_served(body: &Value, version: &str) {
    assert_eq!(
        find(body, "served").and_then(Value::as_str),
        Some(version),
        "{body:#}"
    );
}

#[test]
fn library_docs_nuget_latest_skips_an_unlisted_release_and_reads_the_readme() {
    let mirror = Mirror::new();
    publish(&mirror, &[&[("1.0.0", true), ("2.0.0", false)]], false);
    let root = Tree::new();
    let mut server = mirror.start(&root);

    let body = latest(&mut server).ok();

    assert_served(&body, "1.0.0");
    assert!(body.to_string().contains("nuget readme"), "{body:#}");
    assert!(!body.to_string().contains("request_budget"), "{body:#}");
    assert!(mirror.requests().len() <= 5, "{:?}", mirror.requests());
}

#[test]
fn library_docs_nuget_latest_prefers_a_stable_release_on_an_older_page() {
    let mirror = Mirror::new();
    publish(
        &mirror,
        &[
            &[("1.0.0", true)],
            &[("2.0.0-alpha", true)],
            &[("3.0.0-alpha", true)],
        ],
        true,
    );
    let root = Tree::new();
    let mut server = mirror.start(&root);

    let body = latest(&mut server).ok();

    assert_served(&body, "1.0.0");
    assert_eq!(mirror.hits("page0.json"), 1, "{:?}", mirror.requests());
    assert!(mirror.requests().len() <= 6, "{:?}", mirror.requests());
}

#[test]
fn library_docs_nuget_latest_refuses_a_second_page_cold_and_reads_it_warm() {
    let mirror = Mirror::new();
    publish(&mirror, &[&[("1.0.0", true)], &[("2.0.0", false)]], true);
    let root = Tree::new();
    let mut server = mirror.start(&root);

    let (kind, message) = latest(&mut server).failure();
    let cold = mirror.requests();
    let warm = latest(&mut server).ok();

    assert_eq!(kind, "version_unselectable", "{message}");
    assert!(message.contains("within the request limit"), "{message}");
    assert!(cold.len() <= 6, "{cold:?}");
    assert_served(&warm, "1.0.0");
}

#[test]
fn library_docs_nuget_latest_names_a_package_with_every_release_unlisted() {
    let mirror = Mirror::new();
    publish(&mirror, &[&[("1.0.0", false), ("2.0.0", false)]], false);
    let root = Tree::new();
    let mut server = mirror.start(&root);

    let (kind, message) = latest(&mut server).failure();
    let explicit = docs(&mut server, named("nuget", "Widget", "2.0.0")).ok();

    assert_eq!(kind, "version_unselectable", "{message}");
    assert!(message.contains("unlisted"), "{message}");
    assert!(!message.contains("request limit"), "{message}");
    assert_served(&explicit, "2.0.0");
}
