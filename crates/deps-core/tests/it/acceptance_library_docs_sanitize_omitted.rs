//! Acceptance tests (tester-owned) for #2636 and #2637: the README sanitiser shows what a browser
//! shows after omitted end tags, and nothing after an unclosed script.

#![expect(clippy::expect_used, reason = "test code")]

use deps_core::library_docs::{DocFormat, Readme, ReadmeScope, ReleaseDocs, render};

const FORMATS: [DocFormat; 2] = [DocFormat::Html, DocFormat::Markdown];

fn content(raw: &str, format: DocFormat) -> String {
    let docs = ReleaseDocs::new(Readme::Text {
        raw: raw.to_owned(),
        format,
        scope: ReadmeScope::Release,
    });
    let rendered = render(&docs, None).expect("first section");
    rendered.content.unwrap_or_default()
}

/// Collects every shape whose `needle` presence differs from `expected`, per format.
fn mismatches(shapes: &[&str], formats: &[DocFormat], needle: &str, expected: bool) -> Vec<String> {
    shapes
        .iter()
        .flat_map(|shape| formats.iter().map(move |format| (shape, *format)))
        .filter(|(shape, format)| content(shape, *format).contains(needle) != expected)
        .map(|(shape, format)| {
            let kind = if expected { "lost" } else { "returned" };
            format!("{kind} {needle} ({format:?}): {shape:?}")
        })
        .collect()
}

#[track_caller]
fn assert_none(failures: Vec<String>) {
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn render_unclosed_script_or_noscript_cuts_the_rest_of_the_document() {
    let shapes = [
        "<div>KEPT</div><script>SECRET",
        "<div>KEPT</div><noscript>SECRET",
        "<div>KEPT</div><SCRIPT type=\"text/x\">SECRET</div>SECRET",
        "<div>KEPT</div><script/>SECRET",
        "KEPT\n\n<script>\n\nSECRET",
    ];
    let mut failures = mismatches(&shapes, &FORMATS, "SECRET", false);
    failures.extend(mismatches(&shapes, &FORMATS, "KEPT", true));
    // Script named in code stays text, and a closed script cuts nothing.
    failures.extend(mismatches(
        &["`<script>` AFTER", "```\n<script>\n```\n\nAFTER"],
        &[DocFormat::Markdown],
        "AFTER",
        true,
    ));
    failures.extend(mismatches(
        &["<script>x</script>AFTER"],
        &FORMATS,
        "AFTER",
        true,
    ));
    assert_none(failures);
}

#[test]
fn render_keeps_text_after_nested_hidden_elements_with_omitted_end_tags() {
    let mut failures = mismatches(
        &[
            "<li hidden><p hidden>x</li>rest",
            "<table><tr hidden><th hidden>x</tr><tr><td>rest</td></tr></table>",
            "text\n\n<li hidden><p hidden>x</li>rest",
        ],
        &FORMATS,
        "rest",
        true,
    );
    failures.extend(mismatches(
        &[
            "<p hidden>a<div hidden>b</p>SECRET</div>",
            "<p hidden>a<summary hidden>b</p>SECRET",
            "<h1 hidden>a</h2><p hidden>b</h1>SECRET</p>",
            "<table><td hidden>a</tr><p hidden>b</td>SECRET",
            "<table><tr><td><p hidden>a<tr><div hidden>b</p>SECRET</div>",
            "<button><p hidden>a<button></button><span hidden>b</p>SECRET</span>",
            "<table><tr><li hidden>a<table></table><p hidden>b</li>SECRET</p>",
            "<select><li hidden>a<option><p hidden>b</li>SECRET",
            "<table><tr><td><li hidden>a<td></td><p hidden>b</li>SECRET</p>",
            "<ruby><li hidden>a<rt><p hidden>b</li>SECRET",
        ],
        &FORMATS,
        "SECRET",
        false,
    ));
    assert_none(failures);
}

#[test]
fn render_keeps_text_after_a_form_holding_hidden_markup() {
    let mut failures = mismatches(
        &[
            "<form><p hidden></form>rest",
            "<form hidden><svg><path/></svg></form>rest",
        ],
        &FORMATS,
        "rest",
        true,
    );
    failures.extend(mismatches(
        &[
            "<svg><desc><x hidden/>SECRET",
            "<svg><form>a<li hidden>b</form>SECRET",
            "<form>a<marquee><p hidden>b</form>SECRET</p>",
        ],
        &FORMATS,
        "SECRET",
        false,
    ));
    assert_none(failures);
}

/// In Markdown the block structure around the markup decides, so these stay removed there.
#[test]
fn render_markdown_block_constructs_keep_hidden_text_removed() {
    let mut failures = mismatches(&["<li hidden><p hidden>x</li>rest"], &FORMATS, "rest", true);
    failures.extend(mismatches(
        &[
            "1. <dd hidden>a</li><p hidden>b</dd>SECRET",
            "# <dl><ul><li hidden>a</h2><h2 hidden>b</li>SECRET</h2>",
            "| a |\n|---|\n| <li hidden>a<tbody><span hidden>b</li>SECRET",
            "<b><li hidden>a</h3><p hidden>b</li>SECRET\n---",
            "x\n\n<span><p hidden>a</h2><g hidden>b</p>SECRET\n===",
        ],
        &[DocFormat::Markdown],
        "SECRET",
        false,
    ));
    assert_none(failures);
}

/// Regression guard for the stated linear-time contract.
#[cfg(feature = "test-util")]
#[test]
fn render_many_form_end_tags_over_many_names_stays_linear() {
    use deps_core::test_util::scaling::{ExpectedGrowth, assert_scaling};

    assert_scaling(
        "form end tags over many names",
        ExpectedGrowth::Linearithmic,
        8_000,
        |count| {
            let names =
                (0..count).fold(String::new(), |names, n| names + &format!("<x{n} hidden>"));
            format!("<form>{names}{}rest", "</form>".repeat(count))
        },
        |raw| content(raw, DocFormat::Html),
    );
}
