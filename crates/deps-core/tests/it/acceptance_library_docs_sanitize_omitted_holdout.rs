//! Holdout acceptance tests (tester-owned) for #2636 and #2637.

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

fn mismatches(shapes: &[&str], formats: &[DocFormat], needle: &str, expected: bool) -> Vec<String> {
    shapes
        .iter()
        .flat_map(|shape| formats.iter().map(move |format| (shape, *format)))
        .filter(|(shape, format)| content(shape, *format).contains(needle) != expected)
        .map(|(shape, format)| format!("{needle} expected={expected} ({format:?}): {shape:?}"))
        .collect()
}

#[test]
fn render_unclosed_script_after_hidden_or_quoted_markup_cuts_the_rest() {
    let shapes = [
        "KEPT <script src=\"a>b\">SECRET",
        "KEPT\n\n<noscript/>\n\nSECRET",
    ];
    let mut failures = mismatches(&shapes, &FORMATS, "SECRET", false);
    failures.extend(mismatches(&shapes, &FORMATS, "KEPT", true));
    // In Markdown the second line opens a block quote, so this is a script tag in HTML only.
    let split_tag = ["KEPT <b>bold</b> <Script\n>SECRET\n\n# SECRET"];
    failures.extend(mismatches(&split_tag, &[DocFormat::Html], "SECRET", false));
    failures.extend(mismatches(&split_tag, &FORMATS, "KEPT", true));
    failures.extend(mismatches(
        &["    <script>\n\nAFTER", "<noscript>x</noscript>AFTER"],
        &[DocFormat::Markdown],
        "AFTER",
        true,
    ));
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn render_keeps_text_after_omitted_end_tags_of_other_elements() {
    let mut failures = mismatches(
        &[
            "<li hidden><p hidden>x</li>rest",
            "<dl><dd hidden><p hidden>x</dd></dl>rest",
            "<ul><li hidden><p hidden>x</li><li>rest</li></ul>",
            "<table><tr><td hidden><p hidden>x</td><td>rest</td></tr></table>",
        ],
        &FORMATS,
        "rest",
        true,
    );
    failures.extend(mismatches(
        &[
            "<svg><desc><x hidden/>SECRET",
            "<table><td hidden>a</tr><div hidden>b</td>SECRET",
        ],
        &FORMATS,
        "SECRET",
        false,
    ));
    // As HTML the form end tag closes the hidden option; the Markdown heading changes that.
    let ruby = ["x\n\n<ruby><form>a</h3><option hidden>b</form>SECRET\n==="];
    failures.extend(mismatches(&ruby, &[DocFormat::Html], "SECRET", true));
    failures.extend(mismatches(&ruby, &[DocFormat::Markdown], "SECRET", false));
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
