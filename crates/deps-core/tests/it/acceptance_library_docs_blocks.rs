//! Acceptance tests (tester-owned) for #2648: the Markdown README sanitiser knows the block and
//! link structure around raw HTML, so it returns what a browser shows.

#![expect(clippy::expect_used, reason = "test code")]

use deps_core::library_docs::{DocFormat, Readme, ReadmeScope, ReleaseDocs, render};

fn content(raw: &str) -> String {
    let docs = ReleaseDocs::new(Readme::Text {
        raw: raw.to_owned(),
        format: DocFormat::Markdown,
        scope: ReadmeScope::Release,
    });
    let rendered = render(&docs, None).expect("first section");
    rendered.content.unwrap_or_default()
}

#[track_caller]
fn assert_shown(needle: &str, shapes: &[&str]) {
    let lost: Vec<&&str> = shapes
        .iter()
        .filter(|shape| !content(shape).contains(needle))
        .collect();
    assert!(lost.is_empty(), "{needle} was removed from: {lost:#?}");
}

#[track_caller]
fn assert_hidden(needle: &str, shapes: &[&str]) {
    let returned: Vec<&&str> = shapes
        .iter()
        .filter(|shape| content(shape).contains(needle))
        .collect();
    assert!(
        returned.is_empty(),
        "{needle} was returned from: {returned:#?}"
    );
}

#[test]
fn render_markdown_list_item_and_quote_keep_text_after_omitted_end_tags() {
    assert_shown(
        "AFTER",
        &[
            "- <li hidden><p hidden>x</li>AFTER",
            "1. item\n\n   <li hidden><p hidden>x</li>AFTER",
            "> <li hidden><p hidden>x</li>AFTER",
            "> - <li hidden><p hidden>x</li>AFTER",
        ],
    );
}

#[test]
fn render_markdown_keeps_text_after_omitted_end_tags_across_lines_and_columns() {
    assert_shown(
        "AFTER",
        &[
            "<li hidden><p hidden>x\n</li>AFTER",
            "  <li hidden><p hidden>x</li>AFTER",
            "lead <li hidden><p hidden>x</li>AFTER",
        ],
    );
}

#[test]
fn render_markdown_containers_keep_hidden_text_removed() {
    // Passes today only for some shapes; none may ever reveal SECRET.
    assert_shown("AFTER", &["- <li hidden><p hidden>x</li>AFTER"]);
    assert_hidden(
        "SECRET",
        &[
            "- <p hidden>a<div hidden>b</p>SECRET</div>",
            "> <p hidden>a<summary hidden>b</p>SECRET",
            "- <h1 hidden>a</h2><p hidden>b</h1>SECRET</p>",
            "> <table><td hidden>a</tr><p hidden>b</td>SECRET",
        ],
    );
}

#[test]
fn render_markdown_link_destination_and_title_are_not_tags() {
    assert_shown(
        "AFTER",
        &[
            "[x](<script>) AFTER",
            "[x](<noscript>)\n\nAFTER",
            "[a]: /u \"<script>\"\n\n[a]\n\nAFTER",
            "[a]: <noscript>\n\n[a]\n\nAFTER",
        ],
    );
    // A bracket that forms no link leaves a real tag.
    assert_hidden("SECRET", &["[x](<script> SECRET", "[x](y)<script>SECRET"]);
}

#[test]
fn render_markdown_unquoted_attribute_and_odd_name_are_one_token() {
    assert_shown(
        "AFTER",
        &[
            "<div title=<script>>AFTER</div>",
            "<div data<script>=1>AFTER</div>",
        ],
    );
    assert_hidden("SECRET", &["<a title=x><script>SECRET"]);
}

#[test]
fn render_markdown_form_with_formatting_elements_keeps_following_text() {
    assert_shown(
        "AFTER",
        &[
            "<b>x</b>\n<form><p hidden></form>AFTER",
            "<form><a href=\"https://a.example\">x</a><p hidden></form>AFTER",
        ],
    );
}

#[test]
fn render_markdown_several_tables_in_a_table_part_keep_following_text() {
    assert_shown(
        "AFTER",
        &[
            "<table><tr hidden><td><table></table><table></table></tr></table>AFTER",
            "<table><tr><td hidden><table></table><table></table></td></tr></table>\n\nAFTER",
        ],
    );
}
