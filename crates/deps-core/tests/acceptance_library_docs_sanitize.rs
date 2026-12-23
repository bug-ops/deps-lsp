//! Acceptance tests (tester-owned) for #2616: the README sanitiser removes what a browser hides.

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

#[track_caller]
fn assert_hidden(shapes: &[&str], formats: &[DocFormat]) {
    let leaks: Vec<String> = shapes
        .iter()
        .flat_map(|shape| formats.iter().map(move |format| (shape, *format)))
        .filter(|(shape, format)| content(shape, *format).contains("SECRET"))
        .map(|(shape, format)| format!("{format:?}: {shape:?}"))
        .collect();
    assert!(
        leaks.is_empty(),
        "hidden text returned:\n{}",
        leaks.join("\n")
    );
}

#[test]
fn render_removes_hidden_element_with_form_feed_or_odd_attributes() {
    assert_hidden(
        &[
            "<div\u{c}hidden>SECRET</div>",
            "<div a\"b hidden>SECRET</div>",
            "<div a= \"x>y\" hidden>SECRET</div>",
            "<div a=b=\"c hidden>SECRET</div>",
        ],
        &FORMATS,
    );
}

#[test]
fn render_removes_hidden_element_with_colon_or_underscore_name() {
    assert_hidden(
        &["<a:b hidden>SECRET</a:b>", "<a_b hidden>SECRET</a_b>"],
        &FORMATS,
    );
}

#[test]
fn render_ignores_end_tags_inside_raw_text_elements() {
    assert_hidden(
        &[
            "<div hidden><script>\"</div>\"</script>SECRET</div>",
            "<div hidden><noscript></div></noscript>SECRET</div>",
            "<div hidden><plaintext></div>SECRET",
        ],
        &FORMATS,
    );
}

#[test]
fn render_keeps_skipping_past_an_end_tag_behind_a_blocker() {
    assert_hidden(
        &[
            "<span hidden><p></span>SECRET</p></span>",
            "<th hidden></li><dd hidden></th>SECRET",
            "<svg><dt hidden></svg> SECRET",
            "<span hidden><dd hidden></span> SECRET",
            "<li hidden><ul></li>SECRET",
            "<p hidden><button></p>SECRET",
            "<table><tr><td hidden><table></td>SECRET",
            "<span hidden><button></span>SECRET",
            "<span hidden><object></span>SECRET",
            "<span hidden><svg><foreignObject></span>SECRET",
            "<div hidden><select></div>SECRET",
        ],
        &FORMATS,
    );
}

/// Critic M10: an inner end tag removes at most its own element.
#[test]
fn render_inner_end_tag_does_not_close_the_elements_above_it() {
    assert_hidden(
        &[
            "<div hidden><p><div></p></div>SECRET</div>",
            "<div hidden><span><div></span></div>SECRET</div>",
            "<div hidden><form><div></form></div>SECRET</div>",
            "<div hidden><tr><div></tr></div>SECRET</div>",
            "<span hidden><form><span></form></span>SECRET</span>",
        ],
        &FORMATS,
    );
}

#[test]
fn render_markdown_code_span_does_not_end_or_hide_an_element() {
    assert_hidden(
        &[
            "a <span hidden>x `</span>` SECRET</span>",
            "<li>`<li hidden>`SECRET",
        ],
        &[DocFormat::Markdown],
    );
}

#[test]
fn render_keeps_text_after_a_hidden_element_without_a_blocker() {
    for shape in [
        "<div hidden><p>x</div>visible",
        "<ul hidden><li>x</ul>visible",
        "<span hidden><unknown>x</span>visible",
    ] {
        for format in FORMATS {
            let text = content(shape, format);
            assert!(text.contains("visible"), "{format:?}: {shape:?}: {text:?}");
        }
    }
}
