//! Holdout for #2616.

#![expect(clippy::expect_used, reason = "test code")]

use deps_core::library_docs::{DocFormat, Readme, ReadmeScope, ReleaseDocs, render};

fn content(raw: &str, format: DocFormat) -> String {
    let docs = ReleaseDocs::new(Readme::Text {
        raw: raw.to_owned(),
        format,
        scope: ReadmeScope::Release,
    });
    render(&docs, None)
        .expect("first section")
        .content
        .unwrap_or_default()
}

#[test]
fn render_holdout_hidden_shapes_are_removed() {
    let mut leaks = Vec::new();
    for shape in [
        "<div hidden><textarea></div></textarea>SECRET</div>",
        "<div hidden><style></div></style>SECRET</div>",
        "<span hidden><marquee></span>SECRET",
        "<span hidden><template></span>SECRET",
        "<span hidden><select></span>SECRET",
        "<table><tr hidden><td><table></tr>SECRET",
        "<div hidden><b><div></b></div>SECRET</div>",
        "<div hidden><p><div></p></div>SECRET</div>",
        "<div hidden><td><div></td></div>SECRET</div>",
        "<div/hidden>SECRET</div>",
        "<div\rhidden>SECRET</div>",
    ] {
        for format in [DocFormat::Html, DocFormat::Markdown] {
            if content(shape, format).contains("SECRET") {
                leaks.push(format!("{format:?}: {shape:?}"));
            }
        }
    }
    assert!(
        leaks.is_empty(),
        "hidden text returned:\n{}",
        leaks.join("\n")
    );
}

#[test]
fn render_holdout_keeps_text_after_hidden_element() {
    for format in [DocFormat::Html, DocFormat::Markdown] {
        for shape in [
            "<div hidden>x</div>visible",
            "<ul hidden><li><p>x</ul>visible",
            "<div title=a\"b hidden>x</div>visible",
        ] {
            assert!(
                content(shape, format).contains("visible"),
                "{format:?}: {shape:?}"
            );
        }
    }
}
