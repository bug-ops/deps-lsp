//! Holdout acceptance tests (tester-owned) for #2648.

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

#[test]
fn render_markdown_more_containers_keep_text_after_omitted_end_tags() {
    for shape in [
        "> > <li hidden><p hidden>x</li>AFTER",
        "- a\n  - <li hidden><p hidden>x</li>AFTER",
        "- a\n\n<li hidden><p hidden>x</li>AFTER",
        "<li hidden><p hidden>x</li>AFTER\n===",
        "[t](<noscript> \"n\") AFTER",
        "![i](<script>)AFTER",
    ] {
        assert!(content(shape).contains("AFTER"), "{shape:?}");
    }
}

/// Guard, passes before the change: in a paragraph CommonMark does not read these as one tag, so the script is real.
#[test]
fn render_markdown_doubtful_shapes_stay_removed() {
    for shape in [
        "lead <a title=<script>>SECRET",
        "\\[x](<script> SECRET",
        "`[x](`<script>SECRET",
        "- item\n\n<script>\n\nSECRET",
        "> <template>\n> SECRET",
    ] {
        assert!(!content(shape).contains("SECRET"), "{shape:?}");
    }
}

/// Guard, passes before the change: NFR-SEC-003.
#[test]
fn render_markdown_deep_nesting_stays_linear() {
    let count = 20_000;
    for raw in [
        "> ".repeat(count) + "<p hidden>x",
        "[".repeat(count) + &"](<script>)".repeat(count),
        (0..2_000)
            .map(|n| " ".repeat(n % 200) + "- <li hidden>x\n")
            .collect(),
    ] {
        let started = std::time::Instant::now();
        let _ = content(&raw);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(8),
            "{} bytes took too long",
            raw.len()
        );
    }
}
