//! Removal of everything in publisher text that a human reader would not see, or that a client
//! could load on its own (NFR-SEC-002).

mod blocks;
mod html;
mod markdown;
mod neutralize;
mod rst;
mod tree;

use std::borrow::Cow;

pub(crate) use markdown::fence;

use super::DocFormat;
use crate::redact::is_invisible;

/// What sanitisation took out of a text.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct RemovedContent {
    /// Invisible, control and bidirectional characters, and terminal escape sequences.
    pub characters: usize,
    /// HTML and reStructuredText comments.
    pub comments: usize,
    /// Scripts, styles, embedded objects and hidden elements or directives.
    pub elements: usize,
    /// Images and other auto-loading references.
    pub images: usize,
    /// Links that are not plain `https`, and `data:`/`javascript:` URIs.
    pub links: usize,
}

impl RemovedContent {
    /// Whether nothing was removed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// Adds `other`'s counts to these.
    pub const fn add(&mut self, other: Self) {
        self.characters += other.characters;
        self.comments += other.comments;
        self.elements += other.elements;
        self.images += other.images;
        self.links += other.links;
    }
}

/// Publisher text that has been through [`sanitize`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Sanitized {
    text: String,
    removed: RemovedContent,
}

impl Sanitized {
    /// The sanitised text.
    #[must_use]
    pub(crate) fn text(&self) -> &str {
        &self.text
    }

    /// What was taken out.
    #[must_use]
    pub(crate) const fn removed(&self) -> RemovedContent {
        self.removed
    }
}

/// Sanitises `raw`, written in `format`.
#[must_use]
pub(crate) fn sanitize(raw: &str, format: DocFormat) -> Sanitized {
    let mut removed = RemovedContent::default();
    // HTML and Markdown are parsed as written, so that they are read as a renderer reads them.
    let text = match format {
        DocFormat::Markdown => Cow::Borrowed(raw),
        DocFormat::Html => Cow::Owned(html::to_text(raw, &mut removed)),
        DocFormat::Rst => {
            let visible = clean_chars(raw, &mut removed);
            Cow::Owned(rst::filter(&visible, &mut removed))
        }
        DocFormat::Plain => clean_chars(raw, &mut removed),
    };
    // A client may render any format as Markdown, so none may keep what a reader would not see.
    let text = html::filter_markdown(&text, format, &mut removed);
    let text = if format == DocFormat::Markdown {
        html::decode_hiding_entities(&text)
    } else {
        Cow::Borrowed(text.as_str())
    };
    let text = clean_chars(&text, &mut removed);
    let text = markdown::strip_images(&text, &mut removed);
    let text = markdown::filter_links(&text, &mut removed);
    let text = strip_active_uris(&text, &mut removed);
    let text = clean_chars(&text, &mut removed);
    // Last, so no later removal can join what it keeps apart. Leading blanks stay: they make a
    // first line code.
    let text = neutralize::neutralize(text.trim_start_matches('\n').trim_end(), &mut removed);
    Sanitized { text, removed }
}

fn is_hidden_char(c: char) -> bool {
    // Most text is ASCII, which needs no category lookup.
    if c.is_ascii() {
        return c.is_ascii_control() && c != '\n' && c != '\t';
    }
    is_invisible(c)
        || matches!(
            c,
            '\u{FE00}'..='\u{FE0F}'
                | '\u{E0100}'..='\u{E01EF}'
                | '\u{034F}'
                | '\u{115F}'
                | '\u{1160}'
                | '\u{3164}'
                | '\u{FFA0}'
                | '\u{2800}'
        )
}

fn clean_chars<'a>(raw: &'a str, removed: &mut RemovedContent) -> Cow<'a, str> {
    if !raw.chars().any(is_hidden_char) {
        return Cow::Borrowed(raw);
    }
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\r' => {
                if chars.peek() != Some(&'\n') {
                    out.push('\n');
                }
            }
            '\u{1b}' => {
                removed.characters += 1;
                match chars.peek() {
                    // CSI: parameters up to a final byte.
                    Some('[') => {
                        chars.next();
                        while let Some(next) = chars.next_if(|c| !matches!(c, '\n')) {
                            if matches!(next, '\u{40}'..='\u{7e}') {
                                break;
                            }
                        }
                    }
                    // OSC: up to BEL or ESC \.
                    Some(']') => {
                        chars.next();
                        while let Some(next) = chars.next_if(|c| !matches!(c, '\n')) {
                            if next == '\u{7}'
                                || (next == '\u{1b}' && chars.next_if_eq(&'\\').is_some())
                            {
                                break;
                            }
                        }
                    }
                    _ => {}
                }
            }
            // A browser separates attributes with it, so dropping it would join two of them.
            '\u{c}' => {
                removed.characters += 1;
                out.push(' ');
            }
            c if is_hidden_char(c) => removed.characters += 1,
            c => out.push(c),
        }
    }
    Cow::Owned(out)
}

/// Drops `javascript:`, `vbscript:` and `data:` URIs that survive as plain text.
#[expect(
    clippy::string_slice,
    reason = "bounds are ASCII positions or come from char-boundary searches"
)]
fn strip_active_uris(text: &str, removed: &mut RemovedContent) -> String {
    let lower = text.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut copied = 0;
    // End of the current token and the last `/;,` in it, found once per token: rescanning the
    // tail from every `:` is quadratic.
    let mut token_end = 0;
    let mut last_separator = None;
    for (start, _) in lower.match_indices(':') {
        let scheme = ["javascript", "vbscript", "data", "file"]
            .into_iter()
            .find(|scheme| {
                start >= scheme.len()
                    && bytes.get(start - scheme.len()..start) == Some(scheme.as_bytes())
            });
        let Some(scheme) = scheme else { continue };
        let from = start - scheme.len();
        let after_word = from
            .checked_sub(1)
            .and_then(|i| bytes.get(i))
            .is_some_and(u8::is_ascii_alphanumeric);
        if from < copied || after_word {
            continue;
        }
        if start >= token_end {
            let tail = &text[start + 1..];
            let length = tail
                .find(|c: char| c.is_whitespace() || matches!(c, '"' | '<' | '>' | '`'))
                .unwrap_or(tail.len());
            token_end = start + 1 + length;
            last_separator = tail[..length]
                .rfind(['/', ';', ','])
                .map(|at| start + 1 + at);
        }
        // `data:` and `file:` are also ordinary words before a colon.
        let active = token_end > start + 1
            && match scheme {
                "data" => last_separator.is_some_and(|at| at > start),
                "file" => bytes.get(start + 1) == Some(&b'/'),
                _ => true,
            };
        if active {
            out.push_str(&text[copied..from]);
            copied = token_end;
            removed.links += 1;
        }
    }
    out.push_str(&text[copied..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn clean(raw: &str, format: DocFormat) -> String {
        sanitize(raw, format).text().to_string()
    }

    #[test]
    fn markdown_removes_hidden_and_active_content() {
        let raw = "# T\r\n\r\nvis\u{200b}ible \u{1b}[31mred &#27;[32mg\u{fe0f}\u{3164}\n\
                   <!-- S1 --><script>S2</script><div hidden><div></div>S3</div>\n\
                   <span style=\"display: none\">S4</span>\n\
                   ![alt](https://e.example/l) <img src=\"https://e.example/m\">\n\
                   [js](javascript:alert(1)) [p](http://p.example/x) [ok](https://ok.example/d \"S5\")\n\
                   Vec<String> and HashMap<K, V> stay.\n\n## Second\n";
        let text = clean(raw, DocFormat::Markdown);
        for gone in [
            "S1",
            "S2",
            "S3",
            "S4",
            "S5",
            "e.example",
            "javascript",
            "p.example",
            "[31m",
            "[32m",
        ] {
            assert!(!text.contains(gone), "{gone}: {text}");
        }
        for kept in [
            "# T\n",
            "visible",
            "red g",
            "alt",
            "[ok](https://ok.example/d)",
            "Vec< String>",
            "HashMap< K, V>",
            "## Second",
        ] {
            assert!(text.contains(kept), "{kept}: {text}");
        }
    }

    /// #2636
    #[test]
    fn an_unclosed_script_in_prose_swallows_the_rest_of_the_document() {
        for raw in [
            "add a <script> tag\n\nSECRET",
            "add a <noscript> tag\n\nSECRET",
            "add a <script a<b> tag\n\nSECRET",
            "<div>\n`x` <script>\n</div>\n\nSECRET",
            "a \\\\<script> tag\n\nSECRET",
            "<textarea></textarea><script>SECRET",
            "<title><textarea></title><script>SECRET</textarea>",
            "see <a title=<script>> SECRET",
        ] {
            let text = clean(raw, DocFormat::Markdown);
            assert!(!text.contains("SECRET"), "{raw:?}: {text:?}");
        }
        for raw in [
            "<p><a b<c> <script>SECRET",
            r#"<!x <a b< x="><script>SECRET"#,
        ] {
            let text = clean(raw, DocFormat::Html);
            assert!(!text.contains("SECRET"), "{raw:?}: {text:?}");
        }
    }

    /// #2636: only markup a reader never sees as text is cut.
    #[test]
    fn a_script_a_reader_is_shown_does_not_swallow_the_document() {
        for (raw, format) in [
            ("add a `<script>` tag\n\nmore", DocFormat::Markdown),
            ("add a \\<script> tag\n\nmore", DocFormat::Markdown),
            ("add a \\\\\\<script> tag\n\nmore", DocFormat::Markdown),
            ("<textarea><script></textarea>more", DocFormat::Markdown),
            ("<textarea><script></textarea>more", DocFormat::Html),
            ("<title><script></title>more", DocFormat::Html),
            ("<xmp><noscript></xmp>more", DocFormat::Html),
            ("```\n<script>\n```\n\nmore", DocFormat::Markdown),
            (
                "<p>add a &lt;script&gt; tag</p><p>more</p>",
                DocFormat::Html,
            ),
            (
                r#"<p><a title="the <script> tag">docs</a></p><p>more</p>"#,
                DocFormat::Html,
            ),
            (
                r#"<p><a title="the <script> tag">docs</a></p><p>more</p>"#,
                DocFormat::Markdown,
            ),
            ("<img alt='a <noscript> tag'>more", DocFormat::Html),
            ("<img alt='a <noscript> tag'>more", DocFormat::Markdown),
            (
                "<p><a title=<script>>docs</a></p><p>more</p>",
                DocFormat::Html,
            ),
            ("<p><a b<script>docs</a></p><p>more</p>", DocFormat::Html),
            ("<p><a<noscript>docs</p><p>more</p>", DocFormat::Html),
            ("add a <script> tag\n\nmore", DocFormat::Rst),
            ("add a <script> tag\n\nmore", DocFormat::Plain),
        ] {
            let text = clean(raw, format);
            assert!(text.contains("more"), "{raw:?}: {text:?}");
        }
    }

    /// #2637: where an element may have ended or stayed open unseen, its end tag ends nothing.
    #[test]
    fn a_hidden_element_that_may_outlive_its_end_tag_stays_removed() {
        for raw in [
            "<button><li hidden>a<button></button><span hidden>b</li>SECRET</span>",
            "<button><dd hidden>a<button></button><span hidden>b</dd>SECRET</span>",
            "<button><h1 hidden>a<button></button><span hidden>b</h1>SECRET</span>",
            "<table><tr><h1 hidden>a<table></table><p hidden>b</h1>SECRET</p>",
            "<form>a<p><u><p hidden>b</form>SECRET",
            "<p><s></p><form><p hidden>b</form>SECRET",
            "<template><form>a<p hidden>b</form>SECRET",
            "<table><table><b></table><tr hidden>a<dt hidden></tr>SECRET",
            "<table><tr><table><u></table><td hidden><div hidden></td>SECRET",
        ] {
            for format in [DocFormat::Html, DocFormat::Markdown] {
                let text = clean(raw, format);
                assert!(!text.contains("SECRET"), "{raw:?} {format:?}: {text:?}");
            }
        }
    }

    /// #2637: Markdown opens and closes elements that are no tags in the text.
    #[test]
    fn a_block_of_markdown_keeps_the_hidden_element_removed() {
        for raw in [
            "<li hidden>\n\nnote\n\n<div hidden>\n\n- item</li>\n\nSECRET",
            "<li hidden>a<h2 hidden>b\n\n- </li>SECRET",
            "<svg><p hidden>a\n<option hidden>b\n</p>SECRET",
            "<dd><form>a<option hidden>b\n\n- </form>SECRET",
            "x\n\n<ruby><form>a</h3><option hidden>b</form>SECRET\n===",
        ] {
            let text = clean(raw, DocFormat::Markdown);
            assert!(!text.contains("SECRET"), "{raw:?}: {text:?}");
        }
    }

    /// Each `</form>` finds what it leaves open without reading every name.
    #[test]
    fn many_form_end_tags_over_many_names_stay_linear() {
        use crate::test_util::scaling::{ExpectedGrowth, assert_scaling};

        let text = assert_scaling(
            "form end tags over many names",
            ExpectedGrowth::Linearithmic,
            8_000,
            |count| {
                let names = (0..count).fold(String::new(), |mut names, i| {
                    names.push_str("<x");
                    names.push_str(&i.to_string());
                    names.push_str(" hidden>");
                    names
                });
                format!("<form>{names}{}SECRET", "</form>".repeat(count))
            },
            |raw| clean(raw, DocFormat::Html),
        );
        assert!(!text.contains("SECRET"), "{text:?}");
    }

    /// #2648: reading Markdown blocks and links removes no less where a renderer shows an end
    /// tag as text, or where a browser reads on past the removal.
    #[test]
    fn markdown_blocks_and_links_keep_hidden_text_removed() {
        for raw in [
            "x <span hidden>a \\</span> SECRET",
            "x <p hidden>a<a<script></p>\n\nSECRET",
        ] {
            let text = clean(raw, DocFormat::Markdown);
            assert!(!text.contains("SECRET"), "{raw:?}: {text:?}");
        }
    }

    /// #2648: a browser shows nothing after a `<template>` that nothing closes, whatever
    /// Markdown or HTML block holds it.
    #[test]
    fn an_unclosed_template_hides_all_that_follows() {
        for raw in [
            "<template>\n\nSECRET",
            "a <template> SECRET",
            "> <template>\n\nSECRET",
            "> a <template>\n> SECRET\n\nSECRET",
            "> <template>\n> </blockquote>\n\nSECRET",
            "- <template>\n- SECRET\n\nSECRET",
            "1. a<template>\n\n   b\n\nSECRET",
            "| <template> | SECRET |\n|---|---|\n\nSECRET",
            "a | b\n--|--\n<template> | SECRET\n\nSECRET",
            "# <template>\n\nSECRET",
            "<template>\n===\n\nSECRET",
            "*<template>* SECRET",
            "[a <template>](/u) SECRET",
            "> - <div><template></div>\n\nSECRET",
            "<div hidden><template></div>\n\nSECRET",
            "<template></template><template>\n\nSECRET",
            "<template>\n\nSECRET `</template>` SECRET",
            "<template>\n\n```\n</template>\n```\n\nSECRET",
        ] {
            let text = clean(raw, DocFormat::Markdown);
            assert!(!text.contains("SECRET"), "{raw:?}: {text:?}");
        }
        for raw in [
            "<p><template></p>SECRET",
            "<blockquote><template></blockquote>SECRET",
            "<table><tr><td><template></td></tr></table>SECRET",
            "<p hidden><template></p>SECRET",
            "<ul><li hidden><template></li><li>SECRET</li></ul>",
            "<table><tr><td hidden><template></td><td>SECRET</td></tr></table>",
            "<h1 hidden><template></h1>SECRET",
        ] {
            let text = clean(raw, DocFormat::Html);
            assert!(!text.contains("SECRET"), "{raw:?}: {text:?}");
            let text = clean(raw, DocFormat::Markdown);
            assert!(!text.contains("SECRET"), "{raw:?}: {text:?}");
        }
        for deep in ["> ".repeat(100), "- ".repeat(100)] {
            let raw = format!("{deep}<template>\n\nSECRET");
            let text = clean(&raw, DocFormat::Markdown);
            assert!(!text.contains("SECRET"), "{raw:?}: {text:?}");
        }
        for raw in [
            "`<template>`\n\nSHOWN",
            "> ```\n> <template>\n> ```\n\nSHOWN",
            "a \\<template> SHOWN",
            "[x](<template>) SHOWN",
            "> <template>x</template>\n\nSHOWN",
        ] {
            let text = clean(raw, DocFormat::Markdown);
            assert!(text.contains("SHOWN"), "{raw:?}: {text:?}");
        }
    }

    /// #2648: what a browser closes on its own around cells, tables and formatting elements
    /// keeps hidden text removed.
    #[test]
    fn a_cell_or_formatting_element_a_browser_closes_itself_keeps_hidden_text_removed() {
        for raw in [
            "<table><tr><td><b></td><table></table><td hidden><div hidden></td>SECRET",
            "<table><tr><td><i><b></td></b><table></table><td hidden><div hidden></td>SECRET",
            "<table><tr><td><b></td></b></td><table></table><td hidden><div hidden></td>SECRET",
            "<table><tr><td><div></td><table></table><td hidden><div hidden></td>SECRET",
            "<table><tr><td><col><table></table><td hidden><div hidden></td>SECRET",
            "<table><tr><td><td></td><table></table><td hidden><div hidden></td>SECRET",
            "<table><tr><td></tbody><table></table><td hidden><div hidden></td>SECRET",
            "<table><div><table></table><td hidden><div hidden></td>SECRET",
            "<table><tr><td>`</table>`<table></table><td hidden><div hidden></td>SECRET",
            "<p><b><p></p><form><p hidden>y</form>SECRET</b></p>",
            "[x](<script>) <span hidden><d</span>SECRET",
            "<div <script><span hidden><x</span>SECRET",
            "<div><t<script><span hidden><d</span>SECRET",
            "<span hidden>\n<d</span><t<script>SECRET",
            "<li hidden>\\</li>\n<p hidden></li>SECRET",
            "<form hidden><n\n</form><p hidden><n hidden></p>SECRET",
            "n<table hidden></<v hidden></table><n hidden>\n</table>SECRET",
            "<i hidden><i hidden><i hidden>\n><i hidden></i></i></i></i><li hidden><p hidden></li>SECRET",
            "<a><form hidden><dt hidden>*4*</form>SECRET",
            "<div><li hidden><p hidden>\n</li><span hidden>\n\n</span>SECRET",
        ] {
            let text = clean(raw, DocFormat::Markdown);
            assert!(!text.contains("SECRET"), "{raw:?}: {text:?}");
        }
    }

    /// #2648: sanitising stays linear in deeply nested containers and unclosed links.
    #[test]
    fn nested_containers_and_brackets_stay_linear() {
        use crate::test_util::scaling::{ExpectedGrowth, assert_scaling};

        type Shape = (&'static str, fn(usize) -> String);
        let shapes: [Shape; 9] = [
            ("list items on one line", |n| "- ".repeat(n)),
            ("quotes on one line", |n| "> ".repeat(n)),
            ("nested list, then blank lines", |n| {
                format!("{}a\n{}", "- ".repeat(n), "\n".repeat(n))
            }),
            ("nested quote, then lazy lines", |n| {
                format!("{}a\n{}", "> ".repeat(n), "b\n".repeat(n))
            }),
            ("nested footnotes, then lazy lines", |n| {
                format!("{}a\n{}", "[^a]: ".repeat(n), "b\n".repeat(n))
            }),
            ("opening brackets", |n| "[".repeat(n)),
            ("unclosed destinations", |n| "[a](".repeat(n)),
            ("nested images", |n| {
                format!("{}{}", "![".repeat(n), "](u)".repeat(n))
            }),
            ("nested emphasis", |n| {
                format!("{}a{}", "*a **".repeat(n), "** a*".repeat(n))
            }),
        ];
        for (label, shape) in shapes {
            assert_scaling(
                label,
                ExpectedGrowth::Linearithmic,
                8_000,
                |count| format!("<b>x</b>\n\n{}", shape(count)),
                |raw| clean(raw, DocFormat::Markdown),
            );
        }
    }

    /// #2605: an element HTML lets end without an end tag does not swallow what follows it.
    #[test]
    fn a_hidden_element_ends_where_a_browser_ends_it() {
        for (raw, format) in [
            (
                "intro\n\n<p hidden>S1\n\n## Usage\n\nimportant",
                DocFormat::Markdown,
            ),
            (
                "intro <p style=\"opacity: 0\">S1\n\n## Usage\n\nimportant</p>",
                DocFormat::Markdown,
            ),
            (
                "<p>intro</p><p hidden>S1<h2>Usage</h2>important",
                DocFormat::Html,
            ),
            (
                "intro<ul><li hidden>S1<ul><li>S2</ul><li>Usage</ul>important",
                DocFormat::Html,
            ),
            (
                "intro<div><p hidden>S1</div>Usage important",
                DocFormat::Html,
            ),
            (
                "intro<table><tr><td hidden>S1<td>Usage</table>important",
                DocFormat::Html,
            ),
        ] {
            let text = clean(raw, format);
            for gone in ["S1", "S2"] {
                assert!(!text.contains(gone), "{raw:?}: {text:?}");
            }
            for kept in ["intro", "Usage", "important"] {
                assert!(text.contains(kept), "{raw:?}: {text:?}");
            }
        }
    }

    #[test]
    fn a_hidden_element_without_an_implied_end_hides_the_rest() {
        for (raw, format) in [
            ("a\n\n<div hidden>S1\n\nS2", DocFormat::Markdown),
            // The blank line is followed by raw HTML, which stays inside the paragraph.
            (
                "a\n\n<p hidden>\n\n<span>\nS1\n</span>",
                DocFormat::Markdown,
            ),
            // A link definition is shown as nothing, so it starts no new block.
            (
                "a\n\n<p hidden>\n\n[x]: /y\n\n<span>\nS1\n</span>",
                DocFormat::Markdown,
            ),
            // Three spaces are not code, so this tag is one.
            ("<p hidden>x\n   <button>\n<div>S1</p>", DocFormat::Markdown),
            (
                "<dt hidden><dl></dt><dd hidden>x<li hidden></dl></dt>S1",
                DocFormat::Html,
            ),
            // A browser ends `<!-->` at once, so the button is open.
            ("<p hidden><!--><button>--><div>S1", DocFormat::Html),
            // Raw blocks to Markdown, comments to a browser.
            (
                "<![CDATA[>\n<p hidden>x\n\nS1</p>\n]]>",
                DocFormat::Markdown,
            ),
            ("<?x>\n<p hidden>x\n\nS1</p>\n?>", DocFormat::Markdown),
            // A form inside a form is ignored.
            ("<p>a<form><p hidden>x<form>S1", DocFormat::Html),
            // `</p>` does not reach through a list item.
            (
                "<dd hidden><p hidden><li hidden></p><dt hidden></dt>S1",
                DocFormat::Html,
            ),
            // To a browser this is one tag, `y`, that has `hidden`.
            ("<y\n<p hidden>\n<li>\nS1", DocFormat::Html),
            // An end tag inside what a browser reads as one tag ends nothing.
            ("<li hidden><y \n</li>\nS1", DocFormat::Html),
            // A `<td>` outside a table is ignored, and a hidden element inside stays hidden.
            (
                "<p hidden></li><td hidden><dd hidden></td><pre>S1",
                DocFormat::Html,
            ),
            ("<p hidden><b hidden><div>S1", DocFormat::Html),
            // An end tag nothing opened closes nothing.
            ("a<p hidden>S1</div>S2", DocFormat::Html),
            ("a<li hidden>S1</ul>S2", DocFormat::Html),
        ] {
            let text = clean(raw, format);
            assert!(!text.contains('S'), "{raw:?}: {text:?}");
        }
    }

    /// #2605: where the end a browser implies is not certain, the element stays hidden.
    #[test]
    fn an_uncertain_implied_end_keeps_hiding() {
        use DocFormat::{Html, Markdown};
        for (raw, format) in [
            // Lines that only look blank once decoded and cleaned.
            ("<p hidden>x\n&nbsp;\nSECRET</p>\n\nshown", Markdown),
            ("<p hidden>x\n\u{a0}\nSECRET</p>\n\nshown", Markdown),
            ("<p hidden>x\n\u{200b}\nSECRET</p>\n\nshown", Markdown),
            ("<p hidden>x\n&#32;\nSECRET</p>\n\nshown", Markdown),
            ("<p hidden>x&#10;&#10;SECRET</p>\n\nshown", Markdown),
            // Elements HTML does not look past for an open element.
            (
                "<p hidden>x<button><div>SECRET</div></button></p><p>shown",
                Html,
            ),
            ("<p hidden>x<object></p>SECRET</object></p><p>shown", Html),
            (
                "<p hidden>x<button>\n\nSECRET</button></p>\n\nshown",
                Markdown,
            ),
            (
                "<ul><li hidden>x<blockquote><li>SECRET</blockquote></ul><p>shown",
                Html,
            ),
            (
                "<dl><dd hidden>x<section><dd>SECRET</section></dl><p>shown",
                Html,
            ),
            // Containers that are not open around it, or not directly.
            ("<ul><li>a</ul><p hidden>x</li>SECRET</p><p>shown", Html),
            (
                "<div><object><p hidden>x</div>SECRET</p></object></div>shown",
                Html,
            ),
            ("<p>a</p><td><p hidden>x</td>SECRET</p><p>shown", Html),
            ("<p hidden>x</body>SECRET</p><p>shown", Html),
            // A raw block goes on through blank lines.
            (
                "<pre>\n<p hidden>x\n\nSECRET</p>\n</pre>\n\nshown",
                Markdown,
            ),
        ] {
            let text = clean(raw, format);
            assert!(!text.contains("SECRET"), "{raw:?}: {text:?}");
            assert!(text.contains("shown"), "{raw:?}: {text:?}");
        }
    }

    /// #2605: a tag shown as text, or an end tag a browser ignores, is no ground to imply an end.
    #[test]
    fn what_is_not_surely_open_implies_no_end() {
        use DocFormat::{Html, Markdown};
        for (raw, format) in [
            ("<table><ul></table><li hidden>x</ul>SECRET", Html),
            ("<table><ul></table>\n<li hidden>x\n</ul>\nSECRET", Markdown),
            ("\\<dl><dd hidden>x\n\n</dl>SECRET", Markdown),
            ("\\<dl>\n\n<dd hidden>x\n</dl>\nSECRET", Markdown),
            ("\\<ul>\n\n<li hidden>x\n</ul>\nSECRET", Markdown),
            ("`<ul>`\n\n<li hidden>x\n</ul>\nSECRET", Markdown),
            ("```\n<ul>\n```\n<li hidden>x\n</ul>\nSECRET", Markdown),
            ("\\<div>\n\n<p hidden>x\n</div>\nSECRET", Markdown),
            // To a browser `<y <ul>` is one tag.
            ("<y <ul>\n<li hidden>x</ul>SECRET", Html),
        ] {
            let text = clean(raw, format);
            assert!(!text.contains("SECRET"), "{raw:?}: {text:?}");
        }
    }

    #[test]
    fn text_a_browser_shows_is_kept() {
        use DocFormat::{Html, Markdown};
        for (raw, format) in [
            // `div` ends the paragraph in an HTML block, where neither a code span nor a
            // backslash keeps it from being a tag.
            ("<p hidden>x `<div>` shown</p>", Markdown),
            ("<p hidden>x \\<div> shown</p>", Markdown),
            ("<p hidden>x [a](/u \"<div>\") shown</p>", Markdown),
            // `div` ends a hidden paragraph, and so does the paragraph Markdown makes of
            // the next text.
            ("<p hidden>x<div>shown<span hidden>y</span>", Html),
            (
                "<p hidden>x\n\nshown\n\n<i style=\"display:none\">y</i>",
                Markdown,
            ),
            ("<y\n<p hidden>\n\nshown", Markdown),
            // Outside a table these tags are ignored.
            ("<td hidden><th hidden></th>shown", Html),
            // `</section>` closes the `div` left open inside it.
            ("<div hidden><section><div></section></div>shown", Html),
            ("<div hidden><section><div></section></div>shown", Markdown),
            // With no delimiter row this is a paragraph, where the tag is inside a code span.
            ("| a ` | <i style=display:none> ` |\nshown", Markdown),
            // The content of `iframe` is text up to its end tag, whatever it looks like.
            ("<iframe/><div hidden></iframe>shown", Html),
            ("<div hidden><textarea><b x=\"</textarea></div>shown", Html),
            // In an HTML block a code span is markup, so its end tag is one.
            ("<p hidden>x `</p>` shown</p>", Markdown),
            (
                "<div>\n<span hidden><div>`</div>`<p></div></span>shown",
                Markdown,
            ),
            // The second fence opens a block that holds the tag as code.
            (
                "- a\n\n  ```\nb\n```\n<i style=display:none>\n```\nshown",
                Markdown,
            ),
            // A table start tag ends the table it is written in.
            ("<table hidden><table></table>shown", Html),
            ("<table hidden><table></table>shown", Markdown),
        ] {
            let text = clean(raw, format);
            assert!(text.contains("shown"), "{format:?} {raw:?}: {text:?}");
        }
        // `dialog` ends the paragraph and takes what follows it.
        let text = clean("mentions <dialog> in prose, unseen", Markdown);
        assert_eq!(text, "mentions");
    }

    /// #2605: HTML ignores the `/` of `<div/>`, so the element is open.
    #[test]
    fn a_self_closing_tag_hides_as_a_start_tag_does() {
        for format in [DocFormat::Html, DocFormat::Markdown] {
            for raw in [
                "<div hidden/>SECRET</div><p>shown</p>",
                "<div hidden />SECRET</div><p>shown</p>",
                "<div hidden>a<div/>b</div>SECRET</div><p>shown</p>",
                "<span style=\"display:none\"/>SECRET</span> shown",
            ] {
                let text = clean(raw, format);
                assert!(!text.contains("SECRET"), "{raw:?}: {text:?}");
                assert!(text.contains("shown"), "{raw:?}: {text:?}");
            }
            // Its end tag is not trusted past another element that hides.
            for raw in [
                "<th hidden/></li><dd hidden></th>SECRET",
                "<dd hidden/>x<dt hidden></dd>SECRET",
            ] {
                let text = clean(raw, format);
                assert!(!text.contains("SECRET"), "{raw:?}: {text:?}");
            }
            // Foreign elements do close themselves.
            for raw in ["<svg hidden/>shown", "<math hidden />shown"] {
                let text = clean(raw, format);
                assert!(text.contains("shown"), "{raw:?}: {text:?}");
            }
        }
    }

    #[test]
    fn a_certain_implied_end_past_inline_elements_is_taken() {
        for (raw, format) in [
            ("<p hidden><b>S1</p>shown", DocFormat::Html),
            ("<p hidden><span>S1<div>shown</div>", DocFormat::Html),
            ("<ul><li hidden><p>S1</li><li>shown</ul>", DocFormat::Html),
            ("<ul>\n<li hidden>S1\n<li>shown\n</ul>", DocFormat::Markdown),
            // To a browser `<y <div>` is one tag, so `</p>` still ends the paragraph.
            ("<p hidden>x<y\n<div>\nS1</p>\n\nshown", DocFormat::Markdown),
            ("<p hidden>x</y <div>\nS1</p>\n\nshown", DocFormat::Markdown),
        ] {
            let text = clean(raw, format);
            assert!(!text.contains("S1"), "{raw:?}: {text:?}");
            assert!(text.contains("shown"), "{raw:?}: {text:?}");
        }
    }

    /// #2605: what a browser does not show by default is hidden too.
    #[test]
    fn content_hidden_by_default_is_removed() {
        for raw in [
            "a <dialog>S1</dialog> b",
            "a <datalist><option>S1</option></datalist> b",
            "a <div popover>S1</div> b",
            "a <span style=\"font-size: 0px\">S1</span> b",
            "a <span style=\"color:red;opacity:0.0 !important\">S1</span> b",
            "a <span style=\"opacity:-1\">S1</span> b",
            "a <span style=\"opacity:/**/0\">S1</span> b",
            "a <span style=\"font:0/0 a\">S1</span> b",
            "a <span style=\"font: italic 100 0px / 2 serif\">S1</span> b",
            "a <span style=\"font-family:'/*';display:none\">S1</span> b",
        ] {
            let text = clean(raw, DocFormat::Markdown);
            assert!(!text.contains("S1") && text.contains('b'), "{raw}: {text}");
        }
        for raw in [
            "<dialog open>shown</dialog>",
            "<span style=\"font-size:0.8em\">shown</span>",
            "<span style=\"opacity:0.5\">shown</span>",
            "<span style=\"font:12px/0 serif\">shown</span>",
            "<span style=\"font:bold 1em/1.5 serif\">shown</span>",
            "<span style=\"/* opacity:0 */color:red\">shown</span>",
        ] {
            let text = clean(raw, DocFormat::Markdown);
            assert!(text.contains("shown"), "{raw}: {text}");
        }
        assert_eq!(
            clean("<dialog open>shown</dialog>", DocFormat::Markdown),
            "shown"
        );
    }

    /// #2605: a known tag left without attributes carries nothing.
    #[test]
    fn bare_known_tags_leave_no_noise() {
        let raw = "<a name=\"top\"></a>\n<p align=\"center\">one<br>two <b>bold</b></p>";
        assert_eq!(clean(raw, DocFormat::Markdown), "one two bold", "{raw}");
        // Written like a type parameter, so it may be text.
        assert_eq!(
            clean("Vec<S> and <s>old</s>", DocFormat::Markdown),
            "Vec< S> and old"
        );
    }

    /// #2605: `aria-hidden` hides nothing from the eye, so `<i aria-hidden="true"/>`, written as
    /// an empty icon, takes no text with it.
    #[test]
    fn a_self_closing_tag_hidden_only_from_screen_readers_takes_nothing_with_it() {
        for format in [DocFormat::Html, DocFormat::Markdown] {
            for raw in [
                "<i class=\"fa\" aria-hidden=\"true\"/> shown",
                "<div aria-hidden=\"TRUE\" /><p>shown</p>",
                "<i aria-hidden=\"true\"/>\n<ul>\n<li hidden>SECRET\n<li>shown\n</ul>",
                "<a hidden/><i aria-hidden=\"true\"/>SECRET</a> shown",
                "<i aria-hidden=\"true\">SECRET</i> shown",
            ] {
                let text = clean(raw, format);
                assert!(!text.contains("SECRET"), "{raw:?}: {text:?}");
                assert!(text.contains("shown"), "{raw:?}: {text:?}");
            }
            for raw in [
                "<i aria-hidden=\"true\" hidden/>SECRET",
                "<i aria-hidden=\"true\" style=\"display:none\"/>SECRET",
                "<div aria-hidden=\"true\" popover />SECRET",
            ] {
                let text = clean(raw, format);
                assert!(!text.contains("SECRET"), "{raw:?}: {text:?}");
            }
        }
    }

    /// #2605: a tag that changes what the text means stays.
    #[test]
    fn tags_that_carry_meaning_are_kept() {
        for (raw, expected) in [
            (
                "2<sup>32</sup> H<sub>2</sub>O",
                "2< sup>32< /sup> H< sub>2< /sub>O",
            ),
            (
                "<del>old</del> <code class=\"x\">new</code>",
                "< del>old< /del> < code>new< /code>",
            ),
            ("<pre lang=\"sh\">\n# x\n</pre>", "< pre>\n# x\n< /pre>"),
        ] {
            assert_eq!(clean(raw, DocFormat::Markdown), expected, "{raw}");
        }
    }

    /// #2605: a renderer that links plain URLs makes no link with credentials.
    #[test]
    fn a_bare_url_with_credentials_is_split() {
        for (raw, expected) in [
            (
                "see https://github.com@evil.example/p",
                "see https://github.com @evil.example/p",
            ),
            (
                "git+HTTPS://u:p@evil.example",
                "git+HTTPS://u:p @evil.example",
            ),
            (
                "www.github.com@evil.example/p",
                "www.github.com @evil.example/p",
            ),
            (
                "http://https://u@evil.example",
                "http://https://u @evil.example",
            ),
        ] {
            assert_eq!(clean(raw, DocFormat::Plain), expected, "{raw}");
        }
        assert_eq!(
            clean("https://github.com&#64;evil.example", DocFormat::Plain),
            "https://github.com &#64;evil.example"
        );
        for untouched in [
            "https://ok.example/a@b?c=d&e",
            "mail me@ok.example",
            "git@github.com:a/b.git",
        ] {
            assert_eq!(clean(untouched, DocFormat::Markdown), untouched);
        }
    }

    #[test]
    fn link_syntax_inside_code_is_left_alone() {
        let raw = "`a[0](x.y)`\n```js\nh[n](e.v)\n```\n";
        assert_eq!(clean(raw, DocFormat::Markdown), raw.trim());
    }

    #[test]
    fn rst_removes_comments_images_and_unsafe_targets() {
        let raw = "T\n=\n\n.. S1\n   S2\n\n.. image:: https://e.example/l\n\n.. |a| image:: x\n\n\
                   .. raw:: html\n\n   S3\n\n.. _n: http://p.example\n\n\
                   See `docs <http://p.example/x>`_ and `good <https://ok.example/d>`_.\n\n\
                   .. code-block:: python\n\n   print()\n";
        let text = clean(raw, DocFormat::Rst);
        for gone in ["S1", "S2", "S3", "e.example", "p.example"] {
            assert!(!text.contains(gone), "{gone}: {text}");
        }
        for kept in ["https://ok.example/d", "print()", "code-block", "docs"] {
            assert!(text.contains(kept), "{kept}: {text}");
        }
    }

    #[test]
    fn html_becomes_text_with_headings() {
        let raw = "<h1>Widget</h1><!-- S1 --><style>S2</style><div hidden>S3</div>\
                   <p>shown &amp; kept &lt;T&gt;</p><img src=\"https://e.example/l\">\
                   <a href=\"javascript:alert(1)\">click</a>";
        let text = clean(raw, DocFormat::Html);
        for gone in ["S1", "S2", "S3", "e.example", "javascript", "<p>", "<h1>"] {
            assert!(!text.contains(gone), "{gone}: {text}");
        }
        assert!(text.starts_with("# Widget"), "{text}");
        assert!(
            text.contains("shown & kept < T>") && text.contains("click"),
            "{text}"
        );
    }

    #[test]
    fn sanitising_is_idempotent() {
        let once = clean("x data:text/html,abc y [a](b)\u{202e}", DocFormat::Markdown);
        assert_eq!(clean(&once, DocFormat::Markdown), once);
    }

    /// Returns only if the sanitizer finishes `raw` in both formats before the test runner kills
    /// it. One test per input keeps each under that limit on a loaded machine.
    fn sanitize_hostile(raw: &str) {
        let _ = sanitize(raw, DocFormat::Markdown);
        let _ = sanitize(raw, DocFormat::Html);
    }

    #[test]
    fn hostile_unterminated_attribute_values_finish() {
        sanitize_hostile(&"<a x=\"".repeat(100_000));
    }

    #[test]
    fn hostile_unterminated_brackets_finish() {
        sanitize_hostile(&"[".repeat(200_000));
    }

    #[test]
    fn hostile_nested_hidden_elements_finish() {
        sanitize_hostile(&"<div hidden>".repeat(50_000));
    }

    #[test]
    fn hostile_unterminated_comments_finish() {
        sanitize_hostile(&"<!--".repeat(100_000));
    }

    #[test]
    fn hostile_comment_openers_in_code_finish() {
        sanitize_hostile(&format!("```{}", "\n<!--".repeat(100_000)));
    }

    // Split by format: the two together come close to the limit on their own.
    #[test]
    fn hostile_data_prefixes_finish_as_markdown() {
        let _ = sanitize(&"data:".repeat(800_000), DocFormat::Markdown);
    }

    #[test]
    fn hostile_data_prefixes_finish_as_html() {
        let _ = sanitize(&"data:".repeat(800_000), DocFormat::Html);
    }

    /// Each format of `raw` with `SECRET` in it, hidden from a browser, loses it.
    #[track_caller]
    fn assert_secret_removed(shapes: &[&str], formats: &[DocFormat]) {
        for raw in shapes {
            for &format in formats {
                let text = clean(raw, format);
                assert!(!text.contains("SECRET"), "{format:?} {raw:?}: {text:?}");
            }
        }
    }

    const RENDERED: [DocFormat; 2] = [DocFormat::Html, DocFormat::Markdown];

    /// #2616: a browser keeps `<` and `/` where a Markdown renderer or a lax reading ends the tag.
    #[test]
    fn a_tag_is_read_as_the_html_tokenizer_reads_it() {
        assert_secret_removed(
            &[
                "<a<b hidden>x</b>SECRET",
                "<div a<b hidden>x</b>SECRET</div>",
                "<svg hidden a=/>SECRET</svg>",
                "<svg a= x/ hidden>SECRET</svg>",
                "<div/hidden>SECRET</div>",
                "<div\rhidden>SECRET</div>",
                "<div x='>' hidden>SECRET</div>",
            ],
            &RENDERED,
        );
    }

    /// #2616: `<!--<script>` in a script makes the next `</script>` part of it.
    #[test]
    fn a_script_inside_a_hidden_element_ends_where_a_browser_ends_it() {
        assert_secret_removed(
            &[
                "<div hidden><script><!--<script></script></div>SECRET-->",
                "<div hidden><script><!--<SCRIPT ></script></div>SECRET</script></div>",
                "<div hidden><script><!--<script></script><script></script></div>SECRET",
            ],
            &RENDERED,
        );
        for raw in [
            "<div hidden><script><!--><script></script></div>shown",
            "<div hidden><script><!--<script>--></script></div>shown",
        ] {
            for format in RENDERED {
                assert!(clean(raw, format).contains("shown"), "{format:?} {raw:?}");
            }
        }
        // GitHub shows `script` as text, so the comment opener in it counts there.
        for raw in [
            "<div hidden><script>\"<!--\"</script></div>shown",
            "<div hidden><script><!--<script></script></script></div>shown",
        ] {
            assert!(clean(raw, DocFormat::Html).contains("shown"), "{raw:?}");
        }
    }

    /// A browser shows what follows these forms.
    #[test]
    fn a_form_end_tag_ends_the_removal_of_the_form() {
        for raw in [
            "<form><p>Mail<input></form>shown",
            "<form><select><option>a<option>b</select></form>shown",
            "<form><div>x</form>shown",
            "<form hidden><p>x</form>shown",
            "<form style=display:none><ul><li>a</ul></form>shown",
            "<form hidden><dl><dt>a<dd>b</dl></form>shown",
        ] {
            for format in RENDERED {
                assert!(clean(raw, format).contains("shown"), "{format:?} {raw:?}");
            }
        }
        assert_secret_removed(
            &[
                "<form hidden><div></form>SECRET",
                "<form><div hidden></form>SECRET",
                "<form hidden><ul><li>a</form>SECRET",
                "<form hidden><span></form>SECRET",
                "<form><template></form>SECRET",
                "<form><video></form>SECRET",
                "<form><svg></form>SECRET",
            ],
            &RENDERED,
        );
    }

    /// A tag shown as code is text: the removal it starts ends with its own end tag there.
    #[test]
    fn a_hidden_element_in_code_does_not_swallow_the_rest() {
        let elements = [
            "<script src=\"a.js\"></script>",
            "<div hidden>x</div>",
            "<form action=a></form>",
            "<template>x</template>",
            "<video src=a></video>",
            "<svg></svg>",
            "<dialog>x</dialog>",
        ];
        for element in elements {
            for raw in [
                format!("# T\n\n```html\n{element}\n```\n\nrest"),
                format!("# T\n\nExample:\n```html\n{element}\n```\nrest"),
                format!("# T\n\n~~~\n{element}\n~~~\n\nrest"),
                format!("- item\n\n  ```html\n  {element}\n  ```\n\nrest"),
                format!("> ```html\n> {element}\n> ```\n\nrest"),
                format!("# T\n\n    {element}\n\nrest"),
                format!("# T\n\n`{element}` and rest"),
                format!("- `{element}` rest"),
            ] {
                let text = clean(&raw, DocFormat::Markdown);
                assert!(text.ends_with("rest"), "{raw:?}: {text:?}");
            }
        }
    }

    #[test]
    fn a_removal_that_starts_in_code_does_not_outlive_it() {
        for opener in [
            "<div style=\"display:none\">",
            "<p hidden=\"\">",
            "<script src=a>",
        ] {
            for raw in [
                format!("# T\n\n```html\n{opener}\n```\n\nrest"),
                format!("Example:\n```\n{opener}\n<style>\n```\nrest"),
                format!("```\n```\n\n```\n{opener}\n<!--\n```\n\nrest"),
                format!("# T\n\n    {opener}\n\nrest"),
                format!("Use `{opener}` to hide, then rest"),
            ] {
                let text = clean(&raw, DocFormat::Markdown);
                assert!(text.ends_with("rest"), "{raw:?}: {text:?}");
            }
        }
        let text = clean(
            "`<dialog>` or `<video>`, rest </dialog></video>",
            DocFormat::Markdown,
        );
        assert!(text.contains("rest"), "{text:?}");
    }

    /// Where a renderer may not read the code as code, only the end tag ends the removal.
    #[test]
    fn a_removal_outlives_what_only_looks_like_code() {
        let opener = "<i style=display:none>";
        assert_secret_removed(
            &[
                &format!("<x a=\"<\">\n```\n{opener}\n```\nSECRET"),
                &format!("> ```\nx\n```\n\n```\n{opener}\n```\nSECRET"),
                &format!("``` a`\n```\n{opener}\n```js\n```\n{opener}\n```\nSECRET"),
                &format!("- a\n\n    {opener}\nSECRET"),
                &format!("- a\nb\n\n    {opener}\nSECRET"),
                &format!("x\n    {opener}\nSECRET"),
                &format!("a `b\n` {opener} ` SECRET"),
                &format!("<b a=\"`\">{opener}` SECRET"),
                &format!("\\` {opener} ` SECRET"),
                &format!("x {opener}`</i>` SECRET</i>"),
                &format!("![a](`) {opener} ` SECRET"),
                &format!("[a][`] {opener} ` SECRET\n\n[`]: https://example.com"),
            ],
            &[DocFormat::Markdown],
        );
    }

    /// #2616: what a browser reopens, moves out of its parent, or leaves open stays hidden.
    #[test]
    fn a_hidden_element_left_open_inside_outlives_the_end_tag() {
        assert_secret_removed(
            &[
                "<div hidden><b hidden></div>SECRET",
                "<math hidden><span hidden></math>SECRET",
                "<p hidden><div hidden></p>SECRET",
                "<p hidden><li hidden></p>SECRET",
                "<h1 hidden></h2><div hidden></h1>SECRET",
                "<h1><section hidden></h2><button hidden></section>SECRET",
                "<div><section hidden></div><button hidden></section>SECRET",
                "<div><section hidden></div><div hidden></section>SECRET",
                "<ul><section hidden></ul><div hidden></section>SECRET",
                "<form hidden><div></form>SECRET",
                "<table hidden><template></table>SECRET",
                "<div hidden><textarea></div></textarea>SECRET",
                "<div hidden><style></div></style>SECRET",
                "<div hidden><xmp></div></XMP >SECRET",
                "<div hidden><textarea></textarea x></div></div>ok<div hidden>SECRET",
                "<span hidden><marquee></span>SECRET",
                // Another start tag than the hidden one may have closed the outer element.
                "<p hidden><div></div><span hidden></p>SECRET",
                "<table><tr><td hidden><tbody hidden></td><tr><td>SECRET</table>",
            ],
            &RENDERED,
        );
    }

    /// #2616: an end tag a browser ignores may match what it has already closed, so it takes
    /// nothing above it out.
    #[test]
    fn an_end_tag_takes_out_only_what_is_surely_closed() {
        assert_secret_removed(
            &[
                "<span hidden><li>a<li>b</li><p></li></span>SECRET",
                "<span hidden><div><ul></div><p></ul></span>SECRET",
                "<span hidden><button><button></button><p></button></span>SECRET",
                "<span hidden><h1><h2></h2><p></h1></span>SECRET",
                "<span hidden><div><section></div><li></section></span>SECRET",
                "<span hidden><h1></h2><p></h1></span>SECRET",
                "<span hidden><body><li></body></span>SECRET",
                "<span hidden><td><li></td></span>SECRET",
                "<span hidden><svg><section><li></section></svg></span>SECRET",
                "<span hidden><select><select><li></select></span>SECRET",
                "<span hidden><div></div <x><p></div></span>SECRET",
                "<div hidden><p><div></p></div>SECRET</div>",
                "<div hidden><form><div></form></div>SECRET</div>",
                "<div hidden><tr><div></tr></div>SECRET</div>",
                "<div hidden><td><div></td></div>SECRET</div>",
                "<span hidden><form><span></form></span>SECRET</span>",
                "<h1 hidden><dl><h2></h1>SECRET",
            ],
            &RENDERED,
        );
    }

    /// #2616: with no blocker open, what follows the hidden element stays.
    #[test]
    fn a_hidden_element_without_a_blocker_keeps_what_follows() {
        for raw in [
            "<li hidden><p>x</li>shown",
            "<p hidden><b>x</p>shown",
            "<table hidden><tr><td>x</table>shown",
            "<td hidden>x</td>shown",
            "<table><tr><td hidden><div></div></td>shown</table>",
            "<div hidden><table><tr><td></table></div>shown",
            "<div hidden><ul><li></ul></div>shown",
            "<div hidden><svg><style/><title/></svg></div>shown",
            "<form hidden><input><label>x</label></form>shown",
            "<span hidden><ul><li>a<li>b</ul></span>shown",
        ] {
            for format in RENDERED {
                let text = clean(raw, format);
                assert!(text.contains("shown"), "{format:?} {raw:?}: {text:?}");
            }
        }
    }

    /// #2616: in an HTML block a code span is markup; in inline text it holds no tag.
    #[test]
    fn a_code_span_is_markup_only_in_an_html_block() {
        assert_secret_removed(
            &[
                "<li>`<li hidden>`SECRET",
                "- <li>`<li hidden>`SECRET",
                "> <div>\n> `<div hidden>`\n> SECRET",
                "<pre>\n\n`<span hidden>` SECRET",
                "<!--\n\n--> `<span hidden>` SECRET",
                "a\n\n<custom-tag>\n`<span hidden>` SECRET",
            ],
            &[DocFormat::Markdown],
        );
        for raw in [
            "a <span hidden>`<p>`</span> shown",
            "use `<span hidden>` shown",
            "<div hidden>\n    <span>x</span>\n    </div>\nshown",
            "```\n<div>\n```\nuse `<span hidden>` shown",
            "<div>\n\nuse `<span hidden>` shown",
        ] {
            let text = clean(raw, DocFormat::Markdown);
            assert!(text.contains("shown"), "{raw:?}: {text:?}");
        }
    }

    /// The scan's lookups of open elements and unread stretches stay linear.
    #[test]
    fn hostile_end_tags_and_unreadable_tags_finish() {
        for raw in [
            format!(
                "<x><div hidden>{}{}",
                "<a>".repeat(50_000),
                "</x>".repeat(50_000)
            ),
            format!(
                "<p hidden><div>{}{}",
                "<a>".repeat(50_000),
                "</p></li>".repeat(50_000)
            ),
            "<li hidden>\n</ul>".repeat(20_000),
            "<a,".repeat(100_000),
            format!(
                "<span hidden>{}{}",
                "<div>".repeat(20_000),
                "</span>".repeat(20_000)
            ),
            format!(
                "<form hidden>{}{}",
                (0..10_000).fold(String::new(), |mut names, i| {
                    names.push_str("<x");
                    names.push_str(&i.to_string());
                    names.push('>');
                    names
                }),
                "</form>".repeat(20_000)
            ),
            format!(
                "<div hidden><table>{}{}",
                "<p>".repeat(20_000),
                "</table><table>".repeat(20_000)
            ),
            format!("<div hidden><textarea>{}", "</".repeat(100_000)),
            format!("<div hidden>{}", "<textarea></textarea x=<>".repeat(20_000)),
            "<a ".repeat(50_000),
            "<a b=<".repeat(50_000),
            "<div>\n`x`\n".repeat(20_000),
            "1. ".repeat(50_000),
        ] {
            let _ = sanitize(&raw, DocFormat::Markdown);
            let _ = sanitize(&raw, DocFormat::Html);
        }
    }

    #[test]
    fn data_uris_are_judged_by_the_rest_of_their_token() {
        assert_eq!(clean("a data:x:y b", DocFormat::Plain), "a data:x:y b");
        assert_eq!(clean("a data:x:y/z b", DocFormat::Plain), "a  b");
        assert_eq!(clean("data: data:, end", DocFormat::Plain), "data:  end");
    }

    #[test]
    fn no_format_lets_an_image_or_comment_through() {
        for (raw, format) in [
            (
                "<p>&lt;img src=\"https://e.example/x\"&gt;</p>",
                DocFormat::Html,
            ),
            ("<p>![t](https://e.example/x)</p>", DocFormat::Html),
            ("<p>&lt;!-- e.example --&gt;</p>", DocFormat::Html),
            ("<p>&lt;!&#8203;-- e.example --&gt;</p>", DocFormat::Html),
            ("![t](https://e.example/x)", DocFormat::Rst),
            ("<img src=https://e.example/x>", DocFormat::Rst),
            ("![t](https://e.example/x)", DocFormat::Plain),
            (
                "<img src=\"https://e.example/x\"><!-- e.example -->",
                DocFormat::Plain,
            ),
        ] {
            let result = sanitize(raw, format);
            assert!(
                !result.text().contains("e.example"),
                "{raw}: {}",
                result.text()
            );
            assert!(!result.removed().is_empty(), "{raw}");
        }
    }

    /// Every bypass a reviewer found: none may leave something a renderer would load.
    const BYPASSES: &[&str] = &[
        "\\`![a](https://evil.example/p)`",
        "a `![x](https://evil.example/p)` b",
        "<https://ok/`> ![x](https://evil.example/p) `",
        "<<!---->img src=https://evil.example/p>",
        "<<!---->iframe src=https://evil.example/p>",
        "<<!---->video src=https://evil.example/p>",
        "<<!---->script>evil.example</script>",
        "<im<!-- -->g src=https://evil.example/p>",
        "<<script></script>img src=https://evil.example/p>",
        "``````\n x\n ``` foo\n ```\n ![a](https://evil.example/leak)",
        "\\\\`![a](https://evil.example/leak)\\\\`",
        "<div>\n```\n</div>\n\n![a](https://evil.example/leak)",
        "<img src=https://evil.example/x\"y>",
        "<x a \"<\" style=background:url(//evil.example)>",
        "[a](http://evil.example \"x(\")",
        "[a]:\nhttp://evil.example/p",
        "> [a]: http://evil.example/p",
        "![a][r]\n\n[r]: https://evil.example/p",
        "```\n![a](https://evil.example/p)\n<img src=https://evil.example/p>\n```",
        "![a [b](c) d](https://evil.example/p)",
        "[a](javascript&colon;alert(1))",
        "[a](//evil.example/p)",
        "<!\u{1b}]0;t\u{7}-- evil.example -->",
        "vbscript:msgbox file:///etc/passwd",
    ];

    /// What a renderer would load or run; deliberately independent of the implementation.
    fn assert_inert(text: &str, raw: &str) {
        let lower = text.to_ascii_lowercase();
        for live in [
            "![",
            "](http:",
            "](//",
            "](javascript:",
            "]:",
            "vbscript:",
            "file:/",
        ] {
            assert!(!lower.contains(live), "{live} from {raw:?}: {text:?}");
        }
        // Nothing that can start a tag survives.
        for (at, _) in lower.match_indices('<') {
            let next = lower.get(at + 1..).and_then(|after| after.chars().next());
            assert!(
                !next.is_some_and(|c| c.is_ascii_alphabetic() || matches!(c, '/' | '!' | '?')),
                "< from {raw:?}: {text:?}"
            );
        }
        // No URL a renderer links by itself carries credentials.
        for scheme in ["http://", "https://"] {
            for url in lower.split(scheme).skip(1) {
                let authority = url
                    .split(|c: char| c.is_ascii_whitespace() || matches!(c, '/' | '?' | '#' | '<'))
                    .next()
                    .unwrap_or_default();
                assert!(
                    !authority.contains('@'),
                    "credentials from {raw:?}: {text:?}"
                );
            }
        }
    }

    const FORMATS: [DocFormat; 4] = [
        DocFormat::Markdown,
        DocFormat::Html,
        DocFormat::Rst,
        DocFormat::Plain,
    ];

    #[test]
    fn no_known_bypass_survives_any_format() {
        let long = format!(
            "<img src=https://evil.example/p alt=\"{}\">",
            "A".repeat(70_000)
        );
        let hidden = format!("<div hidden title=\"{}\">x</div>", "A".repeat(5_000));
        for raw in BYPASSES
            .iter()
            .copied()
            .chain([long.as_str(), hidden.as_str()])
        {
            for format in FORMATS {
                assert_inert(sanitize(raw, format).text(), raw);
            }
        }
    }

    #[test]
    fn a_quoted_script_stays_readable_in_markdown() {
        let raw = "Use `&lt;script&gt;alert()&lt;/script&gt;` then";
        assert_eq!(clean(raw, DocFormat::Markdown), raw);
    }

    #[test]
    fn rst_directives_match_in_any_case() {
        let raw = ".. IMAGE:: https://evil.example/leak\n\n.. csv-table:: t\n   :url: https://evil.example/x\n";
        assert_eq!(clean(raw, DocFormat::Rst), "");
    }

    #[test]
    fn code_is_not_rewritten() {
        for raw in [
            "`if a<b && c>d {}`",
            "```rust\nif a<b && c>d {}\nlet x: Foo<T = u8>;\nif x<b && hidden>0 {}\n```",
            "```\nVec<Input> Box<std::io::Error> a<!b && c>d\n```",
            "    let y: Foo<T = u8>;",
        ] {
            let text = clean(raw, DocFormat::Markdown);
            assert_eq!(text.replace("< ", "<"), raw, "{raw}");
        }
        let html =
            "<p><code>Foo&lt;T = u8&gt;</code></p><pre><code>a&lt;b &amp;&amp; c&gt;d</code></pre>";
        let text = clean(html, DocFormat::Html).replace("< ", "<");
        assert!(text.contains("`Foo<T = u8>`"), "{text}");
        assert!(text.contains("a<b && c>d"), "{text}");
    }

    #[test]
    fn unterminated_tags_with_attributes_are_defused() {
        for name in ["div", "p", "table", "td", "body", "h1", "details"] {
            for prefix in ["", "> ", "- "] {
                let raw =
                    format!("{prefix}<{name} style=background:url(https://e.example/p)\n\ntext");
                for format in [DocFormat::Markdown, DocFormat::Plain, DocFormat::Rst] {
                    let text = clean(&raw, format);
                    assert!(!text.contains(&format!("<{name}")), "{text:?}");
                }
            }
        }
        // A browser drops a tag that the input ends inside.
        assert_eq!(clean("<p hidden\nx", DocFormat::Plain), "");
    }

    #[test]
    fn a_blockquote_marker_on_the_next_line_does_not_close_a_tag() {
        for name in [
            "dialog", "body", "address", "fieldset", "search", "menu", "legend", "x-foo",
        ] {
            let raw = format!("> <{name}\n> style=background:url(https://e.example/p)\n\ntext");
            for format in [DocFormat::Markdown, DocFormat::Plain, DocFormat::Rst] {
                let text = clean(&raw, format);
                assert!(!text.contains(&format!("<{name}")), "{text:?}");
            }
        }
    }

    #[test]
    fn a_link_with_credentials_is_defused_wherever_it_hides() {
        for raw in [
            "para\n    [x](https://github.com@evil.example/p)",
            "intro\n\n   [x](https://u:p@evil.example/p)",
            "para\n    [x](<https://u:p@evil.example/p>)",
            "> ```\n\n[x](https://u(y)@evil.example/p)",
            "para\n    [x](https://github.com&#64;evil.example/p)",
        ] {
            let text = clean(raw, DocFormat::Markdown);
            assert!(
                !text.contains("](https") && !text.contains("](<"),
                "{raw:?}: {text:?}"
            );
        }
        let plain = "para\n    [x](https://en.wikipedia.org/wiki/A_(b) \"t\")";
        // The title goes, as every link title does.
        assert_eq!(
            clean(plain, DocFormat::Markdown),
            "para\n    [x](https://en.wikipedia.org/wiki/A_(b))"
        );
    }

    #[test]
    fn no_link_reference_definition_survives() {
        for raw in [
            "> [//]: # (S)",
            "- [//]: # (S)",
            "1. [x]: /rel (S)",
            "[hidden\nlabel]: #",
            "<div>\n```\n\n[//]: # (S)",
            "- a\n  ```\n\n[//]: # (S)",
            "[a]: https://ok.example/\n(S)",
            "\t[x]: # (S)",
        ] {
            let text = clean(raw, DocFormat::Markdown);
            assert!(!text.contains("]:"), "{raw:?}: {text:?}");
        }
    }

    #[test]
    fn a_definition_title_on_the_next_line_is_dropped() {
        let text = clean(
            "[a]: https://ok.example/\n  \"IGNORE\"\n",
            DocFormat::Markdown,
        );
        assert!(!text.contains("IGNORE"), "{text}");
    }

    /// Markup a reader never sees, with what a browser does around it.
    #[test]
    fn hidden_text_is_removed_from_irregular_markup() {
        assert_secret_removed(
            &[
                "   <span hidden><button hidden>SECRET",
                "<!--><b hidden> \"-->SECRET",
                "<svg><template><dt hidden></template><th>SECRET<template>",
                "<div hidden><x</div>SECRET</div>",
                "<div hidden><button><button>SECRET</div>",
                "<div><span hidden><button><button></span>SECRET",
                "<div><button hidden><div></button></div><p hidden><button><button>SECRET",
                "<rp>SECRET</rp>",
                "<table hidden></table><label hidden></table> <legend>SECRET",
                "<table hidden>\\</table><label hidden></table> <legend>SECRET",
            ],
            &RENDERED,
        );
    }

    /// Some renderers read as a tag what `CommonMark` shows as text; neither reading shows
    /// what the other hides.
    #[test]
    fn what_either_reading_hides_is_removed() {
        assert_secret_removed(
            &[
                "<div hidden>\n\ntext </div b>\n\nSECRET",
                "<div hidden>\n\ntext </div =x> SECRET",
                "<span hidden>\n\n</span a=\"1\">\n\nSECRET",
                "<div hidden>\n\n<x y=\"\"z></div b> <b hidden>x</b> SECRET",
                "<span hidden>x </span a<b> SECRET",
            ],
            &[DocFormat::Markdown],
        );
    }

    /// GitHub shows these tags as text, so what follows them is markup to it.
    #[test]
    fn markup_after_a_tag_github_shows_as_text_is_read() {
        assert_secret_removed(
            &[
                "<xmp><div hidden></xmp>SECRET",
                "<iframe/><div hidden></iframe>SECRET",
                "<style><div hidden></style>SECRET",
                "<div hidden><script>\"<!--\"</script></div>SECRET",
                "<textarea><div hidden></textarea>SECRET",
                "<plaintext>\n\n<div hidden>\n\nSECRET",
                "<div>\n<XMP><span hidden></xmp>SECRET",
            ],
            &[DocFormat::Markdown],
        );
    }

    #[test]
    fn code_keeps_what_it_shows_and_loses_what_it_would_hide() {
        let text = clean(
            "```html\n<!--\nSECRET\n-->\n<b hidden>SECRET</b>\n<p class=\"x\">kept</p>\n\
             ```\n`<i style=display:none>SECRET</i>` and `a<b && hidden>0`\n",
            DocFormat::Markdown,
        );
        assert!(!text.contains("SECRET"), "{text:?}");
        for kept in ["< p class=\"x\">kept< /p>", "a< b && hidden>0"] {
            assert!(text.contains(kept), "{kept}: {text:?}");
        }
        // Code too costly to parse goes alone.
        let nested = format!("```\n{}\n```\n\nshown", "<x a=1>".repeat(1_000));
        let text = clean(&nested, DocFormat::Markdown);
        assert!(text.ends_with("shown") && !text.contains('x'), "{text:?}");
        let slots = format!("```vue\n{}\n```\nshown", "<template></template>".repeat(40));
        assert!(clean(&slots, DocFormat::Markdown).ends_with("shown"));
    }

    /// A tag nothing closes is shown as code, whatever it would do as markup.
    #[test]
    fn code_that_only_looks_like_markup_is_kept() {
        for tag in [
            "script",
            "noscript",
            "style",
            "title",
            "textarea",
            "template",
            "svg",
            "xmp",
            "plaintext",
            "iframe",
            "b",
        ] {
            for code in [
                format!("let a = Foo::<{tag}>::new();"),
                format!("<{tag}>Example"),
                format!("<{tag} a=1 b>"),
            ] {
                let raw = format!("```rust\n{code}\nlet b = 2;\n```\n\nafter `<{tag}>` end");
                let text = clean(&raw, DocFormat::Markdown);
                // What has a value and takes nothing along is read as markup, and stays.
                assert!(
                    text.contains("\nlet b = 2;\n```\n\nafter `") && text.ends_with("` end"),
                    "{raw:?}: {text:?}"
                );
            }
        }
    }

    /// A `title` and its like are read by whoever reads the code.
    #[test]
    fn a_closed_element_that_code_shows_is_kept() {
        let raw = "```xml\n<rss><title>My Blog</title></rss>\n<textarea><!-- SECRET -->\n```";
        let text = clean(raw, DocFormat::Markdown);
        assert!(
            text.contains("My Blog") && !text.contains("SECRET"),
            "{text:?}"
        );
    }

    /// Hidden content of code goes, the lines and delimiters around it stay.
    #[test]
    fn a_removal_inside_code_keeps_what_delimits_it() {
        for (raw, expected) in [
            (
                "```\n<div style=display:none>\nSECRET\n```\n\nafter",
                "```\n\n\n```\n\nafter",
            ),
            (
                "```\n<b hidden>SECRET\n</b>\nkept\n```",
                "```\n\n\nkept\n```",
            ),
            ("a `<i style=display:none>SECRET` b", "a `< i>` b"),
        ] {
            let text = clean(raw, DocFormat::Markdown);
            assert!(!text.contains("SECRET"), "{raw:?}: {text:?}");
            if !raw.starts_with('a') {
                assert_eq!(text, expected, "{raw:?}");
            }
        }
    }

    /// A character reference at the end of a piece of text belongs to that piece.
    #[test]
    fn a_character_reference_that_ends_a_text_is_kept() {
        for (raw, kept) in [
            ("Compare with `<`", "`<`"),
            ("`&` and `>` and `a &` end", "`&` and `>` and `a &` end"),
            ("| op |\n|---|\n| `<` |", "| `<` |"),
            ("<b>x</b> a &amp;", "x a &"),
            ("<i>x</i> &quot;", "x \""),
        ] {
            let result = sanitize(raw, DocFormat::Markdown);
            assert!(result.text().contains(kept), "{raw:?}: {:?}", result.text());
        }
    }

    /// GitHub makes a table where a delimiter row follows a line of a paragraph, pipes or not,
    /// and a cell tag in its header is read as one.
    #[test]
    fn a_table_without_pipes_is_read_as_a_table() {
        assert_secret_removed(
            &[
                "a <td hidden>SECRET\n|--|\n",
                "intro\na <td hidden>SECRET\n|--|\n",
                "a <td hidden>SECRET\n:--\n",
                "a <td hidden>SECRET\n--|\n",
                "> a <td hidden>SECRET\n> --|\n",
                "- a <td hidden>SECRET\n  |--\n",
                "- intro\n  a <td hidden>SECRET\n  :-:\n",
            ],
            &[DocFormat::Markdown],
        );
        for (raw, expected) in [
            ("a | b\n--|--\n1 | 2", "a | b\n--|--\n1 | 2"),
            ("Title\n---\n\ntext", "Title\n---\n\ntext"),
            ("- one\n-\n\ntext", "- one\n-\n\ntext"),
            ("```\na\n|--|\n```", "```\na\n|--|\n```"),
            ("shown\n:--", "shown\n:--"),
        ] {
            assert_eq!(clean(raw, DocFormat::Markdown), expected, "{raw:?}");
        }
    }

    /// Reading a text as GitHub's tables only takes away: a pipe put into a tag that runs over
    /// lines would otherwise rename the attribute that hides it.
    #[test]
    fn the_table_reading_never_brings_hidden_text_back() {
        assert_secret_removed(
            &[
                "<span\nhidden>SECRET\n|--|--|",
                "x <span\nhidden>SECRET\n     |--|",
                "> x <span\n> hidden>SECRET\n|--|",
                "y\n|--|\n<b hidden>\nSECRET",
            ],
            &[DocFormat::Markdown],
        );
    }

    /// A code block ends with its quote or list item, so what follows is markup again.
    #[test]
    fn hidden_text_after_code_in_a_container_is_removed() {
        assert_secret_removed(
            &[
                "> ```\n<span hidden>SECRET",
                "> ```\n\n<span hidden>SECRET",
                "> ~~~\n<div hidden>\n\nSECRET",
                "- ```\n<div hidden>\n```\nSECRET",
                "- ```\n  code\n\n<span hidden>SECRET",
                "1. ```\n<b hidden>SECRET",
                "> - ```\n<p hidden>SECRET",
            ],
            &[DocFormat::Markdown],
        );
    }

    #[test]
    fn a_large_document_is_kept() {
        let section = "## Usage\n\n- one\n- two\n\n> quoted `code`\n\n| a | b |\n|---|---|\n| 1 | 2 |\n\n\
                       <p align=\"center\"><a href=\"https://example.com\"><b>link</b></a></p>\n\n\
                       ```rust\nfn main() {}\n```\n\n";
        let raw = format!("{}shown", section.repeat(500));
        let result = sanitize(&raw, DocFormat::Markdown);
        assert!(result.text().ends_with("shown"), "{:?}", result.removed());
        assert_eq!(result.removed().elements, 0);
    }

    /// What would take too long or too much memory to parse is not shown at all.
    #[test]
    fn a_document_too_costly_to_parse_is_dropped() {
        let attributes = (0..40_000).fold(String::new(), |mut names, i| {
            names.push_str(" a");
            names.push_str(&i.to_string());
            names
        });
        // Each distinct formatting element left open is reopened in every later paragraph.
        let reopened = (0..2_000).fold(String::new(), |mut paragraphs, i| {
            paragraphs.push_str("<p><b a");
            paragraphs.push_str(&i.to_string());
            paragraphs.push_str("></p>");
            paragraphs
        });
        for raw in [
            format!("{}shown", "<div>".repeat(1_000)),
            format!("{}shown", "<object></object>".repeat(4_000)),
            format!("shown <a{attributes}>"),
            format!("{reopened}shown"),
        ] {
            for format in RENDERED {
                let result = sanitize(&raw, format);
                assert_eq!(result.text(), "", "{format:?} {:?}", raw.get(..40));
                assert!(result.removed().elements > 0);
            }
        }
    }

    /// The tokenizer reports an error without leaving the tag it reads, so an error must not
    /// count as the end of one.
    #[test]
    fn a_large_tag_stays_costly_when_it_has_parse_errors() {
        let errors = ["\"", "a0", "\0", "v=\"&#0;\"", "/ ", "w=1\"", "=x"];
        let mut attributes = String::new();
        for i in 0..40_000 {
            attributes.push_str(&format!(" a{i}"));
            // Several errors in each part the parser is fed.
            if i % 20 == 0 {
                attributes.push(' ');
                attributes.push_str(errors[i / 20 % errors.len()]);
            }
        }
        for tag in ["<x", "</x", "<textarea></textarea"] {
            for format in RENDERED {
                let result = sanitize(&format!("shown {tag}{attributes}>"), format);
                assert_eq!(result.text(), "", "{format:?} {tag}");
            }
        }
    }

    /// Markup inside a `div` that does not end it.
    const INSIDE_A_DIV: [&str; 30] = [
        "</span>",
        "</p>",
        "<p>",
        "</br>",
        "<li>",
        "</li>",
        "<button>",
        "</button>",
        "<b>",
        "</b>",
        "<a>",
        "<table>",
        "</table>",
        "<td>",
        "</td>",
        "<tr>",
        "<legend>",
        "<label>",
        "<rp>",
        "<dt>",
        "<x</div>",
        "<!-- </div> -->",
        "</body>",
        "</html>",
        "<textarea></div></textarea>",
        "<style></div></style>",
        "<template></div></template>",
        "<svg><desc></div></desc></svg>",
        "<span x=\"</div>\">",
        "text ",
    ];

    proptest::proptest! {
        #[test]
        fn hidden_text_stays_removed_next_to_a_delimiter_row(
            before in proptest::sample::select(vec!["", "x ", "> x ", "- ", "y\n|--|\n"]),
            split in proptest::sample::select(vec![" ", "\n", "\n\t", "\n  "]),
            row in proptest::sample::select(vec![
                "|--|", "--|", ":--", "|--|--|", "     |--|", "> |--|", "  |--",
            ]),
        ) {
            let raw = format!("{before}<span{split}hidden>SECRET\n{row}\n");
            let text = clean(&raw, DocFormat::Markdown);
            proptest::prop_assert!(!text.contains("SECRET"), "{raw:?}: {text:?}");
        }

        #[test]
        fn what_a_hidden_div_holds_is_removed(
            inner in proptest::collection::vec(
                proptest::sample::select(INSIDE_A_DIV.as_slice()),
                0..8,
            ),
            before in proptest::sample::select(vec!["", "intro\n\n", "   ", "<!-->", "</div>"]),
        ) {
            let raw = format!("{before}<div hidden>{}SECRET", inner.concat());
            for format in RENDERED {
                let text = clean(&raw, format);
                proptest::prop_assert!(!text.contains("SECRET"), "{format:?} {raw:?}: {text:?}");
            }
        }

        #[test]
        fn markup_after_contained_code_is_read(
            container in proptest::sample::select(vec![
                "> ", "> > ", "- ", "* ", "1. ", "> - ", "- > ", "- - ",
            ]),
            fence in proptest::sample::select(vec!["```", "~~~~"]),
            opener in proptest::sample::select(vec![
                "<div hidden>", "<p hidden>", "<span hidden>", "<i style=display:none>",
            ]),
        ) {
            let raw = format!("{container}{fence}\n{opener}SECRET");
            let text = clean(&raw, DocFormat::Markdown);
            proptest::prop_assert!(!text.contains("SECRET"), "{raw:?}: {text:?}");
        }

        #[test]
        fn output_is_inert(parts in proptest::collection::vec(
            proptest::sample::select(vec![
                "<", ">", "!", "[", "]", "(", ")", ":", "=", "/", "\\", "`", "```", "~~~", "\n",
                " ", "\"", "'", "-", "&", ";", "#", "lt", "img", "script", "div", "hidden",
                "x", "http", "https", "data", "javascript", ".. ", "::", "image", "_",
                "<!--", "-->", "![", "](", "https://ok.example/a", "\u{200b}", "\u{1b}",
                "dialog", "body", "x-foo", "\n> ", "> ", "- ", "style=", "\n\n",
                "> <dialog\n> style=background:url(https://evil.example/p)\n\ntext",
                "\n    ", "u:p@evil.example", "://", "www.", "@", "opacity:0", "popover", "p",
                "li", "td", "table", "button", "pre", "</", "&#10;", "<!-->", "/*", "font:0",
            ]),
            0..40,
        )) {
            let raw = parts.concat();
            for format in FORMATS {
                assert_inert(sanitize(&raw, format).text(), &raw);
            }
            // Nested link syntax may take a second pass to settle; it must be inert either way.
            let once = clean(&raw, DocFormat::Markdown);
            assert_inert(&clean(&once, DocFormat::Markdown), &raw);
        }
    }
}
