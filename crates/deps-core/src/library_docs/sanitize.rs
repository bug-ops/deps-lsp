//! Removal of everything in publisher text that a human reader would not see, or that a client
//! could load on its own (NFR-SEC-002).

mod html;
mod markdown;
mod neutralize;
mod rst;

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
    // Characters go first, so an invisible character cannot split a construct the filters
    // look for, and again after anything that decodes entities.
    let text = match format {
        DocFormat::Markdown => {
            let decoded = html::decode_hiding_entities(raw);
            clean_chars(&decoded, &mut removed).into_owned()
        }
        DocFormat::Html => {
            let visible = clean_chars(raw, &mut removed);
            let text = html::to_text(&visible, &mut removed);
            clean_chars(&text, &mut removed).into_owned()
        }
        DocFormat::Rst => {
            let visible = clean_chars(raw, &mut removed);
            rst::filter(&visible, &mut removed)
        }
        DocFormat::Plain => clean_chars(raw, &mut removed).into_owned(),
    };
    // A client may render any format as Markdown, so none may keep what would load on its own.
    let text = html::filter_markdown(&text, raw, &mut removed);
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
    (is_invisible(c) && c != '\n' && c != '\t')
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

    #[test]
    fn an_unclosed_script_in_prose_does_not_swallow_the_document() {
        let text = clean("add a `<script>` tag\n\nmore", DocFormat::Markdown);
        assert!(text.contains("more"), "{text}");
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
            // What may be shown as text is not trusted to end anything, and may be a tag.
            ("<p hidden>x `<div>` S1</p>\n\nS2", DocFormat::Markdown),
            ("<p hidden>x \\<div> S1</p>\n\nS2", DocFormat::Markdown),
            (
                "<p hidden>x [a](/u \"<div>\") S1</p>\n\nS2",
                DocFormat::Markdown,
            ),
            // Three spaces are not code, so this tag is one.
            ("<p hidden>x\n   <button>\n<div>S1</p>", DocFormat::Markdown),
            // With a second hidden element no end is implied, and its own is counted.
            ("<p hidden>x<div>S1<span hidden>y</span>", DocFormat::Html),
            (
                "<p hidden>x\n\nS1\n\n<i style=\"display:none\">y</i>",
                DocFormat::Markdown,
            ),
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
            // Outside a table these tags are ignored, and so is a form inside a form.
            ("<td hidden><th hidden></th>S1", DocFormat::Html),
            ("<p>a<form><p hidden>x<form>S1", DocFormat::Html),
            // `</p>` does not reach through a list item.
            (
                "<dd hidden><p hidden><li hidden></p><dt hidden></dt>S1",
                DocFormat::Html,
            ),
            // To a browser this is one tag, `y`, that has `hidden`.
            ("<y\n<p hidden>\n<li>\nS1", DocFormat::Html),
            ("<y\n<p hidden>\n\nS1", DocFormat::Markdown),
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
            // Written like a tag, but shown as text.
            ("<p hidden>x `</p>` SECRET</p>\n\nshown", Markdown),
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
                "<iframe/><div hidden></iframe>SECRET",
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
            "mentions <dialog> in prose, shown",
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

    #[test]
    fn hostile_nesting_and_unterminated_tags_finish() {
        for raw in [
            "<a x=\"".repeat(100_000),
            "[".repeat(200_000),
            "<div hidden>".repeat(50_000),
            "<!--".repeat(100_000),
            "data:".repeat(800_000),
        ] {
            let _ = sanitize(&raw, DocFormat::Markdown);
            let _ = sanitize(&raw, DocFormat::Html);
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
        assert_eq!(clean("<p hidden\nx", DocFormat::Plain), "< p hidden\nx");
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

    proptest::proptest! {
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
