//! Removal of everything in publisher text that a human reader would not see, or that a client
//! could load on its own (NFR-SEC-002).

mod html;
mod markdown;
mod rst;

use std::borrow::Cow;

pub(crate) use markdown::fence;

use super::DocFormat;
use crate::redact::is_invisible;

/// What sanitisation took out of a text.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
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
pub struct Sanitized {
    text: String,
    removed: RemovedContent,
}

impl Sanitized {
    /// The sanitised text.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }

    /// What was taken out.
    #[must_use]
    pub const fn removed(&self) -> RemovedContent {
        self.removed
    }
}

/// Sanitises `raw`, written in `format`.
///
/// # Examples
///
/// ```
/// use deps_core::library_docs::{DocFormat, sanitize};
///
/// let clean = sanitize("a<!-- hidden -->b ![x](https://t.example/p)", DocFormat::Markdown);
/// assert_eq!(clean.text(), "ab x");
/// assert_eq!(clean.removed().images, 1);
/// ```
#[must_use]
pub fn sanitize(raw: &str, format: DocFormat) -> Sanitized {
    let mut removed = RemovedContent::default();
    // Characters go first, so an invisible character cannot split a construct the filters
    // look for, and last, so decoded entities are covered.
    let text = match format {
        DocFormat::Markdown => {
            let decoded = html::decode_entities(raw);
            let visible = clean_chars(&decoded, &mut removed);
            let tags = html::filter_markdown(&visible, &mut removed);
            markdown::filter_links(&tags, &mut removed)
        }
        DocFormat::Html => {
            let visible = clean_chars(raw, &mut removed);
            html::to_text(&visible, &mut removed)
        }
        DocFormat::Rst => {
            let visible = clean_chars(raw, &mut removed);
            rst::filter(&visible, &mut removed)
        }
        DocFormat::Plain => clean_chars(raw, &mut removed).into_owned(),
    };
    let text = strip_active_uris(&text, &mut removed);
    let text = clean_chars(&text, &mut removed).trim().to_string();
    Sanitized { text, removed }
}

/// Removes invisible characters and terminal escape sequences, keeping newlines and tabs.
///
/// Unlike [`crate::redact::sanitize_invisible`] it keeps the line structure and deletes rather
/// than replaces, so it suits multi-line documents.
///
/// # Examples
///
/// ```
/// use deps_core::library_docs::sanitize_doc_text;
///
/// assert_eq!(sanitize_doc_text("a\u{1b}[31mb\u{200b}\r\nc"), "ab\nc");
/// ```
#[must_use]
pub fn sanitize_doc_text(raw: &str) -> Cow<'_, str> {
    let mut removed = RemovedContent::default();
    clean_chars(raw, &mut removed)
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
    for (start, _) in lower.match_indices(':') {
        let scheme = ["javascript", "vbscript", "data"]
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
        let tail = &text[start + 1..];
        let end = tail
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '<' | '>' | '`'))
            .unwrap_or(tail.len());
        let target = &tail[..end];
        let active = !target.is_empty() && (scheme != "data" || target.contains(['/', ';', ',']));
        if active {
            out.push_str(&text[copied..from]);
            copied = start + 1 + end;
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
    fn markdown_removes_hidden_and_active_content_and_keeps_code_generics() {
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
            "Vec<String>",
            "HashMap<K, V>",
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
            text.contains("shown & kept <T>") && text.contains("click"),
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
        ] {
            let _ = sanitize(&raw, DocFormat::Markdown);
            let _ = sanitize(&raw, DocFormat::Html);
        }
    }
}
