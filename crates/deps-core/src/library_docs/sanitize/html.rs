//! A linear HTML tag scanner: drops hidden and active elements, and either strips attributes
//! (Markdown) or turns the document into text (HTML).

use std::borrow::Cow;
use std::collections::HashMap;

use super::RemovedContent;
use super::markdown::Code;
use crate::library_docs::PublisherLink;

/// Elements removed together with their content.
const DROPPED: &[&str] = &[
    "script", "style", "iframe", "object", "embed", "template", "noscript", "video", "audio",
    "picture", "svg", "math", "frameset", "form",
];
/// Elements without content that load or configure something.
const DROPPED_VOID: &[&str] = &["img", "source", "meta", "link", "base", "frame", "input"];
const VOID: &[&str] = &["br", "hr", "wbr", "col", "area", "track", "param"];
/// Elements whose content is not markup.
const RAW_TEXT: &[&str] = &["script", "style"];
const KNOWN: &[&str] = &[
    "a",
    "abbr",
    "article",
    "aside",
    "b",
    "blockquote",
    "br",
    "button",
    "caption",
    "center",
    "cite",
    "code",
    "col",
    "colgroup",
    "dd",
    "del",
    "details",
    "dfn",
    "div",
    "dl",
    "dt",
    "em",
    "figcaption",
    "figure",
    "footer",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "header",
    "hr",
    "i",
    "ins",
    "kbd",
    "label",
    "li",
    "main",
    "mark",
    "nav",
    "ol",
    "p",
    "pre",
    "q",
    "s",
    "samp",
    "section",
    "small",
    "span",
    "strike",
    "strong",
    "sub",
    "summary",
    "sup",
    "table",
    "tbody",
    "td",
    "tfoot",
    "th",
    "thead",
    "tr",
    "tt",
    "u",
    "ul",
    "var",
    "wbr",
];
const MAX_TAG_BYTES: usize = 64 * 1024;
// A hidden element too long to be parsed as one must also be too long for one answer.
const _: () = assert!(MAX_TAG_BYTES > crate::library_docs::sections::CONTENT_BUDGET);

/// Whether an element of this name loads or runs something by being there.
pub(super) fn is_active_element(name: &[u8]) -> bool {
    DROPPED
        .iter()
        .chain(DROPPED_VOID)
        .chain(&["image"])
        .any(|active| name.eq_ignore_ascii_case(active.as_bytes()))
}

/// Decodes the character references of Markdown, except those a renderer shows as text and never
/// as markup: decoding `&lt;` would turn quoted code into a tag.
pub(super) fn decode_hiding_entities(text: &str) -> Cow<'_, str> {
    decode_where(text, |c| !matches!(c, '<' | '>' | '&'))
}

/// Decodes the character references that matter for hiding markup or control characters.
pub(super) fn decode_entities(text: &str) -> Cow<'_, str> {
    decode_where(text, |_| true)
}

#[expect(
    clippy::string_slice,
    reason = "bounds are ASCII positions or come from char-boundary searches"
)]
fn decode_where(text: &str, keep: impl Fn(char) -> bool) -> Cow<'_, str> {
    if !text.contains('&') {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let decoded = rest
            .bytes()
            .take(12)
            .position(|b| b == b';')
            .and_then(|end| Some((entity(&rest[1..end]).filter(|&c| keep(c))?, end)));
        if let Some((c, end)) = decoded {
            out.push(c);
            rest = &rest[end + 1..];
        } else {
            out.push('&');
            rest = &rest[1..];
        }
    }
    out.push_str(rest);
    Cow::Owned(out)
}

fn entity(name: &str) -> Option<char> {
    match name {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        "nbsp" => Some(' '),
        _ => {
            let number = name.strip_prefix('#')?;
            let code = match number.strip_prefix(['x', 'X']) {
                Some(hex) => u32::from_str_radix(hex, 16).ok()?,
                None => number.parse().ok()?,
            };
            char::from_u32(code)
        }
    }
}

struct Tag<'a> {
    name: String,
    closing: bool,
    self_closing: bool,
    attributes: &'a str,
    len: usize,
}

/// Parses a tag at the start of `text`; `scanned` receives the bytes looked at.
#[expect(
    clippy::string_slice,
    reason = "bounds are ASCII positions or come from char-boundary searches"
)]
fn parse_tag<'a>(text: &'a str, scanned: &mut usize) -> Option<Tag<'a>> {
    let bytes = text.as_bytes();
    let closing = bytes.get(1) == Some(&b'/');
    let start = if closing { 2 } else { 1 };
    if !bytes.get(start).is_some_and(u8::is_ascii_alphabetic) {
        return None;
    }
    let mut at = start;
    while bytes
        .get(at)
        .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'-')
    {
        at += 1;
    }
    if !matches!(bytes.get(at), Some(b' ' | b'\t' | b'\n' | b'/' | b'>')) {
        return None;
    }
    let name_end = at;
    let mut quote = None;
    let found = loop {
        let Some(&b) = bytes.get(at) else {
            break false;
        };
        if at >= MAX_TAG_BYTES {
            break false;
        }
        match quote {
            Some(q) if b == q => quote = None,
            Some(_) => {}
            None if b == b'"' || b == b'\'' => quote = Some(b),
            None if b == b'>' => break true,
            None if b == b'<' => break false,
            None => {}
        }
        at += 1;
    };
    *scanned += at;
    if !found {
        return None;
    }
    let attributes = &text[name_end..at];
    Some(Tag {
        name: text[start..name_end].to_ascii_lowercase(),
        closing,
        self_closing: attributes.trim_end().ends_with('/'),
        attributes,
        len: at + 1,
    })
}

/// `name="value"` pairs, names lowercased.
#[expect(
    clippy::string_slice,
    reason = "bounds are ASCII positions or come from char-boundary searches"
)]
fn attributes(mut text: &str) -> impl Iterator<Item = (String, &str)> {
    std::iter::from_fn(move || {
        text = text.trim_start_matches(|c: char| c.is_whitespace() || c == '/');
        if text.is_empty() {
            return None;
        }
        let end = text
            .find(|c: char| c.is_whitespace() || c == '=' || c == '/')
            .unwrap_or(text.len())
            .max(text.chars().next().map_or(1, char::len_utf8));
        let name = text[..end].to_ascii_lowercase();
        text = text[end..].trim_start();
        let Some(value) = text.strip_prefix('=') else {
            return Some((name, ""));
        };
        let value = value.trim_start();
        let (value, rest) = match value.chars().next() {
            Some(q @ ('"' | '\'')) => value[1..].split_once(q).unwrap_or((&value[1..], "")),
            _ => value.split_at(value.find(char::is_whitespace).unwrap_or(value.len())),
        };
        text = rest;
        Some((name, value))
    })
}

fn is_hidden(tag: &Tag<'_>) -> bool {
    attributes(tag.attributes).any(|(name, value)| match name.as_str() {
        "hidden" => true,
        "aria-hidden" => value.eq_ignore_ascii_case("true"),
        "style" => {
            let style: String = decode_entities(value)
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect::<String>()
                .to_ascii_lowercase();
            style.contains("display:none") || style.contains("visibility:hidden")
        }
        _ => false,
    })
}

enum Token<'a> {
    Text(&'a str),
    /// A surviving tag, as written, and whether it stands in code.
    Tag(Tag<'a>, &'a str, bool),
}

/// Whether `<!` or `<?` at the start of `text`, in code, is no comment to remove.
fn is_code_operator(text: &str) -> bool {
    !text.starts_with("<!--") || !text.contains("-->")
}

/// Calls `emit` for text and for every tag that survives removal. `autolinks` keeps
/// `<https://…>` and drops other `<scheme:…>` forms. In `code`, only what is hidden, loads or
/// runs is removed; a bare `<name>` there is more likely a generic than an element.
#[expect(
    clippy::string_slice,
    reason = "bounds are ASCII positions or come from char-boundary searches"
)]
fn scan(
    text: &str,
    autolinks: bool,
    code: &Code,
    removed: &mut RemovedContent,
    mut emit: impl FnMut(Token<'_>),
) {
    // Where each element name is closed last, so an opening tag that is never closed does not
    // swallow the rest of the document.
    let mut last_close: HashMap<String, usize> = HashMap::new();
    for (at, _) in text.match_indices("</") {
        let name: String = text[at + 2..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
            .take(16)
            .collect();
        last_close.insert(name.to_ascii_lowercase(), at);
    }
    let mut scanned = 0;
    let budget = text.len().saturating_mul(2) + MAX_TAG_BYTES;
    let mut skipping: Option<(String, usize)> = None;
    let mut at = 0;
    while at < text.len() {
        let rest = &text[at..];
        let Some(open) = rest.find('<') else {
            if skipping.is_none() {
                emit(Token::Text(rest));
            }
            break;
        };
        if skipping.is_none() && open > 0 {
            emit(Token::Text(&rest[..open]));
        }
        at += open;
        let rest = &text[at..];
        let in_code = skipping.is_none() && code.contains(at);
        if in_code && (rest.starts_with("<!") || rest.starts_with("<?")) && is_code_operator(rest) {
            emit(Token::Text("<"));
            at += 1;
            continue;
        }
        if let Some(comment) = rest.strip_prefix("<!--") {
            removed.comments += usize::from(skipping.is_none());
            at += comment.find("-->").map_or(rest.len(), |end| end + 7);
            continue;
        }
        if rest.starts_with("<!") || rest.starts_with("<?") {
            removed.comments += usize::from(skipping.is_none());
            at += rest.find('>').map_or(rest.len(), |end| end + 1);
            continue;
        }
        if autolinks
            && !in_code
            && let Some((url, len)) = autolink(rest)
        {
            if skipping.is_none() {
                if PublisherLink::parse(url).is_some() {
                    emit(Token::Text(&rest[..len]));
                } else {
                    removed.links += 1;
                }
            }
            at += len;
            continue;
        }
        if scanned > budget {
            // Too many unterminated tags: neutralise the rest rather than rescanning it.
            removed.elements += 1;
            at += 1;
            continue;
        }
        let Some(tag) = parse_tag(rest, &mut scanned) else {
            if skipping.is_none() {
                emit(Token::Text("<"));
            }
            at += 1;
            continue;
        };
        let raw = &rest[..tag.len];
        at += tag.len;
        if let Some((name, depth)) = &mut skipping {
            if tag.name == *name {
                if tag.closing {
                    *depth -= 1;
                } else if !tag.self_closing && !RAW_TEXT.contains(&name.as_str()) {
                    *depth += 1;
                }
                if *depth == 0 {
                    skipping = None;
                }
            }
            continue;
        }
        let void = DROPPED_VOID.contains(&tag.name.as_str()) || VOID.contains(&tag.name.as_str());
        let closed_later = last_close.get(&tag.name).is_some_and(|&close| close >= at);
        // Nothing to remove: no attributes to load from and no content to hide.
        if in_code && !tag.attributes.contains('=') && (void || !closed_later) {
            emit(Token::Tag(tag, raw, in_code));
            continue;
        }
        if DROPPED_VOID.contains(&tag.name.as_str()) {
            removed.images += 1;
            continue;
        }
        let dropped = DROPPED.contains(&tag.name.as_str());
        let hidden = !tag.closing && is_hidden(&tag);
        if dropped || hidden {
            removed.elements += usize::from(!tag.closing);
            if !tag.closing && !void && !tag.self_closing && (hidden || closed_later) {
                skipping = Some((tag.name, 1));
            }
            continue;
        }
        emit(Token::Tag(tag, raw, in_code));
    }
}

/// A `<scheme:…>` autolink at the start of `text`: the URL and the construct's length.
#[expect(
    clippy::string_slice,
    reason = "bounds are ASCII positions or come from char-boundary searches"
)]
pub(super) fn autolink(text: &str) -> Option<(&str, usize)> {
    let body = text.strip_prefix('<')?;
    let colon = body
        .bytes()
        .position(|b| !(b.is_ascii_alphanumeric() || matches!(b, b'+' | b'.' | b'-')))?;
    if colon < 2
        || body.as_bytes().get(colon) != Some(&b':')
        || body.as_bytes().get(colon + 1) == Some(&b':')
    {
        return None;
    }
    let end = body
        .bytes()
        .take(MAX_TAG_BYTES)
        .position(|b| b == b'>' || b == b'<' || b.is_ascii_whitespace())?;
    (body.as_bytes().get(end) == Some(&b'>')).then(|| (&body[..end], end + 2))
}

/// Markdown with raw HTML: hidden and active elements removed, attributes stripped from known
/// tags, anything that is not HTML (`Vec<String>`) left as written.
#[expect(
    clippy::string_slice,
    reason = "bounds are ASCII positions or come from char-boundary searches"
)]
pub(super) fn filter_markdown(text: &str, removed: &mut RemovedContent) -> String {
    let mut out = String::with_capacity(text.len());
    scan(text, true, &Code::of(text), removed, |token| match token {
        Token::Text(text) => out.push_str(text),
        Token::Tag(tag, raw, in_code) => {
            let known = KNOWN.contains(&tag.name.as_str());
            if in_code || (!known && !tag.attributes.contains('=')) {
                out.push_str(raw);
                return;
            }
            out.push('<');
            if tag.closing {
                out.push('/');
            }
            out.push_str(&raw[1 + usize::from(tag.closing)..][..tag.name.len()]);
            out.push('>');
        }
    });
    out
}

/// Rendered HTML as text with Markdown headings, lists and code fences.
pub(super) fn to_text(html: &str, removed: &mut RemovedContent) -> String {
    let mut out = String::with_capacity(html.len() / 2);
    let mut preformatted = false;
    scan(
        html,
        false,
        &Code::default(),
        removed,
        |token| match token {
            Token::Text(text) => out.push_str(&decode_entities(text)),
            Token::Tag(tag, ..) => match (tag.name.as_str(), tag.closing) {
                (name @ ("h1" | "h2" | "h3" | "h4" | "h5" | "h6"), false) => {
                    let level = name.as_bytes().get(1).map_or(1, |b| usize::from(b - b'0'));
                    out.push_str("\n\n");
                    out.extend(std::iter::repeat_n('#', level));
                    out.push(' ');
                }
                ("h1" | "h2" | "h3" | "h4" | "h5" | "h6", true) => out.push_str("\n\n"),
                ("pre", closing) => {
                    preformatted = !closing;
                    out.push_str("\n```\n");
                }
                // Marked as code so that generics in it are not taken for markup.
                ("code", _) if !preformatted => out.push('`'),
                ("li", false) => out.push_str("\n- "),
                ("br" | "p" | "div" | "tr" | "table" | "ul" | "ol" | "blockquote", _) => {
                    out.push('\n');
                }
                ("td" | "th", false) => out.push(' '),
                _ => {}
            },
        },
    );
    collapse_blank_lines(&out)
}

fn collapse_blank_lines(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut blank = 0;
    for line in text.lines() {
        let line = line.trim_end();
        blank = if line.is_empty() { blank + 1 } else { 0 };
        if blank < 2 {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}
