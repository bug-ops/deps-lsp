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
    "dialog",
    "dfn",
    "div",
    "dl",
    "dt",
    "em",
    "figcaption",
    "figure",
    "font",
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
/// Known elements whose removal would join the words around them.
const SEPARATING: &[&str] = &["br", "caption", "td", "th"];
/// Known tags that stay: without them the text says something else (`2<sup>32</sup>`).
const MEANINGFUL: &[&str] = &["code", "del", "pre", "sub", "sup"];
/// Start tags before which an open paragraph ends by itself.
const ENDS_PARAGRAPH: &[&str] = &[
    "address",
    "article",
    "aside",
    "blockquote",
    "center",
    "dd",
    "details",
    "dialog",
    "div",
    "dl",
    "dt",
    "fieldset",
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
    "li",
    "main",
    "menu",
    "nav",
    "ol",
    "p",
    "pre",
    "search",
    "section",
    "table",
    "ul",
];
/// Elements a browser opens only inside a table.
const TABLE_CONTENT: &[&str] = &[
    "caption", "col", "colgroup", "tbody", "td", "tfoot", "th", "thead", "tr",
];
/// Elements inside which an implied or own end tag still reaches the element around them.
const INLINE: &[&str] = &[
    "a", "abbr", "b", "bdi", "bdo", "cite", "code", "data", "del", "dfn", "em", "font", "i", "ins",
    "kbd", "mark", "nobr", "q", "s", "samp", "small", "span", "strike", "strong", "sub", "sup",
    "time", "tt", "u", "var",
];
/// The [`rank`] of an element only its own end tag closes.
const SEALED: usize = 6;
/// Elements whose content Markdown leaves raw, blank lines included.
const RAW_BLOCK: &[&str] = &["pre", "script", "style", "textarea"];
/// Openers of raw Markdown blocks that a browser ends sooner.
const RAW_OPENERS: &[&str] = &["<?", "<![CDATA["];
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

impl Tag<'_> {
    /// Whether the tag also ends the element it starts. HTML ignores the `/` of `<div/>`;
    /// only foreign elements close themselves.
    fn closes_itself(&self) -> bool {
        self.self_closing && matches!(self.name.as_str(), "svg" | "math")
    }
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

/// Whether an attribute keeps the element from being shown.
fn is_hidden(tag: &Tag<'_>) -> bool {
    attributes(tag.attributes).any(|(name, value)| match name.as_str() {
        "hidden" | "popover" => true,
        // It hides nothing from the eye, and `<i aria-hidden="true"/>` is meant as an empty icon.
        "aria-hidden" => !tag.self_closing && value.eq_ignore_ascii_case("true"),
        "style" => {
            let style = decode_entities(value).to_ascii_lowercase();
            // Both readings: `/*` inside a CSS string starts no comment.
            hides(&style) || hides(&without_css_comments(&style))
        }
        _ => false,
    })
}

/// Whether the declarations of a lowercased style keep their element from being seen.
fn hides(style: &str) -> bool {
    let squeezed: String = style.chars().filter(|c| !c.is_whitespace()).collect();
    squeezed.contains("display:none")
        || squeezed.contains("visibility:hidden")
        || style.split(';').any(is_shrunk_away)
}

fn without_css_comments(style: &str) -> String {
    let mut parts = style.split("/*");
    let mut out = parts.next().unwrap_or_default().to_string();
    for part in parts {
        out.push(' ');
        out.push_str(part.split_once("*/").map_or("", |(_, rest)| rest));
    }
    out
}

/// Whether a `property: value` declaration leaves nothing to see.
fn is_shrunk_away(declaration: &str) -> bool {
    let Some((property, value)) = declaration.split_once(':') else {
        return false;
    };
    let value = value.split('!').next().unwrap_or_default();
    match property.trim() {
        "font-size" | "opacity" => is_nothing(value.trim()),
        // The size stands before the line height, among the style and weight words.
        "font" => value
            .split('/')
            .next()
            .is_some_and(|size| size.split_whitespace().any(is_nothing)),
        _ => false,
    }
}

/// Whether a CSS number or length is zero or less.
fn is_nothing(value: &str) -> bool {
    value
        .trim_end_matches(|c: char| c.is_ascii_alphabetic() || c == '%')
        .trim_end()
        .parse::<f32>()
        .is_ok_and(|size| size <= 0.0)
}

/// Whether the content of the element `tag` starts is removed.
fn removes_content(tag: &Tag<'_>) -> bool {
    let name = tag.name.as_str();
    !tag.closing
        && !VOID.contains(&name)
        && (is_hidden(tag) || is_closed_by_default(tag) || DROPPED.contains(&name))
}

/// Elements a browser shows only when a script or the reader opens them, if at all.
fn is_closed_by_default(tag: &Tag<'_>) -> bool {
    match tag.name.as_str() {
        "datalist" => true,
        "dialog" => !attributes(tag.attributes).any(|(name, _)| name == "open"),
        _ => false,
    }
}

/// The start tags that end an element with an optional end tag, and the end tags of its
/// container that do.
fn implied_end(name: &str) -> Option<(&'static [&'static str], &'static [&'static str])> {
    Some(match name {
        "p" => (
            ENDS_PARAGRAPH,
            &[
                "article",
                "aside",
                "blockquote",
                "dd",
                "details",
                "div",
                "fieldset",
                "figure",
                "footer",
                "header",
                "li",
                "main",
                "nav",
                "section",
                "td",
                "th",
            ],
        ),
        "li" => (&["li"], &["menu", "ol", "ul"]),
        "dd" | "dt" => (&["dd", "dt"], &["dl"]),
        "tr" => (&["tr"], &["table", "tbody", "tfoot", "thead"]),
        "td" | "th" => (
            &["td", "th", "tr"],
            &["table", "tbody", "tfoot", "thead", "tr"],
        ),
        _ => return None,
    })
}

/// How firmly an element stays open: the end tag of another element closes it on the way only
/// when that one ranks higher, or when it is inline.
fn rank(name: &str) -> usize {
    match name {
        "p" => 1,
        "dd" | "dt" | "li" => 2,
        "td" | "th" => 3,
        "tr" => 4,
        "tbody" | "tfoot" | "thead" => 5,
        _ if INLINE.contains(&name) => 0,
        _ => SEALED,
    }
}

/// The elements open at a point, erring towards keeping one open.
#[derive(Default)]
struct OpenElements {
    /// Each with, per rank from 1 up, one past the depth of the innermost element of at least
    /// that rank at or below it, so a lookup never walks the stack.
    stack: Vec<(String, [usize; SEALED])>,
    depths: HashMap<String, Vec<usize>>,
    /// How many are neither inline nor a paragraph.
    blocks: usize,
    /// A browser may hold other elements open than these: a tag was shown as text or may be a
    /// part of another, or an end tag was ignored.
    doubt: bool,
}

impl OpenElements {
    fn has(&self, name: &str) -> bool {
        self.depths
            .get(name)
            .is_some_and(|depths| !depths.is_empty())
    }

    fn innermost(&self) -> Option<&str> {
        self.stack.last().map(|(name, _)| name.as_str())
    }

    /// Whether an end that reaches the element holding these is certain to.
    const fn are_transparent(&self) -> bool {
        self.blocks == 0
    }

    fn open(&mut self, name: &str) {
        let mut holds = self.stack.last().map_or([0; SEALED], |&(_, holds)| holds);
        let past = self.stack.len() + 1;
        for held in holds.iter_mut().take(rank(name)) {
            *held = past;
        }
        self.blocks += usize::from(!is_transparent(name));
        self.depths
            .entry(name.to_string())
            .or_default()
            .push(self.stack.len());
        self.stack.push((name.to_string(), holds));
    }

    /// Closes the innermost `name` and what an end tag of it closes too. An end tag a browser
    /// may ignore closes nothing.
    fn close(&mut self, name: &str) {
        let Some(&depth) = self.depths.get(name).and_then(|depths| depths.last()) else {
            return;
        };
        let in_the_way = self
            .stack
            .last()
            .and_then(|(_, holds)| holds.get(rank(name).max(1) - 1));
        if in_the_way.is_some_and(|&past| past > depth + 1) {
            self.doubt = true;
            return;
        }
        for (closed, _) in self.stack.drain(depth..) {
            self.blocks -= usize::from(!is_transparent(&closed));
            if let Some(depths) = self.depths.get_mut(&closed) {
                depths.pop();
            }
        }
    }
}

fn is_transparent(name: &str) -> bool {
    name == "p" || INLINE.contains(&name)
}

/// A hidden element whose content is being removed.
struct Skip {
    name: String,
    end: End,
}

/// What ends a [`Skip`].
enum End {
    /// Nothing: the rest of the text goes.
    Never,
    /// Its own end tag, after as many as open elements of the same name.
    Tag {
        depth: usize,
        /// Written `<x/>`, which is often meant as empty.
        self_closing: bool,
    },
    /// Also what HTML takes as its end without one, when that is certain.
    Implied {
        before: &'static [&'static str],
        within: &'static [&'static str],
        /// The elements opened inside it.
        inner: OpenElements,
        /// Something in it could not be read, so only its own end tag is trusted.
        doubt: bool,
    },
}

/// What a tag does to a [`Skip`].
enum Step {
    Inside,
    /// The tag is the end of the hidden element and goes with it.
    Ended,
    /// The hidden element ended before the tag, which is read as usual.
    EndedBefore,
}

/// How sure the scan is that a browser reads a tag where it stands.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Standing {
    /// Markup wherever Markdown is rendered.
    Block,
    /// Markup, unless it stands in a construct the scan does not know, such as a link title.
    Inline,
    /// May be shown as text: in code, or escaped.
    Text,
}

impl Skip {
    /// Skips the element `name`; without `may_imply_end` only its own end tag ends it.
    fn new(tag: Tag<'_>, around: &OpenElements, may_imply_end: bool) -> Self {
        let Tag {
            name, self_closing, ..
        } = tag;
        // A browser ignores a table part outside a table, so nothing implies its end.
        let ignored = TABLE_CONTENT.contains(&name.as_str()) && !around.has("table");
        let end = match implied_end(&name).filter(|_| may_imply_end && !ignored) {
            Some((before, within)) => End::Implied {
                before,
                within,
                inner: OpenElements::default(),
                doubt: false,
            },
            None => End::Tag {
                depth: 1,
                self_closing,
            },
        };
        Self { name, end }
    }

    /// Marks a skip that holds something the scan cannot read.
    const fn doubt(&mut self) {
        if let End::Implied { doubt, .. } = &mut self.end {
            *doubt = true;
        }
    }

    /// What `tag` does, `around` being the elements open around the hidden one.
    fn step(&mut self, tag: &Tag<'_>, standing: Standing, around: &OpenElements) -> Step {
        let own = tag.name == self.name;
        let name = tag.name.as_str();
        match &mut self.end {
            End::Never => Step::Inside,
            End::Tag {
                depth,
                self_closing,
            } => {
                // An author may rely on what follows to hide the text, not on `<x/>`.
                if *self_closing && removes_content(tag) {
                    self.end = End::Never;
                    return Step::Inside;
                }
                if own && tag.closing {
                    *depth -= 1;
                } else if own && !tag.closes_itself() && !RAW_TEXT.contains(&name) {
                    *depth += 1;
                }
                if *depth == 0 {
                    Step::Ended
                } else {
                    Step::Inside
                }
            }
            End::Implied {
                before,
                within,
                inner,
                doubt,
            } => {
                if tag.closing {
                    if standing == Standing::Text {
                        return Step::Inside;
                    }
                    if inner.has(name) {
                        inner.close(name);
                    } else if inner.are_transparent() {
                        if own {
                            return Step::Ended;
                        }
                        if !*doubt
                            && !around.doubt
                            && standing == Standing::Block
                            && around.innermost() == Some(name)
                            && within.contains(&name)
                        {
                            return Step::EndedBefore;
                        }
                    }
                } else {
                    if !*doubt
                        && standing == Standing::Block
                        && inner.are_transparent()
                        && before.contains(&name)
                    {
                        return Step::EndedBefore;
                    }
                    let ignored = TABLE_CONTENT.contains(&name)
                        && !around.has("table")
                        && !inner.has("table");
                    if !ignored && !VOID.contains(&name) && !DROPPED_VOID.contains(&name) {
                        inner.open(name);
                    }
                }
                Step::Inside
            }
        }
    }

    /// Where a Markdown paragraph that is hidden stops in `text`: at a blank line followed by
    /// a line that a renderer shows as a block of its own.
    fn paragraph_end(&self, text: &str, around: &OpenElements) -> Option<usize> {
        let End::Implied {
            inner,
            doubt: false,
            ..
        } = &self.end
        else {
            return None;
        };
        if self.name != "p"
            || around.doubt
            || !inner.are_transparent()
            || RAW_BLOCK.iter().any(|name| around.has(name))
        {
            return None;
        }
        let mut offset = 0;
        let mut blank = None;
        for line in text.split_inclusive('\n') {
            if is_blank_line(line) {
                // The first piece only ends the line the text starts on.
                if offset > 0 && line.ends_with('\n') {
                    blank = blank.or(Some(offset));
                }
            } else if let Some(at) = blank {
                // Raw HTML stays in the paragraph, and a link definition renders as nothing.
                return (!line.trim_start().starts_with(['<', '['])).then_some(at);
            }
            offset += line.len();
        }
        None
    }
}

/// A line that is blank to `CommonMark`, which counts no other whitespace.
fn is_blank_line(line: &str) -> bool {
    line.trim_matches([' ', '\t', '\r', '\n']).is_empty()
}

/// Whether the text the filters see has the lines of `source`: decoding and cleaning can turn
/// a line a renderer shows into a blank one, or add one.
fn keeps_lines(text: &str, source: &str) -> bool {
    let shape = |text: &str| {
        text.split('\n')
            .fold((0_usize, 0_usize), |(lines, blank), line| {
                (lines + 1, blank + usize::from(is_blank_line(line)))
            })
    };
    shape(text) == shape(source)
}

/// How the tag at `start` of `text` stands.
fn standing(text: &str, start: usize, syntax: Syntax, code: &Code) -> Standing {
    let Syntax::Markdown { lines_kept } = syntax else {
        return Standing::Block;
    };
    let before = text.as_bytes().get(..start).unwrap_or_default();
    if code.contains(start) || before.last() == Some(&b'\\') {
        return Standing::Text;
    }
    let indent = before
        .iter()
        .rev()
        .take(4)
        .take_while(|&&b| b == b' ')
        .count();
    let starts_line = indent <= 3
        && before
            .get(..before.len() - indent)
            .is_some_and(|head| head.last().is_none_or(|&b| b == b'\n'));
    if lines_kept && starts_line {
        Standing::Block
    } else {
        Standing::Inline
    }
}

enum Token<'a> {
    Text(&'a str),
    /// A surviving tag.
    Tag {
        tag: Tag<'a>,
        /// As written.
        raw: &'a str,
        in_code: bool,
        /// Whether an end tag of this name follows.
        closed_later: bool,
    },
}

/// What the scanned text is written in.
#[derive(Clone, Copy)]
enum Syntax {
    /// Autolinks are kept when plain `https`, and blank lines end paragraphs.
    Markdown {
        /// Whether the text still has the lines of its source, see [`keeps_lines`].
        lines_kept: bool,
    },
    Html,
}

/// Whether at most one element of `text` hides its content. Where more do, one may stand
/// inside another or follow it in ways the scan cannot follow, so only an element's own end tag,
/// counted by depth, ends it.
#[expect(
    clippy::string_slice,
    reason = "bounds are ASCII positions or come from char-boundary searches"
)]
fn hides_at_most_once(text: &str) -> bool {
    let budget = text.len().saturating_mul(2) + MAX_TAG_BYTES;
    let mut scanned = 0;
    let mut hiding = 0;
    for (at, _) in text.match_indices('<') {
        if scanned > budget {
            return false;
        }
        hiding += usize::from(parse_tag(&text[at..], &mut scanned).is_some_and(|tag| {
            !tag.closing
                && !VOID.contains(&tag.name.as_str())
                && !DROPPED_VOID.contains(&tag.name.as_str())
                && (is_hidden(&tag) || is_closed_by_default(&tag))
        }));
        if hiding > 1 {
            return false;
        }
    }
    true
}

/// Where a browser's reading of a `<` the scan cannot read ends: the tags before it may be
/// part of that one.
fn unread_end(text: &str) -> usize {
    text.find('>')
        .filter(|&end| {
            !text
                .get(..end)
                .is_some_and(|read| read.contains(['"', '\'']))
        })
        .map_or(usize::MAX, |end| end + 1)
}

/// Whether `<!` or `<?` at the start of `text`, in code, is no comment to remove.
fn is_code_operator(text: &str) -> bool {
    !text.starts_with("<!--") || !text.contains("-->")
}

/// The length of the comment whose body starts `comment`, its `<!--` not counted, or `None` when
/// it never closes.
fn skip_comment(comment: &str, skipping: &mut Option<Skip>, unread: &mut usize) -> Option<usize> {
    let end = comment.find("-->");
    let body = end.and_then(|end| comment.get(..end)).unwrap_or(comment);
    // A browser ends these comments sooner, so what they hold may be tags.
    if body.starts_with('>') || body.starts_with("->") || body.contains("--!>") {
        *unread = usize::MAX;
        if let Some(skip) = skipping {
            skip.doubt();
        }
    }
    end.map(|end| end + 3)
}

/// Notes the `<` at `at`, starting `rest`, that does not read as a tag: a browser may still read
/// one there, up to the next `>`.
fn note_unreadable(rest: &str, at: usize, skipping: &mut Option<Skip>, unread: &mut usize) {
    let opens = rest
        .as_bytes()
        .get(1)
        .is_some_and(|&b| b.is_ascii_alphabetic() || b == b'/');
    if !opens {
        return;
    }
    if let Some(skip) = skipping {
        skip.doubt();
    }
    // Inside an unread stretch the end is the same, so it is not searched for again.
    if at >= *unread {
        *unread = at.saturating_add(unread_end(rest));
    }
}

/// Calls `emit` for text and for every tag that survives removal. Markdown keeps
/// `<https://…>` and drops other `<scheme:…>` forms. In `code`, only what is hidden, loads or
/// runs is removed; a bare `<name>` there is more likely a generic than an element.
#[expect(
    clippy::string_slice,
    reason = "bounds are ASCII positions or come from char-boundary searches"
)]
fn scan(
    text: &str,
    syntax: Syntax,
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
    let mut skipping: Option<Skip> = None;
    let mut open_elements = OpenElements::default();
    // Tags before this may not be tags to a browser.
    let mut unread = 0;
    let may_imply_end = hides_at_most_once(text);
    let mut at = 0;
    while at < text.len() {
        let rest = &text[at..];
        let next = rest.find('<');
        let mut before = &rest[..next.unwrap_or(rest.len())];
        if let Some(skip) = &skipping {
            match skip
                .paragraph_end(before, &open_elements)
                .filter(|_| matches!(syntax, Syntax::Markdown { lines_kept: true }))
            {
                Some(end) => {
                    skipping = None;
                    before = &before[end..];
                }
                None => before = "",
            }
        }
        if !before.is_empty() {
            emit(Token::Text(before));
        }
        let Some(open) = next else { break };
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
            at +=
                skip_comment(comment, &mut skipping, &mut unread).map_or(rest.len(), |len| len + 4);
            continue;
        }
        if rest.starts_with("<!") || rest.starts_with("<?") {
            removed.comments += usize::from(skipping.is_none());
            at += rest.find('>').map_or(rest.len(), |end| end + 1);
            continue;
        }
        if matches!(syntax, Syntax::Markdown { .. })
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
            note_unreadable(rest, at, &mut skipping, &mut unread);
            at += 1;
            continue;
        };
        let raw = &rest[..tag.len];
        let start = at;
        at += tag.len;
        if let Some(skip) = &mut skipping {
            if start < unread && matches!(skip.end, End::Implied { .. }) {
                continue;
            }
            let standing = standing(text, start, syntax, code);
            match skip.step(&tag, standing, &open_elements) {
                Step::Inside => continue,
                Step::Ended => {
                    skipping = None;
                    continue;
                }
                Step::EndedBefore => skipping = None,
            }
        }
        let void = DROPPED_VOID.contains(&tag.name.as_str()) || VOID.contains(&tag.name.as_str());
        let closed_later = last_close.get(&tag.name).is_some_and(|&close| close >= at);
        // Nothing to remove: no attributes to load from and no content to hide.
        if in_code && !tag.attributes.contains('=') && (void || !closed_later) {
            open_elements.doubt |= !void;
            emit(Token::Tag {
                tag,
                raw,
                in_code,
                closed_later,
            });
            continue;
        }
        if DROPPED_VOID.contains(&tag.name.as_str()) {
            removed.images += 1;
            continue;
        }
        let dropped =
            DROPPED.contains(&tag.name.as_str()) || (!tag.closing && is_closed_by_default(&tag));
        let hidden = !tag.closing && is_hidden(&tag);
        if !tag.closing && !void && !tag.closes_itself() && (hidden || (dropped && closed_later)) {
            removed.elements += 1;
            skipping = Some(Skip::new(
                tag,
                &open_elements,
                may_imply_end && start >= unread,
            ));
            continue;
        }
        let ignored = TABLE_CONTENT.contains(&tag.name.as_str()) && !open_elements.has("table");
        if start < unread || standing(text, start, syntax, code) == Standing::Text {
            open_elements.doubt |= !void;
        } else if tag.closing {
            open_elements.close(&tag.name);
        } else if !void && !ignored {
            open_elements.open(&tag.name);
        }
        if dropped || hidden {
            removed.elements += usize::from(!tag.closing);
            continue;
        }
        emit(Token::Tag {
            tag,
            raw,
            in_code,
            closed_later,
        });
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

/// Whether dropping the known tag loses no text. A bare start tag nothing closes, or one written
/// like a type parameter (`Vec<S>`), may be a part of the prose.
fn is_markup(tag: &Tag<'_>, raw: &str, closed_later: bool, before: &str) -> bool {
    let type_parameter = || {
        raw.bytes().any(|b| b.is_ascii_uppercase())
            && before.ends_with(|c: char| c.is_alphanumeric() || c == '_')
    };
    tag.closing
        || VOID.contains(&tag.name.as_str())
        || tag.attributes.contains('=')
        || (closed_later && !type_parameter())
}

/// Markdown with raw HTML: hidden and active elements removed, known tags dropped, other tags
/// with attributes stripped of them, anything that is not HTML (`Vec<String>`) left as written.
#[expect(
    clippy::string_slice,
    reason = "bounds are ASCII positions or come from char-boundary searches"
)]
pub(super) fn filter_markdown(text: &str, source: &str, removed: &mut RemovedContent) -> String {
    let mut out = String::with_capacity(text.len());
    let syntax = Syntax::Markdown {
        lines_kept: keeps_lines(text, source)
            && !RAW_OPENERS.iter().any(|opener| text.contains(opener)),
    };
    scan(
        text,
        syntax,
        &Code::of(text),
        removed,
        |token| match token {
            Token::Text(text) => out.push_str(text),
            Token::Tag {
                tag,
                raw,
                in_code,
                closed_later,
            } => {
                let name = tag.name.as_str();
                let known = KNOWN.contains(&name);
                if in_code || (!known && !tag.attributes.contains('=')) {
                    out.push_str(raw);
                } else if known
                    && !MEANINGFUL.contains(&name)
                    && is_markup(&tag, raw, closed_later, &out)
                {
                    let separates = SEPARATING.contains(&name) || ENDS_PARAGRAPH.contains(&name);
                    if separates && !out.is_empty() && !out.ends_with(char::is_whitespace) {
                        out.push(' ');
                    }
                } else {
                    out.push('<');
                    if tag.closing {
                        out.push('/');
                    }
                    out.push_str(&raw[1 + usize::from(tag.closing)..][..tag.name.len()]);
                    out.push('>');
                }
            }
        },
    );
    out
}

/// Rendered HTML as text with Markdown headings, lists and code fences.
pub(super) fn to_text(html: &str, removed: &mut RemovedContent) -> String {
    let mut out = String::with_capacity(html.len() / 2);
    let mut preformatted = false;
    scan(
        html,
        Syntax::Html,
        &Code::default(),
        removed,
        |token| match token {
            Token::Text(text) => out.push_str(&decode_entities(text)),
            Token::Tag { tag, .. } => match (tag.name.as_str(), tag.closing) {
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
