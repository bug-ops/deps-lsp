//! A linear HTML tag scanner: drops hidden and active elements, and either strips attributes
//! (Markdown) or turns the document into text (HTML).

use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap};
use std::ops::Range;

use super::RemovedContent;
use super::markdown::{Code, RAW_BLOCK, is_blank_line};
use crate::library_docs::{DocFormat, PublisherLink};

/// Elements removed together with their content.
const DROPPED: &[&str] = &[
    "script", "style", "iframe", "object", "embed", "template", "noscript", "video", "audio",
    "picture", "svg", "math", "frameset", "form",
];
/// Elements without content that load or configure something.
const DROPPED_VOID: &[&str] = &["img", "source", "meta", "link", "base", "frame", "input"];
const VOID: &[&str] = &["br", "hr", "wbr", "col", "area", "track", "param"];
/// Elements whose content a browser reads as text up to their own end tag; after `plaintext`
/// everything is text.
const RAW_TEXT: &[&str] = &[
    "iframe", "noembed", "noframes", "noscript", "script", "style", "textarea", "title", "xmp",
];
/// The elements HTML calls "special", past which the end tag of an ordinary element does not
/// reach, and `svg` and `math`.
const SPECIAL: &[&str] = &[
    "address",
    "applet",
    "area",
    "article",
    "aside",
    "base",
    "basefont",
    "bgsound",
    "blockquote",
    "body",
    "br",
    "button",
    "caption",
    "center",
    "col",
    "colgroup",
    "dd",
    "details",
    "dir",
    "div",
    "dl",
    "dt",
    "embed",
    "fieldset",
    "figcaption",
    "figure",
    "footer",
    "form",
    "frame",
    "frameset",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "head",
    "header",
    "hgroup",
    "hr",
    "html",
    "iframe",
    "img",
    "input",
    "keygen",
    "li",
    "link",
    "listing",
    "main",
    "marquee",
    "math",
    "menu",
    "meta",
    "nav",
    "noembed",
    "noframes",
    "noscript",
    "object",
    "ol",
    "p",
    "param",
    "plaintext",
    "pre",
    "script",
    "search",
    "section",
    "select",
    "source",
    "style",
    "summary",
    "svg",
    "table",
    "tbody",
    "td",
    "template",
    "textarea",
    "tfoot",
    "th",
    "thead",
    "title",
    "tr",
    "track",
    "ul",
    "wbr",
    "xmp",
];
/// Elements a browser reopens after what held them has ended.
const FORMATTING: &[&str] = &[
    "a", "b", "big", "code", "em", "font", "i", "nobr", "s", "small", "strike", "strong", "tt", "u",
];
/// Elements a browser closes together with a block around them.
const CLOSED_WITH_PARENT: &[&str] = &[
    "caption", "colgroup", "dd", "dt", "li", "p", "tbody", "td", "tfoot", "th", "thead", "tr",
];
/// Elements `</form>` closes by implication.
const CLOSED_BY_FORM: &[&str] = &[
    "dd", "dt", "li", "optgroup", "option", "p", "rb", "rp", "rt", "rtc",
];
const HEADINGS: &[&str] = &["h1", "h2", "h3", "h4", "h5", "h6"];
/// Elements whose start tag a browser ignores in a body.
const NOT_OPENED: &[&str] = &["body", "frame", "frameset", "head", "html"];
/// Past these the end tag of a block-level element does not reach.
const SCOPE: &[&str] = &[
    "applet", "caption", "marquee", "math", "object", "select", "svg", "table", "td", "template",
    "th",
];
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
/// Start tags that end a paragraph besides [`ENDS_PARAGRAPH`].
const ENDS_PARAGRAPH_TOO: &[&str] = &[
    "dir",
    "form",
    "hgroup",
    "listing",
    "plaintext",
    "summary",
    "xmp",
];
/// Start tags that close every open `svg` and `math` element.
const LEAVES_FOREIGN: &[&str] = &[
    "b",
    "big",
    "blockquote",
    "body",
    "br",
    "center",
    "code",
    "dd",
    "div",
    "dl",
    "dt",
    "em",
    "embed",
    "font",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "head",
    "hr",
    "i",
    "img",
    "li",
    "listing",
    "menu",
    "meta",
    "nobr",
    "ol",
    "p",
    "pre",
    "ruby",
    "s",
    "small",
    "span",
    "strike",
    "strong",
    "sub",
    "sup",
    "table",
    "tt",
    "u",
    "ul",
    "var",
];
/// `svg` and `math` elements that hold HTML.
const HOLDS_HTML: &[&str] = &[
    "annotation-xml",
    "desc",
    "foreignobject",
    "mi",
    "mn",
    "mo",
    "ms",
    "mtext",
    "title",
];
/// Elements inside which an implied or own end tag still reaches the element around them.
const INLINE: &[&str] = &[
    "a", "abbr", "b", "bdi", "bdo", "cite", "code", "data", "del", "dfn", "em", "font", "i", "ins",
    "kbd", "mark", "nobr", "q", "s", "samp", "small", "span", "strike", "strong", "sub", "sup",
    "time", "tt", "u", "var",
];
/// The [`rank`] of an element only its own end tag closes.
const SEALED: usize = 6;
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

/// What a `<` outside a quoted value does to the tag being read.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Reading {
    /// It ends the reading: a Markdown renderer may start another tag there.
    Cut,
    /// It is an ordinary character, as to a browser.
    Browser,
}

impl Reading {
    fn cuts(self, byte: u8) -> bool {
        self == Self::Cut && byte == b'<'
    }
}

const fn is_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | b'\x0c' | b'\r')
}

/// What separates the attributes of a tag, for a browser.
const fn is_separator(byte: u8) -> bool {
    is_space(byte) || byte == b'/'
}

const fn ends_name(byte: u8) -> bool {
    is_separator(byte) || byte == b'>'
}

fn advance(bytes: &[u8], at: &mut usize, within: impl Fn(u8) -> bool) {
    while bytes.get(*at).is_some_and(|&byte| within(byte)) {
        *at += 1;
    }
}

/// A step of the HTML tokenizer inside a tag.
enum Lexed {
    Attribute {
        name: Range<usize>,
        value: Range<usize>,
    },
    /// The `>`, where the position is left.
    End { self_closing: bool },
    /// The text, or the reading, stops inside the tag.
    Unfinished,
}

fn lex_attribute(bytes: &[u8], at: &mut usize, reading: Reading) -> Lexed {
    let mut slash = false;
    while let Some(&byte) = bytes.get(*at).filter(|&&byte| is_separator(byte)) {
        slash = byte == b'/';
        *at += 1;
    }
    match bytes.get(*at) {
        Some(b'>') => {
            return Lexed::End {
                self_closing: slash,
            };
        }
        Some(&byte) if !reading.cuts(byte) => {}
        _ => return Lexed::Unfinished,
    }
    // The first byte belongs to the name whatever it is, `=` and quotes included.
    let start = *at;
    *at += 1;
    advance(bytes, at, |byte| {
        !(ends_name(byte) || byte == b'=' || reading.cuts(byte))
    });
    let name = start..*at;
    advance(bytes, at, is_space);
    if bytes.get(*at) != Some(&b'=') {
        let value = *at..*at;
        return Lexed::Attribute { name, value };
    }
    *at += 1;
    advance(bytes, at, is_space);
    let value = match bytes.get(*at) {
        Some(&quote @ (b'"' | b'\'')) => {
            *at += 1;
            let start = *at;
            advance(bytes, at, |byte| byte != quote);
            if *at >= bytes.len() {
                return Lexed::Unfinished;
            }
            *at += 1;
            start..*at - 1
        }
        _ => {
            let start = *at;
            advance(bytes, at, |byte| {
                !(is_space(byte) || byte == b'>' || reading.cuts(byte))
            });
            start..*at
        }
    };
    Lexed::Attribute { name, value }
}

/// Parses a tag at the start of `text`; `scanned` receives the bytes looked at.
#[expect(
    clippy::string_slice,
    reason = "bounds are ASCII positions or come from char-boundary searches"
)]
fn parse_tag<'a>(text: &'a str, reading: Reading, scanned: &mut usize) -> Option<Tag<'a>> {
    let bytes = text.as_bytes();
    let bytes = bytes.get(..MAX_TAG_BYTES).unwrap_or(bytes);
    let closing = bytes.get(1) == Some(&b'/');
    let start = if closing { 2 } else { 1 };
    if !bytes.get(start).is_some_and(u8::is_ascii_alphabetic) {
        return None;
    }
    let mut at = start;
    advance(bytes, &mut at, |byte| {
        !(ends_name(byte) || reading.cuts(byte))
    });
    let name_end = at;
    let self_closing = loop {
        match lex_attribute(bytes, &mut at, reading) {
            Lexed::Attribute { .. } => {}
            Lexed::End { self_closing } => break Some(self_closing),
            Lexed::Unfinished => break None,
        }
    };
    *scanned += at;
    Some(Tag {
        self_closing: self_closing?,
        name: text[start..name_end].to_ascii_lowercase(),
        closing,
        attributes: &text[name_end..at],
        len: at + 1,
    })
}

/// `name="value"` pairs, names lowercased.
fn attributes(text: &str) -> impl Iterator<Item = (String, &str)> {
    let mut at = 0;
    std::iter::from_fn(
        move || match lex_attribute(text.as_bytes(), &mut at, Reading::Browser) {
            Lexed::Attribute { name, value } => {
                Some((text.get(name)?.to_ascii_lowercase(), text.get(value)?))
            }
            Lexed::End { .. } | Lexed::Unfinished => None,
        },
    )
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

fn is_void(name: &str) -> bool {
    VOID.contains(&name) || DROPPED_VOID.contains(&name)
}

/// Whether `tag` starts an element a browser does not show.
fn starts_hidden(tag: &Tag<'_>) -> bool {
    !tag.closing && !is_void(&tag.name) && (is_hidden(tag) || is_closed_by_default(tag))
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

/// Whether the start tag `tag` may close an open element `own`, itself or with one around it.
fn may_end(own: &str, tag: &str, around: &OpenElements) -> bool {
    let near = |names: &[&str]| around.doubt || names.iter().any(|name| around.has(name));
    let ends_paragraph = ENDS_PARAGRAPH.contains(&tag) || ENDS_PARAGRAPH_TOO.contains(&tag);
    let closes_outer = match tag {
        "button" => own == tag || near(&[tag]),
        "input" | "select" if own == "select" => true,
        "hr" | "input" | "optgroup" | "option" | "select" => {
            near(&["optgroup", "option", "select"])
        }
        "rb" | "rp" | "rt" | "rtc" => near(&["ruby"]),
        "table" => own == tag || near(&[tag]),
        "td" | "th" if own == "tr" => false,
        _ if TABLE_CONTENT.contains(&tag) => near(&["table"]),
        _ => false,
    };
    if closes_outer || (LEAVES_FOREIGN.contains(&tag) && near(&["math", "svg"])) {
        return true;
    }
    let item = match tag {
        "li" => near(&["li"]),
        "dd" | "dt" => near(&["dd", "dt"]),
        _ => false,
    };
    match own {
        "p" => ends_paragraph,
        "li" => tag == "li",
        "dd" | "dt" => matches!(tag, "dd" | "dt"),
        "address" | "div" => item,
        "form" => tag == "form",
        _ if HEADINGS.contains(&own) => HEADINGS.contains(&tag),
        _ if SPECIAL.contains(&own) => false,
        // Nothing keeps what closes an element around it from closing it too.
        _ => {
            own == tag
                || item
                || (matches!(tag, "a" | "nobr") && near(&[tag]))
                || (ends_paragraph && near(&["p"]))
        }
    }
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
    /// A browser may hold other elements open than these: a tag was shown as text or may be a
    /// part of another, or an end tag was ignored.
    doubt: bool,
    /// The text names a formatting element, which a browser may reopen inside any later element.
    formatting: bool,
    /// The text starts more than one table, and a browser may have closed one kept open here.
    several_tables: bool,
    text_content: TextContent,
}

/// What a browser reads as the content of an element such as `textarea`, and not as markup.
#[derive(Clone, Copy)]
enum TextContent {
    /// The text before this position, where the last such element ends.
    Until(usize),
    /// Such an element never ends, so what follows it is not told apart any more.
    Unended,
}

impl Default for TextContent {
    fn default() -> Self {
        Self::Until(0)
    }
}

impl OpenElements {
    fn of(text: &str) -> Self {
        let mut open = Self::default();
        let mut tables = 0_usize;
        for after in text.split('<').skip(1) {
            let name = after
                .split(|c| u8::try_from(c).is_ok_and(ends_name))
                .next()
                .unwrap_or_default();
            open.formatting |= FORMATTING
                .iter()
                .any(|formatting| name.eq_ignore_ascii_case(formatting));
            tables += usize::from(name.eq_ignore_ascii_case("table"));
        }
        open.several_tables = tables > 1;
        open
    }

    fn has(&self, name: &str) -> bool {
        self.depths
            .get(name)
            .is_some_and(|depths| !depths.is_empty())
    }

    fn innermost(&self) -> Option<&str> {
        self.stack.last().map(|(name, _)| name.as_str())
    }

    fn open(&mut self, name: &str) {
        let mut holds = self.stack.last().map_or([0; SEALED], |&(_, holds)| holds);
        let past = self.stack.len() + 1;
        for held in holds.iter_mut().take(rank(name)) {
            *held = past;
        }
        self.depths
            .entry(name.to_string())
            .or_default()
            .push(self.stack.len());
        self.stack.push((name.to_string(), holds));
    }

    /// Whether a browser reads the tag at `at` as text.
    const fn reads_as_text(&self, at: usize) -> bool {
        matches!(self.text_content, TextContent::Until(end) if at < end)
    }

    /// Takes in the start tag of `name`, whose content starts at `at`.
    fn note_text_content(&mut self, name: &str, at: usize, source: &Source<'_>) {
        let holds_text = matches!(
            name,
            "iframe" | "noembed" | "noframes" | "style" | "textarea" | "title" | "xmp"
        );
        let TextContent::Until(last_end) = self.text_content else {
            return;
        };
        // Inside `svg` and `math` these hold markup like any other element.
        if !holds_text || at <= last_end || self.has("svg") || self.has("math") {
            return;
        }
        self.text_content = source
            .text_content_end(name, at)
            .map_or(TextContent::Unended, TextContent::Until);
    }

    /// Takes in a tag outside a removal, ending at `end`; a browser may not read an `unsure` one.
    fn note(&mut self, tag: &Tag<'_>, unsure: bool, end: usize, source: &Source<'_>) {
        let name = tag.name.as_str();
        let void = is_void(name);
        // A browser ignores a table part outside a table.
        let ignored = TABLE_CONTENT.contains(&name) && !self.has("table");
        if unsure {
            self.doubt |= !void;
        } else if tag.closing {
            self.close(name);
        } else if !void && !ignored {
            self.open(name);
            self.note_text_content(name, end, source);
        }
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
            if let Some(depths) = self.depths.get_mut(&closed) {
                depths.pop();
            }
        }
    }
}

fn is_transparent(name: &str) -> bool {
    name == "p" || INLINE.contains(&name)
}

/// What, opened inside an element, keeps its end tag from closing it.
#[derive(Clone, Copy)]
enum Blockers {
    /// Any of [`SPECIAL`].
    Special,
    /// Any hidden element.
    Hidden,
    Named(&'static [&'static str]),
    /// [`SCOPE`] and these.
    Scope(&'static [&'static str]),
}

impl Blockers {
    /// Those of the element `name`.
    fn of(name: &str, in_table: bool) -> Self {
        match name {
            "li" => Self::Scope(&["ol", "ul"]),
            "p" => Self::Scope(&["button"]),
            "table" => Self::Named(&["table", "template"]),
            // A browser ignores a table part outside a table.
            _ if TABLE_CONTENT.contains(&name) && !in_table => Self::Hidden,
            _ if TABLE_CONTENT.contains(&name) => Self::Named(&["table", "template"]),
            "dialog" => Self::Scope(&[]),
            // The end tag of a `form` leaves what it holds open.
            "form" | "math" | "svg" => Self::Special,
            _ if SPECIAL.contains(&name) => Self::Scope(&[]),
            _ => Self::Special,
        }
    }
}

/// The elements open inside a hidden one, by position; the hidden one stands at 0.
///
/// A browser may have closed, or never opened, any of them. An end tag takes out its own element,
/// and [`CLOSED_WITH_PARENT`] above it only where a browser surely has that element open too.
#[derive(Default)]
struct Inner {
    /// The positions of the open elements of each name, innermost last.
    positions: HashMap<String, Vec<usize>>,
    special: BTreeSet<usize>,
    hidden: BTreeSet<usize>,
    /// The hidden ones a browser reopens.
    reopened: BTreeSet<usize>,
    /// Those a browser surely has open.
    certain: BTreeSet<usize>,
    /// How many are neither inline nor a paragraph.
    blocks: usize,
    len: usize,
    opened: usize,
    /// A tag that closes `svg` and `math` was seen.
    left_foreign: bool,
    /// An `<x/>` in `svg` or `math` was taken as empty that would count if it were open.
    took_as_empty: bool,
    /// Those `</form>` does not close.
    past_form: BTreeSet<usize>,
}

impl Inner {
    fn innermost(&self, name: &str) -> Option<usize> {
        self.positions.get(name)?.last().copied()
    }

    fn has(&self, name: &str) -> bool {
        self.innermost(name).is_some()
    }

    /// Whether an end that reaches the element holding these is certain to.
    const fn are_transparent(&self) -> bool {
        self.blocks == 0
    }

    /// Whether a hidden element stays open past `</form>`, which closes what is on top of the
    /// stack as long as it is one of [`CLOSED_BY_FORM`].
    fn hidden_past_form(&self) -> bool {
        self.hidden
            .first()
            .is_some_and(|first| self.past_form.last().is_some_and(|kept| first <= kept))
    }

    /// Whether nothing but `names` is open.
    fn holds_only(&self, names: &[&str]) -> bool {
        let found: usize = names
            .iter()
            .filter_map(|&name| self.positions.get(name))
            .map(Vec::len)
            .sum();
        found == self.len
    }

    fn innermost_of(&self, names: &[&str]) -> Option<usize> {
        names.iter().filter_map(|name| self.innermost(name)).max()
    }

    /// The element the end tag of `name` closes: that of any heading closes the innermost one.
    fn closed_by<'a>(&self, name: &'a str) -> &'a str {
        if !HEADINGS.contains(&name) {
            return name;
        }
        HEADINGS
            .iter()
            .filter_map(|&heading| Some((self.innermost(heading)?, heading)))
            .max()
            .map_or(name, |(_, heading)| heading)
    }

    /// A browser may not have open what stands at `at` and above.
    fn distrust(&mut self, at: usize) {
        while self.certain.last().is_some_and(|&found| found >= at) {
            self.certain.pop_last();
        }
    }

    /// Distrusts what the start tag of `name` may close.
    fn distrust_replaced(&mut self, name: &str) {
        let replaced = match name {
            "button" | "li" | "select" | "table" => self.innermost(name),
            "dd" | "dt" => self.innermost_of(&["dd", "dt"]),
            _ if HEADINGS.contains(&name) => self.innermost_of(HEADINGS),
            _ if TABLE_CONTENT.contains(&name) => self.innermost("table").map(|at| at + 1),
            _ => None,
        };
        let paragraph = self
            .innermost("p")
            .filter(|_| ENDS_PARAGRAPH.contains(&name));
        if let Some(at) = replaced.into_iter().chain(paragraph).min() {
            self.distrust(at);
        }
    }

    /// Opens `name`; `foreign` says whether it stands in `svg` or `math`.
    fn open(&mut self, name: &str, hidden: bool, foreign: bool) {
        // A second `select` closes the first instead of opening.
        let mut sure = !foreign && !NOT_OPENED.contains(&name);
        sure &= !(name == "select" && self.has(name));
        // A table part is surely one only inside a table that surely is.
        sure &= !TABLE_CONTENT.contains(&name)
            || self
                .innermost("table")
                .is_some_and(|at| self.certain.contains(&at));
        self.distrust_replaced(name);
        // A start tag may break out of `svg` and `math`, closing what is open in them.
        if let Some(at) = self.innermost_of(&["math", "svg"]) {
            self.distrust(at + 1);
        }
        self.opened += 1;
        self.len += 1;
        if sure {
            self.certain.insert(self.opened);
        }
        self.positions
            .entry(name.to_string())
            .or_default()
            .push(self.opened);
        if SPECIAL.contains(&name) {
            self.special.insert(self.opened);
        }
        if !CLOSED_BY_FORM.contains(&name) {
            self.past_form.insert(self.opened);
        }
        if hidden {
            self.hidden.insert(self.opened);
            if FORMATTING.contains(&name) {
                self.reopened.insert(self.opened);
            }
        }
        self.blocks += usize::from(!is_transparent(name));
    }

    /// Whether one of `blockers` is open above the position `at`.
    fn blocked(&self, blockers: Blockers, at: usize) -> bool {
        let above = |name: &&str| self.innermost(name).is_some_and(|found| found > at);
        match blockers {
            Blockers::Special => self.special.last().is_some_and(|&found| found > at),
            Blockers::Hidden => self.hidden.last().is_some_and(|&found| found > at),
            Blockers::Named(names) => names.iter().any(above),
            Blockers::Scope(names) => SCOPE.iter().chain(names).any(above),
        }
    }

    /// Takes out the innermost `name`, unless a browser may ignore its end tag.
    fn close(&mut self, name: &str, blockers: Blockers) {
        let Some(at) = self.innermost(name) else {
            return;
        };
        if self.blocked(blockers, at) {
            self.distrust(at);
            return;
        }
        let sure = self.certain.contains(&at);
        self.take_innermost(name);
        // A paragraph holds none of these, so its end tag says nothing about them.
        if sure && name != "p" && matches!(blockers, Blockers::Scope(_) | Blockers::Named(_)) {
            for &child in CLOSED_WITH_PARENT {
                while self.innermost(child).is_some_and(|found| found > at) {
                    self.take_innermost(child);
                }
            }
        }
        self.distrust(at);
    }

    fn take_innermost(&mut self, name: &str) {
        let Some(at) = self.positions.get_mut(name).and_then(Vec::pop) else {
            return;
        };
        self.special.remove(&at);
        self.past_form.remove(&at);
        self.hidden.remove(&at);
        self.reopened.remove(&at);
        self.certain.remove(&at);
        self.len -= 1;
        self.blocks -= usize::from(!is_transparent(name));
    }
}

/// Where a removed element began.
#[derive(Clone, Copy)]
enum Origin {
    Markup,
    /// In code, where its own tags count like any others. `end` is set when a renderer certainly
    /// reads that code as code, so nothing after it is hidden.
    Code {
        end: Option<usize>,
    },
}

impl Origin {
    /// Of a removal starting with the tag at `tag`.
    fn of(tag: &Range<usize>, in_code: bool, code: &Code) -> Self {
        if !in_code {
            return Self::Markup;
        }
        Self::Code {
            end: code.certain_end(tag.start).filter(|&end| tag.end <= end),
        }
    }
}

/// A hidden element whose content is being removed.
struct Skip {
    origin: Origin,
    name: String,
    /// Its own start tag hides it, rather than only naming an element that is dropped.
    hidden: bool,
    inner: Inner,
    /// An element opened inside it whose content is text up to its own end tag.
    raw_text: Option<String>,
    /// An end tag of an element around it was seen, which a browser may have ended it with.
    outer_ended: bool,
    /// What a browser may have ended it at was seen in it.
    may_have_ended: bool,
    unseen: Unseen,
    end: End,
}

/// The elements Markdown opens and closes that are no tags in the text.
#[derive(Clone, Copy)]
enum Unseen {
    None,
    /// They may start with the line that ends here.
    After(usize),
    Possible,
}

/// What ends a [`Skip`].
enum End {
    /// Nothing: the rest of the text goes.
    Never,
    /// Its own end tag.
    Tag {
        /// Written `<x/>`, which is often meant as empty.
        self_closing: bool,
    },
    /// Also what HTML takes as its end without one, when that is certain.
    Implied {
        before: &'static [&'static str],
        within: &'static [&'static str],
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
        let hidden = is_hidden(&tag);
        let Tag {
            name, self_closing, ..
        } = tag;
        // A browser ignores a table part outside a table, so nothing implies its end.
        let ignored = TABLE_CONTENT.contains(&name.as_str()) && !around.has("table");
        // A `select` inside another only closes that one.
        let ignored_select = name == "select" && around.has("select");
        let end = match implied_end(&name).filter(|_| may_imply_end && !ignored) {
            _ if name == "plaintext" => End::Never,
            Some((before, within)) => End::Implied {
                before,
                within,
                doubt: false,
            },
            None => End::Tag { self_closing },
        };
        Self {
            origin: Origin::Markup,
            hidden,
            name,
            inner: Inner::default(),
            raw_text: None,
            outer_ended: false,
            may_have_ended: ignored_select,
            unseen: Unseen::None,
            end,
        }
    }

    fn among(self, unseen: Unseen) -> Self {
        Self { unseen, ..self }
    }

    fn begun_in(self, origin: Origin) -> Self {
        Self { origin, ..self }
    }

    fn endless(self) -> Self {
        Self {
            end: End::Never,
            ..self
        }
    }

    /// Where the code it began in ends, if it cannot outlive that code.
    fn code_end(&self) -> Option<usize> {
        match self.origin {
            Origin::Code { end } => end,
            Origin::Markup => None,
        }
    }

    /// Where in `text`, which starts at `at` and holds no tag, the removal stops by itself.
    fn stops_in(
        &self,
        text: &str,
        at: usize,
        syntax: Syntax,
        around: &OpenElements,
    ) -> Option<usize> {
        self.code_end()
            .map(|end| end - at)
            .filter(|&end| end <= text.len())
            .or_else(|| {
                self.paragraph_end(text, around).filter(|_| {
                    matches!(
                        syntax,
                        Syntax::Markdown {
                            lines_kept: true,
                            ..
                        }
                    )
                })
            })
    }

    /// Marks a skip that holds something the scan cannot read.
    fn doubt(&mut self) {
        self.may_have_ended = true;
        self.inner.left_foreign = true;
        self.inner.certain.clear();
        if let End::Implied { doubt, .. } = &mut self.end {
            *doubt = true;
        }
    }

    /// What `tag` does, `around` being the elements open around the hidden one.
    fn step(&mut self, tag: &Tag<'_>, standing: Standing, around: &OpenElements) -> Step {
        if matches!(self.end, End::Never) {
            return Step::Inside;
        }
        self.note_end(tag, around);
        if let Some(raw) = &self.raw_text {
            if tag.closing && *raw == tag.name {
                self.raw_text = None;
            }
            return Step::Inside;
        }
        if !tag.closing {
            return self.start_tag(tag, standing, around);
        }
        self.note_outer_end(&tag.name, around);
        if standing == Standing::Text {
            // A browser may read it all the same.
            if let Some(at) = self.inner.innermost(self.inner.closed_by(&tag.name)) {
                self.inner.distrust(at);
            }
            Step::Inside
        } else {
            self.end_tag(&tag.name, standing, around)
        }
    }

    fn note_end(&mut self, tag: &Tag<'_>, around: &OpenElements) {
        let name = tag.name.as_str();
        if tag.closing {
            let outer_part = TABLE_CONTENT.contains(&name) || name == "table";
            let heading = HEADINGS.contains(&name) && HEADINGS.contains(&self.name.as_str());
            self.may_have_ended |= (outer_part || heading)
                && name != self.name
                && !self.inner.has(self.inner.closed_by(name));
            self.inner.left_foreign |= matches!(name, "br" | "p");
        } else {
            self.may_have_ended |= may_end(&self.name, name, around);
            self.inner.left_foreign |= LEAVES_FOREIGN.contains(&name);
        }
    }

    fn note_outer_end(&mut self, name: &str, around: &OpenElements) {
        let name = self.inner.closed_by(name);
        if name == self.name || self.inner.has(name) {
            return;
        }
        self.outer_ended |= if HEADINGS.contains(&name) {
            HEADINGS.iter().any(|heading| around.has(heading))
        } else {
            around.has(name)
        };
    }

    fn start_tag(&mut self, tag: &Tag<'_>, standing: Standing, around: &OpenElements) -> Step {
        let name = tag.name.as_str();
        // An author may rely on what follows to hide the text, not on `<x/>`.
        if matches!(self.end, End::Tag { self_closing: true }) && removes_content(tag) {
            self.end = End::Never;
            return Step::Inside;
        }
        // Only a repeat of the name counts in raw text, so that no less is removed than the
        // author may have meant.
        if RAW_TEXT.contains(&self.name.as_str()) {
            if name == self.name && !matches!(name, "script" | "style") {
                self.inner.open(name, false, false);
            }
            return Step::Inside;
        }
        if name == "plaintext" {
            self.end = End::Never;
            return Step::Inside;
        }
        if let End::Implied {
            before,
            doubt: false,
            ..
        } = self.end
            && standing == Standing::Block
            && self.inner.are_transparent()
            && before.contains(&name)
        {
            return Step::EndedBefore;
        }
        // Inside `svg` and `math` a browser reads markup everywhere, and `<x/>` is empty.
        let foreign = matches!(self.name.as_str(), "math" | "svg")
            || self.inner.has("math")
            || self.inner.has("svg");
        if foreign
            && tag.self_closing
            && !self.inner.left_foreign
            && self.inner.innermost_of(HOLDS_HTML).is_none()
            && !matches!(self.unseen, Unseen::Possible)
        {
            self.inner.took_as_empty |= (self.name == "form" && self.hidden)
                || removes_content(tag)
                || SPECIAL.contains(&name);
            return Step::Inside;
        }
        let ignored =
            TABLE_CONTENT.contains(&name) && !around.has("table") && !self.inner.has("table");
        if RAW_TEXT.contains(&name) {
            self.may_have_ended |= foreign && self.inner.left_foreign;
            if !foreign {
                self.raw_text = Some(name.to_string());
            } else if !tag.self_closing {
                self.inner.open(name, removes_content(tag), foreign);
            }
        } else if !ignored && !is_void(name) && !tag.closes_itself() {
            self.inner.open(name, removes_content(tag), foreign);
        }
        Step::Inside
    }

    /// Whether what follows its own end tag may still be hidden by what is open inside it.
    fn outlives_end_tag(&self, around: &OpenElements) -> bool {
        let unseen = matches!(self.unseen, Unseen::Possible);
        // A browser may ignore a table part that is not surely inside a table.
        let loose_part = TABLE_CONTENT.contains(&self.name.as_str())
            && (!around.has("table") || around.doubt || around.several_tables);
        // An unclosed `template` around hides whatever follows.
        if unseen || loose_part || around.has("template") {
            let kept = self.may_outlive_unseen_blocks();
            if kept || unseen {
                return kept;
            }
        }
        match self.name.as_str() {
            // A `form` end tag takes out the form alone. What stays open in a hidden one is still
            // inside it; after a shown one only what is hidden itself matters.
            "form" => {
                let loose = self.may_have_ended
                    || self.outer_ended
                    || around.doubt
                    // One reopened on top keeps `</form>` from closing what is under it.
                    || around.formatting
                    || ["math", "svg", "table"].iter().any(|name| around.has(name))
                    || self.inner.blocked(Blockers::Scope(&[]), 0);
                (self.hidden && !self.inner.holds_only(CLOSED_BY_FORM))
                    || self.inner.hidden_past_form()
                    || (loose && !self.inner.hidden.is_empty())
            }
            // What breaks out of `svg` and `math` stays open after their end tag.
            "math" | "svg" if !self.inner.hidden.is_empty() => true,
            // It may have ended already, leaving the hidden element open.
            _ if (self.outer_ended || self.may_have_ended) && !self.inner.hidden.is_empty() => true,
            _ => !self.inner.reopened.is_empty(),
        }
    }

    /// The same where Markdown may have opened or closed elements unseen, so that any element
    /// which something can end counts as ended.
    fn may_outlive_unseen_blocks(&self) -> bool {
        match self.name.as_str() {
            _ if self.inner.took_as_empty => true,
            "form" if self.hidden => !self.inner.holds_only(CLOSED_BY_FORM),
            "form" | "math" | "svg" if !self.inner.hidden.is_empty() => true,
            name if (self.outer_ended
                || implied_end(name).is_some()
                || HEADINGS.contains(&name))
                && !self.inner.hidden.is_empty() =>
            {
                true
            }
            _ => !self.inner.reopened.is_empty(),
        }
    }

    fn end_tag(&mut self, name: &str, standing: Standing, around: &OpenElements) -> Step {
        let name = self.inner.closed_by(name);
        if self.inner.has(name) {
            let in_table = around.has("table") || self.inner.has("table");
            self.inner.close(name, Blockers::of(name, in_table));
            return Step::Inside;
        }
        // What may have ended it unnoticed also keeps an implied end from being certain.
        let reached = match self.end {
            End::Implied { .. } => self.inner.are_transparent(),
            // No element a `form` holds stops its end tag.
            End::Never | End::Tag { .. } => {
                self.name == "form"
                    || !self
                        .inner
                        .blocked(Blockers::of(&self.name, around.has("table")), 0)
            }
        };
        if reached {
            if name == self.name {
                if self.outlives_end_tag(around) {
                    return Step::Inside;
                }
                return Step::Ended;
            }
            if let End::Implied {
                within,
                doubt: false,
                ..
            } = self.end
                && !around.doubt
                && standing == Standing::Block
                && around.innermost() == Some(name)
                && within.contains(&name)
            {
                return Step::EndedBefore;
            }
        }
        Step::Inside
    }

    /// Where a Markdown paragraph that is hidden stops in `text`: at a blank line followed by
    /// a line that a renderer shows as a block of its own.
    fn paragraph_end(&self, text: &str, around: &OpenElements) -> Option<usize> {
        if !matches!(self.end, End::Implied { doubt: false, .. }) {
            return None;
        }
        if self.name != "p"
            || around.doubt
            || self.raw_text.is_some()
            || !self.inner.are_transparent()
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
    let Syntax::Markdown { lines_kept, .. } = syntax else {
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
        /// Whether the publisher wrote it as Markdown. Text converted from another format holds
        /// a tag only where a reader is shown one.
        authored: bool,
    },
    Html,
}

/// Whether at most one element of `text` hides its content. Where more do, one may stand
/// inside another or follow it in ways the scan cannot follow, so only an element's own end tag
/// ends it, and no end is implied.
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
        let tag = parse_tag(&text[at..], Reading::Cut, &mut scanned);
        hiding += usize::from(tag.is_some_and(|tag| starts_hidden(&tag)));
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

/// Where a browser ends the content of the raw-text element `name`. In a `script`,
/// `<!--<script>` makes the next `</script>` part of that content.
fn end_tag_at(text: &str, name: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    let tag_at = |at: usize, open: &str| {
        let after = bytes
            .get(at..)
            .and_then(|rest| rest.strip_prefix(open.as_bytes()));
        after.is_some_and(|after| {
            after
                .get(..name.len())
                .is_some_and(|found| found.eq_ignore_ascii_case(name.as_bytes()))
                && after.get(name.len()).is_some_and(|&byte| ends_name(byte))
        })
    };
    let script = name == "script";
    // The "escaped" and "double escaped" states of script data.
    let (mut escaped, mut doubled) = (false, false);
    for at in 0..bytes.len() {
        let rest = bytes.get(at..).unwrap_or_default();
        if script && rest.starts_with(b"<!--") {
            escaped = true;
        } else if escaped && rest.starts_with(b"-->") {
            (escaped, doubled) = (false, false);
        } else if tag_at(at, "</") {
            if !doubled {
                return Some(at);
            }
            doubled = false;
        } else if escaped && tag_at(at, "<") {
            doubled = true;
        }
    }
    None
}

/// Where each element name is closed last.
#[expect(
    clippy::string_slice,
    reason = "bounds are ASCII positions or come from char-boundary searches"
)]
fn last_closes(text: &str) -> HashMap<String, usize> {
    let mut last_close = HashMap::new();
    for (at, _) in text.match_indices("</") {
        let name: String = text[at + 2..]
            .chars()
            .take_while(|&c| !u8::try_from(c).is_ok_and(ends_name))
            .take(16)
            .collect();
        last_close.insert(name.to_ascii_lowercase(), at);
    }
    last_close
}

/// The lines of a Markdown text, looked up in order so each is read a bounded number of times.
struct Lines {
    markdown: bool,
    /// The line break that ends the current line.
    end: usize,
    /// Whether the current line starts with a tag after a blank line, which no list item, quote
    /// or paragraph holds.
    outermost: bool,
}

impl Lines {
    const fn new(syntax: Syntax) -> Self {
        Self {
            markdown: matches!(syntax, Syntax::Markdown { .. }),
            end: 0,
            outermost: false,
        }
    }

    /// What a removal at `at` has to expect; `at` only grows from call to call.
    fn unseen_from(&mut self, text: &str, at: usize) -> Unseen {
        if !self.markdown {
            return Unseen::None;
        }
        if self.end <= at {
            const BREAKS: [char; 2] = ['\n', '\r'];
            let (before, rest) = text.split_at_checked(at).unwrap_or_default();
            self.end = rest.find(BREAKS).map_or(usize::MAX, |found| at + found);
            let start = before.rfind(BREAKS).map_or(0, |found| found + 1);
            let (above, line) = text.split_at_checked(start).unwrap_or_default();
            let above = above.strip_suffix(BREAKS).unwrap_or(above);
            let above = above.rsplit(BREAKS).next().unwrap_or_default();
            self.outermost = line.starts_with('<') && is_blank_line(above);
        }
        if self.outermost {
            Unseen::After(self.end)
        } else {
            Unseen::Possible
        }
    }
}

/// The text a scan reads, and what is known of all of it.
struct Source<'a> {
    text: &'a str,
    syntax: Syntax,
    code: &'a Code,
    /// Where each element name is closed last.
    last_close: HashMap<String, usize>,
    /// Where the last comment is closed, found once: a search per `<!--` is quadratic.
    last_comment_close: Option<usize>,
}

impl<'a> Source<'a> {
    fn new(text: &'a str, syntax: Syntax, code: &'a Code) -> Self {
        Self {
            text,
            syntax,
            code,
            last_close: last_closes(text),
            last_comment_close: text.rfind("-->"),
        }
    }

    /// Whether `<!` or `<?` at `at`, starting `rest` in code, is no comment to remove.
    fn is_code_operator(&self, rest: &str, at: usize) -> bool {
        if rest.starts_with("<!--") {
            self.last_comment_close.is_none_or(|close| close < at)
        } else {
            rest.starts_with("<!") || rest.starts_with("<?")
        }
    }

    fn closes_after(&self, name: &str, at: usize) -> bool {
        self.last_close.get(name).is_some_and(|&close| close >= at)
    }

    /// Where the text content of `name` that starts at `at` ends.
    fn text_content_end(&self, name: &str, at: usize) -> Option<usize> {
        if !self.closes_after(name, at) {
            return None;
        }
        end_tag_at(self.text.get(at..)?, name).map(|len| at + len)
    }

    /// Whether `tag` at `at` opens a `script` or `noscript` that no end tag follows: a browser
    /// shows nothing after it. A tag a reader is shown, in code, escaped, as the content of an
    /// element such as `textarea` or inside an earlier tag, opens nothing.
    fn swallows_the_rest(
        &self,
        tag: &Tag<'_>,
        at: usize,
        unread: usize,
        around: &OpenElements,
    ) -> bool {
        // A browser ends an unread tag with no quote in it at `unread`. A Markdown renderer may
        // split such a tag, so only HTML has that one reading.
        if matches!(self.syntax, Syntax::Html) && at < unread && unread < usize::MAX {
            return false;
        }
        // ASSUMPTION: "escaped text" includes a tag that another format shows as prose.
        let markup = match self.syntax {
            Syntax::Html => true,
            Syntax::Markdown { authored, .. } => {
                // A backslash that is itself escaped escapes nothing.
                let backslashes = self.text.get(..at).map_or(0, |before| {
                    before.len() - before.trim_end_matches('\\').len()
                });
                let escaped = !backslashes.is_multiple_of(2);
                authored && !escaped && !self.code.is_literal(at)
            }
        };
        markup
            && !around.reads_as_text(at)
            && !tag.closing
            && matches!(tag.name.as_str(), "script" | "noscript")
            && !self.closes_after(&tag.name, at)
    }

    /// The removal starting at `at`, where the scan reads no tag but a browser does, and the
    /// length of that tag.
    fn removal_a_browser_starts(
        &self,
        rest: &str,
        at: usize,
        read_through: &mut usize,
        around: &OpenElements,
        lines: &mut Lines,
    ) -> Option<(Skip, usize)> {
        let tag = read_by_a_browser(rest, at, read_through)?;
        let cuts = self.swallows_the_rest(&tag, at, 0, around);
        if !cuts && !starts_hidden(&tag) {
            return None;
        }
        let len = tag.len;
        let skip = Skip::new(tag, around, false).among(lines.unseen_from(self.text, at));
        Some((if cuts { skip.endless() } else { skip }, len))
    }
}

/// The element a browser reads at `at`, where a `<` inside the tag cut the scan's own reading
/// short. `read_through` keeps a stretch from being read twice.
fn read_by_a_browser<'a>(rest: &'a str, at: usize, read_through: &mut usize) -> Option<Tag<'a>> {
    if at < *read_through {
        return None;
    }
    let mut read = 0;
    let tag = parse_tag(rest, Reading::Browser, &mut read);
    *read_through = at + read;
    tag
}

/// Whether the tag at `start` goes with a hidden element, ending the skip where it ends it.
fn swallowed(
    skipping: &mut Option<Skip>,
    tag: &Tag<'_>,
    start: usize,
    unread: usize,
    standing: Standing,
    around: &OpenElements,
) -> bool {
    let Some(skip) = skipping else {
        return false;
    };
    if let Unseen::After(line_end) = skip.unseen {
        // A `---` or `===` line makes a heading that no line start shows.
        let ends_heading = tag.closing && HEADINGS.contains(&tag.name.as_str());
        if line_end <= start || ends_heading {
            skip.unseen = Unseen::Possible;
        }
    }
    if start < unread && matches!(skip.end, End::Implied { .. }) {
        skip.doubt();
        return true;
    }
    let step = skip.step(tag, standing, around);
    if !matches!(step, Step::Inside) {
        *skipping = None;
    }
    !matches!(step, Step::EndedBefore)
}

/// Where the scan goes on from `at`, ending a removal whose code is over.
#[expect(
    clippy::string_slice,
    reason = "bounds are ASCII positions or come from char-boundary searches"
)]
fn past_raw_text(skipping: &mut Option<Skip>, text: &str, at: usize) -> usize {
    let Some(skip) = skipping else {
        return at;
    };
    let end = skip.code_end();
    if end.is_some_and(|end| end <= at) {
        *skipping = None;
        return at;
    }
    let Some(name) = skip.raw_text.as_deref() else {
        return at;
    };
    let bound = end.unwrap_or(text.len());
    at + end_tag_at(&text[at..bound], name).unwrap_or(bound - at)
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
    // So an opening tag that is never closed does not swallow the rest of the document.
    let source = Source::new(text, syntax, code);
    let mut scanned = 0;
    let budget = text.len().saturating_mul(2) + MAX_TAG_BYTES;
    let mut skipping: Option<Skip> = None;
    let mut open_elements = OpenElements::of(text);
    let mut lines = Lines::new(syntax);
    // Tags before this may not be tags to a browser.
    let mut unread = 0;
    // Up to here the text was already read as one tag of a browser.
    let mut read_through = 0;
    let may_imply_end = hides_at_most_once(text);
    let mut at = 0;
    while at < text.len() {
        at = past_raw_text(&mut skipping, text, at);
        let rest = &text[at..];
        let next = rest.find('<');
        let mut before = &rest[..next.unwrap_or(rest.len())];
        if let Some(skip) = &skipping {
            match skip.stops_in(before, at, syntax, &open_elements) {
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
        // A removal that ends with its code reads nothing past it.
        let bound = skipping.as_ref().and_then(Skip::code_end);
        let rest = &text[at..bound.unwrap_or(text.len())];
        let in_code = skipping.is_none() && code.is_literal(at);
        if in_code && source.is_code_operator(rest, at) {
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
            && skipping.is_none()
            && let Some((url, len)) = autolink(rest)
        {
            if PublisherLink::parse(url).is_some() {
                emit(Token::Text(&rest[..len]));
            } else {
                removed.links += 1;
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
        let Some(tag) = parse_tag(rest, Reading::Cut, &mut scanned) else {
            // A browser keeps a `<` inside a tag, so an element it hides may start here.
            if skipping.is_none() {
                if !in_code
                    && let Some((skip, len)) = source.removal_a_browser_starts(
                        rest,
                        at,
                        &mut read_through,
                        &open_elements,
                        &mut lines,
                    )
                {
                    removed.elements += 1;
                    at += len;
                    skipping = Some(skip);
                    continue;
                }
                emit(Token::Text("<"));
            }
            note_unreadable(rest, at, &mut skipping, &mut unread);
            at += 1;
            continue;
        };
        let raw = &rest[..tag.len];
        let start = at;
        at += tag.len;
        let mut standing = standing(text, start, syntax, code);
        // A code span of inline text hides its tags from a removal that began outside code.
        if let Some(skip) = &mut skipping
            && code.is_literal(start)
        {
            match skip.origin {
                Origin::Markup => {
                    skip.inner.certain.clear();
                    skip.may_have_ended = true;
                    continue;
                }
                Origin::Code { .. } => standing = Standing::Inline,
            }
        }
        if swallowed(&mut skipping, &tag, start, unread, standing, &open_elements) {
            continue;
        }
        let void = is_void(&tag.name);
        let closed_later = source.closes_after(&tag.name, at);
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
        let cuts = !in_code && source.swallows_the_rest(&tag, start, unread, &open_elements);
        let removes = hidden || cuts || (dropped && closed_later);
        if !tag.closing && !void && !tag.closes_itself() && removes {
            removed.elements += 1;
            let may_imply_end = may_imply_end && start >= unread && !in_code;
            let skip = Skip::new(tag, &open_elements, may_imply_end)
                .among(lines.unseen_from(text, start))
                .begun_in(Origin::of(&(start..at), in_code, code));
            skipping = Some(if cuts { skip.endless() } else { skip });
            continue;
        }
        let unsure = start < unread || standing == Standing::Text;
        open_elements.note(&tag, unsure, at, &source);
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
pub(super) fn filter_markdown(
    text: &str,
    source: &str,
    format: DocFormat,
    removed: &mut RemovedContent,
) -> String {
    let mut out = String::with_capacity(text.len());
    let authored = format == DocFormat::Markdown;
    // Other formats were converted, so what a client renders is the converted text.
    let shown = if authored { source } else { text };
    let syntax = Syntax::Markdown {
        lines_kept: keeps_lines(text, source)
            && !RAW_OPENERS.iter().any(|opener| text.contains(opener)),
        authored,
    };
    scan(
        text,
        syntax,
        &Code::of(text, keeps_lines(text, shown).then_some(shown)),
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
