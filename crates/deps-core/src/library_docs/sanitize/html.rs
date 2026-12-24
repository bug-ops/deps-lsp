//! Reads publisher text as a browser would and keeps what a reader sees: hidden and active
//! elements go with their content, other tags lose their attributes (Markdown), or the document
//! becomes text (HTML).

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::ops::Range;

use html5ever::{Attribute, LocalName, local_name};

use super::RemovedContent;
use super::blocks::{self, Chunk, Kind, may_open_tag};
use super::tree::{Document, NodeId, Parser, Piece, Untrusted};
use crate::library_docs::DocFormat;

/// Elements removed together with their content: active ones, and those a browser does not show
/// by default.
const DROPPED: &[&str] = &[
    "script", "style", "iframe", "object", "embed", "template", "noscript", "video", "audio",
    "picture", "svg", "math", "frameset", "canvas", "noembed", "noframes", "datalist", "rp",
    "title",
];
/// Tags GitHub shows as text rather than passing them to the browser.
const DISALLOWED: &[&str] = &[
    "title",
    "textarea",
    "style",
    "xmp",
    "iframe",
    "noembed",
    "noframes",
    "script",
    "plaintext",
];
/// Elements without content that load or configure something.
const DROPPED_VOID: &[&str] = &["img", "source", "meta", "link", "base", "frame", "input"];
const VOID: &[&str] = &["br", "hr", "wbr", "col", "area", "track", "param"];
/// Tags that code shows as written, though a browser would not show what follows them as
/// written: they neither hide code from its reader nor run.
const SHOWN_IN_CODE: &[&str] = &[
    "title",
    "textarea",
    "xmp",
    "plaintext",
    "noembed",
    "noframes",
    "canvas",
    "rp",
];
/// Longest autolink looked at.
const MAX_AUTOLINK_BYTES: usize = 64 * 1024;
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
/// Block elements, whose removal would join the words around them.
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
/// Whether an element of this name loads or runs something by being there.
pub(super) fn is_active_element(name: &[u8]) -> bool {
    DROPPED
        .iter()
        .chain(DROPPED_VOID)
        .chain(&["image", "form"])
        .any(|active| name.eq_ignore_ascii_case(active.as_bytes()))
}

/// Whether a browser shows nothing of what the element holds, or the element is active content.
pub(super) fn hides_element(name: &LocalName, attributes: &[Attribute]) -> bool {
    let has = |wanted: &LocalName| attributes.iter().any(|attr| attr.name.local == *wanted);
    DROPPED.contains(&&**name)
        || (*name == local_name!("dialog") && !has(&local_name!("open")))
        || attributes.iter().any(|attr| match &*attr.name.local {
            "hidden" | "popover" => true,
            "aria-hidden" => attr.value.eq_ignore_ascii_case("true"),
            "style" => {
                let style = attr.value.to_ascii_lowercase();
                // Both readings: `/*` inside a CSS string starts no comment.
                hides(&style) || hides(&without_css_comments(&style))
            }
            _ => false,
        })
}

/// Decodes the character references of Markdown, except those a renderer shows as text and never
/// as markup: decoding `&lt;` would turn quoted code into a tag.
pub(super) fn decode_hiding_entities(text: &str) -> Cow<'_, str> {
    decode_where(text, |c| !matches!(c, '<' | '>' | '&'))
}

/// Decodes the character references of a text a browser shows.
fn decode_entities(text: &str) -> Cow<'_, str> {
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
        .take(MAX_AUTOLINK_BYTES)
        .position(|b| b == b'>' || b == b'<' || b.is_ascii_whitespace())?;
    (body.as_bytes().get(end) == Some(&b'>')).then(|| (&body[..end], end + 2))
}

/// Whether dropping the known tag loses no text. A bare start tag nothing closes, or one written
/// like a type parameter (`Vec<S>`), may be a part of the prose.
fn is_markup(tag: &Written<'_>, closed_later: bool, before: &str) -> bool {
    let type_parameter = || {
        tag.name.bytes().any(|b| b.is_ascii_uppercase())
            && before.ends_with(|c: char| c.is_alphanumeric() || c == '_')
    };
    tag.closing
        || VOID.contains(&tag.lower)
        || tag.attributed
        || (closed_later && !type_parameter())
}

/// A tag of a piece of HTML, as the output needs it.
struct Written<'a> {
    /// The name in the publisher's case.
    name: &'a str,
    lower: &'a str,
    closing: bool,
    self_closing: bool,
    attributed: bool,
}

impl Written<'_> {
    /// Writes what is left of the tag: nothing for a known one that carries no meaning, else the
    /// tag without attributes.
    fn write(&self, closed_later: bool, out: &mut String) {
        let known = KNOWN.contains(&self.lower);
        if known && !MEANINGFUL.contains(&self.lower) && is_markup(self, closed_later, out) {
            let separates =
                SEPARATING.contains(&self.lower) || ENDS_PARAGRAPH.contains(&self.lower);
            if separates && !out.is_empty() && !out.ends_with(char::is_whitespace) {
                out.push(' ');
            }
            return;
        }
        out.push('<');
        if self.closing {
            out.push('/');
        }
        out.push_str(self.name);
        if self.self_closing && !known {
            out.push('/');
        }
        out.push('>');
    }
}

/// The name of a tag as the publisher wrote it, looked for from `from` on.
fn written_name<'a>(source: &'a str, from: &mut usize, lower: &'a str, closing: bool) -> &'a str {
    let bytes = source.as_bytes();
    let skip = 1 + usize::from(closing);
    while let Some(at) = source.get(*from..).and_then(|rest| rest.find('<')) {
        let start = *from + at + skip;
        *from += at + 1;
        let found = source.get(start..start + lower.len());
        if let Some(found) = found.filter(|found| found.eq_ignore_ascii_case(lower))
            && (!closing || bytes.get(start - 1) == Some(&b'/'))
        {
            return found;
        }
    }
    lower
}

/// Writes publisher text so that a `<` which could start a tag stays quoted.
fn push_quoted(text: &str, out: &mut String) {
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        let opens_tag = c == '<'
            && chars
                .peek()
                .is_some_and(|&next| next.is_ascii_alphabetic() || matches!(next, '/' | '!' | '?'));
        match c {
            _ if opens_tag => out.push_str("&lt;"),
            '\u{a0}' => out.push(' '),
            c => out.push(c),
        }
    }
}

/// What is remembered across the chunks of one document.
struct Writer<'a> {
    document: &'a Document,
    /// Whether each open element of a name is shown, innermost last.
    open: HashMap<&'a str, Vec<bool>>,
    /// The last piece that closes each name.
    last_close: HashMap<&'a str, usize>,
}

impl<'a> Writer<'a> {
    fn new(document: &'a Document) -> Self {
        let last_close = document
            .pieces
            .iter()
            .enumerate()
            .filter_map(|(at, piece)| match piece {
                Piece::Close { name } => Some((&**name, at)),
                _ => None,
            })
            .collect();
        Self {
            document,
            open: HashMap::new(),
            last_close,
        }
    }

    /// Whether the start tag stays, noting it and counting it when it does not.
    fn opened(
        &mut self,
        name: &'a str,
        element: Option<NodeId>,
        removed: &mut RemovedContent,
    ) -> bool {
        let shown = element.is_none_or(|node| self.document.is_shown(node));
        if !VOID.contains(&name) && !DROPPED_VOID.contains(&name) {
            self.open.entry(name).or_default().push(shown);
        }
        if DROPPED_VOID.contains(&name) {
            removed.images += 1;
            return false;
        }
        if element.is_some_and(|node| self.document.starts_hiding(node)) || name == "form" {
            removed.elements += 1;
        }
        // A tag a browser ignores makes no element, and so no content of its own.
        shown && name != "form"
    }

    /// Whether a start tag in code stays: unlike in markup, only hidden elements go.
    fn opened_in_code(
        &mut self,
        name: &'a str,
        element: Option<NodeId>,
        removed: &mut RemovedContent,
    ) -> bool {
        let shown = element.is_none_or(|node| self.document.is_shown(node));
        if !VOID.contains(&name) && !DROPPED_VOID.contains(&name) {
            self.open.entry(name).or_default().push(shown);
        }
        if element.is_some_and(|node| self.document.starts_hiding(node)) {
            removed.elements += 1;
        }
        shown
    }

    /// Whether an end tag in code stays.
    fn closed_in_code(&mut self, name: &str) -> bool {
        self.open.get_mut(name).and_then(Vec::pop) != Some(false)
    }

    /// Whether the end tag stays.
    fn closed(&mut self, name: &str) -> bool {
        let shown = self.open.get_mut(name).and_then(Vec::pop);
        shown != Some(false) && name != "form" && !DROPPED_VOID.contains(&name)
    }

    /// Writes what is left of a piece of HTML the publisher wrote in Markdown.
    fn html(
        &mut self,
        source: &str,
        pieces: Range<usize>,
        removed: &mut RemovedContent,
        out: &mut String,
    ) {
        let mut from = 0;
        for at in pieces {
            match self.document.pieces.get(at) {
                Some(Piece::Text(node)) if self.document.is_shown(*node) => {
                    push_quoted(self.document.text(*node), out);
                }
                Some(Piece::Open {
                    name,
                    element,
                    attributed,
                    self_closing,
                }) => {
                    let written = written_name(source, &mut from, name, false);
                    if self.opened(name, *element, removed) {
                        let closed_later = self
                            .last_close
                            .get(&**name)
                            .is_some_and(|&close| close > at);
                        Written {
                            name: written,
                            lower: name,
                            closing: false,
                            self_closing: *self_closing,
                            attributed: *attributed,
                        }
                        .write(closed_later, out);
                        // A browser drops the line break after `<pre>`; the output keeps it.
                        let breaks = source
                            .get(from..)
                            .and_then(|rest| rest.split_once('>'))
                            .is_some_and(|(_, after)| after.starts_with(['\n', '\r']));
                        if &**name == "pre" && breaks {
                            out.push('\n');
                        }
                    }
                }
                Some(Piece::Close { name }) => {
                    let written = written_name(source, &mut from, name, true);
                    if self.closed(name) {
                        Written {
                            name: written,
                            lower: name,
                            closing: true,
                            self_closing: false,
                            attributed: false,
                        }
                        .write(false, out);
                    }
                }
                Some(Piece::Text(_)) | None => {}
            }
        }
    }
}

/// Parses the chunks as one page, each read as `html` says.
fn parse<'a>(chunks: impl Iterator<Item = &'a str> + Clone) -> Result<Document, Untrusted> {
    let mut parser = Parser::new(chunks.clone().map(str::len).sum())?;
    for html in chunks {
        parser.chunk(html)?;
    }
    parser.finish()
}

/// Whether what follows a `<` is a tag GitHub shows as text (GFM "disallowed raw HTML").
fn is_disallowed_tag(rest: &str) -> bool {
    let rest = rest.strip_prefix('/').unwrap_or(rest);
    let name = rest
        .split(|c: char| c.is_ascii_whitespace() || matches!(c, '/' | '>'))
        .next()
        .unwrap_or_default();
    DISALLOWED
        .iter()
        .any(|disallowed| name.eq_ignore_ascii_case(disallowed))
}

/// A reading of the chunks other than the lax one. What any reading hides is removed.
#[derive(Clone, Copy)]
enum Reading {
    CommonMark,
    /// `CommonMark` with GitHub's tag filter.
    GitHub,
}

impl Reading {
    fn of<'a>(self, chunk: &'a Chunk<'_>) -> Cow<'a, str> {
        let html = &*chunk.html;
        match (&chunk.kind, self) {
            (Kind::Prose(literal), _) => Cow::Borrowed(literal),
            (Kind::Wrapper(tag), _) => Cow::Borrowed(tag),
            (Kind::Html, Self::GitHub) if html.split('<').skip(1).any(is_disallowed_tag) => {
                let mut parts = html.split('<');
                let mut out = parts.next().unwrap_or_default().to_string();
                for part in parts {
                    out.push_str(if is_disallowed_tag(part) { "&lt;" } else { "<" });
                    out.push_str(part);
                }
                Cow::Owned(out)
            }
            _ => Cow::Borrowed(html),
        }
    }
}

/// The page another [`Reading`] of the chunks makes, followed chunk by chunk.
struct Other<'a> {
    html: Vec<Cow<'a, str>>,
    document: Document,
    /// The pieces passed so far.
    pieces: usize,
    /// Whether this page has read something unlike the lax one yet.
    diverged: bool,
}

/// What another page makes of one chunk.
#[derive(Default)]
struct Verdict {
    /// The chunk is to be removed.
    hidden: bool,
    /// An element that hides is open after it.
    inside_hidden: bool,
}

impl<'a> Other<'a> {
    /// The pages that differ from the lax one, and from each other.
    fn pages(chunks: &'a [Chunk<'_>]) -> Result<Vec<Self>, Untrusted> {
        let mut pages: Vec<Self> = Vec::new();
        for reading in [Reading::CommonMark, Reading::GitHub] {
            let html: Vec<_> = chunks.iter().map(|chunk| reading.of(chunk)).collect();
            let as_lax = chunks
                .iter()
                .zip(&html)
                .all(|(chunk, read)| chunk.html == *read);
            if as_lax || pages.iter().any(|page| page.html == html) {
                continue;
            }
            let document = parse(html.iter().map(|read| &**read))?;
            pages.push(Self {
                html,
                document,
                pieces: 0,
                diverged: false,
            });
        }
        Ok(pages)
    }

    /// Takes in the chunk at `index`; `lax_shows` says whether the lax page shows text of it.
    fn follow(&mut self, index: usize, lax: &str, lax_shows: bool) -> Verdict {
        let (Some(read), Some(end)) = (self.html.get(index), self.document.chunks.get(index))
        else {
            return Verdict::default();
        };
        let range = self.pieces..end.pieces;
        self.pieces = end.pieces;
        self.diverged |= lax != *read;
        let lost = lax_shows && !self.document.shows_text(range.clone());
        Verdict {
            hidden: self.diverged && (self.document.hides_text(range) || lost),
            inside_hidden: !self.document.is_shown(end.open),
        }
    }
}

/// What the pages make of one chunk.
struct Judgement {
    /// The pieces of the lax page the chunk made.
    pieces: Range<usize>,
    comments: usize,
    /// Another page than the lax one removes the chunk.
    vetoed: bool,
    /// The chunk is not to be shown.
    hidden: bool,
    /// An element that hides is open after it.
    inside_hidden: bool,
}

fn judge<'a>(
    chunks: &'a [Chunk<'_>],
    document: &'a Document,
    mut others: Vec<Other<'a>>,
) -> impl Iterator<Item = Judgement> + 'a {
    let mut passed = 0;
    chunks
        .iter()
        .zip(&document.chunks)
        .enumerate()
        .map(move |(index, (chunk, end))| {
            let pieces = passed..end.pieces;
            passed = end.pieces;
            let lax_shows = document.shows_text(pieces.clone());
            let (mut vetoed, mut inside_other) = (false, false);
            for page in &mut others {
                let verdict = page.follow(index, &chunk.html, lax_shows);
                vetoed |= verdict.hidden;
                inside_other |= verdict.inside_hidden;
            }
            let is_text = matches!(chunk.kind, Kind::Text | Kind::Code | Kind::Prose(_));
            Judgement {
                hidden: vetoed
                    || (is_text && is_hidden_text(document, pieces.clone(), &chunk.html)),
                inside_hidden: inside_other || !document.is_shown(end.open),
                comments: end.comments,
                pieces,
                vetoed,
            }
        })
}

/// The parts of `markdown`, in order, that are hidden when it is read with the pipes that make
/// GitHub's tables.
fn hidden_in_tables(markdown: &str) -> Result<Vec<Range<usize>>, Untrusted> {
    let Some(piped) = blocks::with_table_pipes(markdown) else {
        return Ok(Vec::new());
    };
    let chunks = blocks::chunks(&piped.text);
    let document = parse(chunks.iter().map(|chunk| &*chunk.html))?;
    let mut hidden: Vec<Range<usize>> = Vec::new();
    let mut hide = |range: Range<usize>| {
        let range = piped.source_offset(range.start)..piped.source_offset(range.end);
        match hidden.last_mut() {
            Some(last) if range.start <= last.end => last.end = last.end.max(range.end),
            _ if !range.is_empty() => hidden.push(range),
            _ => {}
        }
    };
    // Where the last chunk ended, if an element that hides was open there.
    let mut open_since = None;
    for (chunk, judged) in chunks
        .iter()
        .zip(judge(&chunks, &document, Other::pages(&chunks)?))
    {
        if let Some(from) = open_since.take() {
            hide(from..chunk.source.start.max(from));
        }
        if judged.hidden || document.hides_text(judged.pieces) {
            hide(chunk.source.clone());
        }
        open_since = judged.inside_hidden.then_some(chunk.source.end);
    }
    if let Some(from) = open_since {
        hide(from..piped.text.len());
    }
    Ok(hidden)
}

/// Whether any of the ordered, disjoint `ranges` reaches into `range`.
fn overlaps(ranges: &[Range<usize>], range: &Range<usize>) -> bool {
    let at = ranges.partition_point(|found| found.end <= range.start);
    ranges.get(at).is_some_and(|found| found.start < range.end)
}

/// Whether a browser shows none or only a part of the text of a chunk.
fn is_hidden_text(document: &Document, pieces: Range<usize>, html: &str) -> bool {
    let mut read = false;
    for piece in document.pieces.get(pieces).unwrap_or_default() {
        if let Piece::Text(node) = piece {
            if !document.is_shown(*node) {
                return true;
            }
            read = true;
        }
    }
    // Text that made no text node was read into a tag or a comment.
    !read && !html.trim().is_empty()
}

/// Whether a chunk of text has nothing to take out: all of it was read as shown text and as tags
/// that carry nothing, so no part of it went into a tag that goes.
fn is_as_written(document: &Document, pieces: Range<usize>, html: &str) -> bool {
    let inert = |name: &str| !KNOWN.contains(&name) && !is_active_element(name.as_bytes());
    let mut read = String::with_capacity(html.len());
    let mut tag_last = false;
    let mut tags = false;
    for piece in document.pieces.get(pieces).unwrap_or_default() {
        match piece {
            Piece::Text(node) if document.is_shown(*node) => {
                read.push_str(document.text(*node));
                tag_last = false;
            }
            Piece::Open {
                name,
                element,
                attributed: false,
                ..
            } if inert(name) && element.is_none_or(|node| document.is_shown(node)) => {
                (tags, tag_last) = (true, true);
            }
            Piece::Close { name } if inert(name) => (tags, tag_last) = (true, true),
            _ => return false,
        }
    }
    let written = decode_entities(html);
    if !tags {
        read == written
    } else if tag_last {
        written.trim_end().ends_with('>')
    } else {
        written.ends_with(read.rsplit('>').next().unwrap_or_default())
    }
}

/// Cuts code into parts that each hold one tag or one stretch of text.
fn code_parts(line: &str) -> impl Iterator<Item = &str> {
    let bytes = line.as_bytes();
    let cuts = (1..bytes.len())
        .filter(move |&at| may_open_tag(bytes, at) || bytes.get(at - 1) == Some(&b'>'))
        .chain([bytes.len()]);
    let mut from = 0;
    cuts.map(move |at| {
        let part = line.get(from..at).unwrap_or_default();
        from = at;
        part
    })
}

/// The lowercased name of the tag `html` starts with, and whether the tag closes an element.
fn tag_name(html: &str) -> Option<(String, bool)> {
    let rest = html.strip_prefix('<')?;
    let (rest, closing) = rest
        .strip_prefix('/')
        .map_or((rest, false), |rest| (rest, true));
    let name = rest
        .split(|c: char| c.is_ascii_whitespace() || matches!(c, '/' | '>'))
        .next()?;
    name.starts_with(|c: char| c.is_ascii_alphabetic())
        .then(|| (name.to_ascii_lowercase(), closing))
}

/// Which parts of code are markup, the rest being text that only looks like it: comments, end
/// tags, and the start tags that a later end tag closes or that have an attribute value. A start
/// tag nothing closes would otherwise take the code after it along, and after an identifier a `<`
/// belongs to a generic or a comparison.
fn code_markup(parts: &[(usize, &str)]) -> Vec<bool> {
    let mut markup = vec![false; parts.len()];
    let mut closed = HashSet::new();
    // Whether a `=` stands before the next `>`.
    let mut valued = false;
    for (at, &(_, part)) in parts.iter().enumerate().rev() {
        valued = match part.split_once('>') {
            Some((tag, _)) => tag.contains('='),
            None => valued || part.contains('='),
        };
        let after_identifier = at
            .checked_sub(1)
            .and_then(|before| parts.get(before))
            .is_some_and(|(_, before)| before.ends_with(|c: char| c.is_alphanumeric() || c == '_'));
        let read = part.starts_with("<!--")
            || tag_name(part).is_some_and(|(name, closing)| {
                if closing {
                    closed.insert(name);
                    return true;
                }
                // Elements whose content is text, or goes with them.
                let swallows = DROPPED.contains(&&*name) || DISALLOWED.contains(&&*name);
                !after_identifier
                    && !SHOWN_IN_CODE.contains(&&*name)
                    && (closed.contains(&name) || (valued && !swallows))
            });
        if let Some(markup) = markup.get_mut(at) {
            *markup = read;
        }
    }
    markup
}

/// The backticks and line ending around the code of a line, which stay whatever goes between.
fn split_delimiters(line: &str) -> (&str, &str, &str) {
    let inner = line.trim_start_matches('`');
    let (head, _) = line.split_at(line.len() - inner.len());
    let body = inner.trim_end_matches(['`', '\r', '\n']);
    let (body, tail) = inner.split_at(body.len());
    (head, body, tail)
}

/// The line breaks of `text`, which keep code in its lines when the rest of it goes.
fn line_breaks(text: &str) -> String {
    text.chars().filter(|&c| matches!(c, '\r' | '\n')).collect()
}

/// The lines of one code block or span without what they would hide as markup, comments
/// included (NFR-SEC-002); all else is kept as written. What a removal opens ends with the code.
fn filter_code(lines: &[&str], removed: &mut RemovedContent) -> Result<Vec<String>, Untrusted> {
    if !lines.iter().any(|line| line.contains('<')) {
        return Ok(lines.iter().map(|&line| line.to_owned()).collect());
    }
    let mut parser = Parser::new(lines.iter().map(|line| line.len()).sum())?;
    let delimited: Vec<_> = lines.iter().map(|line| split_delimiters(line)).collect();
    let parts: Vec<_> = delimited
        .iter()
        .enumerate()
        .flat_map(|(line, &(_, body, _))| code_parts(body).map(move |part| (line, part)))
        .collect();
    for (&(_, part), markup) in parts.iter().zip(code_markup(&parts)) {
        match part.strip_prefix('<') {
            Some(rest) if !markup => parser.chunk(&format!("&lt;{rest}"))?,
            _ => parser.chunk(part)?,
        }
    }
    let document = parser.finish()?;
    let mut writer = Writer::new(&document);
    let mut kept = vec![true; parts.len()];
    // Parts that made nothing yet: they belong to what comes next.
    let mut unfinished = Vec::new();
    let mut pieces = 0;
    for (at, end) in document.chunks.iter().enumerate() {
        let range = pieces..end.pieces;
        pieces = end.pieces;
        let mut hidden = end.comments > 0;
        removed.comments += end.comments;
        if range.is_empty() && !hidden {
            unfinished.push(at);
            continue;
        }
        hidden |= document.hides_text(range.clone());
        for piece in document.pieces.get(range).unwrap_or_default() {
            match piece {
                Piece::Open { name, element, .. } => {
                    hidden |= !writer.opened_in_code(name, *element, removed);
                }
                Piece::Close { name } => hidden |= !writer.closed_in_code(name),
                Piece::Text(_) => {}
            }
        }
        for at in std::mem::take(&mut unfinished).into_iter().chain([at]) {
            if let Some(kept) = kept.get_mut(at) {
                *kept = !hidden;
            }
        }
    }
    let mut bodies = vec![String::new(); lines.len()];
    for ((line, part), kept) in parts.into_iter().zip(kept) {
        if let Some(body) = bodies.get_mut(line) {
            if kept {
                body.push_str(part);
            } else {
                body.push_str(&line_breaks(part));
            }
        }
    }
    Ok(delimited
        .into_iter()
        .zip(bodies)
        .map(|((head, body, tail), kept)| {
            // A span left with nothing goes with its backticks, which would read otherwise.
            if !head.is_empty() && !body.is_empty() && kept.trim().is_empty() {
                format!("{kept}{}", tail.trim_start_matches('`'))
            } else {
                format!("{head}{kept}{tail}")
            }
        })
        .collect())
}

/// The code chunks as they are to be written, by chunk index.
///
/// Code too costly to parse is removed, and with it all later code that would need parsing.
fn filtered_code(
    markdown: &str,
    chunks: &[Chunk<'_>],
    removed: &mut RemovedContent,
) -> HashMap<usize, String> {
    let mut filtered = HashMap::new();
    let mut at = 0;
    let mut too_costly = false;
    while at < chunks.len() {
        let lines: Vec<_> = chunks
            .iter()
            .skip(at)
            .take_while(|chunk| chunk.kind == Kind::Code)
            .map(|chunk| markdown.get(chunk.source.clone()).unwrap_or_default())
            .collect();
        let parse = !too_costly || lines.iter().all(|line| !line.contains('<'));
        let kept = parse
            .then(|| filter_code(&lines, removed).ok())
            .flatten()
            .unwrap_or_else(|| {
                too_costly = true;
                removed.elements += 1;
                lines.iter().map(|line| line_breaks(line)).collect()
            });
        for (offset, text) in kept.into_iter().enumerate() {
            filtered.insert(at + offset, text);
        }
        at += lines.len().max(1);
    }
    filtered
}

/// Makes text of each `script` or `noscript` that no end tag follows. Text converted from another
/// format holds a tag only where a reader is shown one, so there it hides nothing.
fn show_unclosed_scripts(markdown: &str, chunks: &mut [Chunk<'_>]) {
    let mut closed = HashSet::new();
    for chunk in chunks.iter_mut().rev() {
        if !matches!(chunk.kind, Kind::Html | Kind::Prose(_)) {
            continue;
        }
        match tag_name(&chunk.html).filter(|(name, _)| matches!(&**name, "script" | "noscript")) {
            Some((name, true)) => {
                closed.insert(name);
            }
            Some((name, false)) if !closed.contains(&name) => {
                // Only a source that is the chunk itself can be copied as text.
                if markdown.get(chunk.source.clone()) == Some(&*chunk.html) {
                    chunk.kind = Kind::Text;
                }
                chunk.html = format!("&lt;{}", chunk.html.get(1..).unwrap_or_default()).into();
            }
            _ => {}
        }
    }
}

/// Markdown, with its raw HTML: hidden and active elements removed with their content, other HTML
/// tags removed or stripped of their attributes, and all else left as written.
///
/// Where renderers read the text differently, a second page reads it strictly, and what either
/// page hides is removed.
///
/// In `markdown` converted from another `format`, a `script` or `noscript` that no end tag
/// follows is shown as text.
///
/// Text too costly to parse, or parsed unlike a browser would, is removed altogether.
pub(super) fn filter_markdown(
    markdown: &str,
    format: DocFormat,
    removed: &mut RemovedContent,
) -> String {
    let mut chunks = blocks::chunks(markdown);
    if format != DocFormat::Markdown {
        show_unclosed_scripts(markdown, &mut chunks);
    }
    let pages = parse(chunks.iter().map(|chunk| &*chunk.html)).and_then(|lax| {
        let others = Other::pages(&chunks)?;
        Ok((lax, others, hidden_in_tables(markdown)?))
    });
    let Ok((document, others, tables)) = pages else {
        removed.elements += 1;
        return String::new();
    };
    let mut code = filtered_code(markdown, &chunks, removed);
    let mut writer = Writer::new(&document);
    let mut out = String::with_capacity(markdown.len());
    let slice = |from: usize, to: usize| markdown.get(from..to).unwrap_or_default();
    let mut copied = 0;
    // Whether an element that hides is open, and whether the last text was hidden.
    let (mut inside_hidden, mut after_hidden_text) = (false, false);
    // Whether the tables hide the last chunk that had a source.
    let mut in_table = false;
    let elements = removed.elements;
    let mut lost_text = false;
    for (index, (chunk, judged)) in chunks
        .iter()
        .zip(judge(&chunks, &document, others))
        .enumerate()
    {
        let range = judged.pieces;
        removed.comments += judged.comments;
        // A chunk without a source is a further part of the one before it.
        if !chunk.source.is_empty() {
            in_table = overlaps(&tables, &chunk.source);
        }
        let vetoed = judged.vetoed || in_table;
        let hidden = judged.hidden || in_table;
        let start = chunk.source.start.max(copied);
        // Syntax between two chunks, such as a link's target, goes with what surrounds it.
        if !(inside_hidden || (after_hidden_text && hidden) || overlaps(&tables, &(copied..start)))
        {
            out.push_str(slice(copied, start));
        }
        let written = out.len();
        match chunk.kind {
            Kind::Markup | Kind::Wrapper(_) => {}
            Kind::Text | Kind::Code if hidden => lost_text = true,
            Kind::Code => out.push_str(&code.remove(&index).unwrap_or_default()),
            Kind::Text => out.push_str(slice(start, chunk.source.end)),
            Kind::Prose(_) if !hidden && is_as_written(&document, range.clone(), &chunk.html) => {
                out.push_str(slice(start, chunk.source.end));
            }
            Kind::Prose(_) | Kind::Html => {
                lost_text |= hidden;
                writer.html(&chunk.html, range, removed, &mut out);
            }
            Kind::UnsafeLink => removed.links += 1,
        }
        if vetoed {
            lost_text = true;
            out.truncate(written);
        }
        copied = copied.max(chunk.source.end).max(start);
        inside_hidden = judged.inside_hidden;
        if !matches!(chunk.kind, Kind::Markup | Kind::Wrapper(_)) {
            after_hidden_text = hidden;
        }
    }
    if !(inside_hidden || overlaps(&tables, &(copied..markdown.len()))) {
        out.push_str(slice(copied, markdown.len()));
    }
    if lost_text && removed.elements == elements {
        removed.elements += 1;
    }
    out
}

/// Rendered HTML as text with Markdown headings, lists and code fences.
pub(super) fn to_text(html: &str, removed: &mut RemovedContent) -> String {
    let Ok(document) = parse(std::iter::once(html)) else {
        removed.elements += 1;
        return String::new();
    };
    removed.comments += document
        .chunks
        .iter()
        .map(|end| end.comments)
        .sum::<usize>();
    let mut writer = Writer::new(&document);
    let mut out = String::with_capacity(html.len() / 2);
    let mut preformatted = false;
    for piece in &document.pieces {
        let (name, closing) = match piece {
            Piece::Text(node) => {
                if document.is_shown(*node) {
                    out.push_str(document.text(*node));
                }
                continue;
            }
            Piece::Open { name, element, .. } => {
                if !writer.opened(name, *element, removed) {
                    continue;
                }
                (&**name, false)
            }
            Piece::Close { name } => {
                if !writer.closed(name) {
                    continue;
                }
                (&**name, true)
            }
        };
        match (name, closing) {
            ("h1" | "h2" | "h3" | "h4" | "h5" | "h6", false) => {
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
        }
    }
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
