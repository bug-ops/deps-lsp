//! The HTML a renderer may make of a Markdown text, cut into chunks that remember which part of
//! the source each came from.
//!
//! The block structure and the code are those of `CommonMark` with the GitHub tables and
//! strikethrough extensions. Where renderers differ, each chunk carries both readings: a lax one,
//! where text outside code that looks like a tag is one and a paragraph holding HTML is not
//! wrapped in a `p`, so it does not end an element left open before it, and the strict one of
//! `CommonMark`.

use std::borrow::Cow;
use std::ops::Range;

use pulldown_cmark::{Event, LinkType, Options, Parser, Tag, TagEnd};

use crate::library_docs::PublisherLink;

/// What a chunk stands for in the source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Kind {
    /// An element Markdown syntax makes; the syntax itself is in the gaps between chunks.
    Markup,
    /// Text a reader sees as written.
    Text,
    /// The content of a code block or code span.
    Code,
    /// HTML the publisher wrote.
    Html,
    /// Text `CommonMark` shows as written, but which a lax renderer may take for HTML. The
    /// chunk's `html` is that lax reading, and this is what `CommonMark` makes of it.
    Prose(String),
    /// A paragraph tag around HTML, which only the strict reading has.
    Wrapper(&'static str),
    /// An autolink that is not a plain `https` link.
    UnsafeLink,
}

/// A part of the rendered HTML.
#[derive(Debug)]
pub(super) struct Chunk<'a> {
    pub(super) source: Range<usize>,
    pub(super) html: Cow<'a, str>,
    pub(super) kind: Kind,
}

fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            c => out.push(c),
        }
    }
    out
}

/// Whether the `<` at `at` could start a tag, a comment or a declaration.
pub(super) fn may_open_tag(bytes: &[u8], at: usize) -> bool {
    bytes.get(at) == Some(&b'<')
        && bytes
            .get(at + 1)
            .is_some_and(|&next| next.is_ascii_alphabetic() || matches!(next, b'/' | b'!' | b'?'))
}

/// Whether the character at `at` follows a backslash that escapes it.
fn is_escaped(bytes: &[u8], at: usize) -> bool {
    let before = bytes.get(..at).unwrap_or_default();
    before.iter().rev().take_while(|&&b| b == b'\\').count() % 2 == 1
}

/// The innermost block around an event.
#[derive(Clone, Copy)]
struct Block {
    /// Where its source ends.
    end: usize,
    /// Whether a tag has been read from its text, so that all of its text is read that way.
    lax: bool,
}

/// State the HTML of an event depends on.
struct Renderer<'a> {
    markdown: &'a str,
    /// Every `>`, in order.
    closers: Vec<usize>,
    chunks: Vec<Chunk<'a>>,
    blocks: Vec<Block>,
    /// The chunk that opens the current paragraph, and whether the paragraph holds HTML.
    paragraph: Option<(usize, bool)>,
    /// Images open around the event: their content is an attribute, not markup.
    images: usize,
    code_block: bool,
    table_head: bool,
}

impl<'a> Renderer<'a> {
    fn push(&mut self, source: Range<usize>, html: impl Into<Cow<'a, str>>, kind: Kind) {
        self.chunks.push(Chunk {
            source,
            html: html.into(),
            kind,
        });
    }

    fn markup(&mut self, at: usize, html: impl Into<Cow<'a, str>>) {
        self.push(at..at, html, Kind::Markup);
    }

    fn holds_html(&mut self) {
        if let Some((_, holds)) = &mut self.paragraph {
            *holds = true;
        }
    }

    /// HTML the publisher wrote, one chunk for each tag and what follows it, so that a reading
    /// that hides a part of it does not take the rest along.
    fn html(&mut self, source: Range<usize>, html: &str) {
        self.holds_html();
        let bytes = html.as_bytes();
        let verbatim = self.markdown.get(source.clone()) == Some(html);
        let cuts = (1..bytes.len())
            .filter(|&at| may_open_tag(bytes, at))
            .chain([bytes.len()]);
        let mut from = 0;
        for at in cuts {
            let part = html.get(from..at).unwrap_or_default().to_owned();
            // Where the event is not its source, the first part stands for all of it.
            let part_source = if verbatim {
                source.start + from..source.start + at
            } else if from == 0 {
                source.clone()
            } else {
                source.end..source.end
            };
            self.push(part_source, part, Kind::Html);
            from = at;
        }
    }

    fn open(&mut self, tag: &Tag<'_>, source: &Range<usize>) {
        let html: Cow<'static, str> = match tag {
            Tag::Paragraph => {
                self.paragraph = Some((self.chunks.len(), false));
                "<p>".into()
            }
            Tag::Heading { level, .. } => format!("<{level}>").into(),
            Tag::BlockQuote(_) => "<blockquote>\n".into(),
            Tag::CodeBlock(_) => {
                self.code_block = true;
                "<pre><code>".into()
            }
            Tag::List(Some(_)) => "<ol>\n".into(),
            Tag::List(None) => "<ul>\n".into(),
            Tag::Item => "<li>".into(),
            Tag::Emphasis => "<em>".into(),
            Tag::Strong => "<strong>".into(),
            Tag::Strikethrough => "<del>".into(),
            Tag::Link { .. } => "<a href=\"\">".into(),
            Tag::Table(_) => "<table>".into(),
            Tag::TableHead => {
                self.table_head = true;
                "<thead><tr>".into()
            }
            Tag::TableRow => "<tr>".into(),
            Tag::TableCell if self.table_head => "<th>".into(),
            Tag::TableCell => "<td>".into(),
            Tag::Image { .. } => {
                self.images += 1;
                "".into()
            }
            _ => "".into(),
        };
        if !matches!(
            tag,
            Tag::Emphasis | Tag::Strong | Tag::Strikethrough | Tag::Link { .. } | Tag::Image { .. }
        ) {
            self.blocks.push(Block {
                end: source.end,
                lax: false,
            });
        }
        self.markup(source.start, html);
    }

    fn close(&mut self, tag: TagEnd, end: usize) {
        let html: Cow<'static, str> = match tag {
            TagEnd::Paragraph => "</p>\n".into(),
            TagEnd::Heading(level) => format!("</{level}>\n").into(),
            TagEnd::BlockQuote(_) => "</blockquote>\n".into(),
            TagEnd::CodeBlock => {
                self.code_block = false;
                "</code></pre>\n".into()
            }
            TagEnd::List(true) => "</ol>\n".into(),
            TagEnd::List(false) => "</ul>\n".into(),
            TagEnd::Item => "</li>\n".into(),
            TagEnd::Emphasis => "</em>".into(),
            TagEnd::Strong => "</strong>".into(),
            TagEnd::Strikethrough => "</del>".into(),
            TagEnd::Link => "</a>".into(),
            TagEnd::Table => "</tbody></table>\n".into(),
            TagEnd::TableHead => {
                self.table_head = false;
                "</tr></thead><tbody>".into()
            }
            TagEnd::TableRow => "</tr>".into(),
            TagEnd::TableCell if self.table_head => "</th>".into(),
            TagEnd::TableCell => "</td>".into(),
            TagEnd::Image => {
                self.images = self.images.saturating_sub(1);
                "".into()
            }
            _ => "".into(),
        };
        if !matches!(
            tag,
            TagEnd::Emphasis
                | TagEnd::Strong
                | TagEnd::Strikethrough
                | TagEnd::Link
                | TagEnd::Image
        ) {
            self.blocks.pop();
        }
        if tag == TagEnd::Paragraph
            && let Some((opening, true)) = self.paragraph.take()
        {
            if let Some(chunk) = self.chunks.get_mut(opening) {
                chunk.html = "".into();
                chunk.kind = Kind::Wrapper("<p>");
            }
            self.push(end..end, "\n", Kind::Wrapper("</p>\n"));
            return;
        }
        self.markup(end, html);
    }

    /// Whether the text in `source` is to be read as HTML: it, or text before it in the block,
    /// holds what a lax renderer takes for a tag.
    fn reads_as_html(&mut self, source: &Range<usize>) -> bool {
        if self.code_block || self.images > 0 {
            return false;
        }
        let end = self
            .blocks
            .last()
            .map_or(self.markdown.len(), |block| block.end);
        let bytes = self.markdown.as_bytes();
        // Without a `>` after it in the block, no renderer makes a tag of a `<`.
        let tag = source.clone().any(|at| {
            may_open_tag(bytes, at) && !is_escaped(bytes, at) && {
                let next = self.closers.partition_point(|&closer| closer < at);
                self.closers.get(next).is_some_and(|&closer| closer < end)
            }
        });
        match self.blocks.last_mut() {
            Some(block) => {
                block.lax |= tag;
                block.lax
            }
            None => tag,
        }
    }

    fn text(&mut self, text: &str, source: Range<usize>) {
        if self.code_block && self.images == 0 {
            self.push(source, escape(text), Kind::Code);
            return;
        }
        if !self.reads_as_html(&source) {
            self.push(source, escape(text), Kind::Text);
            return;
        }
        self.holds_html();
        let bytes = self.markdown.as_bytes();
        let written = self.markdown.get(source.clone()).unwrap_or_default();
        let html = match written.strip_prefix('<') {
            Some(rest) if is_escaped(bytes, source.start) => format!("&lt;{rest}").into(),
            _ => Cow::Borrowed(written),
        };
        // Pieces of one text are read together, as a tag may run through several of them.
        let literal = escape(text);
        if let Some(Chunk {
            source: last,
            html: lax,
            kind: Kind::Prose(strict),
        }) = self.chunks.last_mut()
            && last.end == source.start
        {
            last.end = source.end;
            lax.to_mut().push_str(&html);
            strict.push_str(&literal);
        } else {
            let kind = Kind::Prose(literal);
            self.push(source, html, kind);
        }
    }
}

const OPTIONS: Options = Options::ENABLE_TABLES.union(Options::ENABLE_STRIKETHROUGH);

/// A line without the markers of the quotes and lists around it, and where that starts in it.
fn content(line: &str) -> (usize, &str) {
    let mut rest = line.trim_end_matches(['\r', '\n']);
    loop {
        rest = rest.trim_start_matches([' ', '\t', '>']);
        let digits = rest.trim_start_matches(|c: char| c.is_ascii_digit());
        let marker = if digits.len() < rest.len() {
            digits.strip_prefix(['.', ')'])
        } else {
            rest.strip_prefix(['-', '+', '*'])
        };
        match marker {
            Some(after) if after.starts_with([' ', '\t']) => rest = after,
            _ => break,
        }
    }
    let start = line.trim_end_matches(['\r', '\n']).len() - rest.len();
    (start, rest.trim_end())
}

/// Whether the line is the second line of a table as GitHub reads one.
fn is_delimiter_row(line: &str) -> bool {
    let row = line.trim_start_matches([' ', '\t', '>']).trim_end();
    // A list item, or without a pipe or colon a heading underline, not a table.
    if row.starts_with("- ") || !row.contains(['|', ':']) {
        return false;
    }
    let row = row.strip_prefix('|').unwrap_or(row);
    row.strip_suffix('|').unwrap_or(row).split('|').all(|cell| {
        let cell = cell.trim();
        let cell = cell.strip_prefix(':').unwrap_or(cell);
        let hyphens = cell.strip_suffix(':').unwrap_or(cell);
        !hyphens.is_empty() && hyphens.bytes().all(|b| b == b'-')
    })
}

/// A text with pipes added, and the way back to what it was made of.
pub(super) struct Piped {
    pub(super) text: String,
    /// Where each addition starts in `text`, and how many bytes were added up to its end.
    added: Vec<(usize, usize)>,
}

impl Piped {
    /// The offset in the source that `at` of `text` stands for.
    pub(super) fn source_offset(&self, at: usize) -> usize {
        let before = self.added.partition_point(|&(start, _)| start < at);
        let total = |count: usize| {
            count
                .checked_sub(1)
                .and_then(|last| self.added.get(last))
                .map_or((0, 0), |&added| added)
        };
        let (start, through) = total(before);
        let (_, earlier) = total(before.saturating_sub(1));
        // Within an addition, all of it stands for the place it was put in.
        at - earlier - (through - earlier).min(at - start)
    }
}

/// `markdown` with the pipes a `CommonMark` parser needs to see each table GitHub sees: GitHub
/// makes one of any line of a paragraph that a delimiter row follows. `None` when none is needed.
///
/// The pipes can change what other constructs are, so this is one more reading of the text and
/// never replaces it.
pub(super) fn with_table_pipes(markdown: &str) -> Option<Piped> {
    if !markdown.lines().any(is_delimiter_row) {
        return None;
    }
    // Where no line starts a table that is not one already.
    let mut settled = Parser::new_ext(markdown, OPTIONS)
        .into_offset_iter()
        .filter_map(|(event, range)| {
            matches!(
                event,
                Event::Start(
                    Tag::CodeBlock(_) | Tag::HtmlBlock | Tag::Heading { .. } | Tag::Table(_)
                )
            )
            .then_some(range)
        })
        .peekable();
    let mut pipes: Vec<(usize, &str)> = Vec::new();
    let mut header: Option<(usize, &str)> = None;
    let mut at = 0;
    for line in markdown.split_inclusive('\n') {
        let start = at;
        at += line.len();
        while settled.next_if(|range| range.end <= start).is_some() {}
        if settled.peek().is_some_and(|range| range.start < at) {
            header = None;
            continue;
        }
        let (offset, row) = content(line);
        match header {
            Some((header_at, above)) if is_delimiter_row(line) => {
                if !above.starts_with('|') {
                    pipes.push((header_at, "|"));
                }
                if !above.ends_with('|') {
                    pipes.push((header_at + above.len(), " |"));
                }
                if !row.contains('|') {
                    pipes.push((start + offset, "|"));
                }
                header = None;
            }
            _ => header = (!row.is_empty()).then_some((start + offset, row)),
        }
    }
    if pipes.is_empty() {
        return None;
    }
    let mut text = String::with_capacity(markdown.len() + 2 * pipes.len());
    let mut added = Vec::with_capacity(pipes.len());
    let (mut copied, mut total) = (0, 0);
    for (at, pipe) in pipes {
        text.push_str(markdown.get(copied..at).unwrap_or_default());
        total += pipe.len();
        added.push((text.len(), total));
        text.push_str(pipe);
        copied = at;
    }
    text.push_str(markdown.get(copied..).unwrap_or_default());
    Some(Piped { text, added })
}

/// The chunks of `markdown`, in source order.
pub(super) fn chunks(markdown: &str) -> Vec<Chunk<'_>> {
    let mut events = Parser::new_ext(markdown, OPTIONS).into_offset_iter();
    let mut renderer = Renderer {
        markdown,
        closers: markdown.match_indices('>').map(|(at, _)| at).collect(),
        chunks: Vec::new(),
        blocks: Vec::new(),
        paragraph: None,
        images: 0,
        code_block: false,
        table_head: false,
    };
    while let Some((event, source)) = events.next() {
        match event {
            Event::Start(Tag::Link {
                link_type: LinkType::Autolink,
                ref dest_url,
                ..
            }) if PublisherLink::parse(dest_url).is_none() => {
                for (event, _) in events.by_ref() {
                    if matches!(event, Event::End(TagEnd::Link)) {
                        break;
                    }
                }
                renderer.push(source, "", Kind::UnsafeLink);
            }
            Event::Start(tag) => renderer.open(&tag, &source),
            Event::End(tag) => renderer.close(tag, source.end),
            Event::Text(found) | Event::InlineMath(found) | Event::DisplayMath(found) => {
                renderer.text(&found, source);
            }
            Event::Code(found) => {
                renderer.markup(source.start, "<code>");
                let end = source.end;
                let kind = if renderer.images > 0 {
                    Kind::Text
                } else {
                    Kind::Code
                };
                renderer.push(source, escape(&found), kind);
                renderer.markup(end, "</code>");
            }
            Event::Html(found) | Event::InlineHtml(found) => {
                if renderer.images > 0 {
                    renderer.push(source, escape(&found), Kind::Text);
                } else {
                    renderer.html(source, &found);
                }
            }
            Event::SoftBreak => renderer.markup(source.start, "\n"),
            Event::HardBreak => renderer.markup(source.start, "<br />\n"),
            Event::Rule => renderer.markup(source.start, "<hr />\n"),
            Event::TaskListMarker(_) | Event::FootnoteReference(_) => {
                renderer.markup(source.start, "");
            }
        }
    }
    renderer.chunks
}
