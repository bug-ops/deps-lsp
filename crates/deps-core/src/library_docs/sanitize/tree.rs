//! The document a browser builds from publisher HTML, built by the HTML5 tree construction
//! algorithm and fed in chunks, so that every piece of text can be traced to where it came from.
//!
//! Which text is hidden is read from the finished tree, never guessed from the tags.

use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::rc::Rc;

use html5ever::tendril::StrTendril;
use html5ever::tokenizer::{
    BufferQueue, CharacterTokens, CommentToken, EndTag, NullCharacterToken, ParseError, StartTag,
    Tag, TagToken, Token, TokenSink, TokenSinkResult, Tokenizer, TokenizerOpts,
};
use html5ever::tree_builder::{
    ElemName, ElementFlags, NodeOrText, QuirksMode, TreeBuilder, TreeBuilderOpts, TreeSink,
};
use html5ever::{Attribute, LocalName, Namespace, QualName, TokenizerResult, local_name, ns};

use super::html::hides_element;

/// Deepest element nesting parsed; the tree builder walks the open elements for many tokens.
const MAX_DEPTH: u16 = 256;
/// Start tags that open a new scope for formatting elements, which the tree builder never forgets
/// when they are closed out of order. Their cost grows with the square of the input, so a small one
/// (code with many `template` slots) may hold any number.
const MAX_SCOPING_TAGS: usize = 16;
const SCOPING_FREE_BYTES: usize = 64 * 1024;
/// Bound on the comparisons the tokenizer spends rejecting duplicate attributes, which is
/// quadratic in the attributes of one tag. A long comment is charged too: the tokenizer does not
/// tell which of the two it is reading.
const MAX_ATTRIBUTE_WORK: usize = 1 << 27;
/// Nodes and attributes allowed beyond one per input byte; reopened elements copy both.
const SPARE_UNITS: usize = 16 * 1024;
/// End tags that close an integration point inside them, besides its own.
const CLOSE_THROUGH: &[&str] = &[
    "svg", "math", "table", "tbody", "tfoot", "thead", "tr", "td", "th", "caption", "template",
];
/// Input handed to the tokenizer between two checks of the limits.
const FEED_BYTES: usize = 1024;

/// A node of the [`Document`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct NodeId(u32);

const ROOT: NodeId = NodeId(0);
/// Stands for every comment inserted to find the open element; never part of the tree.
const PROBE: NodeId = NodeId(1);

#[derive(Debug)]
enum Content {
    Element {
        name: Rc<QualName>,
        hidden: bool,
        /// The contents of a `template`.
        fragment: Option<NodeId>,
    },
    Text(StrTendril),
    Other,
}

#[derive(Debug)]
struct Node {
    parent: Option<NodeId>,
    depth: u16,
    children: Vec<NodeId>,
    content: Content,
}

/// What the tokenizer read, in source order.
#[derive(Debug)]
pub(super) enum Piece {
    Open {
        name: LocalName,
        /// `None` when a browser ignores the tag.
        element: Option<NodeId>,
        attributed: bool,
        self_closing: bool,
    },
    Close {
        name: LocalName,
    },
    Text(NodeId),
}

/// Where one chunk of the input ends.
#[derive(Debug)]
pub(super) struct ChunkEnd {
    /// One past the last piece read from the chunk.
    pub(super) pieces: usize,
    /// The element open at the end of the chunk.
    pub(super) open: NodeId,
    /// Comments, declarations and processing instructions in the chunk.
    pub(super) comments: usize,
}

/// The input needs more time or memory than a README may take, or the tree built from it may not
/// be a browser's, so nothing of it is trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Untrusted;

/// The parsed tree and the pieces it was built from.
#[derive(Debug)]
pub(super) struct Document {
    nodes: Vec<Node>,
    /// Whether a browser shows each node.
    shown: Vec<bool>,
    pub(super) pieces: Vec<Piece>,
    pub(super) chunks: Vec<ChunkEnd>,
}

impl Document {
    pub(super) fn is_shown(&self, node: NodeId) -> bool {
        self.shown.get(node.0 as usize).copied().unwrap_or(false)
    }

    /// Whether any text read in the range of pieces is hidden.
    pub(super) fn hides_text(&self, pieces: std::ops::Range<usize>) -> bool {
        self.texts(pieces).any(|node| !self.is_shown(node))
    }

    /// Whether any text read in the range of pieces is shown, blanks aside.
    pub(super) fn shows_text(&self, pieces: std::ops::Range<usize>) -> bool {
        self.texts(pieces)
            .any(|node| self.is_shown(node) && !self.text(node).trim().is_empty())
    }

    fn texts(&self, pieces: std::ops::Range<usize>) -> impl Iterator<Item = NodeId> {
        self.pieces
            .get(pieces)
            .unwrap_or_default()
            .iter()
            .filter_map(|piece| match piece {
                Piece::Text(node) => Some(*node),
                _ => None,
            })
    }

    /// Whether the element hides what is in it although what holds it is shown.
    pub(super) fn starts_hiding(&self, node: NodeId) -> bool {
        self.nodes.get(node.0 as usize).is_some_and(|found| {
            matches!(found.content, Content::Element { hidden: true, .. })
                && found.parent.is_none_or(|parent| self.is_shown(parent))
        })
    }

    pub(super) fn text(&self, node: NodeId) -> &str {
        match self.nodes.get(node.0 as usize).map(|found| &found.content) {
            Some(Content::Text(text)) => text,
            _ => "",
        }
    }
}

/// The element name the tree builder asks for.
#[derive(Debug)]
struct Name(Rc<QualName>);

impl ElemName for Name {
    fn ns(&self) -> &Namespace {
        &self.0.ns
    }

    fn local_name(&self) -> &LocalName {
        &self.0.local
    }
}

#[derive(Default)]
struct Sink {
    nodes: RefCell<Vec<Node>>,
    pieces: RefCell<Vec<Piece>>,
    /// The element made last, to tell which one a start tag made.
    made: Cell<Option<NodeId>>,
    /// Set while a comment is inserted to find the open element.
    probing: Cell<bool>,
    /// The element the last such comment went into.
    probed: Cell<Option<NodeId>>,
    units: Cell<usize>,
    unit_limit: usize,
    untrusted: Cell<bool>,
}

impl Sink {
    fn add(&self, content: Content, units: usize) -> NodeId {
        let mut nodes = self.nodes.borrow_mut();
        let id = NodeId(u32::try_from(nodes.len()).unwrap_or(u32::MAX));
        nodes.push(Node {
            parent: None,
            depth: 0,
            children: Vec::new(),
            content,
        });
        let used = self.units.get().saturating_add(units);
        self.units.set(used);
        if used > self.unit_limit {
            self.untrusted.set(true);
        }
        id
    }

    fn attach(&self, parent: NodeId, child: NodeId) {
        let mut nodes = self.nodes.borrow_mut();
        let depth = nodes
            .get(parent.0 as usize)
            .map_or(0, |found| found.depth.saturating_add(1));
        if let Some(found) = nodes.get_mut(child.0 as usize) {
            found.parent = Some(parent);
            found.depth = depth;
        }
        if let Some(found) = nodes.get_mut(parent.0 as usize) {
            found.children.push(child);
        }
        if depth > MAX_DEPTH {
            self.untrusted.set(true);
        }
    }

    fn parent_of(&self, node: NodeId) -> Option<NodeId> {
        self.nodes.borrow().get(node.0 as usize)?.parent
    }

    fn insert(&self, parent: NodeId, child: NodeOrText<NodeId>) {
        match child {
            NodeOrText::AppendNode(PROBE) => self.probed.set(Some(parent)),
            NodeOrText::AppendNode(node) => self.attach(parent, node),
            NodeOrText::AppendText(text) => {
                let node = self.add(Content::Text(text), 1);
                self.attach(parent, node);
                self.pieces.borrow_mut().push(Piece::Text(node));
            }
        }
    }
}

impl TreeSink for Sink {
    type Handle = NodeId;
    type Output = Self;
    type ElemName<'a> = Name;

    fn finish(self) -> Self {
        self
    }

    fn parse_error(&self, _msg: Cow<'static, str>) {}

    fn get_document(&self) -> NodeId {
        ROOT
    }

    fn elem_name<'a>(&'a self, target: &'a NodeId) -> Name {
        match self
            .nodes
            .borrow()
            .get(target.0 as usize)
            .map(|found| &found.content)
        {
            Some(Content::Element { name, .. }) => Name(Rc::clone(name)),
            _ => Name(Rc::new(QualName::new(None, ns!(), local_name!("")))),
        }
    }

    fn create_element(&self, name: QualName, attrs: Vec<Attribute>, flags: ElementFlags) -> NodeId {
        let units = attrs.iter().fold(1, |units: usize, attr| {
            units.saturating_add(1 + attr.value.len() / 64)
        });
        let hidden = hides_element(&name.local, &attrs);
        let fragment = flags.template.then(|| self.add(Content::Other, 1));
        let node = self.add(
            Content::Element {
                name: Rc::new(name),
                hidden,
                fragment,
            },
            units,
        );
        self.made.set(Some(node));
        node
    }

    fn create_comment(&self, _text: StrTendril) -> NodeId {
        if self.probing.get() {
            PROBE
        } else {
            self.add(Content::Other, 1)
        }
    }

    fn create_pi(&self, _target: StrTendril, _data: StrTendril) -> NodeId {
        self.add(Content::Other, 1)
    }

    fn append(&self, parent: &NodeId, child: NodeOrText<NodeId>) {
        self.insert(*parent, child);
    }

    fn append_based_on_parent_node(
        &self,
        element: &NodeId,
        prev_element: &NodeId,
        child: NodeOrText<NodeId>,
    ) {
        let parent = self.parent_of(*element).unwrap_or(*prev_element);
        self.insert(parent, child);
    }

    fn append_doctype_to_document(&self, _: StrTendril, _: StrTendril, _: StrTendril) {}

    fn get_template_contents(&self, target: &NodeId) -> NodeId {
        let fragment = match self.nodes.borrow().get(target.0 as usize) {
            Some(Node {
                content: Content::Element { fragment, .. },
                ..
            }) => *fragment,
            _ => None,
        };
        let Some(fragment) = fragment else {
            return *target;
        };
        if self.parent_of(fragment).is_none() {
            self.attach(*target, fragment);
        }
        fragment
    }

    fn same_node(&self, x: &NodeId, y: &NodeId) -> bool {
        x == y
    }

    fn set_quirks_mode(&self, _mode: QuirksMode) {}

    fn append_before_sibling(&self, sibling: &NodeId, new_node: NodeOrText<NodeId>) {
        // Only the parent decides what is hidden, so siblings are kept in no particular order.
        if let Some(parent) = self.parent_of(*sibling) {
            self.insert(parent, new_node);
        }
    }

    fn add_attrs_if_missing(&self, target: &NodeId, attrs: Vec<Attribute>) {
        let mut nodes = self.nodes.borrow_mut();
        if let Some(Node {
            content: Content::Element { name, hidden, .. },
            ..
        }) = nodes.get_mut(target.0 as usize)
        {
            // Merging the attributes would be quadratic; a hiding one hides either way.
            *hidden |= hides_element(&name.local, &attrs);
        }
    }

    fn remove_from_parent(&self, target: &NodeId) {
        if let Some(found) = self.nodes.borrow_mut().get_mut(target.0 as usize) {
            found.parent = None;
        }
    }

    fn reparent_children(&self, node: &NodeId, new_parent: &NodeId) {
        let children = match self.nodes.borrow_mut().get_mut(node.0 as usize) {
            Some(found) => std::mem::take(&mut found.children),
            None => return,
        };
        for child in children {
            if self.parent_of(child) == Some(*node) {
                self.attach(*new_parent, child);
            }
        }
    }
}

/// Whether `html` ends in what may be a character reference, which the tokenizer holds back
/// until it sees what follows.
fn ends_in_reference(html: &str) -> bool {
    let html = html.strip_suffix(';').unwrap_or(html);
    html.trim_end_matches(|c: char| c.is_ascii_alphanumeric() || c == '#')
        .ends_with('&')
}

/// Whether HTML can be written inside the foreign element.
fn is_integration_point(name: &QualName) -> bool {
    if name.ns == ns!(svg) {
        matches!(&*name.local, "foreignObject" | "desc" | "title")
    } else {
        name.ns == ns!(mathml)
            && matches!(
                &*name.local,
                "mi" | "mo" | "mn" | "ms" | "mtext" | "annotation-xml"
            )
    }
}

/// Passes tokens to the tree builder, recording the tags.
struct Recorder {
    builder: TreeBuilder<NodeId, Sink>,
    progress: Cell<usize>,
    comments: Cell<usize>,
    scoping: Cell<usize>,
    /// The element whose content the tokenizer is reading as text.
    raw_text: Cell<Option<NodeId>>,
    /// Whether `svg` or `math` hold an element HTML can be written in.
    integrates: Cell<bool>,
    /// Whether the input is the `NUL` that makes the tokenizer give up what it holds back.
    flushing: Cell<bool>,
}

impl Recorder {
    /// The element a browser would put the next content in, found by inserting a comment there.
    fn open_element(&self) -> NodeId {
        // While an element's content is read as text the tree builder accepts no comment.
        if let Some(element) = self.raw_text.get() {
            return element;
        }
        let sink = &self.builder.sink;
        sink.probing.set(true);
        // A comment token changes no tokenizer state, so there is nothing to pass back.
        let _: TokenSinkResult<NodeId> = self
            .builder
            .process_token(CommentToken(StrTendril::new()), 1);
        sink.probing.set(false);
        sink.probed.take().unwrap_or(ROOT)
    }

    /// The open elements of `svg` and `math` that hold HTML.
    fn open_integration_points(&self) -> Vec<NodeId> {
        if !self.integrates.get() {
            return Vec::new();
        }
        let mut at = Some(self.open_element());
        let nodes = self.builder.sink.nodes.borrow();
        let mut found = Vec::new();
        for _ in 0..=MAX_DEPTH {
            let Some(node) = at.and_then(|id| Some((id, nodes.get(id.0 as usize)?))) else {
                break;
            };
            if let Content::Element { name, .. } = &node.1.content
                && is_integration_point(name)
            {
                found.push(node.0);
            }
            at = node.1.parent;
        }
        found
    }

    fn tag(&self, mut tag: Tag, line: u64) -> TokenSinkResult<NodeId> {
        let (kind, name) = (tag.kind, tag.name.clone());
        // The tree builder does not know `search` as an element an end tag cannot reach past.
        if &*tag.name == "search" {
            tag.name = local_name!("section");
        }
        // `<i aria-hidden="true"/>` is meant as an empty icon and hides nothing from the eye.
        if tag.self_closing {
            tag.attrs
                .retain(|attr| attr.name.local != local_name!("aria-hidden"));
        }
        if matches!(
            tag.name,
            local_name!("applet")
                | local_name!("object")
                | local_name!("marquee")
                | local_name!("template")
        ) && tag.kind == StartTag
        {
            self.scoping.set(self.scoping.get() + 1);
        }
        let attributed = tag.attrs.iter().any(|attr| !attr.value.is_empty());
        let self_closing = tag.self_closing;
        // Nor does it know the integration points of `svg` and `math` as such.
        let points = match kind {
            EndTag if !CLOSE_THROUGH.contains(&&*name) => self.open_integration_points(),
            _ => Vec::new(),
        };
        self.builder.sink.made.set(None);
        // Leaving the body hides and shows nothing, but comments would then go outside it.
        let result = if kind == EndTag && matches!(name, local_name!("body") | local_name!("html"))
        {
            TokenSinkResult::Continue
        } else {
            self.builder.process_token(TagToken(tag), line)
        };
        let element = self.builder.sink.made.get().filter(|&node| {
            let made = self.builder.sink.elem_name(&node);
            made.local_name().eq_ignore_ascii_case(&name)
                || matches!(name, local_name!("image") | local_name!("search"))
        });
        if element.is_some_and(|node| is_integration_point(&self.builder.sink.elem_name(&node).0)) {
            self.integrates.set(true);
        }
        self.builder.sink.pieces.borrow_mut().push(match kind {
            StartTag => Piece::Open {
                name: name.clone(),
                element,
                attributed,
                self_closing,
            },
            EndTag => Piece::Close { name: name.clone() },
        });
        self.raw_text.set(match result {
            TokenSinkResult::RawData(_) => element,
            _ => None,
        });
        if !points.is_empty() {
            let still_open = self.open_integration_points();
            let sink = &self.builder.sink;
            let closed_early = points.iter().any(|point| {
                !still_open.contains(point)
                    && !sink
                        .elem_name(point)
                        .local_name()
                        .eq_ignore_ascii_case(&name)
            });
            if closed_early {
                sink.untrusted.set(true);
            }
        }
        result
    }
}

impl TokenSink for Recorder {
    type Handle = NodeId;

    fn process_token(&self, token: Token, line: u64) -> TokenSinkResult<NodeId> {
        // Only an error is reported from inside a tag or a comment; the tokenizer has left both
        // by the time it emits anything else.
        if !matches!(token, ParseError(_)) {
            self.progress.set(self.progress.get() + 1);
        }
        // The flushing `NUL`, which text read as a whole turns into `U+FFFD`.
        let flush = match &token {
            NullCharacterToken => true,
            CharacterTokens(text) => &**text == "\u{fffd}",
            _ => false,
        };
        if flush && self.flushing.get() {
            return TokenSinkResult::Continue;
        }
        match token {
            TagToken(tag) => self.tag(tag, line),
            CommentToken(text) => {
                self.comments.set(self.comments.get() + 1);
                self.builder.process_token(CommentToken(text), line)
            }
            CharacterTokens(text) => self.builder.process_token(CharacterTokens(text), line),
            other => self.builder.process_token(other, line),
        }
    }

    fn end(&self) {
        self.builder.end();
    }

    fn adjusted_current_node_present_but_not_in_html_namespace(&self) -> bool {
        self.builder
            .adjusted_current_node_present_but_not_in_html_namespace()
    }
}

/// A browser's parser, fed one chunk at a time.
pub(super) struct Parser {
    tokenizer: Tokenizer<Recorder>,
    input: BufferQueue,
    chunks: Vec<ChunkEnd>,
    /// Attribute separators read since the tokenizer last left a tag or a comment.
    pending: usize,
    work: usize,
    /// Whether the input is too long for any number of scoping tags.
    large: bool,
}

impl Parser {
    /// A parser for a document of `len` bytes, as the body of a standards-mode page.
    pub(super) fn new(len: usize) -> Result<Self, Untrusted> {
        let sink = Sink {
            unit_limit: len.saturating_add(SPARE_UNITS),
            ..Sink::default()
        };
        sink.add(Content::Other, 0);
        sink.add(Content::Other, 0);
        let recorder = Recorder {
            builder: TreeBuilder::new(sink, TreeBuilderOpts::default()),
            progress: Cell::new(0),
            comments: Cell::new(0),
            scoping: Cell::new(0),
            raw_text: Cell::new(None),
            integrates: Cell::new(false),
            flushing: Cell::new(false),
        };
        let mut parser = Self {
            tokenizer: Tokenizer::new(recorder, TokenizerOpts::default()),
            input: BufferQueue::default(),
            chunks: Vec::new(),
            pending: 0,
            work: 0,
            large: len > SCOPING_FREE_BYTES,
        };
        parser.feed("<!DOCTYPE html><body>")?;
        parser
            .tokenizer
            .sink
            .builder
            .sink
            .pieces
            .borrow_mut()
            .clear();
        Ok(parser)
    }

    /// Parses the next chunk.
    pub(super) fn chunk(&mut self, html: &str) -> Result<(), Untrusted> {
        self.feed(html)?;
        // What the chunk ends in is its own, not the next one's.
        if ends_in_reference(html) {
            self.tokenizer.sink.flushing.set(true);
            self.feed("\0")?;
            self.tokenizer.sink.flushing.set(false);
        }
        let open = self.tokenizer.sink.open_element();
        let recorder = &self.tokenizer.sink;
        self.chunks.push(ChunkEnd {
            pieces: recorder.builder.sink.pieces.borrow().len(),
            open,
            comments: recorder.comments.take(),
        });
        Ok(())
    }

    fn feed(&mut self, html: &str) -> Result<(), Untrusted> {
        let mut rest = html;
        while !rest.is_empty() {
            let (part, tail) = rest.split_at(rest.floor_char_boundary(FEED_BYTES));
            rest = tail;
            let seen = self.tokenizer.sink.progress.get();
            self.input.push_back(StrTendril::from_slice(part));
            while !matches!(self.tokenizer.feed(&self.input), TokenizerResult::Done) {}
            let separators = part
                .bytes()
                .filter(|&b| b.is_ascii_whitespace() || matches!(b, b'/' | b'"' | b'\''))
                .count();
            if self.tokenizer.sink.progress.get() == seen {
                self.pending += separators;
                self.work = self
                    .work
                    .saturating_add(self.pending.saturating_mul(separators));
            } else {
                self.pending = separators;
            }
            self.check()?;
        }
        Ok(())
    }

    fn check(&self) -> Result<(), Untrusted> {
        let recorder = &self.tokenizer.sink;
        let untrusted = recorder.builder.sink.untrusted.get()
            || (self.large && recorder.scoping.get() > MAX_SCOPING_TAGS)
            || self.work > MAX_ATTRIBUTE_WORK;
        if untrusted { Err(Untrusted) } else { Ok(()) }
    }

    /// Ends the input and works out what a browser shows.
    pub(super) fn finish(self) -> Result<Document, Untrusted> {
        self.tokenizer.end();
        self.check()?;
        let mut chunks = self.chunks;
        let sink = self.tokenizer.sink.builder.sink;
        let pieces = sink.pieces.into_inner();
        if let Some(last) = chunks.last_mut() {
            last.pieces = pieces.len();
        }
        let nodes = sink.nodes.into_inner();
        let shown = visibility(&nodes);
        Ok(Document {
            nodes,
            shown,
            pieces,
            chunks,
        })
    }
}

/// Whether each node is shown: neither it nor an element around it hides.
fn visibility(nodes: &[Node]) -> Vec<bool> {
    let mut shown: Vec<Option<bool>> = vec![None; nodes.len()];
    let mut path = Vec::new();
    for start in 0..nodes.len() {
        let mut at = start;
        // Up to the first node already decided, or the top.
        let mut above = loop {
            if let Some(Some(known)) = shown.get(at) {
                break *known;
            }
            path.push(at);
            match nodes.get(at).and_then(|node| node.parent) {
                // The chain cannot be longer than the node count unless it loops.
                Some(parent) if path.len() <= nodes.len() => at = parent.0 as usize,
                Some(_) => break false,
                None => break true,
            }
        };
        while let Some(at) = path.pop() {
            above &= !matches!(
                nodes.get(at).map(|node| &node.content),
                Some(Content::Element { hidden: true, .. })
            );
            if let Some(slot) = shown.get_mut(at) {
                *slot = Some(above);
            }
        }
    }
    shown.into_iter().map(|known| known == Some(true)).collect()
}
