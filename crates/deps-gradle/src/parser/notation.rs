//! Statement-level scanner for the `dependencies { }` blocks of Groovy and Kotlin build scripts.
//!
//! Comments are blanked first, then each dependency-configuration call is tokenized across
//! lines, so every Gradle notation reaches the same extraction path: a single coordinate
//! string, several coordinate strings, `group`/`name`/`version` map or named arguments, the
//! Kotlin positional `("group", "name", "version")` overload, `platform(...)`-style wrappers and
//! `kotlin(module, version)`. Besides `dependencies { }` blocks it reads `dependencies.add(...)`
//! statements and `with(dependencies) { }` bodies; quoted configuration names and `add(...)` are
//! calls like any other.

use crate::parser::mask::{Masked, MaskedSource};
use crate::parser::plugins::{ComposePlugin, PluginScope, collect_plugins};
use crate::parser::{
    BlockKeyword, GradleParseResult, LineOffsetTable, find_blocks, find_matching_brace,
    starts_inside_word, statement_end,
};
use crate::settings_catalogs::CatalogAccessors;
use crate::types::{ConfigurationName, GradleConfiguration, GradleDependency};
use deps_core::position::Range;
use deps_core::{InvalidDeclarationOccurrence, InvalidDeclarationReason};
use regex::Regex;
use std::collections::HashSet;
use std::ops::Range as ByteRange;
use std::sync::LazyLock;
use url::Url;

/// Which build-script dialect is being scanned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Dsl {
    /// `build.gradle`: a call may omit its parentheses (`implementation 'g:a:1'`).
    Groovy,
    /// `build.gradle.kts`: a call always has parentheses.
    Kotlin,
}

impl Dsl {
    /// The dialect of the build or settings script at `path`.
    pub(crate) fn of_script(path: &std::path::Path) -> Self {
        if path
            .extension()
            .is_some_and(|ext| ext == "kts" || ext == "kt")
        {
            Self::Kotlin
        } else {
            Self::Groovy
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Ident,
    Str,
    Open,
    Close,
    Comma,
    Separator,
    LBrace,
    RBrace,
    Semicolon,
    Other,
}

#[derive(Debug, Clone)]
struct Token {
    kind: Kind,
    span: ByteRange<usize>,
    content: ByteRange<usize>,
    newline_before: bool,
}

const fn is_ident_start(byte: u8) -> bool {
    byte.is_ascii_alphabetic() || byte == b'_'
}

const fn is_ident_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

/// Whether `byte` can be part of a Groovy/Kotlin name: also `$` and non-ASCII letters, so
/// `my_google` or `x$` is never read as ending in a shorter word.
pub(crate) const fn is_name_byte(byte: u8) -> bool {
    is_ident_byte(byte) || byte == b'$' || !byte.is_ascii()
}

/// Deepest `"${"${...}"}"` nesting followed; bounds the recursion on crafted input.
const MAX_INTERPOLATION_NESTING: u8 = 16;

/// Deepest `platform(...)`/`[...]` nesting followed; bounds the recursion on crafted input.
const MAX_ARGUMENT_NESTING: u8 = 16;

/// Index of the quote closing the string opened at `open`, or `None` when it is unterminated
/// on its line. A `"` string skips `${ ... }` interpolations, whose nested strings may reuse
/// the same quote.
pub(super) fn string_end(bytes: &[u8], open: usize, end: usize) -> Option<usize> {
    string_end_within(
        bytes,
        open,
        end,
        MAX_INTERPOLATION_NESTING,
        Interpolation::OneLine,
    )
    .ok()
}

/// [`string_end`] for a `"` template whose `${ ... }` spans lines, looking no further than
/// `end`. The error is the offset where the scan gave up, so a caller can bound its total work.
pub(super) fn multiline_template_end(
    bytes: &[u8],
    open: usize,
    end: usize,
) -> Result<usize, usize> {
    string_end_within(
        bytes,
        open,
        end,
        MAX_INTERPOLATION_NESTING,
        Interpolation::AcrossLines,
    )
}

/// Whether a `${ ... }` body may contain line breaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Interpolation {
    OneLine,
    AcrossLines,
}

fn string_end_within(
    bytes: &[u8],
    open: usize,
    end: usize,
    nesting: u8,
    lines: Interpolation,
) -> Result<usize, usize> {
    let quote = *bytes.get(open).ok_or(open)?;
    let mut i = open + 1;
    while i < end {
        match *bytes.get(i).ok_or(i)? {
            // Intended: Groovy allows this continuation, given up to keep every scan line-bound.
            b'\\' if matches!(bytes.get(i + 1), Some(b'\n' | b'\r')) => return Err(i),
            b'\\' => i += 2,
            b'\n' => return Err(i),
            b'$' if quote == b'"' && bytes.get(i + 1) == Some(&b'{') => {
                let nesting = nesting.checked_sub(1).ok_or(i)?;
                i = interpolation_end(bytes, i + 2, end, nesting, lines)?;
            }
            b if b == quote => return Ok(i),
            _ => i += 1,
        }
    }
    Err(i)
}

/// Index just past the `}` closing an interpolation whose body starts at `start`, on the same
/// line unless `lines` allows more (so that an unterminated one is not searched for to the end
/// of the file). Nested strings are always line-bound.
fn interpolation_end(
    bytes: &[u8],
    start: usize,
    end: usize,
    nesting: u8,
    lines: Interpolation,
) -> Result<usize, usize> {
    let mut depth = 1usize;
    let mut i = start;
    while i < end {
        match *bytes.get(i).ok_or(i)? {
            b'\n' if lines == Interpolation::OneLine => return Err(i),
            b'"' | b'\'' => {
                i = string_end_within(bytes, i, end, nesting, Interpolation::OneLine)? + 1;
            }
            b'{' => {
                depth += 1;
                i += 1;
            }
            b'}' => {
                depth -= 1;
                i += 1;
                if depth == 0 {
                    return Ok(i);
                }
            }
            _ => i += 1,
        }
    }
    Err(i)
}

#[derive(Clone)]
struct Lexer<'a> {
    src: &'a str,
    pos: usize,
    end: usize,
    /// Per quote kind (`'`, `"`), the end of the line already found to leave it unterminated.
    unterminated_until: [usize; 2],
}

impl<'a> Lexer<'a> {
    const fn new(src: &'a str, pos: usize, end: usize) -> Self {
        Self {
            src,
            pos,
            end,
            unterminated_until: [0; 2],
        }
    }

    /// The closing quote of the string opened at `open`. After one failure the same quote kind
    /// is not searched for again on that line, which keeps crafted lines linear.
    fn closing_quote(&mut self, open: usize, quote: u8) -> Option<usize> {
        let kind = usize::from(quote == b'"');
        if self
            .unterminated_until
            .get(kind)
            .is_some_and(|&until| open < until)
        {
            return None;
        }
        let close = string_end(self.src.as_bytes(), open, self.end);
        if close.is_none() {
            let line_end = self.line_end(open);
            if let Some(until) = self.unterminated_until.get_mut(kind) {
                *until = line_end;
            }
        }
        close
    }

    fn byte(&self, index: usize) -> Option<u8> {
        if index < self.end {
            self.src.as_bytes().get(index).copied()
        } else {
            None
        }
    }

    fn line_end(&self, from: usize) -> usize {
        self.src
            .get(from..self.end)
            .and_then(|rest| rest.find('\n'))
            .map_or(self.end, |at| from + at)
    }

    fn next_token(&mut self) -> Option<Token> {
        let mut newline_before = false;
        while let Some(b) = self.byte(self.pos).filter(u8::is_ascii_whitespace) {
            newline_before |= b == b'\n';
            self.pos += 1;
        }
        let start = self.pos;
        let first = self.byte(start)?;
        let mut content = start..start;
        let (kind, end) = match first {
            b'"' | b'\'' => match self.closing_quote(start, first) {
                Some(close) => {
                    content = start + 1..close;
                    (Kind::Str, close + 1)
                }
                None => (Kind::Other, start + 1),
            },
            b if is_ident_start(b) => {
                let mut end = start + 1;
                while self.byte(end).is_some_and(is_ident_byte) {
                    end += 1;
                }
                (Kind::Ident, end)
            }
            b'(' | b'[' => (Kind::Open, start + 1),
            b')' | b']' => (Kind::Close, start + 1),
            b',' => (Kind::Comma, start + 1),
            b':' | b'=' => (Kind::Separator, start + 1),
            b'{' => (Kind::LBrace, start + 1),
            b'}' => (Kind::RBrace, start + 1),
            b';' => (Kind::Semicolon, start + 1),
            _ => {
                let mut end = start + 1;
                while self.byte(end).is_some_and(|b| b & 0xC0 == 0x80) {
                    end += 1;
                }
                (Kind::Other, end)
            }
        };
        self.pos = end;
        Some(Token {
            kind,
            span: start..end,
            content,
            newline_before,
        })
    }

    fn peek(&self) -> Option<Token> {
        self.clone().next_token()
    }

    fn peek_kind(&self) -> Option<Kind> {
        self.peek().map(|t| t.kind)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// Arguments end at the `)` closing the call.
    Parenthesized,
    /// Groovy paren-less call: arguments end at the end of the statement.
    Line,
}

#[derive(Debug)]
enum Value {
    Literal {
        content: ByteRange<usize>,
        trailing_expression: bool,
    },
    /// The arguments of a `platform(...)` wrapper or a Groovy `[...]` list/map literal.
    Nested(Vec<Arg>),
    /// The arguments of `kotlin(module, version)`.
    KotlinModule(Vec<Arg>),
    /// An expression that names no registry artifact: `project(...)`, `files(...)`, a version
    /// catalog accessor, a closure.
    // ASSUMPTION: only the forms [`is_local_reference`] lists are known to be harmless.
    Local,
    /// A wrapper nested past [`MAX_ARGUMENT_NESTING`], skipped without being read.
    TooDeep,
    Opaque,
}

/// Whether an argument list reached its `)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CallEnd {
    Closed,
    Unclosed,
}

/// The arguments of one call.
#[derive(Debug)]
struct ArgList {
    args: Vec<Arg>,
    end: CallEnd,
    mode: Mode,
}

#[derive(Debug)]
struct Arg {
    key: Option<ByteRange<usize>>,
    value: Value,
}

struct Parser<'a> {
    src: &'a str,
    /// Names the script itself declares; see [`declared_names`].
    declared: &'a HashSet<&'a str>,
    roots: LocalRoots<'a>,
    dsl: Dsl,
    lx: Lexer<'a>,
    /// Whether the call being read ran into the next statement or the end of its block (#2424).
    end: CallEnd,
    /// Wrapper levels still allowed below the current one.
    nesting_left: u8,
}

impl<'a> Parser<'a> {
    fn text(&self, range: &ByteRange<usize>) -> &'a str {
        self.src.get(range.clone()).unwrap_or_default()
    }

    fn at_boundary(&self, mode: Mode, after_comma: bool) -> bool {
        let Some(token) = self.lx.peek() else {
            return true;
        };
        match mode {
            Mode::Parenthesized => token.kind == Kind::Close,
            Mode::Line => {
                matches!(
                    token.kind,
                    Kind::Close | Kind::LBrace | Kind::RBrace | Kind::Semicolon
                ) || (token.newline_before && !after_comma)
            }
        }
    }

    fn at_arg_end(&self, mode: Mode) -> bool {
        self.at_boundary(mode, false) || self.lx.peek_kind() == Some(Kind::Comma)
    }

    /// Whether the open argument list cannot continue with the next token, `braces` being the
    /// `{` opened inside it: that token starts another declaration or closes the enclosing
    /// block. Marks the call [`CallEnd::Unclosed`]; the token is left for the caller.
    fn at_unclosed_boundary(&mut self, braces: usize) -> bool {
        let mut ahead = self.lx.clone();
        let stops = match ahead.next_token() {
            None => true,
            Some(token) if token.kind == Kind::RBrace => braces == 0,
            Some(token) => {
                token.kind == Kind::Ident
                    && token.newline_before
                    && ConfigurationName::parse(self.text(&token.span)).is_some()
                    && ahead.next_token().is_some_and(|next| {
                        self.text(&next.span) == "("
                            || (self.dsl == Dsl::Groovy
                                && !next.newline_before
                                && matches!(next.kind, Kind::Str | Kind::Ident))
                    })
            }
        };
        if stops {
            self.end = CallEnd::Unclosed;
        }
        stops
    }

    fn parse_call(&mut self, mode: Mode) -> ArgList {
        self.end = CallEnd::Closed;
        let args = self.parse_args(mode);
        ArgList {
            args,
            end: self.end,
            mode,
        }
    }

    fn parse_args(&mut self, mode: Mode) -> Vec<Arg> {
        let mut args = Vec::new();
        let mut after_comma = false;
        while !(self.at_boundary(mode, after_comma)
            || mode == Mode::Parenthesized && self.at_unclosed_boundary(0))
        {
            args.push(self.parse_arg(mode));
            after_comma = self.lx.peek_kind() == Some(Kind::Comma);
            if after_comma {
                self.lx.next_token();
            } else {
                break;
            }
        }
        if mode == Mode::Parenthesized {
            self.finish_call();
        }
        args
    }

    fn finish_call(&mut self) {
        let mut depth = 0usize;
        let mut braces = 0usize;
        while !self.at_unclosed_boundary(braces) {
            let Some(token) = self.lx.next_token() else {
                return;
            };
            match token.kind {
                Kind::Open => depth += 1,
                Kind::Close if depth == 0 => return,
                Kind::Close => depth -= 1,
                Kind::LBrace => braces += 1,
                Kind::RBrace => braces = braces.saturating_sub(1),
                _ => {}
            }
        }
    }

    fn parse_arg(&mut self, mode: Mode) -> Arg {
        let mut key = None;
        let mut head = self.lx.next_token();
        if let Some(name) = head.as_ref().filter(|t| t.kind == Kind::Ident)
            && self.lx.peek_kind() == Some(Kind::Separator)
        {
            key = Some(name.span.clone());
            self.lx.next_token();
            head = self.lx.next_token();
        }
        let value = match head {
            Some(t) if t.kind == Kind::Str => {
                let trailing_expression = !self.at_arg_end(mode);
                if trailing_expression {
                    self.skip_expression(mode, 0, 0);
                }
                Value::Literal {
                    content: t.content,
                    trailing_expression,
                }
            }
            Some(t) if t.kind == Kind::Ident => self.parse_expression(mode, &t),
            Some(t) if t.kind == Kind::Open && self.text(&t.span) == "[" => {
                self.parse_wrapper(mode)
            }
            Some(t) if t.kind == Kind::LBrace => {
                self.skip_expression(mode, 0, 1);
                Value::Local
            }
            Some(t) => {
                self.skip_expression(
                    mode,
                    usize::from(t.kind == Kind::Open),
                    usize::from(t.kind == Kind::LBrace),
                );
                Value::Opaque
            }
            None => Value::Opaque,
        };
        Arg { key, value }
    }

    /// An argument starting with the name `head`, possibly a dotted chain.
    fn parse_expression(&mut self, mode: Mode, head: &Token) -> Value {
        let root = self.text(&head.span);
        let mut last = root;
        let mut qualified = false;
        let mut through_dependencies = true;
        while self.lx.peek().is_some_and(|t| self.text(&t.span) == ".") {
            self.lx.next_token();
            let Some(segment) = self.lx.next_token().filter(|t| t.kind == Kind::Ident) else {
                break;
            };
            through_dependencies = last == "dependencies";
            qualified = true;
            last = self.text(&segment.span);
        }
        let called = self.lx.peek().is_some_and(|t| self.text(&t.span) == "(");
        if called && through_dependencies {
            if WRAPPERS.contains(&last) || qualified && last == "create" {
                self.lx.next_token();
                return self.parse_wrapper(mode);
            }
            if !qualified && last == "kotlin" {
                self.lx.next_token();
                return match self.parse_wrapper(mode) {
                    Value::Nested(args) => Value::KotlinModule(args),
                    other => other,
                };
            }
        }
        let indexed = self.lx.peek().is_some_and(|t| self.text(&t.span) == "[");
        let local = !self.declared.contains(root)
            && is_local_reference(self.roots, root, qualified, called || indexed);
        self.skip_expression(mode, 0, 0);
        if local { Value::Local } else { Value::Opaque }
    }

    /// The arguments of a wrapper whose opening bracket was just consumed.
    fn parse_wrapper(&mut self, mode: Mode) -> Value {
        let Some(remaining) = self.nesting_left.checked_sub(1) else {
            self.skip_expression(mode, 1, 0);
            return Value::TooDeep;
        };
        self.nesting_left = remaining;
        let args = self.parse_args(Mode::Parenthesized);
        self.nesting_left = remaining + 1;
        Value::Nested(args)
    }

    /// Skips the rest of one argument, `parens` and `braces` being already open in it.
    fn skip_expression(&mut self, mode: Mode, mut parens: usize, mut braces: usize) {
        loop {
            if parens == 0 && braces == 0 && self.at_arg_end(mode) {
                return;
            }
            if (mode == Mode::Parenthesized || parens > 0) && self.at_unclosed_boundary(braces) {
                return;
            }
            let Some(token) = self.lx.next_token() else {
                return;
            };
            match token.kind {
                Kind::Open => parens += 1,
                Kind::Close => parens = parens.saturating_sub(1),
                Kind::LBrace => braces += 1,
                Kind::RBrace => braces = braces.saturating_sub(1),
                _ => {}
            }
        }
    }
}

/// Calls whose argument is the dependency itself.
const WRAPPERS: [&str; 3] = ["platform", "enforcedPlatform", "testFixtures"];

/// Calls that name local files, projects or the Gradle distribution.
const LOCAL_CALLS: [&str; 8] = [
    "project",
    "files",
    "fileTree",
    "zipTree",
    "gradleApi",
    "gradleTestKit",
    "gradleKotlinDsl",
    "localGroovy",
];

/// Objects of the build itself, never a coordinate.
const LOCAL_ROOTS: [&str; 5] = [
    "projects",
    "sourceSets",
    "configurations",
    "layout",
    "android",
];

/// `def x`, `val x`, `var x`, a typed `Map x` and `ext.x`.
#[expect(clippy::expect_used, reason = "constant regex literal")]
static RE_DECLARED_NAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\b(?:(?:def|val|var)\s+|(?:String|Map|List)(?:<[^>\n]*>)?\s+|ext\.)([A-Za-z_][A-Za-z0-9_]*)",
    )
    .expect("RE_DECLARED_NAME")
});

/// An assignment inside an `ext { }` block.
#[expect(clippy::expect_used, reason = "constant regex literal")]
static RE_EXT_NAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)(?:^|[{;])\s*([A-Za-z_][A-Za-z0-9_]*)\s*=").expect("RE_EXT_NAME")
});

/// The names a script's property chains can start with without naming a coordinate.
#[derive(Debug, Clone, Copy)]
struct LocalRoots<'a> {
    accessors: &'a CatalogAccessors,
    compose: ComposePlugin,
}

impl LocalRoots<'_> {
    /// Whether `root` names a version catalog of the project or an object of the build.
    fn contains(self, root: &str) -> bool {
        LOCAL_ROOTS.contains(&root)
            || self.compose == ComposePlugin::Applied && root == "compose"
            || self.accessors.contains(root)
    }
}

/// How far past a declared name its initializer is looked for; bounds the work per declaration.
const MAX_INITIALIZER_BYTES: usize = 256;

/// Whether the initializer following a declared name writes the values itself: a Groovy list or
/// map, a Kotlin `mapOf(...)`, or a string.
fn supplies_values(after_name: &str) -> bool {
    let window = after_name.floor_char_boundary(MAX_INITIALIZER_BYTES);
    let after_name = after_name.get(..window).unwrap_or_default();
    let Some((annotation, value)) = after_name.split_once('=') else {
        return false;
    };
    let value = value.trim_start();
    !annotation.contains('\n')
        && (value.starts_with(['[', '"', '\''])
            || value
                .split_once('(')
                .is_some_and(|(call, _)| call == "mapOf" || call.ends_with("MapOf")))
}

/// The variables and extra properties `structure` declares. A property chain starting with one
/// may hold a coordinate, so it is not mistaken for a version catalog accessor. An accessor name
/// counts only when the script writes its values: `val libs = the<LibrariesForLibs>()` is still
/// the catalog.
// ASSUMPTION: names declared elsewhere (a parent or applied script, `buildSrc`) are not known.
fn declared_names<'a>(structure: &'a str, roots: LocalRoots<'_>) -> HashSet<&'a str> {
    let ext_bodies = find_blocks(structure, BlockKeyword::Ext)
        .into_iter()
        .map(|block| {
            let end = block.close.unwrap_or(structure.len());
            structure.get(block.open..end).unwrap_or_default()
        });
    let declarations = std::iter::once((structure, &*RE_DECLARED_NAME))
        .chain(ext_bodies.map(|body| (body, &*RE_EXT_NAME)));
    declarations
        .flat_map(|(text, pattern)| {
            pattern.captures_iter(text).filter_map(move |captures| {
                let name = captures.get(1)?;
                let counts =
                    !roots.contains(name.as_str()) || supplies_values(text.get(name.end()..)?);
                counts.then_some(name.as_str())
            })
        })
        .collect()
}

/// Whether an expression starting with `root` is a known non-registry reference: a local call,
/// a build object or a declared version catalog. Any other property chain (`deps.junit` declared
/// in another script, `ext.x`, `Deps.junit`) may hold a coordinate (#2526).
fn is_local_reference(roots: LocalRoots<'_>, root: &str, qualified: bool, called: bool) -> bool {
    roots.contains(root) || !qualified && called && LOCAL_CALLS.contains(&root)
}

/// A coordinate read from a dependency declaration, as byte spans into the scanned text.
#[derive(Debug)]
struct Declared {
    group_id: String,
    artifact_id: String,
    name_span: ByteRange<usize>,
    version: Option<(String, ByteRange<usize>)>,
}

#[derive(Debug)]
enum Outcome {
    Declared(Declared),
    Unsupported,
}

/// Cuts `version` at the first `:` (classifier) or `@` (extension) outside a `${ ... }`.
fn cut_version(version: &str) -> &str {
    let mut depth = 0usize;
    let mut previous_dollar = false;
    for (index, ch) in version.char_indices() {
        match ch {
            '{' if previous_dollar || depth > 0 => depth += 1,
            '}' if depth > 0 => depth -= 1,
            ':' | '@' if depth == 0 => return version.get(..index).unwrap_or(version),
            _ => {}
        }
        previous_dollar = ch == '$';
    }
    version
}

/// `text` trimmed, with the byte span of the trimmed text; `None` when nothing is left.
fn trimmed_span(text: &str, start: usize) -> Option<(String, ByteRange<usize>)> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    let leading = text.len() - text.trim_start().len();
    let from = start + leading;
    Some((trimmed.to_string(), from..from + trimmed.len()))
}

fn coordinate(src: &str, content: &ByteRange<usize>) -> Option<Declared> {
    let text = src.get(content.clone())?;
    let mut parts = text.splitn(3, ':');
    let group = parts.next()?;
    let artifact_part = parts.next()?;
    let artifact = artifact_part.split('@').next().unwrap_or(artifact_part);
    if group.is_empty()
        || artifact.is_empty()
        || group.contains(char::is_whitespace)
        || artifact.contains(char::is_whitespace)
    {
        return None;
    }
    let version_start = content.start + group.len() + 1 + artifact_part.len() + 1;
    let version = parts
        .next()
        .and_then(|raw| trimmed_span(cut_version(raw), version_start));
    let name_end = content.start + group.len() + 1 + artifact.len();
    Some(Declared {
        group_id: group.to_string(),
        artifact_id: artifact.to_string(),
        name_span: content.start..name_end,
        version,
    })
}

/// Whether a call that yielded no dependency has to be reported.
fn needs_report(args: &[Arg]) -> bool {
    args.iter().any(|arg| match &arg.value {
        Value::Literal { .. } | Value::TooDeep | Value::Opaque | Value::KotlinModule(_) => true,
        Value::Nested(inner) => needs_report(inner),
        Value::Local => false,
    })
}

/// The content span of a value that is exactly one string literal.
fn content_of(value: Option<&Value>) -> Option<ByteRange<usize>> {
    match value {
        Some(Value::Literal {
            content,
            trailing_expression: false,
        }) => Some(content.clone()),
        _ => None,
    }
}

struct Literals<'a> {
    src: &'a str,
}

impl Literals<'_> {
    /// The version written by `value`: `Some(None)` when absent or blank, `None` when it is
    /// not a plain literal and so cannot be read or edited.
    #[expect(
        clippy::option_option,
        reason = "unreadable and absent versions differ"
    )]
    fn version_of(&self, value: Option<&Value>) -> Option<Option<(String, ByteRange<usize>)>> {
        let Some(value) = value else {
            return Some(None);
        };
        let content = content_of(Some(value))?;
        Some(trimmed_span(self.src.get(content.clone())?, content.start))
    }

    fn keyed<'v>(&self, args: &'v [Arg], name: &str) -> Option<&'v Value> {
        args.iter().find_map(|arg| {
            let key = arg.key.as_ref()?;
            (self.src.get(key.clone()) == Some(name)).then_some(&arg.value)
        })
    }

    fn map_notation(&self, args: &[Arg]) -> Option<Declared> {
        let literal = |name: &str| self.keyed(args, name);
        let group = content_of(literal("group"))?;
        let name = content_of(literal("name"))?;
        let version = self.version_of(literal("version"))?;
        Some(Declared {
            group_id: self.src.get(group)?.to_string(),
            artifact_id: self.src.get(name.clone())?.to_string(),
            name_span: name,
            version,
        })
    }

    /// `("group", "name"[, "version"])`, the version also accepted as `version = "..."`.
    fn positional(&self, args: &[Arg], values: &[&Value]) -> Option<Declared> {
        let [group, name, rest @ ..] = values else {
            return None;
        };
        let group = content_of(Some(*group))?;
        let name = content_of(Some(*name))?;
        let version = rest
            .first()
            .copied()
            .or_else(|| self.keyed(args, "version"));
        let version = self.version_of(version)?;
        Some(Declared {
            group_id: self.src.get(group.clone())?.to_string(),
            artifact_id: self.src.get(name.clone())?.to_string(),
            name_span: group.start..name.end,
            version,
        })
    }

    /// `kotlin("stdlib", "1.9.0")` is `org.jetbrains.kotlin:kotlin-stdlib:1.9.0`.
    fn kotlin_module(&self, args: &[Arg]) -> Option<Declared> {
        let mut unkeyed = args
            .iter()
            .filter(|arg| arg.key.is_none())
            .map(|a| &a.value);
        let module = content_of(unkeyed.next())?;
        let version = unkeyed.next().or_else(|| self.keyed(args, "version"));
        Some(Declared {
            group_id: "org.jetbrains.kotlin".to_string(),
            artifact_id: format!("kotlin-{}", self.src.get(module.clone())?),
            name_span: module,
            version: self.version_of(version)?,
        })
    }

    /// Interprets one call's arguments. A call that yields no dependency is reported as
    /// unsupported unless every argument is a known non-registry reference.
    fn interpret(&self, args: &[Arg], out: &mut Vec<Outcome>) {
        if self.is_flat_dir_artifact(args) {
            return;
        }
        let before = out.len();
        self.collect(args, out);
        if out.len() == before && needs_report(args) {
            out.push(Outcome::Unsupported);
        }
    }

    /// `name:` without `group:` names a local `flatDir` file, which no registry can check.
    fn is_flat_dir_artifact(&self, args: &[Arg]) -> bool {
        let has_key = |name| {
            args.iter().any(|arg| {
                arg.key
                    .as_ref()
                    .is_some_and(|key| self.src.get(key.clone()) == Some(name))
            })
        };
        args.iter().all(|arg| arg.key.is_some()) && has_key("name") && !has_key("group")
    }

    /// An argument that carries a coordinate: positional, or the named `dependencyNotation`.
    fn is_notation_arg(&self, arg: &Arg) -> bool {
        arg.key
            .as_ref()
            .is_none_or(|key| self.src.get(key.clone()) == Some("dependencyNotation"))
    }

    fn collect(&self, args: &[Arg], out: &mut Vec<Outcome>) {
        for arg in args {
            match &arg.value {
                Value::Nested(inner) => self.interpret(inner, out),
                Value::KotlinModule(inner) => out.push(
                    self.kotlin_module(inner)
                        .map_or(Outcome::Unsupported, Outcome::Declared),
                ),
                _ => {}
            }
        }
        let is_map = args.iter().any(|arg| {
            arg.key
                .as_ref()
                .is_some_and(|k| matches!(self.src.get(k.clone()), Some("group" | "name")))
        });
        if is_map {
            out.push(
                self.map_notation(args)
                    .map_or(Outcome::Unsupported, Outcome::Declared),
            );
            return;
        }

        let unkeyed: Vec<&Value> = args
            .iter()
            .filter(|arg| self.is_notation_arg(arg))
            .map(|arg| &arg.value)
            .filter(|value| !matches!(value, Value::Nested(_) | Value::KotlinModule(_)))
            .collect();
        let literals: Vec<&ByteRange<usize>> = unkeyed
            .iter()
            .filter_map(|value| match value {
                Value::Literal { content, .. } => Some(content),
                _ => None,
            })
            .collect();
        let positional = literals.len() == unkeyed.len()
            && literals.len() >= 2
            && literals
                .first()
                .and_then(|first| self.src.get((*first).clone()))
                .is_some_and(|first| !first.contains(':'));
        if positional {
            out.push(
                self.positional(args, &unkeyed)
                    .map_or(Outcome::Unsupported, Outcome::Declared),
            );
            return;
        }

        for value in unkeyed {
            match value {
                Value::Literal {
                    content,
                    trailing_expression: false,
                } => out.extend(coordinate(self.src, content).map(Outcome::Declared)),
                Value::Literal { .. } | Value::Opaque => out.push(Outcome::Unsupported),
                Value::Nested(_) | Value::KotlinModule(_) | Value::Local | Value::TooDeep => {}
            }
        }
    }
}

struct Found {
    configuration: ConfigurationName,
    config_span: ByteRange<usize>,
    outcome: Outcome,
}

/// Statement words that are never a configuration, whatever their arguments look like.
const NOT_CONFIGURATIONS: [&str; 30] = [
    "if",
    "for",
    "while",
    "switch",
    "when",
    "println",
    "print",
    "module",
    "exclude",
    "because",
    "def",
    "val",
    "var",
    "return",
    "throw",
    "new",
    "assert",
    "check",
    "require",
    "int",
    "requireNotNull",
    "checkNotNull",
    "error",
    "TODO",
    "evaluationDependsOn",
    "evaluationDependsOnChildren",
    "info",
    "warn",
    "debug",
    "lifecycle",
];

/// Statement heads whose `{ }` still declares dependencies of the enclosing block.
// ASSUMPTION: any other closure (`each`, `forEach`, a plugin's DSL) is not read for custom
// configurations.
const TRANSPARENT_BLOCKS: [&str; 10] = [
    "if",
    "else",
    "for",
    "while",
    "switch",
    "when",
    "try",
    "catch",
    "finally",
    "constraints",
];

/// Whether the paren-less arguments at `lx` are an expression rather than a declaration such as
/// `type name = value`.
fn ahead_is_not_assignment(lx: &Lexer<'_>, src: &str) -> bool {
    let mut ahead = lx.clone();
    while let Some(token) = ahead.next_token() {
        if token.newline_before || matches!(token.kind, Kind::Semicolon | Kind::RBrace) {
            break;
        }
        if src.get(token.span) == Some("=") {
            return false;
        }
    }
    true
}

fn is_identifier(name: &str) -> bool {
    name.bytes().next().is_some_and(is_ident_start) && name.bytes().all(is_ident_byte)
}

/// Whether `text` reads as `group:artifact[:version]` rather than a message or a URL.
fn is_coordinate_shaped(text: &str) -> bool {
    let mut parts = text.splitn(3, ':');
    let mut part_is_name = || {
        parts.next().is_some_and(|part| {
            !part.is_empty()
                && part
                    .chars()
                    .all(|c| c.is_alphanumeric() || "._-${}@".contains(c))
        })
    };
    part_is_name() && part_is_name()
}

/// How the called name of a statement is to be read.
#[derive(Debug)]
enum Callee {
    /// A configuration the parser knows, or a quoted configuration name.
    Configuration(ConfigurationName),
    /// `add(configuration, notation)`.
    Add,
    /// Any other name directly inside the block: a dependency only if it holds a coordinate.
    Custom(ConfigurationName),
}

/// What preceded the token being read, within one region.
#[derive(Debug, Default)]
struct Preceding<'a> {
    /// The previous token; `None` at the start of the region.
    last: Option<Kind>,
    /// The two previous token texts.
    texts: [&'a str; 2],
    /// The first token of the current statement.
    head: &'a str,
    /// One entry per `{ }` level opened since the region began.
    braces: Vec<BlockBody>,
    /// How many of them are [`BlockBody::Closure`].
    closures: usize,
}

/// Whether statements inside a `{ }` still declare dependencies of the enclosing block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BlockBody {
    /// Control flow or `constraints`.
    Transparent,
    Closure,
}

impl<'a> Preceding<'a> {
    fn starts_statement(&self, token: &Token) -> bool {
        token.newline_before
            || matches!(
                self.last,
                None | Some(Kind::LBrace | Kind::RBrace | Kind::Semicolon)
            )
    }

    fn push(&mut self, token: &Token, text: &'a str) {
        if self.starts_statement(token) {
            self.head = text;
        }
        match token.kind {
            Kind::LBrace => {
                // `->` opens a `when` or `switch` arm.
                let body = if TRANSPARENT_BLOCKS.contains(&self.head) || self.texts == ["-", ">"] {
                    BlockBody::Transparent
                } else {
                    self.closures += 1;
                    BlockBody::Closure
                };
                self.braces.push(body);
            }
            Kind::RBrace if self.braces.pop() == Some(BlockBody::Closure) => {
                self.closures -= 1;
            }
            _ => {}
        }
        self.last = Some(token.kind);
        self.texts = [self.texts[1], text];
    }
}

impl Parser<'_> {
    /// The call `token` starts, if any: its callee and arguments.
    fn call_at(&mut self, token: &Token, preceding: &Preceding<'_>) -> Option<(Callee, ArgList)> {
        if !matches!(token.kind, Kind::Ident | Kind::Str) {
            return None;
        }
        let next = self.lx.peek()?;
        let parenthesized = self.text(&next.span) == "(";
        let line = self.dsl == Dsl::Groovy
            && !next.newline_before
            && matches!(next.kind, Kind::Str | Kind::Ident);
        if !parenthesized && !line {
            return None;
        }
        let callee = self.callee(token, preceding, parenthesized)?;
        let mode = if parenthesized {
            self.lx.next_token();
            Mode::Parenthesized
        } else {
            Mode::Line
        };
        Some((callee, self.parse_call(mode)))
    }

    fn callee(
        &self,
        token: &Token,
        preceding: &Preceding<'_>,
        parenthesized: bool,
    ) -> Option<Callee> {
        let starts = preceding.starts_statement(token);
        let direct = starts && preceding.closures == 0;
        if token.kind == Kind::Str {
            let name = self.text(&token.content);
            if !starts || !is_identifier(name) {
                return None;
            }
            let known = ConfigurationName::parse(name);
            if known.is_none() && !direct {
                return None;
            }
            let name = known.unwrap_or_else(|| ConfigurationName::declared(name));
            return Some(Callee::Configuration(name));
        }
        let name = self.text(&token.span);
        if name == "add" && (starts || preceding.texts == ["dependencies", "."]) {
            return Some(Callee::Add);
        }
        if let Some(known) = ConfigurationName::parse(name) {
            return Some(Callee::Configuration(known));
        }
        if !direct || NOT_CONFIGURATIONS.contains(&name) {
            return None;
        }
        // Paren-less custom calls take a string or `group:`-style arguments, so `def x = ...`
        // is not read as a call.
        let mut ahead = self.lx.clone();
        let first = ahead.next_token()?.kind;
        let keyed = ahead
            .next_token()
            .is_some_and(|t| self.text(&t.span) == ":");
        // `myConf dep`: a name, not `Type x` or `x = y`, may hold a coordinate.
        let bare = !parenthesized
            && first == Kind::Ident
            && name.starts_with(|c: char| c.is_ascii_lowercase())
            && ahead_is_not_assignment(&self.lx, self.src);
        (parenthesized || first == Kind::Str || keyed || bare)
            .then(|| Callee::Custom(ConfigurationName::declared(name)))
    }
}

impl Literals<'_> {
    fn literal_text(&self, arg: &Arg) -> Option<&str> {
        self.src.get(content_of(Some(&arg.value))?)
    }

    /// Whether an argument, possibly inside a wrapper, reads as a coordinate.
    fn holds_coordinate(&self, args: &[Arg]) -> bool {
        args.iter().any(|arg| match &arg.value {
            Value::Nested(inner) => self.holds_coordinate(inner),
            _ => self.literal_text(arg).is_some_and(is_coordinate_shaped),
        })
    }

    /// The configuration and outcomes of one call; `None` when it declares nothing.
    fn outcomes(&self, callee: Callee, call: ArgList) -> Option<(ConfigurationName, Vec<Outcome>)> {
        let mode = call.mode;
        let mut args = call.args;
        let unclosed = call.end == CallEnd::Unclosed;
        let mut outcomes = Vec::new();
        let read = |args: &[Arg], outcomes: &mut Vec<Outcome>| {
            if unclosed {
                outcomes.push(Outcome::Unsupported);
            } else {
                self.interpret(args, outcomes);
            }
        };
        let configuration = match callee {
            Callee::Configuration(configuration) => {
                read(&args, &mut outcomes);
                configuration
            }
            Callee::Add => {
                if args.is_empty() {
                    return None;
                }
                let first = args.remove(0);
                read(&args, &mut outcomes);
                if let Some(name) = self.literal_text(&first).filter(|name| is_identifier(name)) {
                    ConfigurationName::declared(name)
                } else {
                    // A computed configuration name: the declaration cannot be attributed.
                    if !outcomes.is_empty() {
                        outcomes = vec![Outcome::Unsupported];
                    }
                    ConfigurationName::declared("add")
                }
            }
            Callee::Custom(configuration) => {
                if unclosed {
                    return None;
                }
                let unreadable_name = matches!(
                    args.as_slice(),
                    [Arg {
                        key: None,
                        value: Value::Opaque
                    }] // A capitalized parenthesized call is a constructor, not a configuration.
                ) && (mode == Mode::Line
                    || configuration
                        .as_str()
                        .starts_with(|c: char| c.is_ascii_lowercase()));
                if !(unreadable_name
                    || self.holds_coordinate(&args)
                    || self.keyed(&args, "group").is_some())
                {
                    return None;
                }
                read(&args, &mut outcomes);
                configuration
            }
        };
        Some((configuration, outcomes))
    }
}

/// Longest dependency closure searched for a `version { }` block; bounds the work when many
/// closures are never closed.
const MAX_CLOSURE_BYTES: usize = 4096;

/// Applies the `version { strictly/require/prefer }` block of the dependency closure opening at
/// `open`: `strictly` and `require` replace the declared version, `prefer` only fills a gap.
fn apply_rich_version(source: Masked<'_>, open: usize, region_end: usize, declared: &mut Declared) {
    let limit = source
        .structure
        .floor_char_boundary(region_end.min(open.saturating_add(MAX_CLOSURE_BYTES)));
    let window = source.structure.get(..limit).unwrap_or_default();
    let close = find_matching_brace(window, open).unwrap_or(limit);
    let closure = source.slice(open + 1..close);
    let Some(block) = find_blocks(closure.structure, BlockKeyword::Version)
        .into_iter()
        .next()
    else {
        return;
    };
    let body = block.open + 1..block.close.unwrap_or(closure.structure.len());
    let offset = open + 1 + body.start;
    let rich = closure.slice(body);
    let constraint = |word: &str| {
        rich.structure.match_indices(word).find_map(|(at, _)| {
            if starts_inside_word(rich.structure, at) {
                return None;
            }
            let content = literal_arguments(rich.code, at + word.len())?
                .into_iter()
                .next()?;
            trimmed_span(rich.code.get(content.clone())?, offset + content.start)
        })
    };
    if let Some(version) = constraint("strictly").or_else(|| constraint("require")) {
        declared.version = Some(version);
    } else if declared.version.is_none() {
        declared.version = constraint("prefer");
    }
}

fn scan_region(
    source: Masked<'_>,
    declared: &HashSet<&str>,
    roots: LocalRoots<'_>,
    region: ByteRange<usize>,
    dsl: Dsl,
) -> Vec<Found> {
    let src = source.code;
    let region_end = region.end;
    let mut parser = Parser {
        src,
        declared,
        roots,
        dsl,
        end: CallEnd::Closed,
        lx: Lexer::new(src, region.start, region.end),
        nesting_left: MAX_ARGUMENT_NESTING,
    };
    let literals = Literals { src };
    let mut preceding = Preceding::default();
    let mut found = Vec::new();
    while let Some(token) = parser.lx.next_token() {
        let call = parser.call_at(&token, &preceding);
        preceding.push(&token, parser.text(&token.span));
        let Some((callee, call)) = call else {
            continue;
        };
        // The call's tokens were consumed: what follows starts afresh.
        preceding.last = Some(Kind::Close);
        preceding.texts = ["", ""];
        let Some((configuration, mut outcomes)) = literals.outcomes(callee, call) else {
            continue;
        };
        if let Some(next) = parser.lx.peek().filter(|t| t.kind == Kind::LBrace)
            && let [Outcome::Declared(declared)] = outcomes.as_mut_slice()
        {
            apply_rich_version(source, next.span.start, region_end, declared);
        }
        found.extend(outcomes.into_iter().map(|outcome| Found {
            configuration: configuration.clone(),
            config_span: token.span.clone(),
            outcome,
        }));
    }
    found
}

/// The arguments of the call whose name ends at `after_name`, when each is one plain string
/// literal (as its content span); `None` otherwise.
///
/// Stops at the first token that is neither, so many unclosed calls stay linear to read.
pub(super) fn literal_arguments(src: &str, after_name: usize) -> Option<Vec<ByteRange<usize>>> {
    let mut lx = Lexer::new(src, after_name, src.len());
    let parenthesized = lx.peek_kind() == Some(Kind::Open);
    if parenthesized {
        lx.next_token();
    }
    let mut literals = Vec::new();
    loop {
        let token = lx.next_token().filter(|t| t.kind == Kind::Str)?;
        literals.push(token.content);
        let next = lx.peek();
        match next.as_ref().map(|t| t.kind) {
            Some(Kind::Comma) => {
                lx.next_token();
                // Kotlin allows a trailing comma before `)`.
                if parenthesized && lx.peek_kind() == Some(Kind::Close) {
                    return Some(literals);
                }
            }
            Some(Kind::Close) => return Some(literals),
            _ if parenthesized => return None,
            None | Some(Kind::LBrace | Kind::RBrace | Kind::Semicolon) => return Some(literals),
            _ => return next.is_some_and(|t| t.newline_before).then_some(literals),
        }
    }
}

/// Byte ranges to scan: the bodies of every `dependencies { }` and `with(dependencies) { }`
/// block, and each `dependencies.<configuration>` statement outside them.
fn dependency_regions(structure: &str) -> Vec<ByteRange<usize>> {
    let mut regions: Vec<ByteRange<usize>> = find_blocks(structure, BlockKeyword::Dependencies)
        .into_iter()
        .map(|block| block.open + 1..block.close.unwrap_or(structure.len()))
        .collect();
    let blocks = regions.len();
    let body_of = |rest: &str| {
        let rest = rest.trim_start();
        let open = structure.len() - rest.len();
        rest.starts_with('{')
            .then(|| open + 1..find_matching_brace(structure, open).unwrap_or(structure.len()))
    };
    let word = BlockKeyword::Dependencies.as_str();
    // End of the last region added here: matches inside it are already scanned, which also
    // keeps repeated unclosed openers linear.
    let mut covered = 0;
    for (at, _) in structure.match_indices(word) {
        let head = structure.get(..at).unwrap_or_default();
        let known = regions.get(..blocks).unwrap_or_default();
        let inside = at < covered
            || known
                .get(known.partition_point(|region| region.end <= at))
                .is_some_and(|region| region.contains(&at));
        if inside || starts_inside_word(structure, at) && !head.ends_with('.') {
            continue;
        }
        let after = structure.get(at + word.len()..).unwrap_or_default();
        let with_receiver = head
            .trim_end()
            .strip_suffix('(')
            .is_some_and(|head| head.trim_end().ends_with("with"));
        let added = regions.len();
        if with_receiver && let Some(rest) = after.trim_start().strip_prefix(')') {
            regions.extend(body_of(rest));
        } else if let Some(member) = after.strip_prefix('.') {
            let start = structure.len() - member.len();
            let name_len = member
                .bytes()
                .position(|b| !is_ident_byte(b))
                .unwrap_or(member.len());
            let (name, rest) = member.split_at(name_len);
            if matches!(name, "apply" | "run") {
                regions.extend(body_of(rest));
            } else if name == "add" || ConfigurationName::parse(name).is_some() {
                regions.push(start..statement_end(structure, start));
            }
        }
        if let Some(region) = regions.get(added) {
            covered = region.end;
        }
    }
    regions.sort_unstable_by_key(|region| region.start);
    regions
}

/// Parses a Groovy or Kotlin build script into its dependency declarations.
///
/// Comments are ignored for both matching and brace tracking; a declaration whose arguments
/// cannot be read is reported through
/// [`GradleParseResult::invalid_declarations`] instead of being dropped silently.
pub(crate) fn parse_build_script(content: &str, uri: &Url, dsl: Dsl) -> GradleParseResult {
    let masked = MaskedSource::new(content, dsl);
    let compose = ComposePlugin::of(masked.view(), |_| false);
    let accessors = CatalogAccessors::Conventional;
    parse_masked_build_script(content, uri, dsl, &masked, &accessors, compose)
}

/// [`parse_build_script`] over an already masked script, knowing the project's catalogs.
pub(super) fn parse_masked_build_script(
    content: &str,
    uri: &Url,
    dsl: Dsl,
    masked: &MaskedSource,
    accessors: &CatalogAccessors,
    compose: ComposePlugin,
) -> GradleParseResult {
    let source = masked.view();
    let table = LineOffsetTable::new(content);
    let range_of = |span: &ByteRange<usize>| {
        Range::new(
            table.byte_offset_to_position(content, span.start),
            table.byte_offset_to_position(content, span.end),
        )
    };
    let mut dependencies = Vec::new();
    let mut invalid_declarations = Vec::new();
    let mut budget = deps_core::DependencyBudget::new(deps_core::MAX_DEPENDENCIES_PER_DOCUMENT);
    let mut invalid_budget =
        deps_core::InvalidDeclarationBudget::new(deps_core::MAX_DEPENDENCIES_PER_DOCUMENT);

    let roots = LocalRoots { accessors, compose };
    let declared = declared_names(source.structure, roots);
    for region in dependency_regions(source.structure) {
        for found in scan_region(source, &declared, roots, region, dsl) {
            match found.outcome {
                Outcome::Declared(declared) => {
                    if budget.reject_if_exhausted() {
                        continue;
                    }
                    dependencies.extend(budget.admit(GradleDependency {
                        name: format!("{}:{}", declared.group_id, declared.artifact_id).into(),
                        name_range: range_of(&declared.name_span),
                        version_range: declared.version.as_ref().map(|(_, span)| range_of(span)),
                        version_req: declared.version.map(|(text, _)| text.into()),
                        configuration: GradleConfiguration::Declared(found.configuration),
                        source: deps_core::parser::DependencySource::Registry,
                        lock_scope: deps_core::LockScope::Project,
                        indirect_version: None,
                    }));
                }
                Outcome::Unsupported => {
                    invalid_budget.record_with(&mut invalid_declarations, || {
                        InvalidDeclarationOccurrence {
                            range: range_of(&found.config_span),
                            key: found.configuration.as_str().to_string(),
                            reason: InvalidDeclarationReason::UnsupportedValue,
                        }
                    });
                }
            }
        }
    }

    let mut result = GradleParseResult {
        dependencies,
        uri: uri.clone(),
        dependency_truncation: None,
        invalid_declarations,
        dynamic_watches: Vec::new(),
    };
    collect_plugins(
        content,
        source,
        PluginScope::Build,
        &mut budget,
        &mut result,
    );
    result.dependency_truncation = budget.truncation();
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #2424: calls that are closed keep reading across lines.
    #[test]
    fn closed_multiline_calls_are_not_cut_short() {
        for (dsl, call) in [
            (
                Dsl::Kotlin,
                "implementation(\n platform(\n \"g:a:1\"\n )\n )",
            ),
            (
                Dsl::Kotlin,
                "implementation(\n group = \"g\",\n name = \"a\",\n version = \"1\"\n )",
            ),
            (
                Dsl::Kotlin,
                "implementation(\"g:a:1\") {\n exclude(group = \"x\")\n }",
            ),
            (
                Dsl::Groovy,
                "implementation(\n group: 'g', name: 'a', version: '1'\n )",
            ),
            (
                Dsl::Groovy,
                "implementation 'g:a:1', {\n transitive = false\n }",
            ),
        ] {
            let content = format!("dependencies {{\n {call}\n}}\n");
            let uri = deps_core::test_util::test_uri("/project/build.gradle");
            let result = parse_build_script(&content, &uri, dsl);
            assert_eq!(result.dependencies.len(), 1, "{call}");
            assert!(result.invalid_declarations.is_empty(), "{call}");
        }
    }

    /// #2424: a Groovy paren-less call around an unclosed wrapper is reported too.
    #[test]
    fn unclosed_wrapper_of_a_parenless_call_costs_one_declaration() {
        let uri = deps_core::test_util::test_uri("/project/build.gradle");
        for opening in ["platform(", "project("] {
            let content = format!(
                "dependencies {{\n implementation {opening}\n implementation 'g:a:1'\n}}\n"
            );
            let result = parse_build_script(&content, &uri, Dsl::Groovy);
            assert_eq!(result.dependencies.len(), 1, "{opening}");
            assert_eq!(result.invalid_declarations.len(), 1, "{opening}");
        }
    }

    fn parsed(content: &str, dsl: Dsl) -> GradleParseResult {
        let uri = deps_core::test_util::test_uri("/project/build.gradle");
        parse_build_script(content, &uri, dsl)
    }

    fn coordinates(result: &GradleParseResult) -> Vec<(&str, Option<&str>)> {
        result
            .dependencies
            .iter()
            .map(|d| {
                let version = d.version_req.as_ref().map(deps_core::VersionReq::as_str);
                (d.name.as_str(), version)
            })
            .collect()
    }

    /// #2438: `add(...)`, quoted names, `dependencies.` receivers and `create(...)`.
    #[test]
    fn alternative_call_forms_are_read() {
        let block = |call: &str| format!("dependencies {{\n    {call}\n}}\n");
        for (dsl, content) in [
            (Dsl::Kotlin, block("\"implementation\"(\"g:a:1\")")),
            (Dsl::Kotlin, block("add(\"implementation\", \"g:a:1\")")),
            (Dsl::Groovy, block("add('implementation', 'g:a:1')")),
            (Dsl::Groovy, block("add 'implementation', 'g:a:1'")),
            (Dsl::Groovy, block("'implementation'('g:a:1')")),
            (Dsl::Groovy, block("'implementation' 'g:a:1'")),
            (Dsl::Groovy, "dependencies.implementation 'g:a:1'\n".into()),
            (
                Dsl::Groovy,
                "dependencies.add('implementation', 'g:a:1')\n".into(),
            ),
            (
                Dsl::Kotlin,
                "project.dependencies.add(\"implementation\", \"g:a:1\")\n".into(),
            ),
            (
                Dsl::Kotlin,
                block("implementation(dependencies.create(\"g:a:1\"))"),
            ),
            (
                Dsl::Kotlin,
                "with(dependencies) {\n    implementation(\"g:a:1\")\n}\n".into(),
            ),
            (
                Dsl::Groovy,
                block("testImplementation(testFixtures('g:a:1'))"),
            ),
            (Dsl::Kotlin, block("shadow(platform(\"g:a:1\"))")),
        ] {
            let result = parsed(&content, dsl);
            assert_eq!(coordinates(&result), [("g:a", Some("1"))], "{content}");
            assert!(result.invalid_declarations.is_empty(), "{content}");
        }
    }

    /// #2438: `strictly`/`require` are the requirement, `prefer` only fills a gap.
    #[test]
    fn rich_version_blocks_are_read() {
        for (declared, block, expected) in [
            ("g:a", "strictly(\"2\")", "2"),
            ("g:a", "require(\"2\")", "2"),
            ("g:a", "prefer(\"2\")", "2"),
            ("g:a:1", "prefer(\"2\")", "1"),
            ("g:a:1", "strictly(\"2\")\n prefer(\"3\")", "2"),
        ] {
            let content = format!(
                "dependencies {{\n implementation(\"{declared}\") {{\n version {{\n {block}\n }}\n }}\n}}\n"
            );
            let result = parsed(&content, Dsl::Kotlin);
            assert_eq!(coordinates(&result), [("g:a", Some(expected))], "{content}");
        }
    }

    /// #2441: `kotlin(module, version)` names a Kotlin artifact.
    #[test]
    fn kotlin_helper_is_read() {
        let result = parsed(
            "dependencies {\n implementation(kotlin(\"stdlib\", \"1.3.0\"))\n}\n",
            Dsl::Kotlin,
        );
        assert_eq!(
            coordinates(&result),
            [("org.jetbrains.kotlin:kotlin-stdlib", Some("1.3.0"))]
        );
    }

    /// #2441, #2438: an argument that may name an artifact is reported, never dropped.
    #[test]
    fn unreadable_arguments_are_reported() {
        for (dsl, call) in [
            (Dsl::Groovy, "implementation(true ? 'g:a:1' : 'h:b:2')"),
            (Dsl::Kotlin, "implementation(dep)"),
            (Dsl::Groovy, "implementation dep"),
            (
                Dsl::Kotlin,
                "listOf(\"g:a:1\").forEach { implementation(it) }",
            ),
            (Dsl::Kotlin, "implementation(Deps.junit)"),
            (Dsl::Kotlin, "implementation(rootProject.ext.junit)"),
            (Dsl::Kotlin, "add(conf, \"g:a:1\")"),
            (
                Dsl::Groovy,
                "['implementation', 'api'].each { add(it, 'g:a:1') }",
            ),
        ] {
            let content = format!("dependencies {{\n {call}\n}}\n");
            let result = parsed(&content, dsl);
            assert_eq!(result.invalid_declarations.len(), 1, "{call}");
        }
    }

    /// #2441: a property chain rooted at a name the script declares may hold a coordinate.
    #[test]
    fn chains_rooted_at_script_declarations_are_reported() {
        for declaration in [
            "ext.deps = [log4j: 'g:a:1']",
            "ext {\n deps = [log4j: 'g:a:1']\n}",
            "ext { deps = [log4j: 'g:a:1'] }",
            "def deps = [log4j: 'g:a:1']",
            "Map<String, String> deps = [log4j: 'g:a:1']",
            "val deps = mapOf(\"log4j\" to \"g:a:1\")",
        ] {
            let content =
                format!("{declaration}\ndependencies {{\n implementation deps.log4j\n}}\n");
            let result = parsed(&content, Dsl::Groovy);
            assert_eq!(result.invalid_declarations.len(), 1, "{declaration}");
        }
    }

    /// An accessor name the script fills with values is not the catalog; one bound to the
    /// catalog or a build object still is.
    #[test]
    fn declared_accessor_names_are_judged_by_their_initializer() {
        for (declaration, reported) in [
            ("ext.libs = [junit: 'g:a:1']", 1),
            ("ext {\n libs = [junit: 'g:a:1']\n}", 1),
            ("def testLibs = [junit: 'g:a:1']", 1),
            ("val libs = mapOf(\"junit\" to \"g:a:1\")", 1),
            ("val libs: Map<String, String> = mutableMapOf()", 1),
            ("def libs = 'g:a:1'", 1),
            (
                "val libs = the<org.gradle.accessors.dm.LibrariesForLibs>()",
                0,
            ),
            ("val libs = rootProject.libs", 0),
            ("val sourceSets = the<SourceSetContainer>()", 0),
            ("def libs = rootProject.extensions.getByName('libs')", 0),
        ] {
            let root = if declaration.contains("testLibs") {
                "testLibs"
            } else if declaration.contains("sourceSets") {
                "sourceSets"
            } else {
                "libs"
            };
            let content =
                format!("{declaration}\ndependencies {{\n implementation({root}.junit)\n}}\n");
            let result = parsed(&content, Dsl::Groovy);
            assert_eq!(result.invalid_declarations.len(), reported, "{declaration}");
        }
    }

    /// #2441: local references stay silent.
    #[test]
    fn local_references_are_silent() {
        for call in [
            "implementation(project(\":core\"))",
            "implementation(files(\"a.jar\"))",
            "implementation(fileTree(\"libs\"))",
            "implementation(libs.junit)",
            "implementation(libs.findLibrary(\"junit\").get())",
            "implementation(testLibs.bundles.junit)",
            "implementation(projects.core)",
            "implementation(platform(libs.bom))",
            "testImplementation(testFixtures(project(\":core\")))",
            "testImplementation(sourceSets[\"main\"].output)",
            "implementation(gradleApi())",
            "add(\"implementation\", libs.junit)",
        ] {
            let content = format!("dependencies {{\n {call}\n}}\n");
            let result = parsed(&content, Dsl::Kotlin);
            assert!(result.dependencies.is_empty(), "{call}");
            assert!(result.invalid_declarations.is_empty(), "{call}");
        }
    }

    /// #2526: a chain rooted at a name declared elsewhere is reported unless it names a
    /// catalog of the project.
    #[test]
    fn undeclared_chain_roots_are_reported() {
        let content = "dependencies {\n implementation deps.log4j\n}\n";
        let uri = deps_core::test_util::test_uri("/project/build.gradle");
        assert_eq!(parsed(content, Dsl::Groovy).invalid_declarations.len(), 1);

        let masked = MaskedSource::new(content, Dsl::Groovy);
        let declared = CatalogAccessors::Declared(["deps".to_owned()].into());
        let result = parse_masked_build_script(
            content,
            &uri,
            Dsl::Groovy,
            &masked,
            &declared,
            ComposePlugin::NotSeen,
        );
        assert!(result.invalid_declarations.is_empty());

        let libs = "dependencies {\n implementation libs.log4j\n}\n";
        let masked = MaskedSource::new(libs, Dsl::Groovy);
        let none = CatalogAccessors::Declared(std::collections::BTreeSet::new());
        let result = parse_masked_build_script(
            libs,
            &uri,
            Dsl::Groovy,
            &masked,
            &none,
            ComposePlugin::NotSeen,
        );
        assert_eq!(result.invalid_declarations.len(), 1);
    }

    /// #2513: custom configurations in control flow and `constraints` are read.
    #[test]
    fn custom_configurations_in_nested_blocks_are_read() {
        for body in [
            "if (project.hasProperty(\"x\")) {\n myConf 'g:a:1'\n }",
            "if (a) { } else {\n myConf 'g:a:1'\n }",
            "constraints {\n myConf 'g:a:1'\n }",
            "for (x in y) {\n myConf('g:a:1')\n }",
        ] {
            let result = parsed(&format!("dependencies {{\n {body}\n}}\n"), Dsl::Groovy);
            assert_eq!(coordinates(&result), [("g:a", Some("1"))], "{body}");
        }
        for body in [
            "myConf dep",
            "if (a) {\n myConf dep\n }",
            "myConf(deps.log4j)",
        ] {
            let result = parsed(&format!("dependencies {{\n {body}\n}}\n"), Dsl::Groovy);
            assert_eq!(result.invalid_declarations.len(), 1, "{body}");
        }
        let silent = "dependencies {\n String x = y\n def z = w\n components all\n x = y\n}\n";
        let result = parsed(silent, Dsl::Groovy);
        assert_eq!(result.invalid_declarations.len(), 1, "components all");
    }

    /// #2442: versioned plugins of a build script resolve through their marker artifact.
    #[test]
    fn build_script_plugins_are_read() {
        let result = parsed(
            "plugins {\n kotlin(\"jvm\") version \"1.5.0\"\n id(\"a.b\") version \"2.5.0\" apply false\n id(\"java\")\n alias(libs.plugins.x)\n id(\"c.d\") version libs.versions.x\n}\n",
            Dsl::Kotlin,
        );
        assert_eq!(
            coordinates(&result),
            [
                (
                    "org.jetbrains.kotlin.jvm:org.jetbrains.kotlin.jvm.gradle.plugin",
                    Some("1.5.0")
                ),
                ("a.b:a.b.gradle.plugin", Some("2.5.0")),
            ]
        );
        assert_eq!(result.invalid_declarations.len(), 1);
        let nested = parsed(
            "subprojects { plugins { id 'a' version '1' } }\n",
            Dsl::Groovy,
        );
        assert!(nested.dependencies.is_empty());
    }

    /// Repeated unclosed openers must not make the scan quadratic.
    #[test]
    fn unclosed_openers_are_scanned_in_linear_time() {
        for opener in ["dependencies.apply {\n", "with(dependencies) {\n"] {
            let result = parsed(&opener.repeat(20_000), Dsl::Kotlin);
            assert!(result.dependencies.is_empty());
        }
        let closures = format!(
            "dependencies {{\n{}",
            "implementation(\"g:a:1\") {\n".repeat(5_000)
        );
        assert!(!parsed(&closures, Dsl::Kotlin).dependencies.is_empty());
    }

    /// Declarations without an initializer, on many lines or one, must not each scan the rest
    /// of the file.
    #[test]
    fn declarations_are_read_in_linear_time() {
        for (label, unit) in [
            ("gradle declaration lines", "def libs\n"),
            ("gradle declarations on one line", "def libs; "),
            ("gradle initializers without a call", "def libs = x; "),
        ] {
            let result = deps_core::test_util::scaling::assert_scaling(
                label,
                deps_core::test_util::scaling::ExpectedGrowth::Linear,
                20_000,
                |repeats| unit.repeat(repeats),
                |content| parsed(content, Dsl::Groovy),
            );
            assert!(result.dependencies.is_empty());
        }
    }

    #[test]
    fn compose_is_a_build_object_only_with_its_plugin() {
        for plugins in [
            "plugins { id(\"org.jetbrains.compose\") version \"1.7.0\" }",
            "plugins { id 'org.jetbrains.compose' }",
            "apply plugin: 'org.jetbrains.compose'",
            "apply(plugin = \"org.jetbrains.compose\")",
        ] {
            let content =
                format!("{plugins}\ndependencies {{ implementation(compose.runtime) }}\n");
            let result = parsed(&content, Dsl::Kotlin);
            assert!(result.invalid_declarations.is_empty(), "{plugins}");
        }
    }

    #[test]
    fn compose_without_its_plugin_is_unchecked() {
        for preamble in [
            "ext.compose = [log4j: 'org.apache.logging.log4j:log4j-core:2.14.1']",
            "",
            "// apply plugin: 'org.jetbrains.compose'",
            "def note = \"apply plugin: 'org.jetbrains.compose'\"",
            "plugins { id 'org.jetbrains.compose' version '1.7.0' apply false }",
            "plugins { id 'org.jetbrains.kotlin.plugin.compose' version '2.0.0' }",
        ] {
            let content = format!("{preamble}\ndependencies {{ implementation compose.log4j }}\n");
            let result = parsed(&content, Dsl::Groovy);
            assert_eq!(result.invalid_declarations.len(), 1, "{preamble}");
        }
    }
}
