//! Statement-level scanner for the `dependencies { }` blocks of Groovy and Kotlin build scripts.
//!
//! Comments are blanked first, then each dependency-configuration call is tokenized across
//! lines, so every Gradle notation reaches the same extraction path: a single coordinate
//! string, several coordinate strings, `group`/`name`/`version` map or named arguments, the
//! Kotlin positional `("group", "name", "version")` overload, and `platform(...)` wrappers.

use crate::parser::mask::MaskedSource;
use crate::parser::{BlockKeyword, GradleParseResult, LineOffsetTable, find_blocks};
use crate::types::{ConfigurationName, GradleConfiguration, GradleDependency};
use deps_core::position::Range;
use deps_core::{InvalidDeclarationOccurrence, InvalidDeclarationReason};
use std::ops::Range as ByteRange;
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
pub(super) const fn is_name_byte(byte: u8) -> bool {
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
}

#[derive(Debug)]
struct Arg {
    key: Option<ByteRange<usize>>,
    value: Value,
}

struct Parser<'a> {
    src: &'a str,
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
            Some(t)
                if t.kind == Kind::Ident
                    && matches!(self.text(&t.span), "platform" | "enforcedPlatform")
                    && self.lx.peek_kind() == Some(Kind::Open) =>
            {
                self.lx.next_token();
                self.parse_wrapper(mode)
            }
            Some(t) if t.kind == Kind::Open && self.text(&t.span) == "[" => {
                self.parse_wrapper(mode)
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

fn has_literal(args: &[Arg]) -> bool {
    args.iter().any(|arg| match &arg.value {
        Value::Literal { .. } | Value::TooDeep => true,
        Value::Nested(inner) => has_literal(inner),
        Value::Opaque => false,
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

    /// Interprets one call's arguments. A call that carries a string literal yet yields no
    /// dependency (a variable version, a non-coordinate string) is reported as unsupported
    /// instead of vanishing; calls without any literal (`project(...)`, `libs.x`) stay silent.
    fn interpret(&self, args: &[Arg], out: &mut Vec<Outcome>) {
        if self.is_flat_dir_artifact(args) {
            return;
        }
        let before = out.len();
        self.collect(args, out);
        if out.len() == before && has_literal(args) {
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
            if let Value::Nested(inner) = &arg.value {
                self.interpret(inner, out);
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
            .filter(|value| !matches!(value, Value::Nested(_)))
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
            let Value::Literal {
                content,
                trailing_expression,
            } = value
            else {
                continue;
            };
            if *trailing_expression {
                out.push(Outcome::Unsupported);
            } else {
                out.extend(coordinate(self.src, content).map(Outcome::Declared));
            }
        }
    }
}

struct Found {
    configuration: ConfigurationName,
    config_span: ByteRange<usize>,
    outcome: Outcome,
}

fn scan_region(src: &str, region: ByteRange<usize>, dsl: Dsl) -> Vec<Found> {
    let mut parser = Parser {
        src,
        dsl,
        end: CallEnd::Closed,
        lx: Lexer::new(src, region.start, region.end),
        nesting_left: MAX_ARGUMENT_NESTING,
    };
    let literals = Literals { src };
    let mut found = Vec::new();
    while let Some(token) = parser.lx.next_token() {
        if token.kind != Kind::Ident {
            continue;
        }
        let configuration = parser.text(&token.span);
        let Some(configuration) = ConfigurationName::parse(configuration) else {
            continue;
        };
        let call = match parser.lx.peek() {
            Some(next) if next.kind == Kind::Open => {
                parser.lx.next_token();
                parser.parse_call(Mode::Parenthesized)
            }
            Some(next)
                if dsl == Dsl::Groovy
                    && !next.newline_before
                    && matches!(next.kind, Kind::Str | Kind::Ident) =>
            {
                parser.parse_call(Mode::Line)
            }
            _ => continue,
        };
        let mut outcomes = Vec::new();
        match call.end {
            CallEnd::Closed => literals.interpret(&call.args, &mut outcomes),
            CallEnd::Unclosed => outcomes.push(Outcome::Unsupported),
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

/// Byte ranges of the bodies of every `dependencies { }` block of `structure`.
fn dependency_regions(structure: &str) -> Vec<ByteRange<usize>> {
    find_blocks(structure, BlockKeyword::Dependencies)
        .into_iter()
        .map(|block| block.open + 1..block.close.unwrap_or(structure.len()))
        .collect()
}

/// Parses a Groovy or Kotlin build script into its dependency declarations.
///
/// Comments are ignored for both matching and brace tracking; a declaration whose arguments
/// cannot be read is reported through
/// [`GradleParseResult::invalid_declarations`] instead of being dropped silently.
pub(crate) fn parse_build_script(content: &str, uri: &Url, dsl: Dsl) -> GradleParseResult {
    let masked = MaskedSource::new(content, dsl);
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

    for region in dependency_regions(source.structure) {
        for found in scan_region(source.code, region, dsl) {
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

    GradleParseResult {
        dependencies,
        uri: uri.clone(),
        dependency_truncation: budget.truncation(),
        invalid_declarations,
    }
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
}
