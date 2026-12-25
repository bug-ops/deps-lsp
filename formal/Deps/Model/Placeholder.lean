import Deps.Model.Order

/-!
# Requirements that name no version

`lsp_helpers/mod.rs`: `requirement_contains_template_placeholder`, shared by the formatters, and
`lsp_helpers/requirement_shape.rs`: `names_no_version`. Every character the first looks for is
ASCII, so it reads code points where Rust reads bytes.
-/

namespace Deps.Model

/-- A first character of a placeholder identifier. -/
def startsIdentifier : Str → Bool
  | c :: _ => c.isAlpha || c == '_'
  | [] => false

/-- The text after an identifier whose later characters satisfy `later`. -/
def afterIdentifier (later : Char → Bool) (s : Str) : Option Str :=
  if startsIdentifier s then some ((s.drop 1).dropWhile later) else none

/-- A later character of `[a-zA-Z_][a-zA-Z0-9_]*`. -/
def isWordChar (c : Char) : Bool :=
  c.isAlphanum || c == '_'

/-- `${NAME`, `$(NAME)` or `$NAME` after the `$`. -/
def dollarForm : Str → Bool
  | '{' :: rest => startsIdentifier rest
  | '(' :: rest =>
    (afterIdentifier (fun c => isWordChar c || c == '-') rest).any fun t => t.head? == some ')'
  | rest => startsIdentifier rest

/-- `u8::is_ascii_whitespace`. -/
def isAsciiSpace (c : Char) : Bool :=
  c == ' ' || c == '\t' || c == '\n' || c == '\r' || c.toNat == 12

/-- Content after an opening bracket, past one of `skip` and any ASCII whitespace. -/
def hasContent (skip : Str) (s : Str) : Bool :=
  let s :=
    match s with
    | c :: rest => if skip.contains c then rest else s
    | [] => []
  match s.dropWhile isAsciiSpace with
  | c :: _ => c != '}' && c != '%'
  | [] => false

/-- A placeholder that starts at the head of `s`. -/
def placeholderAt (s : Str) : Bool :=
  (match s with
    | '$' :: rest => dollarForm rest
    | '@' :: rest =>
      (afterIdentifier (fun c => isWordChar c || c == '.' || c == '-') rest).any fun t =>
        t.head? == some '@'
    | '%' :: rest => (afterIdentifier isWordChar rest).any fun t => t.head? == some '%'
    | _ => false) ||
  (match s with
    | '{' :: '{' :: rest => hasContent [] rest
    | '{' :: '%' :: rest => hasContent ['-'] rest
    | '<' :: '%' :: rest => hasContent ['=', '-'] rest
    | _ => false)

/-- `requirement_contains_template_placeholder`. -/
def hasPlaceholder : Str → Bool
  | [] => false
  | c :: cs => placeholderAt (c :: cs) || hasPlaceholder cs

/-- `str::contains` of a text. -/
def hasText (needle : Str) : Str → Bool
  | [] => needle.isEmpty
  | c :: cs => needle.isPrefixOf (c :: cs) || hasText needle cs

/-- `names_no_version`. Rust counts every Unicode letter and digit as naming; this reads ASCII
ones, which differs only for a text without an ASCII letter, digit, `*` or `+`. -/
def namesNoVersion (s : Str) : Bool :=
  hasText ['$'] s || hasText ['@', '('] s || hasText ['%', '('] s || hasText ['{', '{'] s ||
    !s.any fun c => c.isAlphanum || c == '*' || c == '+'

/-- `deps-bundler`: `requirement_contains_unresolved_interpolation`. -/
def hasRubyInterpolation (s : Str) : Bool :=
  hasText ['#', '{'] s || hasText ['#', '@'] s || hasText ['#', '$'] s

end Deps.Model
