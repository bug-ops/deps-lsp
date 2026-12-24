import Deps.Model.Interval

/-!
# RubyGems

`deps-bundler/src/{version.rs, formatter.rs}` for recognised requirements.
-/

namespace Deps.Model.RubyGems

open Deps.Model

/-- One segment of `Gem::Version`. -/
inductive Token where
  /-- A digit run, kept as written. -/
  | num (digits : Str)
  /-- A letter run. -/
  | alpha (text : Str)
  deriving DecidableEq, Repr

/-- `tokenize` after the `-` replacement: other characters only separate runs. -/
def runs : Str → List Token × Bool
  | [] => ([], false)
  | c :: cs =>
    let (rest, joined) := runs cs
    if c.isDigit then
      match joined, rest with
      | true, .num r :: tail => (.num (c :: r) :: tail, true)
      | _, _ => (.num [c] :: rest, true)
    else if c.isAlpha then
      match joined, rest with
      | true, .alpha r :: tail => (.alpha (c :: r) :: tail, true)
      | _, _ => (.alpha [c] :: rest, true)
    else (rest, false)

/-- `str::replace('-', ".pre.")`. -/
def expand : Str → Str
  | [] => []
  | c :: cs => if c == '-' then ['.', 'p', 'r', 'e', '.'] ++ expand cs else c :: expand cs

/-- `tokenize`. -/
def tokenize (v : Str) : List Token :=
  (runs (expand v)).1

/-- `.` or `0`. -/
def isPadding (c : Char) : Bool :=
  c == '.' || c == '0'

/-- `strip_trailing_padding`. -/
def stripTrailingPadding (v : Str) : Str :=
  let runStart := v.length - (v.reverse.takeWhile isPadding).length
  let cut := (List.range v.length).find? fun i =>
    decide (max runStart 1 ≤ i) && (v[i - 1]?).any fun p => p.isAlpha || p == '.'
  match cut with
  | some i => v.take i
  | none => v

/-- `strip_padding_before_tag`; `atStart` marks the start of the text or a preceding `.`. -/
def stripBeforeTag : Bool → Str → Str
  | _, [] => []
  | atStart, c :: cs =>
    let after := (c :: cs).dropWhile isPadding
    if atStart && isPadding c && after.head?.any Char.isAlpha then after
    else c :: stripBeforeTag (c == '.') cs

/-- `canonicalize`. -/
def canonicalize (v : Str) : Str :=
  let expanded := expand (trim v)
  let trimmed := stripTrailingPadding expanded
  if expanded.any Char.isAlpha then stripBeforeTag true trimmed else trimmed

/-- `canonical_segments`. -/
def segments (v : Str) : List Token :=
  tokenize (canonicalize v)

/-- Letters below numbers. -/
def cmpToken : Token → Token → Ordering
  | .num a, .num b => compare (natOf a) (natOf b)
  | .alpha a, .alpha b => cmpStr a b
  | .alpha _, .num _ => .lt
  | .num _, .alpha _ => .gt

/-- `compare_versions`: the shorter list is padded with zero. -/
def compareVersions (a b : Str) : Ordering :=
  padCmp cmpToken (.num ['0']) (segments a) (segments b)

/-- The text of a token. -/
def Token.text : Token → Str
  | .num s => s
  | .alpha s => s

/-- The segments before the first letter run. -/
def releaseTokens (v : Str) : List Token :=
  (tokenize v).takeWhile fun t =>
    match t with
    | .num _ => true
    | .alpha _ => false

/-- `join_tokens`. -/
def join (tokens : List Token) : Str :=
  List.intercalate ['.'] (tokens.map Token.text)

/-- Adds one to a reversed digit string. -/
def incrementReversed : Str → Str
  | [] => ['1']
  | c :: cs =>
    if c == '9' then '0' :: incrementReversed cs else Char.ofNat (c.toNat + 1) :: cs

/-- `increment_digits`. -/
def increment (digits : Str) : Str :=
  (incrementReversed digits.reverse).reverse

/-- `bump_string`: the ceiling of `~>`. -/
def bump (requirement : Str) : Option Str :=
  let release := releaseTokens requirement
  let kept := if release.length > 1 then release.dropLast else release
  match kept.reverse with
  | last :: front => some (join (front.reverse ++ [.num (increment last.text)]))
  | [] => none

/-- One comma-separated constraint. -/
inductive Clause where
  /-- `~>` -/
  | pessimistic (bound : Str)
  /-- `>=` -/
  | ge (bound : Str)
  /-- `>` -/
  | gt (bound : Str)
  /-- `<=` -/
  | le (bound : Str)
  /-- `<` -/
  | lt (bound : Str)
  /-- `!=` -/
  | ne (bound : Str)
  /-- `=` or no operator. -/
  | eq (bound : Str)
  deriving DecidableEq, Repr

/-- The characters of `OPERATOR_CHARS`. -/
def isOperatorChar (c : Char) : Bool :=
  c == '<' || c == '>' || c == '=' || c == '~' || c == '^' || c == '!'

/-- `^[0-9]+(\.[0-9a-zA-Z]+)*(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$` on the trimmed text. -/
def isValidVersion (v : Str) : Bool :=
  let text := trim v
  let head := text.takeWhile (· != '-')
  let headOk :=
    match splitOnP (· == '.') head with
    | first :: rest => isNumeric first && rest.all fun s => !s.isEmpty && s.all Char.isAlphanum
    | [] => false
  let tailOk :=
    match text.dropWhile (· != '-') with
    | [] => true
    | _ :: tail =>
      (splitOnP (· == '.') tail).all fun s =>
        !s.isEmpty && s.all fun c => c.isAlphanum || c == '-'
  headOk && tailOk

/-- A recognised constraint: a known operator before a valid version. -/
def parseClause (part : Str) : Option Clause :=
  let text := trim part
  let operator := text.takeWhile isOperatorChar
  let operand := text.dropWhile isOperatorChar
  if !isValidVersion operand then none
  else
    let bound := trim operand
    if operator == [] || operator == ['='] then some (.eq bound)
    else if operator == ['!', '='] then some (.ne bound)
    else if operator == ['>'] then some (.gt bound)
    else if operator == ['<'] then some (.lt bound)
    else if operator == ['>', '='] then some (.ge bound)
    else if operator == ['<', '='] then some (.le bound)
    else if operator == ['~', '>'] then some (.pessimistic bound)
    else none

/-- Every constraint of a requirement, or `none` when one is not recognised. -/
def clauses (r : Str) : Option (List Clause) :=
  (splitOnP (· == ',') (trim r)).mapM parseClause

/-- `Constraint::admits`. -/
def admits (v : Str) : Clause → Bool
  | .pessimistic r =>
    compareVersions v r != .lt &&
      (bump r).any fun ceiling => compareVersions (join (releaseTokens v)) ceiling == .lt
  | .ge r => compareVersions v r != .lt
  | .gt r => compareVersions v r == .gt
  | .le r => compareVersions v r != .gt
  | .lt r => compareVersions v r == .lt
  | .ne r => compareVersions v r != .eq
  | .eq r => compareVersions v r == .eq

/-- `version_explicitly_excluded_by_requirement`, on any text. -/
def explicitlyExcluded (v r : Str) : Bool :=
  (splitOnP (· == ',') (trim r)).any fun part =>
    let text := trim part
    ['!', '='].isPrefixOf text && compareVersions v (trim (text.drop 2)) == .eq

/-- Whether `BundlerFormatter::recognise_requirement` accepts the text. -/
def recognised (r : Str) : Bool :=
  (splitOnP (· == ',') r).all fun part => (parseClause part).isSome

/-- `version_satisfies_requirement` of a recognised requirement. -/
def satisfies (v r : Str) : Bool :=
  (clauses r).any fun cs => cs.all (admits v)

/-- `compile_requirement(r).matches(v)`; `none` when nothing is compiled. -/
def compiledMatches (v r : Str) : Option Bool :=
  (clauses r).map fun cs => cs.all (admits v)

/-- `requirement_already_resolves_to`. -/
def alreadyResolvesTo (v r : Str) : Bool :=
  compiledMatches v r == some true

/-- `is_requirement_up_to_date`: no recognised RubyGems text takes the caret heuristic. -/
def upToDate (r latest : Str) : Bool :=
  satisfies latest r

end Deps.Model.RubyGems
