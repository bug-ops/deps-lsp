import Deps.Model.Order
import Deps.Model.Maven

/-!
# Gradle (VORD-008)

`deps-gradle/src/{version.rs, range.rs, formatter.rs}`. Intervals are Maven's, with Gradle's
reversed brackets rewritten to the standard ones first. Template placeholders (`{{v}}`, `%V%`,
`@V@`) are not modelled: a recognised requirement cannot contain one.
-/

namespace Deps.Model.Gradle

open Deps.Model

/-- `numeric_segments`, by value: `compare_digits` orders digit strings numerically. -/
def numericSegments (v : Str) : Option (List Nat) :=
  (splitOnP (· == '.') v).mapM fun s => if isNumeric s then some (natOf s) else none

/-- The first differing pair decides; without one, only equally long lists are ordered. -/
def cmpSegments : List Nat → List Nat → Option Ordering
  | [], [] => some .eq
  | [], _ :: _ => none
  | _ :: _, [] => none
  | a :: as, b :: bs =>
    match compare a b with
    | .eq => cmpSegments as bs
    | decided => some decided

/-- The formatter's `compare_versions`: `none` when a side does not parse or the two are not
ordered. -/
def tryCompare (a b : Str) : Option Ordering :=
  (numericSegments a).bind fun a => (numericSegments b).bind fun b => cmpSegments a b

/-- `str::trim_end`. -/
def trimEnd (s : Str) : Str :=
  (trimStart s.reverse).reverse

/-- `split_once("!!")`. -/
def splitStrict : Str → Option (Str × Str)
  | [] => none
  | c :: cs =>
    if c == '!' && cs.head? == some '!' then some ([], cs.tail)
    else (splitStrict cs).map fun (strictly, preferred) => (c :: strictly, preferred)

/-- `strip_strict_marker`: without a marker the text stays untrimmed. -/
def stripStrict (requirement : Str) : Str :=
  match splitStrict (trimEnd requirement) with
  | some (strictly, _) => trimEnd strictly
  | none => requirement

/-- `is_unresolved`. -/
def isUnresolved (requirement : Str) : Bool :=
  requirement.isEmpty || requirement.contains '$'

/-- `latest` or `latest.*`. -/
def isLatest (requirement : Str) : Bool :=
  requirement == ['l', 'a', 't', 'e', 's', 't'] ||
    ['l', 'a', 't', 'e', 's', 't', '.'].isPrefixOf requirement

/-- A leading `[`, `(` or `]`. -/
def isBracketed (requirement : Str) : Bool :=
  match requirement with
  | c :: _ => c == '[' || c == '(' || c == ']'
  | [] => false

/-- What a dynamic `prefix+` admits. -/
def prefixAdmits (version prefix_ : Str) : Bool :=
  version == (prefix_.reverse.dropWhile (· == '.')).reverse || prefix_.isPrefixOf version

/-- The trimmed text with a leading `]` written `(` and a trailing `[` written `)`. -/
def standardBrackets (requirement : Str) : Str :=
  let opened :=
    match trim requirement with
    | ']' :: rest => '(' :: rest
    | text => text
  match opened.reverse with
  | '[' :: rest => (')' :: rest).reverse
  | _ => opened

/-- `range::parse_range`: one interval, reversed brackets allowed. -/
def parseRange (requirement : Str) : Option Range :=
  parseInterval Maven.compareForRange (standardBrackets requirement)

/-- `range::satisfies`. -/
def rangeSatisfies (version requirement : Str) : Bool :=
  match parseRange requirement with
  | some range => rangeContains Maven.compareForRange version range
  | none => false

/-- `version_satisfies_requirement`. -/
def satisfies (version requirement : Str) : Bool :=
  if isUnresolved requirement then true
  else
    let strictly := stripStrict requirement
    if isUnresolved strictly || isLatest strictly || Maven.isSnapshot strictly then true
    else
      match stripLast '+' strictly with
      | some prefix_ => prefixAdmits version prefix_
      | none =>
        if isBracketed strictly then rangeSatisfies version strictly else version == strictly

/-- `GradleRequirement`. -/
inductive Compiled where
  /-- Unresolved, `latest`, `latest.*` or a `-SNAPSHOT` pin. -/
  | always
  /-- A dynamic version, without its `+`. -/
  | dynamic (prefix_ : Str)
  /-- A bracket interval. -/
  | range (range : Range)
  /-- A bare version. -/
  | exact (version : Str)
  deriving DecidableEq, Repr

/-- `GradleGrammar::compile`: a malformed interval is rejected before every other shape. -/
def compile (requirement : Str) : Option Compiled :=
  let strictly := stripStrict requirement
  if isBracketed strictly && (parseRange strictly).isNone then none
  else if isUnresolved strictly || isLatest strictly || Maven.isSnapshot strictly then some .always
  else
    match stripLast '+' strictly with
    | some prefix_ => some (.dynamic prefix_)
    | none =>
      match if isBracketed strictly then parseRange strictly else none with
      | some range => some (.range range)
      | none => some (.exact strictly)

/-- `GradleGrammar::satisfies`. -/
def Compiled.admits (version : Str) : Compiled → Bool
  | .always => true
  | .dynamic prefix_ => prefixAdmits version prefix_
  | .range interval => rangeContains Maven.compareForRange version interval
  | .exact target => version == target

/-- Whether `compile_requirement` returns a matcher. -/
def compiles (requirement : Str) : Bool :=
  (compile requirement).isSome

/-- The matcher's answer; `none` when there is no matcher. -/
def compiledMatches (version requirement : Str) : Option Bool :=
  (compile requirement).map (Compiled.admits version)

/-- One group of `count_intervals` with reversible brackets, and the text after it. -/
def takeInterval : Str → Option Str
  | opener :: body =>
    if !(opener == '[' || opener == '(' || opener == ']') then none
    else
      match body.dropWhile fun c => !isBracket c with
      | closer :: tail =>
        if !(closer == ']' || closer == ')' || closer == '[') then none
        else
          let ok :=
            match (splitOnP (· == ',') (body.takeWhile fun c => !isBracket c)).map trim with
            | [exact] => opener == '[' && closer == ']' && isNamedVersion exact
            | [lower, upper] =>
              !(lower.isEmpty && upper.isEmpty) && (lower.isEmpty || isNamedVersion lower) &&
                (upper.isEmpty || isNamedVersion upper)
            | _ => false
          if ok then some tail else none
      | [] => none
  | [] => none

/-- The loop of `count_intervals`; `fuel` bounds the number of groups. -/
def intervalList : Nat → Str → Bool
  | 0, _ => false
  | fuel + 1, s =>
    match takeInterval s with
    | none => false
    | some tail =>
      match trimStart tail with
      | [] => true
      | ',' :: rest => intervalList fuel (trimStart rest)
      | _ => false

/-- What follows `latest.` in the three status markers. -/
def statuses : List Str :=
  [['i', 'n', 't', 'e', 'g', 'r', 'a', 't', 'i', 'o', 'n'],
    ['m', 'i', 'l', 'e', 's', 't', 'o', 'n', 'e'],
    ['r', 'e', 'l', 'e', 'a', 's', 'e']]

/-- One written part of a requirement: a status marker, a named version or intervals. -/
def isPart (s : Str) : Bool :=
  (statuses.any fun status => s == ['l', 'a', 't', 'e', 's', 't', '.'] ++ status) ||
    isNamedVersion s || intervalList ((trim s).length + 1) (trim s)

/-- `recognise_requirement`; in `{strictly}!!{prefer}` each written part is judged alone. -/
def recognised (requirement : Str) : Bool :=
  match splitStrict (trim requirement) with
  | some (strictly, preferred) =>
    let parts := [trim strictly, trim preferred]
    (parts.any fun part => !part.isEmpty) && parts.all fun part => part.isEmpty || isPart part
  | none => isPart (trim requirement)

end Deps.Model.Gradle
