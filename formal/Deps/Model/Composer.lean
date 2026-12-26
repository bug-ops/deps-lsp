import Deps.Model.Interval
import Deps.Model.Heuristic
import Deps.Model.Placeholder

/-!
# Composer (VORD-006)

`deps-composer/src/version.rs` and `formatter.rs`, with `normalize_operator_spacing` of
`deps-core/src/version_matcher.rs` and the strict comparator list of
`lsp_helpers/requirement_shape.rs`. The OR-gap bounds reuse `Deps.Model.Range`.
-/

namespace Deps.Model.Composer

open Deps.Model

/-! ## Version order -/

/-- `StabilityFloor`, loosest first. -/
inductive Stability where
  /-- `dev`. -/
  | dev
  /-- `alpha`. -/
  | alpha
  /-- `beta`. -/
  | beta
  /-- `RC`. -/
  | rc
  /-- `stable`. -/
  | stable
  deriving DecidableEq, Repr

/-- The derived `Ord` of `StabilityFloor`. -/
def Stability.rank : Stability → Nat
  | .dev => 0
  | .alpha => 1
  | .beta => 2
  | .rc => 3
  | .stable => 4

/-- `Part`: one part of a version qualifier. -/
inductive Part where
  /-- `dev`. -/
  | dev
  /-- `alpha` or `a`. -/
  | alpha
  /-- `beta` or `b`. -/
  | beta
  /-- `rc`. -/
  | rc
  /-- Closes every qualifier. -/
  | close
  /-- A digit run. -/
  | number (value : Nat)
  /-- `patch`, `pl` or `p`. -/
  | patch
  deriving DecidableEq, Repr

/-- The place of a part in the declared order. -/
def Part.rank : Part → Nat
  | .dev => 0
  | .alpha => 1
  | .beta => 2
  | .rc => 3
  | .close => 4
  | .number _ => 5
  | .patch => 6

/-- The number a part holds, `0` for a word. -/
def Part.value : Part → Nat
  | .number value => value
  | _ => 0

/-- The derived `Ord` of `Part`. -/
def cmpPart (a b : Part) : Ordering :=
  (compare a.rank b.rank).then (compare a.value b.value)

/-- `Release`. -/
structure Key where
  /-- The dot segments of the numeric core, compared with zero padding. -/
  parts : List Nat
  /-- The qualifier; it ends in `Part.close`. -/
  qualifier : List Part
  deriving DecidableEq, Repr

/-- The order of two releases. -/
def cmpKey (a b : Key) : Ordering :=
  (padCmp compare 0 a.parts b.parts).then (lexCmp cmpPart a.qualifier b.qualifier)

/-- `StabilityFloor::from_str`. -/
def parseStability (word : Str) : Option Stability :=
  let lower := word.map Char.toLower
  if lower == ['d', 'e', 'v'] then some .dev
  else if lower == ['a', 'l', 'p', 'h', 'a'] then some .alpha
  else if lower == ['b', 'e', 't', 'a'] then some .beta
  else if lower == ['r', 'c'] then some .rc
  else if lower == ['s', 't', 'a', 'b', 'l', 'e'] then some .stable
  else none

/-- `qualifier_stability`: `a` and `b` are aliases and an unknown word is `stable`. -/
def qualifierStability (word : Str) : Stability :=
  let lower := word.map Char.toLower
  if lower == ['a'] then .alpha
  else if lower == ['b'] then .beta
  else (parseStability word).getD .stable

/-- A digit or a dot. -/
def isCoreChar (c : Char) : Bool :=
  c.isDigit || c == '.'

/-- A separator in front of a qualifier. -/
def isQualifierSeparator (c : Char) : Bool :=
  c == '-' || c == '_' || c == '.'

/-- `split_core_and_suffix`. -/
def splitCore (version : Str) : Str × Option Str :=
  let withoutBuild := version.takeWhile (· != '+')
  let rest := (withoutBuild.dropWhile isCoreChar).dropWhile isQualifierSeparator
  (withoutBuild.takeWhile isCoreChar, if rest.isEmpty then none else some rest)

/-- The part a qualifier word adds; an unknown word adds none. -/
def wordPart (word : Str) : Option Part :=
  let lower := word.map Char.toLower
  if lower == ['d', 'e', 'v'] then some .dev
  else if lower == ['a', 'l', 'p', 'h', 'a'] || lower == ['a'] then some .alpha
  else if lower == ['b', 'e', 't', 'a'] || lower == ['b'] then some .beta
  else if lower == ['r', 'c'] then some .rc
  else if lower == ['p', 'a', 't', 'c', 'h'] || lower == ['p', 'l'] || lower == ['p'] then
    some .patch
  else none

/-- The loop of `qualifier`, one digit run, word or other character per step. `stable` ends
it. -/
def qualifierFrom : Nat → Str → List Part
  | 0, _ => [.close]
  | _, [] => [.close]
  | fuel + 1, c :: cs =>
    if c.isDigit then
      .number (natOf (c :: cs.takeWhile Char.isDigit)) ::
        qualifierFrom fuel (cs.dropWhile Char.isDigit)
    else if c.isAlpha then
      let word := c :: cs.takeWhile Char.isAlpha
      if word.map Char.toLower == ['s', 't', 'a', 'b', 'l', 'e'] then [.close]
      else (wordPart word).toList ++ qualifierFrom fuel (cs.dropWhile Char.isAlpha)
    else qualifierFrom fuel cs

/-- `qualifier`. -/
def qualifier (suffix : Str) : List Part :=
  qualifierFrom suffix.length suffix

/-- `is_stable_patch`. -/
def isStablePatch (suffix : Str) : Bool :=
  let parts := qualifier suffix
  parts.head? == some .patch &&
    parts.all fun part => part == .patch || part == .close || part.rank == 5

/-- `strip_build`. -/
def stripBuild (version : Str) : Str :=
  version.takeWhile (· != '+')

/-- `strip_dev`: the text before a trailing `dev` and its separator. -/
def stripDev (version : Str) : Option Str :=
  match version.reverse with
  | v :: e :: d :: head =>
    if d.toLower == 'd' && e.toLower == 'e' && v.toLower == 'v' then
      match head with
      | c :: rest => if c == '.' || c == '-' then some rest.reverse else some head.reverse
      | [] => some []
    else none
  | _ => none

/-- `SERIES_TOP`, the number in place of each `x` of a numeric branch. -/
def seriesTop : Nat := 9999999

/-- `Number::parse`: a non-empty run of ASCII digits, of any width. -/
def parseNumber (segment : Str) : Option Nat :=
  if isNumeric segment then some (natOf segment) else none

/-- A segment of a numeric branch. -/
def seriesSegment (segment : Str) : Option Nat :=
  if Heuristic.isWildcard segment then some seriesTop else parseNumber segment

/-- `Release::numeric_branch`: `1.2.x-dev` is `1.2.9999999.9999999-dev`. -/
def seriesKey (version : Str) : Option Key :=
  (stripDev (stripBuild version)).bind fun head =>
    let segments := splitOnP (· == '.') head
    if decide (4 < segments.length) || segments.head?.all Heuristic.isWildcard ||
        !segments.any Heuristic.isWildcard then none
    else
      (segments.mapM seriesSegment).map fun numbers =>
        ⟨numbers ++ List.replicate (4 - numbers.length) seriesTop, [.dev, .close]⟩

/-- The release of a text that is no numeric branch. -/
def releaseKey (version : Str) : Key :=
  let (core, suffix) := splitCore version
  ⟨(splitOnP (· == '.') core).map natOf, (suffix.map qualifier).getD [.close]⟩

/-- `VersionKey::parse` of a release or a numeric branch. -/
def versionKey (version : Str) : Key :=
  (seriesKey version).getD (releaseKey version)

/-- The name of a branch, without `dev-`. -/
def stripDevPrefix : Str → Str
  | d :: e :: v :: '-' :: name =>
    if d.toLower == 'd' && e.toLower == 'e' && v.toLower == 'v' then name
    else d :: e :: v :: '-' :: name
  | version => version

/-- `VersionKey::Branch`: a text that does not start with a number. -/
def branchName (version : Str) : Option Str :=
  if version.head?.any Char.isDigit then none else some (stripDevPrefix version)

/-- `compare_versions` on the texts as written: branches sort below every release, by name. -/
def rawCompare (a b : Str) : Ordering :=
  match branchName a, branchName b with
  | some x, some y => cmpStr x y
  | some _, none => .lt
  | none, some _ => .gt
  | none, none => cmpKey (versionKey a) (versionKey b)

/-- `Relation`: how a candidate stands to a bound. -/
inductive Relation where
  /-- Both are releases or numeric branches. -/
  | ordered (ordering : Ordering)
  /-- The same named branch. -/
  | sameBranch
  /-- Different names, or a named branch against a release. -/
  | otherBranch
  deriving DecidableEq, Repr

/-- `relate`. -/
def relate (version bound : Str) : Relation :=
  match branchName version, branchName bound with
  | none, none => .ordered (cmpKey (versionKey version) (versionKey bound))
  | some x, some y => if x == y then .sameBranch else .otherBranch
  | _, _ => .otherBranch

/-- `strip_bound_v`: one leading `v` or `V`. -/
def stripV : Str → Str
  | c :: cs => if c == 'v' || c == 'V' then cs else c :: cs
  | [] => []

/-- `compare_versions` after stripping a leading `v`, as a requirement clause compares. -/
def compareVersions (a b : Str) : Ordering :=
  rawCompare (stripV a) (stripV b)

/-! ## Requirement text -/

/-- `strip_stability_flag`: the text after the last `@`, when it names a stability. -/
def stripFlag (requirement : Str) : Str × Option Stability :=
  let flag := (requirement.reverse.takeWhile (· != '@')).reverse
  if flag.length == requirement.length then (requirement, none)
  else
    match parseStability flag with
    | some floor => (requirement.take (requirement.length - flag.length - 1), some floor)
    | none => (requirement, none)

/-- A character that ends a `#<reference>`. -/
def isTermSeparator (c : Char) : Bool :=
  isSpace c || c == ',' || c == '|'

/-- The filter of `strip_references`. -/
def dropReferences : Bool → Str → Str
  | _, [] => []
  | inReference, c :: cs =>
    let inReference :=
      if c == '#' then true else if isTermSeparator c then false else inReference
    if inReference then dropReferences inReference cs else c :: dropReferences inReference cs

/-- `strip_references`. -/
def stripReferences (requirement : Str) : Str :=
  dropReferences false requirement

/-- `normalize_operator_spacing`: no space after `>`, `<` or `=`. -/
def normalizeOps : Bool → Str → Str
  | _, [] => []
  | skip, c :: cs =>
    if skip && isSpace c then normalizeOps true cs
    else c :: normalizeOps (c == '>' || c == '<' || c == '=') cs

/-- `OPERATORS`, the terms after which a flag counts as written apart. -/
def spacedOperators : List Str :=
  [['<', '>'], ['!', '='], ['>', '='], ['<', '='], ['=', '='], ['='], ['>'], ['<'], ['^'], ['~']]

/-- A term without the `@stability` flag it carries behind a spaced operator. -/
def dropSpacedTerm (after : Bool) (term : Str) : Str :=
  match stripFlag term with
  | (version, some _) => if after && !version.isEmpty then version else term
  | _ => term

/-- Whether the next term follows a bare operator. -/
def afterOperator (after : Bool) (term : Str) : Bool :=
  if term.isEmpty then after else spacedOperators.contains term

/-- The loop of `drop_spaced_flags`; `token` is the pending term, reversed. -/
def dropSpacedFrom (after : Bool) (token : Str) : Str → Str
  | [] => dropSpacedTerm after token.reverse
  | c :: cs =>
    if isTermSeparator c then
      dropSpacedTerm after token.reverse ++
        c :: dropSpacedFrom (afterOperator after token.reverse) [] cs
    else dropSpacedFrom after (c :: token) cs

/-- `drop_spaced_flags` (#2716). -/
def dropSpacedFlags (requirement : Str) : Str :=
  dropSpacedFrom false [] requirement

/-- `glue_operators`. -/
def glueOps (requirement : Str) : Str :=
  normalizeOps false (dropSpacedFlags requirement)

/-- `normalize_and_separators`. -/
def normalizeAnd (requirement : Str) : Str :=
  glueOps (requirement.map fun c => if c == ',' then ' ' else c)

/-- `str::split_whitespace`. -/
def words (s : Str) : List Str :=
  (splitOnP isSpace s).filter (!·.isEmpty)

/-- `split_or_branches`: a run of `|` is one separator. -/
def splitOr (s : Str) : List Str :=
  match splitOnP (· == '|') s with
  | first :: rest => first :: (rest.dropLast.filter (!·.isEmpty) ++ rest.getLast?.toList)
  | [] => []

/-- `has_blank_or_branch`. -/
def hasBlankBranch (branches : List Str) : Bool :=
  branches.any fun b => (trim b).isEmpty

/-! ## Comparators -/

/-- `CmpOp`. -/
inductive Op where
  /-- `>=`. -/
  | ge
  /-- `<=`. -/
  | le
  /-- `>`. -/
  | gt
  /-- `<`. -/
  | lt
  /-- `=` or `==`. -/
  | eq
  /-- `!=` or `<>`. -/
  | ne
  deriving DecidableEq, Repr

/-- The verdict of an operator on an order. -/
def Op.meets : Op → Ordering → Bool
  | .ge, ordering => ordering != .lt
  | .le, ordering => ordering != .gt
  | .gt, ordering => ordering == .gt
  | .lt, ordering => ordering == .lt
  | .eq, ordering => ordering == .eq
  | .ne, ordering => ordering != .eq

/-- `CmpOp::admits`: a named branch satisfies only `=` of its name and `!=` of others. -/
def Op.admits (op : Op) : Relation → Bool
  | .ordered ordering => op.meets ordering
  | .sameBranch => op == .eq
  | .otherBranch => op == .ne

/-- The leading operator of a clause and the text after it. -/
def splitComparator : Str → Option (Op × Str)
  | '>' :: '=' :: rest => some (.ge, rest)
  | '<' :: '=' :: rest => some (.le, rest)
  | '!' :: '=' :: rest => some (.ne, rest)
  | '<' :: '>' :: rest => some (.ne, rest)
  | '>' :: rest => some (.gt, rest)
  | '<' :: rest => some (.lt, rest)
  | '=' :: '=' :: rest => some (.eq, rest)
  | '=' :: rest => some (.eq, rest)
  | _ => none

/-- `parse_comparator`: the operator, the version and its `@stability` flag. -/
def parseComparator (clause : Str) : Option (Op × Str × Option Stability) :=
  (splitComparator clause).map fun (op, rest) =>
    let written := stripFlag (trim rest)
    (op, stripV (trim written.1), written.2)

/-- `ANY_NUMERIC_VERSION`: every version but a named branch. -/
def anyNumericVersion : Str := ['>', '=', '0', '.', '0', '.', '0', '.', '0', '-', 'd', 'e', 'v']

/-- `strip_term_affixes`; `none` is match-all: empty, or a bare `*`, `x` or `X`. Any other
all-wildcard spelling is `anyNumericVersion`. A comparator keeps its stability flag. -/
def stripAffixes (term : Str) : Option Str :=
  let written := trim term
  let term := if (stripV written).isEmpty then written else stripV written
  if (parseComparator term).isSome then some term
  else
    let core := trim (stripFlag term).1
    if core.isEmpty || (term == written && Heuristic.isWildcard core) then none
    else if (splitOnP (· == '.') core).all Heuristic.isWildcard then some anyNumericVersion
    else some core

/-- `wildcard_prefix`: the clause without its trailing wildcard segments. -/
def wildcardPrefix (clause : Str) : Option Str :=
  match splitOnP (· == '.') clause with
  | first :: rest =>
    let kept := (rest.reverse.dropWhile Heuristic.isWildcard).reverse
    if kept.length < rest.length then some (List.intercalate ['.'] (first :: kept)) else none
  | [] => none

/-- `numeric_segments`. -/
def numericSegments (core : Str) : Option (List Nat) :=
  (splitOnP (· == '.') core).mapM parseNumber

/-- The dotted text of numeric segments. -/
def joinSegments (nums : List Nat) : Str :=
  List.intercalate ['.'] (nums.map (Nat.toDigits 10))

/-- The last of the numbers incremented. -/
def incrementLast (parts : List Nat) : Option (List Nat) :=
  match parts.reverse with
  | last :: init => some ((last + 1) :: init).reverse
  | [] => none

/-- `increment_last_segment`. -/
def incrementLastSegment (prefix_ : Str) : Option Str :=
  ((numericSegments prefix_).bind incrementLast).map joinSegments

/-- `has_valid_version_core`: every dot segment of the core is a number. -/
def hasValidCore (s : Str) : Bool :=
  let core := (splitCore (stripV s)).1
  !core.isEmpty && (numericSegments core).isSome

/-- `dev_form`: the version at `-dev`, unless it already names a stability. -/
def devForm (version : Str) : Str :=
  match splitCore version with
  | (core, none) => if core.isEmpty then version else core ++ ['-', 'd', 'e', 'v']
  | _ => version

/-- `SegmentRange`: the half-open range behind `^`, `~` and wildcard constraints. -/
structure SegmentRange where
  /-- The inclusive lower edge. -/
  lower : Str
  /-- The exclusive upper edge. -/
  upper : Str
  deriving DecidableEq, Repr

/-- `SegmentRange::new`: the upper edge increments the last of the `locked` leading segments. -/
def segmentRange (nums : List Nat) (locked : Nat) (lower : Str) : Option SegmentRange :=
  if nums.length < locked then none
  else (incrementLast (nums.take locked)).map fun upper =>
    ⟨lower, joinSegments upper ++ ['-', 'd', 'e', 'v']⟩

/-- `SegmentRange::wildcard`. -/
def wildcardRange (prefix_ : Str) : Option SegmentRange :=
  (numericSegments (stripV prefix_)).bind fun nums =>
    segmentRange nums nums.length (joinSegments nums ++ ['-', 'd', 'e', 'v'])

/-- `SegmentRange::contains`: a named branch is never inside a range. -/
def SegmentRange.contains (range : SegmentRange) (version : Str) : Bool :=
  Op.ge.admits (relate version range.lower) && Op.lt.admits (relate version range.upper)

/-! ## `^` and `~` -/

/-- `branch_operand_series`: `2.0` for `2.0.x-dev`. -/
def branchSeries (operand : Str) : Option Str :=
  (stripDev (stripBuild operand)).bind fun head =>
    match head.reverse with
    | x :: '.' :: series =>
      if x == 'x' || x == 'X' || x == '*' then some series.reverse else none
    | _ => none

/-- `RangeOperand`. -/
structure RangeOperand where
  /-- The numbers. -/
  nums : List Nat
  /-- How many segments are written; a branch operand's `x` counts as one. -/
  segments : Nat
  /-- The lower edge of the range. -/
  lower : Str
  deriving DecidableEq, Repr

/-- The lower edge of a `^` or `~` operand that is no branch. -/
def operandFloor (operand core : Str) : Option Str → Str
  | some suffix => core ++ '-' :: suffix
  | none => if operand.contains '+' then core else core ++ ['-', 'd', 'e', 'v']

/-- `RangeOperand::parse`. -/
def rangeOperand (operand : Str) : Option RangeOperand :=
  match branchSeries operand with
  | some series =>
    (numericSegments series).map fun nums => ⟨nums, nums.length + 1, operand⟩
  | none =>
    let (core, suffix) := splitCore operand
    (numericSegments core).map fun nums => ⟨nums, nums.length, operandFloor operand core suffix⟩

/-- The text `~` reads: trailing wildcards count as one `0` segment. -/
def tildeOperand (requirement : Str) : Str :=
  match wildcardPrefix requirement with
  | some prefix_ => prefix_ ++ ['.', '0']
  | none => requirement

/-- `satisfies_tilde_composer`. -/
def satisfiesTilde (version requirement : Str) : Bool :=
  (rangeOperand (tildeOperand requirement)).any fun operand =>
    (segmentRange operand.nums (max (operand.segments - 1) 1) operand.lower).any fun range =>
      range.contains version

/-- How many leading components a `^` requirement locks. -/
def lockLength : List Nat → Nat
  | [] => 1
  | [_] => 1
  | [major, minor] => if major != 0 then 1 else if minor != 0 then 2 else 2
  | major :: minor :: _ => if major != 0 then 1 else if minor != 0 then 2 else 3

/-- `satisfies_caret`. -/
def satisfiesCaret (version requirement : Str) : Bool :=
  (rangeOperand requirement).any fun operand =>
    (segmentRange operand.nums (lockLength operand.nums) operand.lower).any fun range =>
      range.contains version

/-! ## The requirement walker -/

/-- `hyphen_bounds_from_edges`. -/
def hyphenBounds (lo hi : Str) : Option (Edge × Edge) :=
  if !(hasValidCore lo && hasValidCore hi) then none
  else
    let hi := stripV (stripFlag hi).1
    let (core, suffix) := splitCore hi
    if suffix.isSome || decide (3 ≤ (splitOnP (· == '.') core).length) then
      some (.incl (devForm (stripV lo)), .incl hi)
    else
      (incrementLastSegment core).map fun upper =>
        (.incl (devForm (stripV lo)), .excl (upper ++ ['-', 'd', 'e', 'v']))

/-- `hyphen_range_edges`: the two edges and the clauses after the range. -/
def hyphenRange (normalized : Str) : Option (Edge × Edge × List Str) :=
  match words normalized with
  | lo :: ['-'] :: hi :: extra =>
    (hyphenBounds lo hi).map fun (lower, upper) => (lower, upper, extra)
  | _ => none

/-- `RequirementLeaf`. -/
structure Leaf where
  /-- The answer for a wildcard. -/
  onWildcard : Bool
  /-- The answer for `version` and one clause. -/
  clause : Str → Str → Bool
  /-- The fold of an AND group. -/
  combineAnd : List Bool → Bool
  /-- The answer for `version` and one edge of a hyphen range, `true` for the lower one. -/
  edge : Str → Edge → Bool → Bool

/-- `flag_modifier`. -/
def flagModifier : Stability → Option Str
  | .dev => some ['d', 'e', 'v']
  | .alpha => some ['a', 'l', 'p', 'h', 'a']
  | .beta => some ['b', 'e', 't', 'a']
  | .rc => some ['R', 'C']
  | .stable => none

/-- `stable_base`: what a flag appends to, `none` for a pre-release. -/
def stableBase (version : Str) : Option Str :=
  let (core, suffix) := splitCore version
  if core.isEmpty then none
  else
    match suffix with
    | none => some core
    | some suffix =>
      if suffix.map Char.toLower == ['s', 't', 'a', 'b', 'l', 'e'] then some core
      else if isStablePatch suffix then some (stripBuild version)
      else none

/-- The bound without a flag: `>=` and `<` compare with the `-dev` form. -/
def plainBound : Op → Str → Str
  | .ge, version => devForm version
  | .lt, version => devForm version
  | _, version => version

/-- `Comparator::bound`: a flag other than `stable` qualifies a stable bound, `=` aside. -/
def comparatorBound (op : Op) (version : Str) (flag : Option Stability) : Str :=
  match (if op == .eq then none else flag.bind flagModifier), stableBase version with
  | some modifier, some base => base ++ '-' :: modifier
  | _, _ => plainBound op version

/-- `AdmitLeaf::eval_leaf`. -/
def admitClause (version clause : Str) : Bool :=
  match clause with
  | '^' :: rest => satisfiesCaret version (stripV rest)
  | '~' :: rest => satisfiesTilde version (stripV rest)
  | _ =>
    match parseComparator clause with
    | some (op, bound, flag) =>
      op.admits (relate version (comparatorBound op bound flag))
    | none =>
      match wildcardPrefix clause with
      | some prefix_ => (wildcardRange prefix_).any fun range => range.contains version
      | none =>
        version == clause ||
          (hasValidCore clause && hasValidCore version && compareVersions version clause == .eq)

/-- `ExcludeLeaf::eval_leaf`: only a `!=` naming the version. -/
def excludeClause (version clause : Str) : Bool :=
  match parseComparator clause with
  | some (op, bound, flag) =>
    op == .ne && !op.admits (relate version (comparatorBound op bound flag))
  | none => false

/-- `AdmitLeaf::eval_edge`. -/
def admitsEdge (version : Str) : Edge → Bool → Bool
  | .open, _ => true
  | .incl bound, lower => (if lower then Op.ge else Op.le).admits (relate version bound)
  | .excl bound, lower => (if lower then Op.gt else Op.lt).admits (relate version bound)

/-- `AdmitLeaf`: whether the requirement admits the version. -/
def admitLeaf : Leaf where
  onWildcard := true
  clause := admitClause
  combineAnd results := results.all id
  edge version e lower := admitsEdge version e lower

/-- `ExcludeLeaf`: whether the requirement bans the version by name. -/
def excludeLeaf : Leaf where
  onWildcard := false
  clause := excludeClause
  combineAnd results := results.any id
  edge _ _ _ := false

/-- `walk_requirement` on one word of an AND group, where nothing is left to split. -/
def walkWord (leaf : Leaf) (version word : Str) : Bool :=
  match stripAffixes (stripReferences word) with
  | none => leaf.onWildcard
  | some clause => leaf.clause (stripV version) clause

/-- The AND half of `walk_requirement`, for a branch without `|`. -/
def walkClauses (leaf : Leaf) (version branch : Str) : Bool :=
  let normalized := normalizeAnd branch
  match hyphenRange normalized with
  | some (lower, upper, extra) =>
    leaf.combineAnd <|
      leaf.edge version lower true :: leaf.edge version upper false ::
        extra.map (walkWord leaf version)
  | none =>
    match words normalized with
    | first :: second :: rest =>
      leaf.combineAnd ((first :: second :: rest).map (walkWord leaf version))
    | [term] =>
      match stripAffixes term with
      | some clause => leaf.clause version clause
      | none => leaf.onWildcard
    | [] => leaf.clause version normalized

/-- `walk_requirement` on one branch of an OR. -/
def walkBranch (leaf : Leaf) (version branch : Str) : Bool :=
  let branch := stripReferences branch
  match stripAffixes branch with
  | none => leaf.onWildcard
  | some _ => walkClauses leaf (stripV version) (trim branch)

/-- `walk_requirement`: the split at `|` comes before the affixes of a branch are stripped. -/
def walk (leaf : Leaf) (version requirement : Str) : Bool :=
  let version := stripV version
  let requirement := stripReferences requirement
  if requirement.contains '|' then
    let branches := splitOr requirement
    !hasBlankBranch branches && branches.any fun b => walkBranch leaf version (trim b)
  else
    match stripAffixes requirement with
    | none => leaf.onWildcard
    | some _ => walkClauses leaf version (trim requirement)

/-! ## OR gaps -/

/-- `VersionRange::lower_edge`. -/
def lowerEdge : Range → Edge
  | .exact v => .incl v
  | .interval lower _ => lower
  | .empty => .open

/-- `VersionRange::upper_edge`. -/
def upperEdge : Range → Edge
  | .exact v => .incl v
  | .interval _ upper => upper
  | .empty => .open

/-- `tighter_lower`. -/
def tighterLower : Edge → Edge → Edge
  | .open, b => b
  | a, .open => a
  | .incl a, .incl b => if rawCompare a b == .lt then .incl b else .incl a
  | .excl a, .excl b => if rawCompare a b == .lt then .excl b else .excl a
  | .incl a, .excl b => if rawCompare a b == .gt then .incl a else .excl b
  | .excl a, .incl b => if rawCompare a b == .lt then .incl b else .excl a

/-- `tighter_upper`. -/
def tighterUpper : Edge → Edge → Edge
  | .open, b => b
  | a, .open => a
  | .incl a, .incl b => if rawCompare a b == .gt then .incl b else .incl a
  | .excl a, .excl b => if rawCompare a b == .gt then .excl b else .excl a
  | .incl a, .excl b => if rawCompare a b == .lt then .incl a else .excl b
  | .excl a, .incl b => if rawCompare a b == .gt then .incl b else .excl a

/-- `clause_bound`: `none` for a shape without fixed bounds. -/
def clauseBound (clause : Str) : Option Range :=
  match parseComparator clause with
  | some (op, version, flag) =>
    let v := comparatorBound op version flag
    if (branchName v).isSome then none
    else match op with
    | .ge => rangeFromEdges rawCompare (.incl v) .open
    | .le => rangeFromEdges rawCompare .open (.incl v)
    | .gt => rangeFromEdges rawCompare (.excl v) .open
    | .lt => rangeFromEdges rawCompare .open (.excl v)
    | .eq => some (.exact v)
    | .ne => none
  | none =>
    match wildcardPrefix clause with
    | some prefix_ =>
      (wildcardRange prefix_).bind fun range =>
        rangeFromEdges rawCompare (.incl range.lower) (.excl range.upper)
    | none => if hasValidCore clause then some (.exact (stripV clause)) else none

/-- `intersect_clause_bounds`. -/
def intersectBounds : Edge → Edge → List Str → Option Range
  | lower, upper, [] => rangeFromEdges rawCompare lower upper
  | lower, upper, part :: parts =>
    match stripAffixes part with
    | none => intersectBounds lower upper parts
    | some part =>
      if (parseComparator part).any fun comparator => comparator.1 == .ne then
        intersectBounds lower upper parts
      else
        match clauseBound part with
        | none => none
        | some .empty => some .empty
        | some range =>
          intersectBounds (tighterLower lower (lowerEdge range))
            (tighterUpper upper (upperEdge range)) parts

/-- `branch_bound`. -/
def branchBound (branch : Str) : Option Range :=
  (stripAffixes branch).bind fun _ =>
    let normalized := normalizeAnd (trim branch)
    match hyphenRange normalized with
    | some (lower, upper, extra) => intersectBounds lower upper extra
    | none =>
      let parts := words normalized
      intersectBounds .open .open (if parts.isEmpty then [normalized] else parts)

/-- `or_gap_branches`. -/
def orGapBranches (requirement : Str) : Option (List Range) :=
  let requirement := stripReferences requirement
  if !requirement.contains '|' then none
  else
    let branches := splitOr requirement
    if hasBlankBranch branches then none
    else some (branches.filterMap fun b => branchBound (trim b))

/-- `or_gap_excludes_version`: past one branch and before another. -/
def orGapExcludes (branches : List Range) (version : Str) : Bool :=
  let version := stripV version
  (branchName version).isNone && (branches.any fun b => !admitsAtOrAbove rawCompare version (upperEdge b)) &&
    (branches.any fun b => !admitsAtOrBelow rawCompare version (lowerEdge b))

/-! ## Recognition -/

/-- Whether `needle` occurs in `s`. -/
def containsText (needle : Str) : Str → Bool
  | [] => needle.isEmpty
  | c :: cs => needle.isPrefixOf (c :: cs) || containsText needle cs

/-- `constraint_terms`. -/
def constraintTerms (requirement : Str) : List Str :=
  ((splitOnP isTermSeparator requirement).map (·.takeWhile (· != '#'))).filter (!·.isEmpty)

/-- Whether a term is a branch; `previous` and `next` detect the bounds of a hyphen range. -/
def isDevBranchTerm (previous next : Option Str) (term : Str) : Bool :=
  let text := ((stripFlag term).1.dropWhile (· == '=')).map Char.toLower
  ['d', 'e', 'v', '-'].isPrefixOf text ||
    (['-', 'd', 'e', 'v'].isSuffixOf text && previous != some ['-'] && next != some ['-'] &&
      !(text.head?.any fun c => c == '<' || c == '>' || c == '!' || c == '^' || c == '~'))

/-- The loop of `requirement_names_dev_branch`. -/
def anyDevBranch (previous : Option Str) : List Str → Bool
  | [] => false
  | term :: rest => isDevBranchTerm previous rest.head? term || anyDevBranch (some term) rest

/-- `requirement_names_dev_branch`. -/
def namesDevBranch (requirement : Str) : Bool :=
  anyDevBranch none (constraintTerms (normalizeAnd requirement))

/-- The term without the first operator of `requirement_has_unknown_operator` that starts it. -/
def operandOf : Str → Str
  | '<' :: '>' :: rest => rest
  | '!' :: '=' :: rest => rest
  | '>' :: '=' :: rest => rest
  | '<' :: '=' :: rest => rest
  | '=' :: '=' :: rest => rest
  | '=' :: rest => rest
  | '>' :: rest => rest
  | '<' :: rest => rest
  | '^' :: rest => rest
  | '~' :: rest => rest
  | term => term

/-- `requirement_has_unknown_operator`. -/
def hasUnknownOperator (requirement : Str) : Bool :=
  (constraintTerms (normalizeAnd requirement)).any fun term =>
    term != ['-'] &&
      !((operandOf term).head?.any fun c => c.isAlphanum || c == '*' || c == '@')

/-- `requirement_is_composer_unresolved`. -/
def isUnresolved (requirement : Str) : Bool :=
  let trimmed := trim requirement
  trimmed == ['s', 'e', 'l', 'f', '.', 'v', 'e', 'r', 's', 'i', 'o', 'n'] ||
    containsText [' ', 'a', 's', ' '] trimmed || hasPlaceholder requirement ||
    namesDevBranch trimmed || hasUnknownOperator trimmed

/-- `is_numeric_led_version` after an optional `v`, or a version led by `x`: `is_version_operand`. -/
def isVersionOperand (text : Str) : Bool :=
  let text := stripV text
  let head := text.takeWhile fun c => !(c == '.' || c == '-' || c == '+')
  isNumericLedVersion text || ((head == ['x'] || head == ['X']) && isVersionToken text)

/-- A character of a comparator operator, of any ecosystem. -/
def isOperatorChar (c : Char) : Bool :=
  c == '<' || c == '>' || c == '=' || c == '~' || c == '^' || c == '!'

/-- The operators `ComparatorOperator::split` knows, the empty one aside. -/
def knownOperators : List Str :=
  [['<'], ['>'], ['<', '='], ['>', '='], ['='], ['=', '='], ['=', '=', '='], ['!', '='],
    ['<', '>'], ['~'], ['~', '='], ['~', '>'], ['^']]

/-- The loop of `is_strict_comparator_list`, with the operand test of Composer. -/
def strictFrom (operands : Nat) (detached dangling : Bool) : List Str → Bool
  | [] => decide (0 < operands) && !detached && !dangling
  | token :: tokens =>
    if token == ['-'] then
      if operands == 0 || detached || dangling then false
      else strictFrom operands detached true tokens
    else
      let written := token.takeWhile isOperatorChar
      let operand := token.dropWhile isOperatorChar
      if !(written.isEmpty || knownOperators.contains written) then false
      else if detached && !written.isEmpty then false
      else if operand.isEmpty then strictFrom operands true dangling tokens
      else if !isVersionOperand (stripFlag operand).1 then false
      else strictFrom (operands + 1) false false tokens

/-- A stability flag written on its own, such as `@beta`. -/
def isBareFlag (term : Str) : Bool :=
  (stripFlag term).1.isEmpty && (stripFlag term).2.isSome

/-- One `||` branch of `recognises_bounded_requirement`. -/
def isComparatorBranch (branch : Str) : Bool :=
  let branch := trim branch
  let comparators :=
    match words branch with
    | first :: rest => first :: rest.filter fun term => !isBareFlag term
    | [] => []
  let text := List.intercalate [' '] comparators
  isBareFlag branch || strictFrom 0 false false ((splitOnP isTermSeparator text).filter (!·.isEmpty))

/-- `recognises_bounded_requirement`: every `||` branch is a comparator list. -/
def isComparatorList (requirement : Str) : Bool :=
  (splitOr (trim requirement)).all isComparatorBranch

/-! ## The oracle interface -/

/-- `recognise_requirement`, the length cap aside. -/
def recognised (requirement : Str) : Bool :=
  !isUnresolved requirement && isComparatorList requirement

/-- `version_satisfies_requirement` of a requirement within the length cap. -/
def satisfies (version requirement : Str) : Bool :=
  walk admitLeaf version requirement

/-- A term without its `@stability` flag; a flag on its own or on a comparator stays. -/
def unflagTerm (term : Str) : Str :=
  match stripFlag term with
  | (version, some _) =>
    if version.isEmpty || (parseComparator version).isSome then term else version
  | _ => term

/-- The loop of `strip_version_flags`; `token` is the pending term, reversed. -/
def stripFlagsFrom (token : Str) : Str → Str
  | [] => unflagTerm token.reverse
  | c :: cs =>
    if isTermSeparator c then unflagTerm token.reverse ++ c :: stripFlagsFrom [] cs
    else stripFlagsFrom (c :: token) cs

/-- `strip_version_flags`. -/
def stripVersionFlags (requirement : Str) : Str :=
  stripFlagsFrom [] (glueOps requirement)

/-- `is_bounded_requirement_up_to_date`: the shared heuristic on the requirement without flags. -/
def upToDate (requirement latest : Str) : Bool :=
  Heuristic.upToDate .leftmostNonZero satisfies (stripVersionFlags requirement) latest

/-- Whether `compile_requirement` returns a matcher. -/
def compiles (requirement : Str) : Bool :=
  let text := trim requirement
  isBounded requirement &&
    !(isUnresolved text || ['d', 'e', 'v', '-'].isPrefixOf text ||
      ['-', 'd', 'e', 'v'].isSuffixOf text || containsText ['@', 'd', 'e', 'v'] text)

/-- The matcher's answer; `none` when there is no matcher or it cannot judge the version. -/
def compiledMatches (version requirement : Str) : Option Bool :=
  if compiles requirement then some (satisfies version (trim requirement)) else none

/-- The matcher's `explicitly_excludes`. -/
def explicitlyExcluded (version requirement : Str) : Bool :=
  let text := trim requirement
  compiles requirement && !satisfies version text &&
    (walk excludeLeaf version text ||
      (orGapBranches text).any fun branches => orGapExcludes branches version)

end Deps.Model.Composer
