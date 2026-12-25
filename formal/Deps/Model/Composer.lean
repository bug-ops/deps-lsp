import Deps.Model.Interval
import Deps.Model.Heuristic
import Deps.Model.Placeholder

/-!
# Composer (VORD-006)

`deps-composer/src/formatter.rs`, with `normalize_operator_spacing` of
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

/-- What `compare_versions` reads of a version. -/
structure Key where
  /-- The dot segments of the numeric core, compared with zero padding. -/
  parts : List Nat
  /-- The stability of the qualifier; no qualifier is `stable`. -/
  stability : Stability
  /-- The digit runs of the qualifier. -/
  numeric : List Nat
  deriving DecidableEq, Repr

/-- The order of two keys. -/
def cmpKey (a b : Key) : Ordering :=
  (padCmp compare 0 a.parts b.parts).then <|
    (compare a.stability.rank b.stability.rank).then (lexCmp compare a.numeric b.numeric)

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

/-- `split_composer_core_and_suffix`. -/
def splitCore (version : Str) : Str × Option Str :=
  let withoutBuild := version.takeWhile (· != '+')
  let rest := (withoutBuild.dropWhile isCoreChar).dropWhile isQualifierSeparator
  (withoutBuild.takeWhile isCoreChar, if rest.isEmpty then none else some rest)

/-- `parse_composer_qualifier`; a number of `2^64` or more reads as `0`. -/
def qualifier (suffix : Str) : Stability × List Nat :=
  let runs := splitOnP (fun c => !c.isDigit) (suffix.dropWhile Char.isAlpha)
  (qualifierStability (suffix.takeWhile Char.isAlpha),
    (runs.filter (!·.isEmpty)).map fun run => (parseU64 run).getD 0)

/-- The key of a version text, as written. -/
def versionKey (version : Str) : Key :=
  let (core, suffix) := splitCore version
  let (stability, numeric) := (suffix.map qualifier).getD (.stable, [])
  ⟨(splitOnP (· == '.') core).map fun s => (parseU64 s).getD 0, stability, numeric⟩

/-- `compare_versions` on the texts as written. -/
def rawCompare (a b : Str) : Ordering :=
  cmpKey (versionKey a) (versionKey b)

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

/-- `strip_branch_affixes`; `none` is the wildcard. -/
def stripAffixes (branch : Str) : Option Str :=
  let branch := trim branch
  let branch := if (stripV branch).isEmpty then branch else stripV branch
  let branch := trim (stripFlag branch).1
  if branch.isEmpty || (splitOnP (· == '.') branch).all Heuristic.isWildcard then none
  else some branch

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

/-- `normalize_and_separators`. -/
def normalizeAnd (requirement : Str) : Str :=
  normalizeOps false (requirement.map fun c => if c == ',' then ' ' else c)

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

/-- Whether a version ordered `ordering` against the operand meets the operator. -/
def Op.admits : Op → Ordering → Bool
  | .ge, ordering => ordering != .lt
  | .le, ordering => ordering != .gt
  | .gt, ordering => ordering == .gt
  | .lt, ordering => ordering == .lt
  | .eq, ordering => ordering == .eq
  | .ne, ordering => ordering != .eq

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

/-- `parse_comparator`. -/
def parseComparator (clause : Str) : Option (Op × Str) :=
  (splitComparator clause).map fun (op, rest) => (op, stripV (trim rest))

/-- `wildcard_prefix`: the clause without its trailing wildcard segments. -/
def wildcardPrefix (clause : Str) : Option Str :=
  match splitOnP (· == '.') clause with
  | first :: rest =>
    let kept := (rest.reverse.dropWhile Heuristic.isWildcard).reverse
    if kept.length < rest.length then some (List.intercalate ['.'] (first :: kept)) else none
  | [] => none

/-- The segments of `prefix`, the last one incremented. -/
def incrementLast (parts : List Nat) : Option (List Nat) :=
  match parts.reverse with
  | last :: init => (Heuristic.increment last).map fun n => (n :: init).reverse
  | [] => none

/-- `increment_last_segment`. -/
def incrementLastSegment (prefix_ : Str) : Option Str :=
  (((splitOnP (· == '.') prefix_).mapM Heuristic.parseU64Plus).bind incrementLast).map fun parts =>
    List.intercalate ['.'] (parts.map (Nat.toDigits 10))

/-- `trim_fourth_zero`. -/
def trimFourthZero (version : Str) : Str :=
  let core := ((splitCore version).1.reverse.dropWhile (· == '.')).reverse
  match core.reverse with
  | '0' :: '.' :: headRev =>
    let head := headRev.reverse
    if (splitOnP (· == '.') head).length == 3 then head ++ version.drop core.length else version
  | _ => version

/-! ## `^` and `~` -/

/-- `satisfies_tilde_composer`. -/
def satisfiesTilde (version requirement : Str) : Bool :=
  let req := splitOnP (· == '.') requirement
  let ver := splitOnP (· == '.') version
  let number := fun (parts : List Str) (i : Nat) =>
    (parts[i]?.bind Heuristic.parseU64Plus).getD 0
  if 3 ≤ req.length then
    req[0]? == ver[0]? && req[1]? == ver[1]? && decide (number req 2 ≤ number ver 2)
  else if req.length == 2 then
    number ver 0 == number req 0 && decide (number req 1 ≤ number ver 1)
  else req[0]? == ver[0]?

/-- How many leading components a `^` requirement locks. -/
def lockLength : List Nat → Nat
  | [] => 1
  | [_] => 1
  | [major, minor] => if major != 0 then 1 else if minor != 0 then 2 else 2
  | major :: minor :: _ => if major != 0 then 1 else if minor != 0 then 2 else 3

/-- The bounds of a `^` requirement: the floor included, the ceiling excluded. -/
def caretBounds (requirement : Str) : Option (Key × Key) :=
  let (core, suffix) := splitCore requirement
  if core.isEmpty then none
  else
    ((splitOnP (· == '.') core).mapM Heuristic.parseU64Plus).bind fun nums =>
      (incrementLast (nums.take (lockLength nums))).map fun upper =>
        let (stability, numeric) := (suffix.map qualifier).getD (.dev, [])
        (⟨nums ++ List.replicate (3 - nums.length) 0, stability, numeric⟩, ⟨upper, .dev, []⟩)

/-- `satisfies_caret`. -/
def satisfiesCaret (version requirement : Str) : Bool :=
  (caretBounds requirement).any fun (lower, upper) =>
    cmpKey (versionKey version) lower != .lt && cmpKey (versionKey version) upper == .lt

/-! ## The requirement walker -/

/-- `hyphen_bounds_from_edges`' check of one edge. -/
def hasValidCore (s : Str) : Bool :=
  let core := (splitCore (stripV s)).1
  !core.isEmpty && (splitOnP (· == '.') core).all fun segment => (parseU64 segment).isSome

/-- `hyphen_bounds_from_edges`. -/
def hyphenBounds (lo hi : Str) : Option (Edge × Edge) :=
  if !(hasValidCore lo && hasValidCore hi) then none
  else
    let hi := stripV hi
    let (core, suffix) := splitCore hi
    if suffix.isSome || decide (3 ≤ (splitOnP (· == '.') core).length) then
      some (.incl (stripV lo), .incl hi)
    else
      (incrementLastSegment core).map fun upper =>
        (.incl (stripV lo), .excl (upper ++ ['-', 'd', 'e', 'v']))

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

/-- `AdmitLeaf::eval_leaf`. -/
def admitClause (version clause : Str) : Bool :=
  match clause with
  | '^' :: rest => satisfiesCaret version (stripV rest)
  | '~' :: rest => satisfiesTilde version (stripV rest)
  | _ =>
    match parseComparator clause with
    | some (op, bound) => op.admits (rawCompare version bound)
    | none =>
      match wildcardPrefix clause with
      | some prefix_ => (prefix_ ++ ['.']).isPrefixOf version
      | none =>
        let required := splitOnP (· == '.') (trimFourthZero clause)
        let actual := splitOnP (· == '.') (trimFourthZero version)
        if required.length == actual.length then trimFourthZero version == trimFourthZero clause
        else decide (required.length < actual.length) && required.isPrefixOf actual

/-- `ExcludeLeaf::eval_leaf`: only a `!=` naming the version. -/
def excludeClause (version clause : Str) : Bool :=
  match parseComparator clause with
  | some (op, bound) => op == .ne && rawCompare version bound == .eq
  | none => false

/-- `AdmitLeaf`: whether the requirement admits the version. -/
def admitLeaf : Leaf where
  onWildcard := true
  clause := admitClause
  combineAnd results := results.all id
  edge version e lower :=
    if lower then admitsAtOrBelow rawCompare version e
    else admitsAtOrAbove rawCompare version e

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
    | parts => leaf.clause version (parts.headD normalized)

/-- `walk_requirement` on one branch of an OR. -/
def walkBranch (leaf : Leaf) (version branch : Str) : Bool :=
  match stripAffixes (stripReferences branch) with
  | none => leaf.onWildcard
  | some branch => walkClauses leaf (stripV version) branch

/-- `walk_requirement`. -/
def walk (leaf : Leaf) (version requirement : Str) : Bool :=
  let version := stripV version
  match stripAffixes (stripReferences requirement) with
  | none => leaf.onWildcard
  | some requirement =>
    if requirement.contains '|' then
      let branches := splitOr requirement
      !hasBlankBranch branches && branches.any fun b => walkBranch leaf version (trim b)
    else walkClauses leaf version requirement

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
  | some (.ge, v) => rangeFromEdges rawCompare (.incl v) .open
  | some (.le, v) => rangeFromEdges rawCompare .open (.incl v)
  | some (.gt, v) => rangeFromEdges rawCompare (.excl v) .open
  | some (.lt, v) => rangeFromEdges rawCompare .open (.excl v)
  | some (.eq, v) => some (.exact v)
  | some (.ne, _) => none
  | none =>
    (wildcardPrefix clause).bind fun prefix_ =>
      (incrementLastSegment prefix_).bind fun upper =>
        rangeFromEdges rawCompare (.incl prefix_) (.excl upper)

/-- `intersect_clause_bounds`. -/
def intersectBounds : Edge → Edge → List Str → Option Range
  | lower, upper, [] => rangeFromEdges rawCompare lower upper
  | lower, upper, part :: parts =>
    if (parseComparator part).any fun (op, _) => op == .ne then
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
  (stripAffixes branch).bind fun branch =>
    let normalized := normalizeAnd branch
    match hyphenRange normalized with
    | some (lower, upper, extra) => intersectBounds lower upper extra
    | none =>
      let parts := words normalized
      intersectBounds .open .open (if parts.isEmpty then [normalized] else parts)

/-- `or_gap_branches`. -/
def orGapBranches (requirement : Str) : Option (List Range) :=
  (stripAffixes (stripReferences requirement)).bind fun requirement =>
    if !requirement.contains '|' then none
    else
      let branches := splitOr requirement
      if hasBlankBranch branches then none
      else some (branches.filterMap fun b => branchBound (trim b))

/-- `or_gap_excludes_version`: past one branch and before another. -/
def orGapExcludes (branches : List Range) (version : Str) : Bool :=
  let version := stripV version
  (branches.any fun b => !admitsAtOrAbove rawCompare version (upperEdge b)) &&
    branches.any fun b => !admitsAtOrBelow rawCompare version (lowerEdge b)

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

/-- `recognises_bounded_requirement`. -/
def isComparatorList (requirement : Str) : Bool :=
  let requirement := trim requirement
  let comparators :=
    match words requirement with
    | first :: rest => first :: rest.filter fun term => !isBareFlag term
    | [] => []
  let text := List.intercalate [' '] comparators
  isBareFlag requirement ||
    strictFrom 0 false false ((splitOnP isTermSeparator text).filter (!·.isEmpty))

/-! ## The oracle interface -/

/-- `recognise_requirement`, the length cap aside. -/
def recognised (requirement : Str) : Bool :=
  !isUnresolved requirement && isComparatorList requirement

/-- `version_satisfies_requirement` of a requirement within the length cap. -/
def satisfies (version requirement : Str) : Bool :=
  walk admitLeaf version requirement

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
  compiles requirement &&
    (walk excludeLeaf version text ||
      (orGapBranches text).any fun branches =>
        !satisfies version text && orGapExcludes branches version)

end Deps.Model.Composer
