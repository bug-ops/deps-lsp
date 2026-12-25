import Deps.Model.Order
import Deps.Model.Heuristic
import Deps.Model.Placeholder

/-!
# Pep440 (VORD-011)

`deps-pypi/src/{requirement.rs, formatter.rs}` and `pep440_rs` 0.7.3: version parsing and order,
specifiers, and the Poetry shapes. `Pep440Matcher` of `deps-core` is not modelled.

The parsers read characters where Rust reads bytes: no non-ASCII byte is accepted anywhere, so
both reject the same text. `Version::min` and `Version::max` are never set by parsing and are
left out.
-/

namespace Deps.Model.Pep440

open Deps.Model

/-- The kind of a pre-release, in ascending order. -/
inductive PreKind where
  /-- `a`, `alpha`. -/
  | alpha
  /-- `b`, `beta`. -/
  | beta
  /-- `rc`, `c`, `pre`, `preview`. -/
  | rc
  deriving DecidableEq, Repr

/-- A pre-release segment. -/
structure Prerelease where
  /-- Its kind. -/
  kind : PreKind
  /-- Its number, `0` when the text has none. -/
  number : Nat
  deriving DecidableEq, Repr

/-- One dot-separated part of a local version label. -/
inductive LocalSegment where
  /-- Text that is not a `u64`, in lower case. -/
  | string (text : Str)
  /-- A `u64`. -/
  | number (value : Nat)
  deriving DecidableEq, Repr

/-- `pep440_rs::Version`. Structural equality is equality of the displayed text, which `===`
compares; `cmpVersion` is coarser. -/
structure Version where
  /-- The epoch, `0` when the text has none. -/
  epoch : Nat
  /-- The release numbers as written; never empty for a parsed version. -/
  release : List Nat
  /-- The pre-release segment. -/
  pre : Option Prerelease
  /-- The post-release number. -/
  post : Option Nat
  /-- The development release number. -/
  dev : Option Nat
  /-- The local version label; empty when there is none. -/
  localLabel : List LocalSegment
  deriving DecidableEq, Repr

/-! ## Parsing a version -/

/-- `u8::is_ascii_whitespace`: unlike `isSpace`, without the vertical tab. -/
def isAsciiSpace (c : Char) : Bool :=
  c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\x0c'

/-- The text after `literal`, matched ignoring ASCII case; `literal` is lower case. -/
def stripIgnoreCase : (literal text : Str) → Option Str
  | [], s => some s
  | _ :: _, [] => none
  | l :: ls, c :: cs => if c.toLower == l then stripIgnoreCase ls cs else none

/-- The text after the first of the spellings that is a prefix, with its value. -/
def stripSpelling {α : Type} : List (Str × α) → Str → Option (α × Str)
  | [], _ => none
  | (spelling, value) :: rest, s =>
    match stripIgnoreCase spelling s with
    | some tail => some (value, tail)
    | none => stripSpelling rest s

/-- A character that may separate the parts of a version. -/
def isSeparator (c : Char) : Bool :=
  c == '.' || c == '_' || c == '-'

/-- Consumes one optional separator. -/
def skipSeparator : Str → Str
  | [] => []
  | c :: cs => if isSeparator c then cs else c :: cs

/-- `parse_number`: the leading digits and the text after them. The outer `none` is the error of a
number above `u64::MAX`, the inner one the absence of digits. -/
def parseNumber (s : Str) : Option (Option Nat × Str) :=
  let digits := s.takeWhile Char.isDigit
  if digits.isEmpty then some (none, s)
  else (parseU64 digits).map fun n => (some n, s.dropWhile Char.isDigit)

/-- A number with the default `0`. -/
def parseNumberOrZero (s : Str) : Option (Nat × Str) :=
  (parseNumber s).map fun (n, rest) => (n.getD 0, rest)

/-- The epoch, the first release number and the rest. -/
def parseHead (s : Str) : Option (Nat × Nat × Str) :=
  match parseNumber s with
  | some (some first, '!' :: rest) =>
    match parseNumber rest with
    | some (some release, tail) => some (first, release, tail)
    | _ => none
  | some (some first, rest) => some (0, first, rest)
  | _ => none

/-- `parse_rest_of_release`: every further `.N`; a dot without digits is left in place. The fuel
is the length of the text, which bounds the number of components. -/
def parseReleaseRest : Nat → Str → Option (List Nat × Str)
  | 0, s => some ([], s)
  | fuel + 1, '.' :: rest =>
    match parseNumber rest with
    | some (some n, tail) =>
      (parseReleaseRest fuel tail).map fun (ns, out) => (n :: ns, out)
    | some (none, _) => some ([], '.' :: rest)
    | none => none
  | _ + 1, s => some ([], s)

/-- The spellings of a pre-release, in the order `pep440_rs` tries them. -/
def preSpellings : List (Str × PreKind) :=
  [("alpha".toList, .alpha), ("beta".toList, .beta), ("preview".toList, .rc),
    ("pre".toList, .rc), ("rc".toList, .rc), ("a".toList, .alpha), ("b".toList, .beta),
    ("c".toList, .rc)]

/-- The spellings of a post-release. -/
def postSpellings : List (Str × Unit) :=
  [("post".toList, ()), ("rev".toList, ()), ("r".toList, ())]

/-- `parse_pre`. -/
def parsePre (s : Str) : Option (Option Prerelease × Str) :=
  match stripSpelling preSpellings (skipSeparator s) with
  | some (kind, rest) =>
    (parseNumberOrZero (skipSeparator rest)).map fun (n, tail) => (some ⟨kind, n⟩, tail)
  | none => some (none, s)

/-- A post-release with a spelling, such as `.post1`. -/
def parsePostSpelled (s : Str) : Option (Option Nat × Str) :=
  match stripSpelling postSpellings (skipSeparator s) with
  | some (_, rest) =>
    (parseNumberOrZero (skipSeparator rest)).map fun (n, tail) => (some n, tail)
  | none => some (none, s)

/-- `parse_post`: `-N`, or a spelled post-release. -/
def parsePost : Str → Option (Option Nat × Str)
  | '-' :: rest =>
    match parseNumber rest with
    | some (some n, tail) => some (some n, tail)
    | some (none, _) => parsePostSpelled ('-' :: rest)
    | none => none
  | s => parsePostSpelled s

/-- `parse_dev`. -/
def parseDev (s : Str) : Option (Option Nat × Str) :=
  match stripIgnoreCase "dev".toList (skipSeparator s) with
  | some rest =>
    (parseNumberOrZero (skipSeparator rest)).map fun (n, tail) => (some n, tail)
  | none => some (none, s)

/-- One part of a local label: a `u64`, else lower-case text. -/
def localSegment (s : Str) : LocalSegment :=
  match parseU64 s with
  | some n => .number n
  | none => .string (s.map Char.toLower)

/-- The parts of a local label after `+` or a separator. The fuel is the length of the text. -/
def parseLocalParts : Nat → Str → Option (List LocalSegment × Str)
  | 0, _ => none
  | fuel + 1, s =>
    let part := s.takeWhile Char.isAlphanum
    if part.isEmpty then none
    else
      match s.dropWhile Char.isAlphanum with
      | [] => some ([localSegment part], [])
      | c :: cs =>
        if isSeparator c then
          (parseLocalParts fuel cs).map fun (parts, tail) => (localSegment part :: parts, tail)
        else some ([localSegment part], c :: cs)

/-- `parse_local`. -/
def parseLocal : Str → Option (List LocalSegment × Str)
  | '+' :: rest => parseLocalParts (rest.length + 1) rest
  | s => some ([], s)

/-- What follows the release: pre, post, dev, local label and trailing whitespace, to the end. -/
def parseSuffixes (epoch : Nat) (release : List Nat) (s : Str) : Option Version := do
  let (pre, s) ← parsePre s
  let (post, s) ← parsePost s
  let (dev, s) ← parseDev s
  let (localLabel, s) ← parseLocal s
  if (s.dropWhile isAsciiSpace).isEmpty then
    some { epoch, release, pre, post, dev, localLabel }
  else none

/-- `VersionPattern::from_str`: the version, and whether it ends in `.*`. -/
def parsePattern (s : Str) : Option (Version × Bool) := do
  let s := s.dropWhile isAsciiSpace
  let s := (stripIgnoreCase ['v'] s).getD s
  let (epoch, first, s) ← parseHead s
  let (others, s) ← parseReleaseRest s.length s
  let release := first :: others
  match s with
  | '.' :: '*' :: rest =>
    if rest.isEmpty then
      some ({ epoch, release, pre := none, post := none, dev := none, localLabel := [] }, true)
    else none
  | _ => (parseSuffixes epoch release s).map fun v => (v, false)

/-- `Version::from_str`: a pattern without a wildcard. -/
def parseVersion (s : Str) : Option Version :=
  match parsePattern s with
  | some (v, false) => some v
  | _ => none

/-! ## Order of versions -/

/-- `compare_release`: the shorter release is padded with zeros. -/
def cmpRelease : List Nat → List Nat → Ordering :=
  padCmp compare 0

/-- The order of `Option<u64>`: absent is smallest. -/
def cmpOptionNat : Option Nat → Option Nat → Ordering
  | none, none => .eq
  | none, some _ => .lt
  | some _, none => .gt
  | some a, some b => compare a b

/-- A number is above every string. -/
def cmpSegment : LocalSegment → LocalSegment → Ordering
  | .number a, .number b => compare a b
  | .string a, .string b => cmpStr a b
  | .number _, .string _ => .gt
  | .string _, .number _ => .lt

/-- What `sortable_tuple` compares, apart from the local label. -/
structure SuffixKey where
  /-- `1` for a development release, `2` to `4` for a pre-release, `5` final, `6` post. -/
  rank : Nat
  /-- The pre-release number. -/
  preNumber : Nat
  /-- The post-release number. -/
  post : Option Nat
  /-- The development number; `u64::MAX` when a pre or post-release has none. -/
  dev : Nat
  deriving DecidableEq, Repr

/-- The rank of a pre-release kind. -/
def preRank : PreKind → Nat
  | .alpha => 2
  | .beta => 3
  | .rc => 4

/-- `sortable_tuple` without the local label. -/
def suffixKey (v : Version) : SuffixKey :=
  let devOrMax := v.dev.getD 18446744073709551615
  match v.pre with
  | some p => ⟨preRank p.kind, p.number, v.post, devOrMax⟩
  | none =>
    match v.post, v.dev with
    | some n, _ => ⟨6, 0, some n, devOrMax⟩
    | none, some n => ⟨1, 0, none, n⟩
    | none, none => ⟨5, 0, none, 0⟩

/-- The order of `SuffixKey`. -/
def cmpSuffixKey (a b : SuffixKey) : Ordering :=
  (compare a.rank b.rank).then <| (compare a.preNumber b.preNumber).then <|
    (cmpOptionNat a.post b.post).then (compare a.dev b.dev)

/-- `Version::cmp`: epoch, release, suffixes, local label. -/
def cmpVersion (a b : Version) : Ordering :=
  (compare a.epoch b.epoch).then <| (cmpRelease a.release b.release).then <|
    (cmpSuffixKey (suffixKey a) (suffixKey b)).then
      (lexCmp cmpSegment a.localLabel b.localLabel)

/-! ## Specifiers -/

/-- `pep440_rs::Operator`. -/
inductive Operator where
  /-- `==`. -/
  | equal
  /-- `==V.*`. -/
  | equalStar
  /-- `===`. -/
  | exactEqual
  /-- `!=`. -/
  | notEqual
  /-- `!=V.*`. -/
  | notEqualStar
  /-- `~=`. -/
  | tildeEqual
  /-- `<`. -/
  | lessThan
  /-- `<=`. -/
  | lessThanEqual
  /-- `>`. -/
  | greaterThan
  /-- `>=`. -/
  | greaterThanEqual
  deriving DecidableEq, Repr

/-- One clause, such as `>=1.0`. -/
structure Specifier where
  /-- The operator. -/
  op : Operator
  /-- The version after it. -/
  version : Version
  deriving DecidableEq, Repr

/-- `Operator::is_local_compatible`. -/
def isLocalCompatible : Operator → Bool
  | .equal | .exactEqual | .notEqual => true
  | .equalStar | .notEqualStar | .tildeEqual | .lessThan | .lessThanEqual | .greaterThan
  | .greaterThanEqual => false

/-- `VersionSpecifier::from_version`. -/
def fromVersion (op : Operator) (version : Version) : Option Specifier :=
  if !version.localLabel.isEmpty && !isLocalCompatible op then none
  else if op == .tildeEqual && decide (version.release.length < 2) then none
  else some ⟨op, version⟩

/-- The operator text; a wildcard is not part of it. -/
def parseOperator (s : Str) : Option Operator :=
  if s == "==".toList then some .equal
  else if s == "===".toList then some .exactEqual
  else if s == "!=".toList then some .notEqual
  else if s == "~=".toList then some .tildeEqual
  else if s == "<".toList then some .lessThan
  else if s == "<=".toList then some .lessThanEqual
  else if s == ">".toList then some .greaterThan
  else if s == ">=".toList then some .greaterThanEqual
  else none

/-- The operator of a `.*` version; only `==` and `!=` take one. -/
def toStar : Operator → Option Operator
  | .equal => some .equalStar
  | .notEqual => some .notEqualStar
  | .equalStar | .exactEqual | .notEqualStar | .tildeEqual | .lessThan | .lessThanEqual
  | .greaterThan | .greaterThanEqual => none

/-- A character of an operator. -/
def isOperatorChar (c : Char) : Bool :=
  c == '=' || c == '!' || c == '~' || c == '<' || c == '>'

/-- `VersionSpecifier::from_str`. -/
def parseSpecifier (s : Str) : Option Specifier := do
  let s := trimStart s
  let op ← parseOperator (s.takeWhile isOperatorChar)
  let s := trimStart (s.dropWhile isOperatorChar)
  let text := s.takeWhile fun c => !isSpace c
  if !(trimStart (s.dropWhile fun c => !isSpace c)).isEmpty then none
  else
    let (version, star) ← parsePattern text
    let op ← if star then toStar op else some op
    fromVersion op version

/-- `VersionSpecifiers::from_str`: comma-separated specifiers, or nothing at all. -/
def parseSpecifiers (s : Str) : Option (List Specifier) :=
  if s.isEmpty then some [] else (splitOnP (· == ',') s).mapM parseSpecifier

/-- Whether two releases agree on the positions both have. -/
def releasesAgree (a b : List Nat) : Bool :=
  (a.zip b).all fun (x, y) => x == y

/-- Whether `release` is in the series of `prefix_`, with a shorter release padded with zeros:
`specifier_contains` of `requirement.rs` for `==V.*`. -/
def releaseInSeries (prefix_ release : List Nat) : Bool :=
  releasesAgree prefix_ (release ++ List.replicate prefix_.length 0)

/-- `VersionSpecifier::greater_than`. -/
def greaterThan (bound other : Version) : Bool :=
  decide (bound.epoch < other.epoch) ||
    (!(cmpRelease bound.release other.release == .eq &&
        ((bound.post.isNone && other.post.isSome) || !other.localLabel.isEmpty)) &&
      cmpVersion other bound == .gt)

/-- Whether a version is a pre-release or a development release. -/
def anyPrerelease (v : Version) : Bool :=
  v.pre.isSome || v.dev.isSome

/-- `VersionSpecifier::less_than`. -/
def lessThan (bound other : Version) : Bool :=
  decide (other.epoch < bound.epoch) ||
    (!(!anyPrerelease bound && other.pre.isSome &&
        cmpRelease bound.release other.release == .eq) &&
      cmpVersion other bound == .lt)

/-- `specifier_contains`: `VersionSpecifier::contains` of `pep440_rs`, with `==V.*` and `!=V.*`
zero-padding a shorter candidate. The local label of the candidate is dropped unless the
specifier has one. -/
def Specifier.contains (spec : Specifier) (version : Version) : Bool :=
  let bound := spec.version
  let other := if bound.localLabel.isEmpty then { version with localLabel := [] } else version
  match spec.op with
  | .equal => cmpVersion other bound == .eq
  | .equalStar => bound.epoch == other.epoch && releaseInSeries bound.release other.release
  | .exactEqual => bound == version
  | .notEqual => cmpVersion other bound != .eq
  | .notEqualStar => bound.epoch != other.epoch || !releaseInSeries bound.release version.release
  | .tildeEqual =>
    bound.epoch == other.epoch && releasesAgree bound.release.dropLast other.release &&
      cmpVersion other bound != .lt
  | .greaterThan => greaterThan bound other
  | .greaterThanEqual => greaterThan bound other || cmpVersion other bound != .lt
  | .lessThan =>
    lessThan bound other &&
      !(cmpRelease bound.release other.release == .eq && anyPrerelease other)
  | .lessThanEqual => lessThan bound other || cmpVersion other bound != .gt

/-! ## Requirements, with Poetry's shapes -/

/-- One clause of a requirement. -/
inductive Term where
  /-- `*`. -/
  | any
  /-- A bare version. -/
  | exact (version : Version)
  /-- `=V`. -/
  | equalsSign (version : Version)
  /-- A bare `V.*`. -/
  | wildcard (version : Version)
  /-- `^V`. -/
  | caret (version : Version)
  /-- `~V`. -/
  | tilde (version : Version)
  /-- A PEP 440 specifier. -/
  | specifier (spec : Specifier)
  deriving DecidableEq, Repr

/-- The text before a trailing `.*`. -/
def stripDotStar (s : Str) : Option Str :=
  match s.reverse with
  | '*' :: '.' :: rest => some rest.reverse
  | _ => none

/-- A bare `V.*`, a bare version, `=V` or a specifier. -/
def parsePlainTerm (term : Str) : Option Term :=
  match (stripDotStar term).bind parseVersion with
  | some v => some (.wildcard v)
  | none =>
    match parseVersion term with
    | some v => some (.exact v)
    | none =>
      let equalsSign :=
        match term with
        | '=' :: rest => parseVersion (trim rest)
        | _ => none
      match equalsSign with
      | some v => some (.equalsSign v)
      | none => (parseSpecifier term).map .specifier

/-- `Term::parse`. A `^` or `~` clause whose version does not parse has no other reading, except
that `~=` is a specifier. -/
def parseTerm (text : Str) : Option Term :=
  let term := trim text
  if term == ['*'] then some .any
  else
    match term with
    | '^' :: rest => (parseVersion (trim rest)).map .caret
    | '~' :: rest =>
      if rest.head? == some '=' then parsePlainTerm term
      else (parseVersion (trim rest)).map .tilde
    | _ => parsePlainTerm term

/-- A version of release numbers and an epoch alone. -/
def releaseOnly (epoch : Nat) (release : List Nat) : Version :=
  { epoch, release, pre := none, post := none, dev := none, localLabel := [] }

/-- `caret_upper_bound`: the next change of the leftmost non-zero segment. -/
def caretUpperBound (v : Version) : Option Version :=
  let release :=
    match v.release with
    | [major] => (Heuristic.increment major).map fun n => [n]
    | 0 :: 0 :: patch :: _ => (Heuristic.increment patch).map fun n => [0, 0, n]
    | 0 :: minor :: _ => (Heuristic.increment minor).map fun n => [0, n]
    | major :: _ => (Heuristic.increment major).map fun n => [n]
    | [] => none
  release.map (releaseOnly v.epoch)

/-- `tilde_upper_bound`: the next minor, or the next major for one segment. -/
def tildeUpperBound (v : Version) : Option Version :=
  let release :=
    match v.release with
    | [major] => (Heuristic.increment major).map fun n => [n]
    | major :: minor :: _ => (Heuristic.increment minor).map fun n => [major, n]
    | [] => none
  release.map (releaseOnly v.epoch)

/-- `>=lower, <upper`. -/
def boundedRange (lower upper : Version) : Option (List Specifier) := do
  let from_ ← fromVersion .greaterThanEqual lower
  let to ← fromVersion .lessThan upper
  some [from_, to]

/-- `Term::into_specifiers`; `none` when PEP 440 cannot express the term. -/
def Term.specifiers : Term → Option (List Specifier)
  | .any => some []
  | .exact v | .equalsSign v => some [⟨.equal, v⟩]
  | .wildcard v => (fromVersion .equalStar v).map fun s => [s]
  | .caret v => (caretUpperBound v).bind (boundedRange v)
  | .tilde v => (tildeUpperBound v).bind (boundedRange v)
  | .specifier s => some [s]

/-- A character of an operator token, which is joined to the next token. -/
def isClauseOperatorChar (c : Char) : Bool :=
  c == '^' || isOperatorChar c

/-- Joins operator tokens to what follows; `none` for a dangling operator. -/
def joinOperators (pending : Str) : List Str → Option (List Str)
  | [] => if pending.isEmpty then some [] else none
  | token :: tokens =>
    let pending := pending ++ token
    if token.all isClauseOperatorChar then joinOperators pending tokens
    else (joinOperators [] tokens).map (pending :: ·)

/-- `clauses`: split on commas and whitespace; `none` for an empty branch. -/
def clauses (branch : Str) : Option (List Str) :=
  let tokens := (splitOnP (fun c => c == ',' || isSpace c) branch).filter (!·.isEmpty)
  (joinOperators [] tokens).bind fun joined => if joined.isEmpty then none else some joined

/-- `parse_branch`: every clause must hold. -/
def parseBranch (branch : Str) : Option (List Specifier) := do
  let parts ← clauses branch
  let specifiers ← parts.mapM fun clause => (parseTerm clause).bind Term.specifiers
  some specifiers.flatten

/-- `replace("||", "|")`. -/
def collapsePipes : Str → Str
  | '|' :: '|' :: rest => '|' :: collapsePipes rest
  | c :: rest => c :: collapsePipes rest
  | [] => []

/-- `PoetryRequirement`: a union of specifier sets. -/
structure Requirement where
  /-- The `||` branches; a version needs to satisfy every specifier of one of them. -/
  branches : List (List Specifier)
  deriving DecidableEq, Repr

/-- `parse_requirement`: PEP 440 specifiers first, then the Poetry shapes. -/
def parseRequirement (requirement : Str) : Option Requirement :=
  match parseSpecifiers requirement with
  | some specifiers => some ⟨[specifiers]⟩
  | none =>
    ((splitOnP (· == '|') (collapsePipes (trim requirement))).mapM parseBranch).map (⟨·⟩)

/-- `PoetryRequirement::contains`. -/
def Requirement.contains (requirement : Requirement) (version : Version) : Bool :=
  requirement.branches.any fun branch => branch.all fun spec => spec.contains version

/-- `PoetryRequirement::explicitly_excludes`: a ban in any branch counts. -/
def Requirement.explicitlyExcludes (requirement : Requirement) (version : Version) : Bool :=
  requirement.branches.flatten.any fun spec =>
    (spec.op == .notEqual || spec.op == .notEqualStar) && !spec.contains version

/-- `compile_requirement`: nothing for an oversized requirement, a template placeholder, or one
that names a local version. -/
def compileRequirement (requirement : Str) : Option Requirement :=
  if isBounded requirement && !hasPlaceholder requirement then
    (parseRequirement requirement).bind fun parsed =>
      if parsed.branches.flatten.any (!·.version.localLabel.isEmpty) then none else some parsed
  else none

/-! ## The oracle interface -/

/-- The `pep440_rs` order of two version strings; `none` when a side does not parse.
`PypiFormatter` keeps the default `compare_versions`, which orders nothing. -/
def tryCompare (a b : Str) : Option Ordering := do
  let a ← parseVersion a
  let b ← parseVersion b
  some (cmpVersion a b)

/-- `recognise_requirement`, apart from the length cap that the caller checks. -/
def recognised (requirement : Str) : Bool :=
  !hasPlaceholder requirement && (parseRequirement requirement).isSome

/-- `version_satisfies_requirement`. -/
def satisfies (version requirement : Str) : Bool :=
  match parseVersion version, parseRequirement requirement with
  | some version, some requirement => requirement.contains version
  | _, _ => false

/-- Whether `compile_requirement` returns a matcher. -/
def compiles (requirement : Str) : Bool :=
  (compileRequirement requirement).isSome

/-- The matcher's answer; `none` when there is no matcher or it cannot judge the version. -/
def compiledMatches (version requirement : Str) : Option Bool := do
  let requirement ← compileRequirement requirement
  let version ← parseVersion version
  some (requirement.contains version)

/-- The matcher's `explicitly_excludes`. -/
def explicitlyExcluded (version requirement : Str) : Bool :=
  match compileRequirement requirement, parseVersion version with
  | some requirement, some version => requirement.explicitlyExcludes version
  | _, _ => false

end Deps.Model.Pep440
