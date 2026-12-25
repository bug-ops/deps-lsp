import Deps.Spec.Pep440
import Deps.Proofs.Order

/-!
# Proofs for `Deps.Spec.Pep440`
-/

namespace Deps.Proofs

open Deps.Model Deps.Model.Pep440 Deps.Spec

namespace Pep440Lemmas

/-! ## The order -/

theorem total_optionNat : IsTotalPreorder cmpOptionNat := by
  have unit : IsTotalPreorder fun _ _ : Unit => Ordering.eq :=
    ⟨fun _ => rfl, fun _ _ => rfl, fun _ _ _ _ _ => by decide⟩
  have same : cmpOptionNat = fun a b =>
      sumCmp (fun _ _ : Unit => Ordering.eq) (fun a b : Nat => compare a b)
        (a.elim (.inl ()) .inr) (b.elim (.inl ()) .inr) := by
    funext a b
    cases a <;> cases b <;> rfl
  rw [same]
  exact total_comap (total_sum unit total_nat) _

theorem total_segment : IsTotalPreorder cmpSegment := by
  let split : LocalSegment → Str ⊕ Nat
    | .string s => .inl s
    | .number n => .inr n
  have same : cmpSegment = fun a b =>
      sumCmp cmpStr (fun a b : Nat => compare a b) (split a) (split b) := by
    funext a b
    cases a <;> cases b <;> rfl
  rw [same]
  exact total_comap (total_sum total_str total_nat) split

theorem total_release : IsTotalPreorder cmpRelease :=
  total_pad total_nat 0

theorem total_suffixKey : IsTotalPreorder cmpSuffixKey :=
  total_then (total_comap total_nat SuffixKey.rank)
    (total_then (total_comap total_nat SuffixKey.preNumber)
      (total_then (total_comap total_optionNat SuffixKey.post)
        (total_comap total_nat SuffixKey.dev)))

theorem total_version : IsTotalPreorder cmpVersion :=
  total_then (total_comap total_nat Version.epoch)
    (total_then (total_comap total_release Version.release)
      (total_then (total_comap total_suffixKey suffixKey)
        (total_comap (total_lex total_segment) Version.localLabel)))

theorem version_gt_of_epoch {a b : Version} (h : b.epoch < a.epoch) : cmpVersion a b = .gt := by
  simp [cmpVersion, Nat.compare_eq_gt.mpr h, Ordering.then]

theorem version_lt_of_epoch {a b : Version} (h : a.epoch < b.epoch) : cmpVersion a b = .lt := by
  simp [cmpVersion, Nat.compare_eq_lt.mpr h, Ordering.then]

theorem version_of_release {a b : Version} (e : a.epoch = b.epoch)
    (h : cmpRelease a.release b.release = .lt) : cmpVersion a b = .lt := by
  simp [cmpVersion, e, h, Ordering.then]

theorem version_of_suffix (e : Nat) (r : List Nat) (p p' : Option Prerelease)
    (post post' dev dev' : Option Nat) :
    cmpVersion (pep440Of e r p post dev) (pep440Of e r p' post' dev') =
      cmpSuffixKey (suffixKey (pep440Of e r p post dev))
        (suffixKey (pep440Of e r p' post' dev')) := by
  simp [cmpVersion, pep440Of, total_release.refl, lexCmp, Ordering.then]
  cases cmpSuffixKey _ _ <;> rfl

theorem release_at (head left right : List Nat) {n m : Nat} (h : n < m) :
    cmpRelease (head ++ n :: left) (head ++ m :: right) = .lt := by
  induction head with
  | nil => simp [cmpRelease, padCmp, Nat.compare_eq_lt.mpr h, Ordering.then]
  | cons x xs ih =>
    simp only [cmpRelease] at ih
    simp [cmpRelease, padCmp, ih, Ordering.then]

theorem release_padded (release : List Nat) : cmpRelease release (release ++ [0]) = .eq := by
  induction release with
  | nil => rfl
  | cons x xs ih =>
    simp only [cmpRelease] at ih
    simp [cmpRelease, padCmp, ih, Ordering.then]

theorem local_longer (label : List LocalSegment) {more : List LocalSegment} (h : more ≠ []) :
    lexCmp cmpSegment label (label ++ more) = .lt := by
  induction label with
  | nil =>
    cases more with
    | nil => exact absurd rfl h
    | cons x xs => rfl
  | cons x xs ih => simp [lexCmp, total_segment.refl, ih, Ordering.then]

/-- `V.dev0` is below a final `V`. -/
theorem dev0_lt {bound : Version} (final : anyPrerelease bound = false) :
    cmpVersion { bound with dev := some 0 } bound = .lt := by
  obtain ⟨epoch, release, pre, post, dev, label⟩ := bound
  simp only [anyPrerelease, Bool.or_eq_false_iff, Option.isSome_eq_false_iff,
    Option.isNone_iff_eq_none] at final
  obtain ⟨rfl, rfl⟩ := final
  have key : cmpSuffixKey (suffixKey ⟨epoch, release, none, post, some 0, label⟩)
      (suffixKey ⟨epoch, release, none, post, none, label⟩) = .lt := by
    cases post with
    | none => simp [suffixKey, cmpSuffixKey, Ordering.then, Nat.compare_eq_lt]
    | some n =>
      simp [suffixKey, cmpSuffixKey, Ordering.then, cmpOptionNat, Nat.compare_eq_lt]
  simp [cmpVersion, key, total_release.refl, Ordering.then]

theorem total_version_lt {a b c : Version} (h : cmpVersion a b = .lt)
    (g : cmpVersion b c = .lt) : cmpVersion a c = .lt :=
  lt_of_lt_of_le total_version h (by rw [g]; decide)

/-! ## One specifier -/

theorem agree_iff (a b : List Nat) : releasesAgree a b = true ↔ Pep440Agree a b := by
  simp [releasesAgree, Pep440Agree, List.all_eq_true]

theorem contains_iff (x : Version) (spec : Specifier) :
    spec.contains x = true ↔ Pep440InSpecifier x spec := by
  obtain ⟨op, bound⟩ := spec
  have same : (if bound.localLabel.isEmpty then { x with localLabel := [] } else x) =
      (if bound.localLabel = [] then pep440Public x else x) := by
    simp [List.isEmpty_iff, pep440Public]
  have fields : ∀ c : Version, c = (if bound.localLabel = [] then pep440Public x else x) →
      c.epoch = x.epoch ∧ c.release = x.release ∧ c.pre = x.pre ∧ c.post = x.post ∧
        anyPrerelease c = anyPrerelease x := by
    intro c hc
    subst hc
    split <;> simp [pep440Public, anyPrerelease]
  unfold Specifier.contains Pep440InSpecifier
  dsimp only
  rw [same]
  generalize hc : (if bound.localLabel = [] then pep440Public x else x) = c
  obtain ⟨epoch, release, pre, post, any⟩ := fields c hc.symm
  cases op <;> dsimp only
  case equal => exact beq_iff_eq
  case equalStar => simp [releaseInSeries, Pep440InSeries, agree_iff, epoch, release]
  case exactEqual => exact beq_iff_eq
  case notEqual => exact bne_iff_ne
  case notEqualStar =>
    rw [Bool.or_eq_true, bne_iff_ne, Bool.not_eq_true', ← Bool.not_eq_true, releaseInSeries,
      agree_iff, epoch, Pep440InSeries]
    by_cases h : bound.epoch = x.epoch <;> simp [h]
  case tildeEqual => simp [agree_iff, epoch, release, and_assoc]
  case greaterThanEqual => exact bne_iff_ne
  case lessThanEqual => exact bne_iff_ne
  case greaterThan =>
    have public_eq : ({ x with localLabel := [] } : Version) = pep440Public x := rfl
    have post_eq : (pep440Public x).post = x.post := rfl
    simp only [greaterThan, public_eq, Bool.and_eq_true, beq_iff_eq,
      Bool.not_eq_true', ← Bool.not_eq_true, Option.isSome_iff_ne_none]
    rfl
  case lessThan =>
    have public_eq : ({ x with localLabel := [] } : Version) = pep440Public x := rfl
    simp only [lessThan, public_eq, beq_iff_eq]
    cases final : anyPrerelease bound with
    | true => simp
    | false =>
      simp only [Bool.false_eq_true, ite_false, forall_const]
      exact ⟨fun h => ⟨total_version_lt h (dev0_lt final), h⟩, fun h => h.2⟩

/-! ## Requirements -/

theorem requirement_contains_iff (x : Version) (requirement : Requirement) :
    requirement.contains x = true ↔ Pep440InRequirement x requirement := by
  simp [Requirement.contains, Pep440InRequirement, List.any_eq_true, List.all_eq_true,
    contains_iff]

theorem satisfies_iff {v r : Str} {requirement : Requirement}
    (parsed : parseRequirement r = some requirement) :
    Pep440.satisfies v r = true ↔
      ∃ x, parseVersion v = some x ∧ Pep440InRequirement x requirement := by
  unfold Pep440.satisfies
  rw [parsed]
  cases parseVersion v with
  | none => simp
  | some x => simp [requirement_contains_iff]

theorem accepted_parsed {r : Str} (h : Pep440Accepted r) :
    hasPlaceholder r = false ∧ isBounded r = true ∧
      ∃ requirement, parseRequirement r = some requirement := by
  obtain ⟨recognised, bounded⟩ := h
  simp only [Pep440.recognised, Bool.and_eq_true, Bool.not_eq_true'] at recognised
  exact ⟨recognised.1, bounded, Option.isSome_iff_exists.mp recognised.2⟩

theorem hasLocal_iff (requirement : Requirement) :
    requirement.branches.flatten.any (!·.version.localLabel.isEmpty) = true ↔
      Pep440HasLocal requirement := by
  simp only [Pep440HasLocal, List.any_eq_true, Bool.not_eq_true', List.isEmpty_eq_false_iff]

theorem compiled {r : Str} {requirement : Requirement} (placeholder : hasPlaceholder r = false)
    (bounded : isBounded r = true) (parsed : parseRequirement r = some requirement) :
    (Pep440HasLocal requirement → compileRequirement r = none) ∧
      (¬Pep440HasLocal requirement → compileRequirement r = some requirement) := by
  have h : compileRequirement r =
      if requirement.branches.flatten.any (!·.version.localLabel.isEmpty) then none
      else some requirement := by
    unfold compileRequirement
    rw [bounded, placeholder, parsed]
    rfl
  rw [h]
  exact ⟨fun l => ite_eq_left ((hasLocal_iff _).mpr l),
    fun l => ite_eq_right fun b => l ((hasLocal_iff _).mp b)⟩

theorem excludes_iff (x : Version) (requirement : Requirement) :
    requirement.explicitlyExcludes x = true ↔
      ∃ spec ∈ requirement.branches.flatten,
        (spec.op = .notEqual ∨ spec.op = .notEqualStar) ∧ ¬Pep440InSpecifier x spec := by
  unfold Requirement.explicitlyExcludes
  rw [List.any_eq_true]
  refine exists_congr fun spec => and_congr_right fun _ => ?_
  rw [Bool.and_eq_true, Bool.or_eq_true, beq_iff_eq, beq_iff_eq, Bool.not_eq_true',
    ← Bool.not_eq_true, contains_iff]

theorem mem_trim {s : Str} {c : Char} (h : c ∈ trim s) : c ∈ s := by
  unfold trim trimStart at h
  rw [List.mem_reverse] at h
  have h := (List.dropWhile_sublist _).mem h
  rw [List.mem_reverse] at h
  exact (List.dropWhile_sublist _).mem h

theorem collapsePipes_cons {c : Char} (h : c ≠ '|') (s : Str) :
    collapsePipes (c :: s) = c :: collapsePipes s := by
  rw [collapsePipes]
  intro _ e _
  exact h e

theorem collapsePipes_free {s : Str} (h : '|' ∉ s) : collapsePipes s = s := by
  induction s with
  | nil => rfl
  | cons c cs ih =>
    have hc : c ≠ '|' := fun e => h (e ▸ List.mem_cons_self ..)
    rw [collapsePipes_cons hc, ih fun m => h (List.mem_cons_of_mem _ m)]

theorem one_branch {r : Str} {requirement : Requirement} (free : '|' ∉ r)
    (parsed : parseRequirement r = some requirement) :
    ∃ branch, requirement.branches = [branch] := by
  unfold parseRequirement at parsed
  split at parsed
  · cases parsed
    exact ⟨_, rfl⟩
  · have trimmed : '|' ∉ trim r := fun m => free (mem_trim m)
    rw [collapsePipes_free trimmed,
      splitOnP_none (p := (· == '|')) fun c m => beq_false_of_ne fun e : c = '|' =>
        trimmed (by rw [← e]; exact m)] at parsed
    cases h : parseBranch (trim r) with
    | none => simp [h] at parsed
    | some branch =>
      simp [h] at parsed
      exact ⟨branch, by rw [← parsed]⟩

/-! ## Reading text -/

/-- A character that no part of the requirement syntax reads. -/
def Quiet (c : Char) : Prop :=
  isSpace c = false ∧ c ≠ ',' ∧ c ≠ '|' ∧ c ≠ '+' ∧ c ≠ '*'

theorem char_ne {c d : Char} {p : Char → Bool} (h : p c = true) (hd : p d = false) : c ≠ d := by
  intro e
  rw [e, hd] at h
  cases h

theorem alphanum_not_space {c : Char} (h : c.isAlphanum = true) : isSpace c = false := by
  have range : 48 ≤ c.toNat ∧ c.toNat ≤ 122 := by
    simp only [Char.isAlphanum, Char.isAlpha, Char.isUpper, Char.isLower, Char.isDigit,
      Bool.or_eq_true, Bool.and_eq_true, decide_eq_true_eq, ge_iff_le,
      UInt32.le_iff_toNat_le] at h
    have e : c.toNat = c.val.toNat := rfl
    have : (48 : UInt32).toNat = 48 := rfl
    have : (57 : UInt32).toNat = 57 := rfl
    have : (65 : UInt32).toNat = 65 := rfl
    have : (90 : UInt32).toNat = 90 := rfl
    have : (97 : UInt32).toNat = 97 := rfl
    have : (122 : UInt32).toNat = 122 := rfl
    have : 'A'.val.toNat = 65 := rfl
    have : 'Z'.val.toNat = 90 := rfl
    have : 'a'.val.toNat = 97 := rfl
    have : 'z'.val.toNat = 122 := rfl
    have : '0'.val.toNat = 48 := rfl
    have : '9'.val.toNat = 57 := rfl
    omega
  unfold isSpace
  simp only [Bool.or_eq_false_iff, Bool.and_eq_false_imp, beq_eq_false_iff_ne,
    decide_eq_true_eq, decide_eq_false_iff_not]
  omega

theorem digit_alphanum {c : Char} (h : c.isDigit = true) : c.isAlphanum = true := by
  simp [Char.isAlphanum, h]

theorem digit_quiet {c : Char} (h : c.isDigit = true) : Quiet c :=
  ⟨alphanum_not_space (digit_alphanum h), char_ne h (by decide), char_ne h (by decide),
    char_ne h (by decide), char_ne h (by decide)⟩

theorem operand_quiet {a : Str} {va : Version} (h : Pep440Operand a va) : ∀ c ∈ a, Quiet c := by
  intro c m
  rcases h.2.2 c m with alnum | rfl | rfl | rfl | rfl
  · exact ⟨alphanum_not_space alnum, char_ne alnum (by decide), char_ne alnum (by decide),
      char_ne alnum (by decide), char_ne alnum (by decide)⟩
  all_goals exact ⟨by decide, by decide, by decide, by decide, by decide⟩

theorem operand_head {a : Str} {va : Version} (h : Pep440Operand a va) :
    ∃ c cs, a = c :: cs ∧ c.isDigit = true := by
  obtain ⟨c, head, digit⟩ := h.2.1
  obtain ⟨cs, rfl⟩ := List.head?_eq_some_iff.mp head
  exact ⟨c, cs, rfl, digit⟩

theorem digit_not_operator {c : Char} (h : c.isDigit = true) : isOperatorChar c = false := by
  unfold isOperatorChar
  simp [char_ne h (d := '=') (by decide), char_ne h (d := '!') (by decide),
    char_ne h (d := '~') (by decide), char_ne h (d := '<') (by decide),
    char_ne h (d := '>') (by decide)]

theorem digit_not_clause {c : Char} (h : c.isDigit = true) : isClauseOperatorChar c = false := by
  unfold isClauseOperatorChar
  simp [char_ne h (d := '^') (by decide), digit_not_operator h]

theorem digit_not_ascii_space {c : Char} (h : c.isDigit = true) :
    Pep440.isAsciiSpace c = false := by
  unfold Pep440.isAsciiSpace
  simp [char_ne h (d := ' ') (by decide), char_ne h (d := '\t') (by decide),
    char_ne h (d := '\n') (by decide), char_ne h (d := '\r') (by decide),
    char_ne h (d := '\x0c') (by decide)]

theorem digit_not_v {c : Char} (h : c.isDigit = true) : (c.toLower == 'v') = false := by
  have lower : c.toLower = c := by
    have range : ¬(65 ≤ c.toNat ∧ c.toNat ≤ 90) := by
      simp only [Char.isDigit, Bool.and_eq_true, decide_eq_true_eq, ge_iff_le,
        UInt32.le_iff_toNat_le] at h
      have e : c.toNat = c.val.toNat := rfl
      have : (57 : UInt32).toNat = 57 := rfl
      have : '9'.val.toNat = 57 := rfl
      omega
    unfold Char.toLower
    rw [dite_eq_right]
    intro bad
    apply range
    have e : c.toNat = c.val.toNat := rfl
    have : (65 : UInt32).toNat = 65 := rfl
    have : (90 : UInt32).toNat = 90 := rfl
    have : 'A'.val.toNat = 65 := rfl
    have : 'Z'.val.toNat = 90 := rfl
    simp only [ge_iff_le, UInt32.le_iff_toNat_le] at bad
    omega
  rw [lower]
  exact beq_false_of_ne (char_ne h (by decide))

/-! ## The version parser only consumes a prefix -/

theorem stripIgnoreCase_suffix (literal : Str) :
    ∀ s t : Str, stripIgnoreCase literal s = some t → t <:+ s := by
  induction literal with
  | nil =>
    intro s t h
    simp only [stripIgnoreCase, Option.some.injEq] at h
    exact h ▸ List.suffix_refl _
  | cons l ls ih =>
    intro s t h
    cases s with
    | nil => simp [stripIgnoreCase] at h
    | cons c cs =>
      simp only [stripIgnoreCase] at h
      split at h
      · exact (ih cs t h).trans (List.suffix_cons ..)
      · cases h

theorem stripSpelling_suffix {α : Type} (spellings : List (Str × α)) (s : Str) (value : α)
    (t : Str) (h : stripSpelling spellings s = some (value, t)) : t <:+ s := by
  induction spellings with
  | nil => simp [stripSpelling] at h
  | cons head rest ih =>
    obtain ⟨spelling, v⟩ := head
    simp only [stripSpelling] at h
    split at h
    next tail found =>
      cases h
      exact stripIgnoreCase_suffix _ _ _ found
    next => exact ih h

theorem skipSeparator_suffix (s : Str) : skipSeparator s <:+ s := by
  cases s with
  | nil => exact List.suffix_refl _
  | cons c cs =>
    simp only [skipSeparator]
    split
    · exact List.suffix_cons ..
    · exact List.suffix_refl _

theorem parseNumber_suffix {s : Str} {n : Option Nat} {t : Str}
    (h : parseNumber s = some (n, t)) : t <:+ s := by
  unfold parseNumber at h
  dsimp only at h
  split at h
  · cases h
    exact List.suffix_refl _
  · obtain ⟨m, _, e⟩ := Option.map_eq_some_iff.mp h
    cases e
    exact List.dropWhile_suffix _

theorem parseNumberOrZero_suffix {s : Str} {n : Nat} {t : Str}
    (h : parseNumberOrZero s = some (n, t)) : t <:+ s := by
  obtain ⟨⟨m, rest⟩, found, e⟩ := Option.map_eq_some_iff.mp h
  cases e
  exact parseNumber_suffix found

theorem parseHead_suffix {s : Str} {epoch first : Nat} {t : Str}
    (h : parseHead s = some (epoch, first, t)) : t <:+ s := by
  unfold parseHead at h
  split at h
  next n rest found =>
    split at h
    next release tail again =>
      cases h
      exact ((parseNumber_suffix again).trans (List.suffix_cons ..)).trans
        (parseNumber_suffix found)
    next => cases h
  next n rest _ found =>
    cases h
    exact parseNumber_suffix found
  next => cases h

theorem parseReleaseRest_suffix (fuel : Nat) (s : Str) (ns : List Nat) (t : Str)
    (h : parseReleaseRest fuel s = some (ns, t)) : t <:+ s := by
  induction fuel generalizing s ns t with
  | zero =>
    simp only [parseReleaseRest, Option.some.injEq, Prod.mk.injEq] at h
    exact h.2 ▸ List.suffix_refl _
  | succ fuel ih =>
    unfold parseReleaseRest at h
    split at h
    next e => omega
    next rest e =>
      cases e
      split at h
      next n tail found =>
        obtain ⟨⟨ms, out⟩, again, eq⟩ := Option.map_eq_some_iff.mp h
        cases eq
        exact ((ih _ _ _ again).trans (parseNumber_suffix found)).trans (List.suffix_cons ..)
      next =>
        cases h
        exact List.suffix_refl _
      next => cases h
    next =>
      cases h
      exact List.suffix_refl _

theorem parsePre_suffix {s : Str} {pre : Option Prerelease} {t : Str}
    (h : parsePre s = some (pre, t)) : t <:+ s ∧ (pre = none → t = s) := by
  unfold parsePre at h
  split at h
  next kind rest found =>
    obtain ⟨⟨n, tail⟩, number, e⟩ := Option.map_eq_some_iff.mp h
    cases e
    refine ⟨?_, fun e => by cases e⟩
    exact ((parseNumberOrZero_suffix number).trans (skipSeparator_suffix _)).trans
      ((stripSpelling_suffix _ _ _ _ found).trans (skipSeparator_suffix _))
  next =>
    cases h
    exact ⟨List.suffix_refl _, fun _ => rfl⟩

theorem parsePostSpelled_suffix {s : Str} {post : Option Nat} {t : Str}
    (h : parsePostSpelled s = some (post, t)) : t <:+ s ∧ (post = none → t = s) := by
  unfold parsePostSpelled at h
  split at h
  next rest found =>
    obtain ⟨⟨n, tail⟩, number, e⟩ := Option.map_eq_some_iff.mp h
    cases e
    refine ⟨?_, fun e => by cases e⟩
    exact ((parseNumberOrZero_suffix number).trans (skipSeparator_suffix _)).trans
      ((stripSpelling_suffix _ _ _ _ found).trans (skipSeparator_suffix _))
  next =>
    cases h
    exact ⟨List.suffix_refl _, fun _ => rfl⟩

theorem parsePost_suffix {s : Str} {post : Option Nat} {t : Str}
    (h : parsePost s = some (post, t)) : t <:+ s ∧ (post = none → t = s) := by
  unfold parsePost at h
  split at h
  next rest =>
    split at h
    next n tail found =>
      cases h
      exact ⟨(parseNumber_suffix found).trans (List.suffix_cons ..), fun e => by cases e⟩
    next => exact parsePostSpelled_suffix h
    next => cases h
  next => exact parsePostSpelled_suffix h

theorem parseDev_suffix {s : Str} {dev : Option Nat} {t : Str}
    (h : parseDev s = some (dev, t)) : t <:+ s ∧ (dev = none → t = s) := by
  unfold parseDev at h
  split at h
  next rest found =>
    obtain ⟨⟨n, tail⟩, number, e⟩ := Option.map_eq_some_iff.mp h
    cases e
    refine ⟨?_, fun e => by cases e⟩
    exact ((parseNumberOrZero_suffix number).trans (skipSeparator_suffix _)).trans
      ((stripIgnoreCase_suffix _ _ _ found).trans (skipSeparator_suffix _))
  next =>
    cases h
    exact ⟨List.suffix_refl _, fun _ => rfl⟩

theorem parseLocal_free {s : Str} (h : '+' ∉ s) : parseLocal s = some ([], s) := by
  unfold parseLocal
  split
  · exact absurd (List.mem_cons_self ..) h
  · rfl

/-- What an accepted suffix section says about a text without `+` or whitespace. -/
theorem parseSuffixes_free {epoch : Nat} {release : List Nat} {s : Str} {v : Version}
    (plus : '+' ∉ s) (spaces : ∀ c ∈ s, Pep440.isAsciiSpace c = false)
    (h : parseSuffixes epoch release s = some v) :
    v.epoch = epoch ∧ v.release = release ∧ v.localLabel = [] ∧
      (v.pre = none → v.post = none → v.dev = none → s = []) := by
  unfold parseSuffixes at h
  simp only [Option.bind_eq_bind, Option.bind_eq_some_iff, Prod.exists] at h
  obtain ⟨pre, s₁, first, post, s₂, second, dev, s₃, third, label, s₄, last, final⟩ := h
  have one := parsePre_suffix first
  have two := parsePost_suffix second
  have three := parseDev_suffix third
  have inside : s₃ <:+ s := (three.1.trans two.1).trans one.1
  rw [parseLocal_free fun m => plus (inside.subset m)] at last
  cases last
  split at final
  next empty =>
    cases final
    refine ⟨rfl, rfl, rfl, fun p q d => ?_⟩
    have e : s₃ = s := by rw [three.2 d, two.2 q, one.2 p]
    rw [List.isEmpty_iff, e] at empty
    cases s with
    | nil => rfl
    | cons c cs =>
      rw [List.dropWhile_cons_of_neg (by simp [spaces c (List.mem_cons_self ..)])] at empty
      cases empty
  next => cases final

/-! ## Text that starts with a digit -/

theorem parsePattern_digit {c : Char} {cs : Str} (h : c.isDigit = true) :
    parsePattern (c :: cs) =
      (parseHead (c :: cs)).bind fun (epoch, first, s) =>
        (parseReleaseRest s.length s).bind fun (others, s) =>
          match s with
          | '.' :: '*' :: rest =>
            if rest.isEmpty then
              some (releaseOnly epoch (first :: others), true)
            else none
          | _ => (parseSuffixes epoch (first :: others) s).map fun v => (v, false) := by
  have spaces : (c :: cs).dropWhile Pep440.isAsciiSpace = c :: cs :=
    List.dropWhile_cons_of_neg (by simp [digit_not_ascii_space h])
  have v : stripIgnoreCase ['v'] (c :: cs) = none := by
    simp [stripIgnoreCase, digit_not_v h]
  unfold parsePattern
  dsimp only
  rw [spaces, v]
  rfl

theorem parseVersion_pattern {a : Str} {va : Version} (h : parseVersion a = some va) :
    parsePattern a = some (va, false) := by
  unfold parseVersion at h
  split at h
  next v found =>
    cases h
    exact found
  next => cases h

/-- The release part of a pattern that ends without pre, post, development or local part. -/
theorem operand_shape {a : Str} {va : Version} (h : Pep440Operand a va) :
    va.localLabel = [] ∧
      (va.pre = none → va.post = none → va.dev = none →
        ∃ first s others, parseHead a = some (va.epoch, first, s) ∧
          parseReleaseRest s.length s = some (others, []) ∧ va.release = first :: others) := by
  have pattern := parseVersion_pattern h.1
  obtain ⟨c, cs, rfl, digit⟩ := operand_head h
  have quiet := operand_quiet h
  rw [parsePattern_digit digit] at pattern
  simp only [Option.bind_eq_some_iff, Prod.exists] at pattern
  obtain ⟨epoch, first, s, head, others, t, rest, final⟩ := pattern
  have inside : t <:+ c :: cs :=
    (parseReleaseRest_suffix _ _ _ _ rest).trans (parseHead_suffix head)
  have spaces : ∀ d ∈ t, Pep440.isAsciiSpace d = false := by
    intro d m
    have free := (quiet d (inside.subset m)).1
    cases bad : Pep440.isAsciiSpace d with
    | false => rfl
    | true =>
      simp only [Pep440.isAsciiSpace, Bool.or_eq_true, beq_iff_eq] at bad
      rcases bad with (((rfl | rfl) | rfl) | rfl) | rfl <;> exact absurd free (by decide)
  have plus : '+' ∉ t := fun m => (quiet _ (inside.subset m)).2.2.2.1 rfl
  split at final
  next tail =>
    exact absurd rfl (quiet '*' (inside.subset (by simp))).2.2.2.2
  next =>
    obtain ⟨v, suffixes, e⟩ := Option.map_eq_some_iff.mp final
    cases e
    obtain ⟨e, r, l, empty⟩ := parseSuffixes_free plus spaces suffixes
    refine ⟨l, fun p q d => ?_⟩
    rw [empty p q d] at rest
    exact ⟨first, s, others, e ▸ head, rest, r⟩

/-! ## A wildcard after a release -/

theorem parseNumber_wildcard {s : Str} {n : Option Nat} {t : Str}
    (h : parseNumber s = some (n, t)) :
    parseNumber (s ++ ['.', '*']) = some (n, t ++ ['.', '*']) := by
  have digits : ∀ s : Str, (s ++ ['.', '*']).takeWhile Char.isDigit = s.takeWhile Char.isDigit ∧
      (s ++ ['.', '*']).dropWhile Char.isDigit = s.dropWhile Char.isDigit ++ ['.', '*'] := by
    intro s
    induction s with
    | nil => exact ⟨by decide, by decide⟩
    | cons c cs ih =>
      by_cases hc : c.isDigit = true
      · simp [hc, ih.1, ih.2]
      · simp [hc]
  unfold parseNumber at h ⊢
  dsimp only at h ⊢
  rw [(digits s).1, (digits s).2]
  split at h
  next empty =>
    cases h
    rw [ite_eq_left empty]
  next full =>
    rw [ite_eq_right full]
    obtain ⟨m, found, e⟩ := Option.map_eq_some_iff.mp h
    cases e
    rw [found]
    rfl

theorem parseHead_wildcard {s : Str} {epoch first : Nat} {t : Str}
    (h : parseHead s = some (epoch, first, t)) :
    parseHead (s ++ ['.', '*']) = some (epoch, first, t ++ ['.', '*']) := by
  unfold parseHead at h ⊢
  split at h
  next n rest found =>
    rw [parseNumber_wildcard found]
    split at h
    next release tail again =>
      cases h
      simp [parseNumber_wildcard again]
    next => cases h
  next n rest other found =>
    cases h
    rw [parseNumber_wildcard found]
    cases t with
    | nil => rfl
    | cons c cs =>
      have hc : c ≠ '!' := fun e => other cs (by rw [e])
      simp [hc]
  next => cases h

theorem parseReleaseRest_wildcard (fuel : Nat) (s : Str) (ns : List Nat)
    (h : parseReleaseRest fuel s = some (ns, [])) (fuel' : Nat) (enough : fuel ≤ fuel') :
    parseReleaseRest fuel' (s ++ ['.', '*']) = some (ns, ['.', '*']) := by
  have done : ∀ k, parseReleaseRest k ['.', '*'] = some ([], ['.', '*']) := by
    intro k
    cases k with
    | zero => rfl
    | succ k => rfl
  induction fuel generalizing s ns fuel' with
  | zero =>
    simp only [parseReleaseRest, Option.some.injEq, Prod.mk.injEq] at h
    obtain ⟨rfl, rfl⟩ := h
    exact done _
  | succ fuel ih =>
    obtain ⟨k, rfl⟩ : ∃ k, fuel' = k + 1 := ⟨fuel' - 1, by omega⟩
    unfold parseReleaseRest at h
    split at h
    next e => omega
    next rest e =>
      cases e
      split at h
      next n tail found =>
        obtain ⟨⟨ms, out⟩, again, eq⟩ := Option.map_eq_some_iff.mp h
        cases eq
        have step := ih _ _ again k (by omega)
        simp [parseReleaseRest, parseNumber_wildcard found, step]
      next => cases h
      next => cases h
    next =>
      cases h
      exact done _

theorem pattern_wildcard {a : Str} {va : Version} (h : Pep440Operand a va) (p : va.pre = none)
    (q : va.post = none) (d : va.dev = none) :
    parsePattern (a ++ ['.', '*']) = some (va, true) := by
  obtain ⟨label, shape⟩ := operand_shape h
  obtain ⟨first, s, others, head, rest, release⟩ := shape p q d
  obtain ⟨c, cs, rfl, digit⟩ := operand_head h
  have wild := parseReleaseRest_wildcard _ _ _ rest (s ++ ['.', '*']).length (by simp)
  have e : releaseOnly va.epoch (first :: others) = va := by
    rw [← release]
    cases va
    simp_all [releaseOnly]
  have shape : parsePattern (c :: cs ++ ['.', '*']) =
      some (releaseOnly va.epoch (first :: others), true) := by
    rw [List.cons_append, parsePattern_digit digit, ← List.cons_append, parseHead_wildcard head]
    simp only [Option.bind_some, wild]
    rfl
  rw [shape, e]

/-! ## Release numbers written with dots -/

theorem parsePattern_release (a : Str) (others : List Str)
    (first : isNumeric a = true ∧ natOf a < 18446744073709551616)
    (rest : ∀ b ∈ others, isNumeric b = true ∧ natOf b < 18446744073709551616) :
    parseVersion (a ++ others.flatMap ('.' :: ·)) =
      some (releaseOnly 0 (natOf a :: others.map natOf)) := by
  have digits : ∀ {b : Str}, isNumeric b = true → ∀ c ∈ b, c.isDigit = true := by
    intro b h
    simp only [isNumeric, Bool.and_eq_true, List.all_eq_true] at h
    exact h.2
  have number : ∀ (b t : Str), isNumeric b = true → natOf b < 18446744073709551616 →
      (∀ c, t.head? = some c → c.isDigit = false) →
      parseNumber (b ++ t) = some (some (natOf b), t) := by
    intro b t numeric small stop
    have taken : (b ++ t).takeWhile Char.isDigit = b ∧ (b ++ t).dropWhile Char.isDigit = t := by
      have all := digits numeric
      clear numeric small
      induction b with
      | nil =>
        cases t with
        | nil => simp
        | cons c cs => simp [stop c rfl]
      | cons x xs ih =>
        have hx := all x (List.mem_cons_self ..)
        have tail := ih fun c m => all c (List.mem_cons_of_mem _ m)
        simp [hx, tail.1, tail.2]
    have full : b.isEmpty = false := by
      simp only [isNumeric, Bool.and_eq_true, Bool.not_eq_true'] at numeric
      exact numeric.1
    unfold parseNumber
    dsimp only
    rw [taken.1, taken.2, full]
    simp [parseU64, numeric, small]
  have dot : ∀ (l : List Str) (c : Char), (l.flatMap ('.' :: ·)).head? = some c →
      c.isDigit = false := by
    intro l c h
    cases l with
    | nil => simp at h
    | cons x xs =>
      simp at h
      subst h
      decide
  have releases : ∀ (l : List Str),
      (∀ b ∈ l, isNumeric b = true ∧ natOf b < 18446744073709551616) → ∀ fuel,
      (l.flatMap ('.' :: ·)).length ≤ fuel →
      parseReleaseRest fuel (l.flatMap ('.' :: ·)) = some (l.map natOf, []) := by
    intro l
    induction l with
    | nil =>
      intro _ fuel _
      cases fuel <;> rfl
    | cons x xs ih =>
      intro all fuel enough
      have hx := all x (List.mem_cons_self ..)
      simp only [List.flatMap_cons, List.cons_append, List.length_cons,
        List.length_append] at enough ⊢
      obtain ⟨k, rfl⟩ : ∃ k, fuel = k + 1 := ⟨fuel - 1, by omega⟩
      have next := ih (fun b m => all b (List.mem_cons_of_mem _ m)) k (by omega)
      simp [parseReleaseRest, number x _ hx.1 hx.2 (dot xs), next]
  have nonEmpty : ∃ c cs, a = c :: cs ∧ c.isDigit = true := by
    cases a with
    | nil => exact absurd first.1 (by decide)
    | cons c cs => exact ⟨c, cs, rfl, digits first.1 c (List.mem_cons_self ..)⟩
  have head : parseHead (a ++ others.flatMap ('.' :: ·)) =
      some (0, natOf a, others.flatMap ('.' :: ·)) := by
    unfold parseHead
    rw [number a _ first.1 first.2 (dot others)]
    cases others <;> rfl
  have pattern : parsePattern (a ++ others.flatMap ('.' :: ·)) =
      some (releaseOnly 0 (natOf a :: others.map natOf), false) := by
    obtain ⟨c, cs, e, digit⟩ := nonEmpty
    have unfolded : parsePattern (a ++ others.flatMap ('.' :: ·)) =
        (parseSuffixes 0 (natOf a :: others.map natOf) []).map fun v => (v, false) := by
      rw [e, List.cons_append, parsePattern_digit digit, ← List.cons_append, ← e, head]
      simp only [Option.bind_some, releases others rest _ (Nat.le_refl _)]
    rw [unfolded]
    rfl
  unfold parseVersion
  rw [pattern]

/-! ## Requirement text -/

theorem takeWhile_all {p : Char → Bool} {s : Str} (h : ∀ c ∈ s, p c = true) :
    s.takeWhile p = s ∧ s.dropWhile p = [] := by
  induction s with
  | nil => simp
  | cons c cs ih =>
    have hc := h c (List.mem_cons_self ..)
    have tail := ih fun d m => h d (List.mem_cons_of_mem _ m)
    simp [hc, tail.1, tail.2]

/-- An operator followed by a version text, then whitespace and anything else. -/
theorem parseSpecifier_text {operator text rest : Str} {op : Operator}
    (opChars : ∀ c ∈ operator, isOperatorChar c = true) (notEmpty : operator ≠ [])
    (parsed : parseOperator operator = some op) (digit : ∃ c cs, text = c :: cs ∧ c.isDigit = true)
    (spaces : ∀ c ∈ text, isSpace c = false) (stop : ∀ c, rest.head? = some c → isSpace c = true)
    (before : Str) (blank : ∀ c ∈ before, isSpace c = true) :
    parseSpecifier (before ++ operator ++ text ++ rest) =
      if (trimStart rest).isEmpty then
        (parsePattern text).bind fun (version, star) =>
          (if star then toStar op else some op).bind fun op => fromVersion op version
      else none := by
  obtain ⟨c, cs, e, digit⟩ := digit
  have opSpace : ∀ d ∈ operator, isSpace d = false := by
    intro d m
    have h := opChars d m
    simp only [isOperatorChar, Bool.or_eq_true, beq_iff_eq] at h
    rcases h with (((rfl | rfl) | rfl) | rfl) | rfl <;> decide
  have start : trimStart (before ++ operator ++ text ++ rest) = operator ++ (text ++ rest) := by
    rw [List.append_assoc, List.append_assoc]
    unfold trimStart
    rw [List.dropWhile_append_of_pos blank]
    cases operator with
    | nil => exact absurd rfl notEmpty
    | cons o os =>
      exact List.dropWhile_cons_of_neg (by simp [opSpace o (List.mem_cons_self ..)])
  have head : (text ++ rest).takeWhile isOperatorChar = [] ∧
      (text ++ rest).dropWhile isOperatorChar = text ++ rest := by
    rw [e]
    simp [digit_not_operator digit]
  have taken : (operator ++ (text ++ rest)).takeWhile isOperatorChar = operator ∧
      (operator ++ (text ++ rest)).dropWhile isOperatorChar = text ++ rest := by
    rw [List.takeWhile_append_of_pos opChars, List.dropWhile_append_of_pos opChars, head.1,
      head.2, List.append_nil]
    exact ⟨rfl, rfl⟩
  have trimmed : trimStart (text ++ rest) = text ++ rest := by
    unfold trimStart
    rw [e]
    exact List.dropWhile_cons_of_neg
      (by simp [spaces c (e ▸ List.mem_cons_self ..)])
  have version : (text ++ rest).takeWhile (fun d => !isSpace d) = text ∧
      (text ++ rest).dropWhile (fun d => !isSpace d) = rest := by
    have all : ∀ d ∈ text, (!isSpace d) = true := fun d m => by simp [spaces d m]
    have after : rest.takeWhile (fun d => !isSpace d) = [] ∧
        rest.dropWhile (fun d => !isSpace d) = rest := by
      cases rest with
      | nil => simp
      | cons r rs => simp [stop r rfl]
    rw [List.takeWhile_append_of_pos all, List.dropWhile_append_of_pos all, after.1, after.2,
      List.append_nil]
    exact ⟨rfl, rfl⟩
  unfold parseSpecifier
  dsimp only
  rw [start, taken.1, parsed, taken.2, trimmed, version.1, version.2]
  cases h : (trimStart rest).isEmpty <;> simp
  cases parsePattern text with
  | none => rfl
  | some pair =>
    obtain ⟨v, star⟩ := pair
    cases star <;> simp

theorem parseSpecifiers_one {s : Str} (notEmpty : s ≠ []) (comma : ∀ c ∈ s, c ≠ ',') :
    parseSpecifiers s = (parseSpecifier s).map fun spec => [spec] := by
  have full : s.isEmpty = false := by
    cases s with
    | nil => exact absurd rfl notEmpty
    | cons _ _ => rfl
  unfold parseSpecifiers
  rw [full, splitOnP_none fun c m => beq_false_of_ne (comma c m)]
  cases h : parseSpecifier s <;> simp [h]

/-- Text that no operator starts is not a specifier. -/
theorem parseSpecifiers_other {s : Str} (notEmpty : s ≠ []) (comma : ∀ c ∈ s, c ≠ ',')
    (other : parseOperator ((trimStart s).takeWhile isOperatorChar) = none) :
    parseSpecifiers s = none := by
  rw [parseSpecifiers_one notEmpty comma]
  unfold parseSpecifier
  dsimp only
  rw [other]
  rfl

/-- One token, possibly with blanks around it. -/
theorem parseBranch_one {s before after : Str} (notEmpty : s ≠ [])
    (quiet : ∀ c ∈ s, c ≠ ',' ∧ isSpace c = false) (word : s.all isClauseOperatorChar = false)
    (blankBefore : before = [] ∨ before = [' ']) (blankAfter : after = [] ∨ after = [' ']) :
    parseBranch (before ++ s ++ after) = (parseTerm s).bind Term.specifiers := by
  have separator : ∀ c ∈ s, (c == ',' || isSpace c) = false := fun c m => by
    simp [(quiet c m).1, (quiet c m).2]
  have blank : (' ' == ',' || isSpace ' ') = true := by decide
  have nonEmpty : (!s.isEmpty) = true := by
    cases s with
    | nil => exact absurd rfl notEmpty
    | cons _ _ => rfl
  have pieces : (splitOnP (fun c => c == ',' || isSpace c) (before ++ s ++ after)).filter
      (!·.isEmpty) = [s] := by
    have tail : (splitOnP (fun c => c == ',' || isSpace c) (s ++ after)).filter
        (!·.isEmpty) = [s] := by
      rcases blankAfter with rfl | rfl
      · rw [List.append_nil, splitOnP_none separator]
        simp [nonEmpty]
      · rw [splitOnP_first separator blank]
        simp [splitOnP, nonEmpty]
    rcases blankBefore with rfl | rfl
    · simpa using tail
    · rw [List.append_assoc, List.singleton_append, splitOnP_cons_sep blank]
      simpa using tail
  have joined : clauses (before ++ s ++ after) = some [s] := by
    unfold clauses
    rw [pieces]
    simp [joinOperators, word]
  unfold parseBranch
  rw [joined]
  cases h : (parseTerm s).bind Term.specifiers <;> simp [h]

theorem parseRequirement_one {s : Str} {specifiers : List Specifier} (notEmpty : s ≠ [])
    (quiet : ∀ c ∈ s, c ≠ ',' ∧ isSpace c = false ∧ c ≠ '|')
    (word : s.all isClauseOperatorChar = false) (other : parseSpecifiers s = none)
    (term : (parseTerm s).bind Term.specifiers = some specifiers) :
    parseRequirement s = some ⟨[specifiers]⟩ := by
  have branch : parseBranch s = some specifiers := by
    have h := parseBranch_one (before := []) (after := []) notEmpty
      (fun c m => ⟨(quiet c m).1, (quiet c m).2.1⟩) word (.inl rfl) (.inl rfl)
    rw [List.nil_append, List.append_nil] at h
    rw [h, term]
  have trimmed : trim s = s := trim_of_no_space fun c m => (quiet c m).2.1
  have pipes : '|' ∉ s := fun m => (quiet _ m).2.2 rfl
  unfold parseRequirement
  rw [other, trimmed, collapsePipes_free pipes,
    splitOnP_none fun c m => beq_false_of_ne (quiet c m).2.2]
  simp [branch]

theorem parseRequirement_specifiers {s : Str} {specifiers : List Specifier}
    (h : parseSpecifiers s = some specifiers) : parseRequirement s = some ⟨[specifiers]⟩ := by
  unfold parseRequirement
  rw [h]

/-! ## The documented forms -/

theorem means_of {v r : Str} {x : Version} {requirement : Requirement} {meaning : Prop}
    (version : parseVersion v = some x) (parsed : parseRequirement r = some requirement)
    (h : Pep440InRequirement x requirement ↔ meaning) : Pep440Means v r meaning := by
  intro _
  rw [satisfies_iff parsed, version]
  simpa using h

theorem in_single (x : Version) (spec : Specifier) :
    Pep440InRequirement x ⟨[[spec]]⟩ ↔ Pep440InSpecifier x spec := by
  simp [Pep440InRequirement]

/-- A character of an operator of two or one characters that the specifier syntax accepts. -/
theorem operator_quiet {c : Char} (h : isOperatorChar c = true) :
    c ≠ ',' ∧ isSpace c = false ∧ c ≠ '|' := by
  simp only [isOperatorChar, Bool.or_eq_true, beq_iff_eq] at h
  rcases h with (((rfl | rfl) | rfl) | rfl) | rfl <;> exact ⟨by decide, by decide, by decide⟩

theorem specifier_of {a operator : Str} {va : Version} {op : Operator} (h : Pep440Operand a va)
    (opChars : ∀ c ∈ operator, isOperatorChar c = true) (notEmpty : operator ≠ [])
    (parsed : parseOperator operator = some op) (rest before : Str)
    (stop : ∀ c, rest.head? = some c → isSpace c = true)
    (blank : ∀ c ∈ before, isSpace c = true) :
    parseSpecifier (before ++ operator ++ a ++ rest) =
      if (trimStart rest).isEmpty then fromVersion op va else none := by
  have quiet := operand_quiet h
  rw [parseSpecifier_text opChars notEmpty parsed (operand_head h) (fun c m => (quiet c m).1)
    stop before blank, parseVersion_pattern h.1]
  simp

theorem specifier_plain {a operator : Str} {va : Version} {op : Operator}
    (h : Pep440Operand a va) (opChars : ∀ c ∈ operator, isOperatorChar c = true)
    (notEmpty : operator ≠ []) (parsed : parseOperator operator = some op) :
    parseSpecifier (operator ++ a) = fromVersion op va := by
  have s := specifier_of h opChars notEmpty parsed [] [] (by simp) (by simp)
  rw [List.nil_append, List.append_nil] at s
  rw [s]
  rfl

theorem from_operand {a : Str} {va : Version} (h : Pep440Operand a va) (op : Operator)
    (long : op = .tildeEqual → 2 ≤ va.release.length) : fromVersion op va = some ⟨op, va⟩ := by
  have label := (operand_shape h).1
  unfold fromVersion
  rw [label]
  cases op <;> first
    | rfl
    | (have := long rfl
       have short : decide (va.release.length < 2) = false := decide_eq_false (by omega)
       simp [short])

theorem requirement_plain {a operator : Str} {va : Version} {op : Operator}
    (h : Pep440Operand a va) (opChars : ∀ c ∈ operator, isOperatorChar c = true)
    (notEmpty : operator ≠ []) (parsed : parseOperator operator = some op)
    (long : op = .tildeEqual → 2 ≤ va.release.length) :
    parseRequirement (operator ++ a) = some ⟨[[⟨op, va⟩]]⟩ := by
  have quiet := operand_quiet h
  apply parseRequirement_specifiers
  rw [parseSpecifiers_one (by simp [notEmpty]), specifier_plain h opChars notEmpty parsed,
    from_operand h op long]
  · rfl
  · intro c m
    rcases List.mem_append.mp m with m | m
    · exact (operator_quiet (opChars c m)).1
    · exact (quiet c m).2.1

theorem requirement_bare {a : Str} {va : Version} (h : Pep440Operand a va) :
    parseRequirement a = some ⟨[[⟨.equal, va⟩]]⟩ := by
  have quiet := operand_quiet h
  obtain ⟨c, cs, e, digit⟩ := operand_head h
  have notEmpty : a ≠ [] := by rw [e]; simp
  have word : a.all isClauseOperatorChar = false := by
    rw [e]
    simp [digit_not_clause digit]
  have stars : '*' ∉ a := fun m => (quiet _ m).2.2.2.2 rfl
  have dot : stripDotStar a = none := by
    unfold stripDotStar
    split
    next rest reversed =>
      exact absurd (List.mem_reverse.mp (reversed ▸ List.mem_cons_self ..)) stars
    next => rfl
  have term : parseTerm a = some (.exact va) := by
    have trimmed : trim a = a := trim_of_no_space fun d m => (quiet d m).1
    have plain : parsePlainTerm a = some (.exact va) := by
      unfold parsePlainTerm
      rw [dot, h.1]
      rfl
    unfold parseTerm
    dsimp only
    have star : (a == ['*']) = false := by
      rw [e]
      exact beq_false_of_ne fun bad => char_ne digit (d := '*') (by decide) (List.cons.inj bad).1
    rw [trimmed, star]
    simp only [Bool.false_eq_true, ite_false]
    split
    next rest =>
      cases e
      exact absurd digit (by decide)
    next rest =>
      cases e
      exact absurd digit (by decide)
    next => exact plain
  refine parseRequirement_one notEmpty (fun d m => ⟨(quiet d m).2.1, (quiet d m).1,
    (quiet d m).2.2.1⟩) word ?_ (by rw [term]; rfl)
  apply parseSpecifiers_other notEmpty fun d m => (quiet d m).2.1
  have start : trimStart a = a := by
    unfold trimStart
    rw [e]
    exact List.dropWhile_cons_of_neg
      (by simp [(quiet c (e ▸ List.mem_cons_self ..)).1])
  rw [start, e, List.takeWhile_cons_of_neg (by simp [digit_not_operator digit])]
  rfl

theorem requirement_star {a operator : Str} {va : Version} {op star : Operator}
    (h : Pep440Operand a va) (p : va.pre = none) (q : va.post = none) (d : va.dev = none)
    (opChars : ∀ c ∈ operator, isOperatorChar c = true) (notEmpty : operator ≠ [])
    (parsed : parseOperator operator = some op) (starred : toStar op = some star)
    (notTilde : star ≠ .tildeEqual) :
    parseRequirement (operator ++ a ++ ['.', '*']) = some ⟨[[⟨star, va⟩]]⟩ := by
  have quiet := operand_quiet h
  obtain ⟨c, cs, e, digit⟩ := operand_head h
  apply parseRequirement_specifiers
  have text : parseSpecifier (operator ++ a ++ ['.', '*']) = some ⟨star, va⟩ := by
    have spaces : ∀ x ∈ a ++ ['.', '*'], isSpace x = false := by
      intro x m
      rcases List.mem_append.mp m with m | m
      · exact (quiet x m).1
      · simp at m
        rcases m with rfl | rfl <;> decide
    have s := parseSpecifier_text (operator := operator) (text := a ++ ['.', '*']) (rest := [])
      (op := op) opChars notEmpty parsed ⟨c, cs ++ ['.', '*'], by simp [e], digit⟩ spaces
      (by simp) [] (by simp)
    rw [List.nil_append, List.append_nil, ← List.append_assoc] at s
    rw [s, pattern_wildcard h p q d]
    have empty : (trimStart ([] : Str)).isEmpty = true := rfl
    rw [empty]
    simp only [ite_true, Option.bind_some, starred]
    unfold fromVersion
    rw [(operand_shape h).1]
    have tilde : (star == .tildeEqual) = false := beq_false_of_ne notTilde
    simp [tilde]
  rw [parseSpecifiers_one (by simp [notEmpty]), text]
  · rfl
  · intro x m
    simp only [List.append_assoc, List.mem_append] at m
    rcases m with m | m | m
    · exact (operator_quiet (opChars x m)).1
    · exact (quiet x m).2.1
    · simp at m
      rcases m with rfl | rfl <;> decide

theorem requirement_range {a b : Str} {va vb : Version} (ha : Pep440Operand a va)
    (hb : Pep440Operand b vb) :
    parseRequirement (['>', '='] ++ a ++ [',', ' ', '<'] ++ b) =
      some ⟨[[⟨.greaterThanEqual, va⟩, ⟨.lessThan, vb⟩]]⟩ := by
  have qa := operand_quiet ha
  have qb := operand_quiet hb
  have first : parseSpecifier (['>', '='] ++ a) = some ⟨.greaterThanEqual, va⟩ := by
    rw [specifier_plain (op := .greaterThanEqual) ha (by decide) (by decide) (by decide),
      from_operand ha .greaterThanEqual nofun]
  have second : parseSpecifier (' ' :: ['<'] ++ b) = some ⟨.lessThan, vb⟩ := by
    have s := specifier_of (operator := ['<']) (op := .lessThan) hb (by decide) (by decide)
      (by decide) [] [' '] (by simp) (by decide)
    rw [List.append_nil] at s
    refine s.trans ?_
    rw [from_operand hb .lessThan nofun]
    rfl
  have split : splitOnP (· == ',') (['>', '='] ++ a ++ [',', ' ', '<'] ++ b) =
      [['>', '='] ++ a, ' ' :: ['<'] ++ b] := by
    have left : ∀ c ∈ ['>', '='] ++ a, (c == ',') = false := by
      intro c m
      rcases List.mem_append.mp m with m | m
      · simp at m
        rcases m with rfl | rfl <;> decide
      · exact beq_false_of_ne (qa c m).2.1
    have right : ∀ c ∈ ' ' :: ['<'] ++ b, (c == ',') = false := by
      intro c m
      rcases List.mem_append.mp m with m | m
      · simp at m
        rcases m with rfl | rfl <;> decide
      · exact beq_false_of_ne (qb c m).2.1
    have shape : ['>', '='] ++ a ++ [',', ' ', '<'] ++ b =
        (['>', '='] ++ a) ++ ',' :: (' ' :: ['<'] ++ b) := by simp
    rw [shape, splitOnP_first left (by decide), splitOnP_none right]
  apply parseRequirement_specifiers
  unfold parseSpecifiers
  have full : (['>', '='] ++ a ++ [',', ' ', '<'] ++ b).isEmpty = false := rfl
  rw [full, split]
  simp only [Bool.false_eq_true, ite_false, List.mapM_cons, List.mapM_nil, first, second]
  rfl

theorem term_equals {a : Str} {va : Version} (h : Pep440Operand a va) :
    (parseTerm (['=', '='] ++ a)).bind Term.specifiers = some [⟨.equal, va⟩] := by
  have quiet := operand_quiet h
  have trimmed : trim (['=', '='] ++ a) = ['=', '='] ++ a := by
    apply trim_of_no_space
    intro c m
    rcases List.mem_append.mp m with m | m
    · simp at m
      rw [m]
      decide
    · exact (quiet c m).1
  have digits : ∀ s : Str, parseVersion ('=' :: s) = none := by
    intro s
    have spaces : ('=' :: s).dropWhile Pep440.isAsciiSpace = '=' :: s :=
      List.dropWhile_cons_of_neg (by decide)
    have v : stripIgnoreCase ['v'] ('=' :: s) = none := by
      simp [stripIgnoreCase]
    have head : parseHead ('=' :: s) = none := by
      unfold parseHead parseNumber
      simp [show '='.isDigit = false by decide]
    have pattern : parsePattern ('=' :: s) = none := by
      unfold parsePattern
      dsimp only
      rw [spaces, v]
      simp [head]
    unfold parseVersion
    rw [pattern]
  have dot : stripDotStar (['=', '='] ++ a) = none := by
    unfold stripDotStar
    split
    next rest reversed =>
      have m : '*' ∈ ['=', '='] ++ a :=
        List.mem_reverse.mp (reversed ▸ List.mem_cons_self ..)
      rcases List.mem_append.mp m with m | m
      · exact absurd m (by decide)
      · exact absurd rfl (quiet _ m).2.2.2.2
    next => rfl
  have inner : parseVersion (trim ('=' :: a)) = none := by
    have same : trim ('=' :: a) = '=' :: a := by
      apply trim_of_no_space
      intro c m
      rcases List.mem_cons.mp m with rfl | m
      · decide
      · exact (quiet c m).1
    rw [same, digits]
  have spec : parseSpecifier (['=', '='] ++ a) = some ⟨.equal, va⟩ := by
    rw [specifier_plain (op := .equal) h (by decide) (by decide) (by decide),
      from_operand h .equal nofun]
  have plain : parsePlainTerm (['=', '='] ++ a) = some (.specifier ⟨.equal, va⟩) := by
    unfold parsePlainTerm
    rw [dot, show parseVersion (['=', '='] ++ a) = none from digits _]
    simp only [Option.bind_none]
    show (match parseVersion (trim ('=' :: a)) with
      | some v => some (Term.equalsSign v)
      | none => (parseSpecifier (['=', '='] ++ a)).map Term.specifier) = _
    rw [inner, spec]
    rfl
  have term : parseTerm (['=', '='] ++ a) = some (.specifier ⟨.equal, va⟩) := by
    unfold parseTerm
    dsimp only
    rw [trimmed, show (['=', '='] ++ a == ['*']) = false from rfl]
    exact plain
  rw [term]
  rfl

theorem requirement_union {a b : Str} {va vb : Version} (ha : Pep440Operand a va)
    (hb : Pep440Operand b vb) :
    parseRequirement (['=', '='] ++ a ++ [' ', '|', '|', ' ', '=', '='] ++ b) =
      some ⟨[[⟨.equal, va⟩], [⟨.equal, vb⟩]]⟩ := by
  have qa := operand_quiet ha
  have qb := operand_quiet hb
  have token : ∀ {s : Str} {v : Version}, Pep440Operand s v →
      (['=', '='] ++ s ≠ [] ∧ (∀ c ∈ ['=', '='] ++ s, c ≠ ',' ∧ isSpace c = false) ∧
        (['=', '='] ++ s).all isClauseOperatorChar = false) := by
    intro s v h
    have q := operand_quiet h
    obtain ⟨d, ds, e, digit⟩ := operand_head h
    refine ⟨by simp, fun c m => ?_, ?_⟩
    · rcases List.mem_append.mp m with m | m
      · simp at m
        rw [m]
        exact ⟨by decide, by decide⟩
      · exact ⟨(q c m).2.1, (q c m).1⟩
    · rw [e]
      simp [digit_not_clause digit]
  have free : ∀ {s : Str} {v : Version}, Pep440Operand s v → ∀ c ∈ ['=', '='] ++ s, c ≠ '|' := by
    intro s v h c m
    rcases List.mem_append.mp m with m | m
    · simp at m
      rw [m]
      decide
    · exact (operand_quiet h c m).2.2.1
  let left : Str := ['=', '='] ++ a ++ [' ']
  let right : Str := [' '] ++ (['=', '='] ++ b)
  have leftFree : ∀ c ∈ left, c ≠ '|' := by
    intro c m
    rcases List.mem_append.mp m with m | m
    · exact free ha c m
    · simp at m
      rw [m]
      decide
  have rightFree : ∀ c ∈ right, c ≠ '|' := by
    intro c m
    rcases List.mem_append.mp m with m | m
    · simp at m
      rw [m]
      decide
    · exact free hb c m
  have shape : ['=', '='] ++ a ++ [' ', '|', '|', ' ', '=', '='] ++ b =
      left ++ '|' :: '|' :: right := by simp [left, right]
  have other : parseSpecifiers (['=', '='] ++ a ++ [' ', '|', '|', ' ', '=', '='] ++ b) = none := by
    have rest : ['=', '='] ++ a ++ [' ', '|', '|', ' ', '=', '='] ++ b =
        [] ++ ['=', '='] ++ a ++ ([' ', '|', '|', ' ', '=', '='] ++ b) := by simp
    have none := specifier_of (operator := ['=', '=']) (op := .equal) ha (by decide) (by decide)
      (by decide) ([' ', '|', '|', ' ', '=', '='] ++ b) []
      (fun c h => by
        simp at h
        rw [← h]
        decide) (by simp)
    rw [← rest] at none
    have nonBlank : (trimStart ([' ', '|', '|', ' ', '=', '='] ++ b)).isEmpty = false := by
      simp [trimStart, show isSpace ' ' = true by decide, show isSpace '|' = false by decide]
    rw [nonBlank] at none
    rw [parseSpecifiers_one (by simp), none]
    · rfl
    · intro c m e
      subst e
      simp only [List.append_assoc, List.mem_append] at m
      rcases m with m | m | m | m
      · exact absurd m (by decide)
      · exact (qa _ m).2.1 rfl
      · exact absurd m (by decide)
      · exact (qb _ m).2.1 rfl
  have trimmed : trim (['=', '='] ++ a ++ [' ', '|', '|', ' ', '=', '='] ++ b) =
      ['=', '='] ++ a ++ [' ', '|', '|', ' ', '=', '='] ++ b := by
    obtain ⟨d, ds, e, _⟩ := operand_head hb
    apply trim_eq_self
    · intro c h
      cases h
      decide
    · intro c h
      have last : b.getLast? = some c := by
        have some : (['=', '='] ++ a ++ [' ', '|', '|', ' ', '=', '='] ++ b).getLast? =
            b.getLast? := by
          rw [List.getLast?_append, e]
          rfl
        rw [some] at h
        exact h
      exact (qb c (List.mem_of_getLast? last)).1
  have pipes : collapsePipes (left ++ '|' :: '|' :: right) = left ++ '|' :: right := by
    have go : ∀ l : Str, (∀ c ∈ l, c ≠ '|') →
        collapsePipes (l ++ '|' :: '|' :: right) = l ++ '|' :: right := by
      intro l h
      induction l with
      | nil =>
        rw [List.nil_append, List.nil_append, collapsePipes,
          collapsePipes_free fun m => rightFree _ m rfl]
      | cons c cs ih =>
        rw [List.cons_append, collapsePipes_cons (h c (List.mem_cons_self ..)),
          ih fun d m => h d (List.mem_cons_of_mem _ m), List.cons_append]
    exact go left leftFree
  have split : splitOnP (· == '|') (left ++ '|' :: right) = [left, right] := by
    rw [splitOnP_first (fun c m => beq_false_of_ne (leftFree c m)) (by decide),
      splitOnP_none fun c m => beq_false_of_ne (rightFree c m)]
  have first : parseBranch left = some [⟨.equal, va⟩] := by
    have h := parseBranch_one (before := []) (after := [' ']) (token ha).1 (token ha).2.1
      (token ha).2.2 (.inl rfl) (.inr rfl)
    rw [List.nil_append] at h
    exact h.trans (term_equals ha)
  have second : parseBranch right = some [⟨.equal, vb⟩] := by
    have h := parseBranch_one (before := [' ']) (after := []) (token hb).1 (token hb).2.1
      (token hb).2.2 (.inr rfl) (.inl rfl)
    rw [List.append_nil] at h
    exact h.trans (term_equals hb)
  unfold parseRequirement
  rw [other, trimmed, shape, pipes, split]
  simp [first, second]

/-! ## Meanings -/

theorem epoch_le_of_lt {a b : Version} (h : cmpVersion a b = .lt) : a.epoch ≤ b.epoch := by
  refine Nat.le_of_not_lt fun bad => ?_
  rw [version_gt_of_epoch bad] at h
  cases h

theorem epoch_le_of_gt {a b : Version} (h : cmpVersion a b = .gt) : b.epoch ≤ a.epoch := by
  refine Nat.le_of_not_lt fun bad => ?_
  rw [version_lt_of_epoch bad] at h
  cases h

/-- Below a final `bound`, the candidates from `bound.dev0` on are its pre-releases. -/
theorem preReleaseOf_iff {x bound : Version} (label : bound.localLabel = [])
    (final : anyPrerelease bound = false) (lt : cmpVersion (pep440Public x) bound = .lt) :
    cmpVersion (pep440Public x) { bound with dev := some 0 } = .lt ↔
      ¬Pep440PreReleaseOf bound x := by
  obtain ⟨epoch, release, pre, post, dev, localLabel⟩ := bound
  obtain ⟨xe, xr, xpre, xpost, xdev, xl⟩ := x
  simp only [anyPrerelease, Bool.or_eq_false_iff, Option.isSome_eq_false_iff,
    Option.isNone_iff_eq_none] at final
  obtain ⟨rfl, rfl⟩ := final
  simp only at label
  subst label
  simp only [cmpVersion, pep440Public, Pep440PreReleaseOf, Pep440SameRelease] at lt ⊢
  rcases Nat.lt_trichotomy xe epoch with e | rfl | e
  · simp [Nat.compare_eq_lt.mpr e, Ordering.then, Nat.ne_of_lt e]
  · simp only [Nat.compare_eq_eq.mpr, Ordering.eq_then, true_and] at lt ⊢
    have swapped := total_release.swap release xr
    cases order : cmpRelease xr release with
    | lt => simp [swapped, order, Ordering.then, Ordering.swap]
    | gt => simp [order, Ordering.then] at lt
    | eq =>
      have same : cmpRelease release xr = .eq := by rw [swapped, order]; rfl
      simp only [order, Ordering.eq_then, same, true_and, lexCmp, Ordering.then_eq] at lt ⊢
      cases post with
      | none =>
        cases xpre with
        | some p =>
          obtain ⟨kind, number⟩ := p
          cases kind <;>
            simp [suffixKey, preRank, cmpSuffixKey, Ordering.then, Nat.compare_eq_lt,
              anyPrerelease]
        | none =>
          cases xpost with
          | some n => simp [suffixKey, cmpSuffixKey, Ordering.then, Nat.compare_eq_lt] at lt
          | none =>
            cases xdev with
            | none => simp [suffixKey, cmpSuffixKey, Ordering.then, cmpOptionNat] at lt
            | some n =>
              cases n <;>
                simp [suffixKey, cmpSuffixKey, Ordering.then, cmpOptionNat, anyPrerelease,
                  Nat.compare_eq_lt]
      | some m =>
        cases xpre with
        | some p =>
          obtain ⟨kind, number⟩ := p
          cases kind <;>
            simp [suffixKey, preRank, cmpSuffixKey, Ordering.then, Nat.compare_eq_lt]
        | none =>
          cases xpost with
          | none =>
            cases xdev <;> simp [suffixKey, cmpSuffixKey, Ordering.then, Nat.compare_eq_lt]
          | some n =>
            rcases Nat.lt_trichotomy n m with o | rfl | o
            · simp [suffixKey, cmpSuffixKey, Ordering.then, cmpOptionNat,
                Nat.compare_eq_lt.mpr o, Nat.ne_of_lt o]
            · cases xdev with
              | none =>
                simp [suffixKey, cmpSuffixKey, Ordering.then, cmpOptionNat] at lt
              | some d =>
                cases d <;>
                  simp [suffixKey, cmpSuffixKey, Ordering.then, cmpOptionNat,
                    Nat.compare_eq_lt]
            · simp [suffixKey, cmpSuffixKey, Ordering.then, cmpOptionNat,
                Nat.compare_eq_gt.mpr o] at lt
  · simp [Nat.compare_eq_gt.mpr e, Ordering.then] at lt

/-- What `<bound` denotes. -/
theorem below_iff {x bound : Version} (label : bound.localLabel = []) :
    Pep440InSpecifier x ⟨.lessThan, bound⟩ ↔
      cmpVersion (pep440Public x) bound = .lt ∧
        (anyPrerelease bound = false → ¬Pep440PreReleaseOf bound x) := by
  unfold Pep440InSpecifier
  dsimp only
  exact and_congr_right fun lt =>
    ⟨fun h final => (preReleaseOf_iff label final lt).mp (h final),
      fun h final => (preReleaseOf_iff label final lt).mpr (h final)⟩

/-- A version without its post and development segments equals `bound` exactly when the two share
epoch, release and pre-release and `bound` has neither segment. -/
theorem stripped_eq_iff {x bound : Version} (label : bound.localLabel = [])
    (small : bound.dev ≠ some 18446744073709551615) :
    cmpVersion { pep440Public x with post := none, dev := none } bound = .eq ↔
      x.epoch = bound.epoch ∧ Pep440SameRelease bound x ∧ x.pre = bound.pre ∧
        bound.post = none ∧ bound.dev = none := by
  obtain ⟨epoch, release, pre, post, dev, localLabel⟩ := bound
  obtain ⟨xe, xr, xpre, xpost, xdev, xl⟩ := x
  simp only at label small
  subst label
  have same : cmpRelease release xr = .eq ↔ cmpRelease xr release = .eq := by
    rw [total_release.swap release xr]
    cases cmpRelease xr release <;> simp [Ordering.swap]
  have key : cmpSuffixKey (suffixKey ⟨xe, xr, xpre, none, none, []⟩)
      (suffixKey ⟨epoch, release, pre, post, dev, []⟩) = .eq ↔
        xpre = pre ∧ post = none ∧ dev = none := by
    cases xpre with
    | none =>
      cases pre with
      | none =>
        cases post <;> cases dev <;>
          simp [suffixKey, cmpSuffixKey, cmpOptionNat, Ordering.then_eq_eq]
      | some q =>
        obtain ⟨kind, number⟩ := q
        cases kind <;>
          simp [suffixKey, preRank, cmpSuffixKey, Ordering.then_eq_eq]
    | some p =>
      obtain ⟨k, n⟩ := p
      cases pre with
      | none =>
        cases k <;> cases post <;> cases dev <;>
          simp [suffixKey, preRank, cmpSuffixKey, Ordering.then_eq_eq]
      | some q =>
        obtain ⟨kind, number⟩ := q
        have maxed : ∀ d : Option Nat, d ≠ some 18446744073709551615 →
            (18446744073709551615 = d.getD 18446744073709551615 ↔ d = none) := by
          intro d h
          cases d with
          | none => simp
          | some m =>
            simp only [Option.getD_some, reduceCtorEq, iff_false]
            exact fun e => h (e ▸ rfl)
        cases k <;> cases kind <;> cases post <;>
          simp [suffixKey, preRank, cmpSuffixKey, cmpOptionNat, Ordering.then_eq_eq,
            maxed dev small]
  simp only [cmpVersion, pep440Public, Pep440SameRelease, Ordering.then_eq_eq,
    Nat.compare_eq_eq, lexCmp, and_true, same, key]

/-- What `>bound` denotes. -/
theorem above_iff {x bound : Version} (label : bound.localLabel = [])
    (small : bound.dev ≠ some 18446744073709551615) :
    Pep440InSpecifier x ⟨.greaterThan, bound⟩ ↔
      cmpVersion (pep440Public x) bound = .gt ∧ ¬Pep440PostReleaseOf bound x := by
  unfold Pep440InSpecifier Pep440PostReleaseOf
  dsimp only
  rw [stripped_eq_iff label small]

theorem above_weak {x bound : Version} (label : bound.localLabel = [])
    (small : ¬(bound.dev = some 18446744073709551615 ∧ x.post ≠ none ∧
      Pep440SameRelease bound x ∧ x.epoch = bound.epoch)) :
    Pep440InSpecifier x ⟨.greaterThan, bound⟩ ↔
      cmpVersion (pep440Public x) bound = .gt ∧ ¬Pep440PostReleaseOf bound x := by
  by_cases d : bound.dev = some 18446744073709551615
  · unfold Pep440InSpecifier Pep440PostReleaseOf
    dsimp only
    refine and_congr_right fun _ => ?_
    refine iff_of_true ?_ (by simp [d])
    rintro ⟨p, e⟩
    apply small
    refine ⟨d, p, ?_, ?_⟩
    · simp only [cmpVersion, pep440Public, Ordering.then_eq_eq] at e
      unfold Pep440SameRelease
      rw [total_release.swap]
      rw [e.2.1]
      rfl
    · simp only [cmpVersion, pep440Public, Ordering.then_eq_eq, Nat.compare_eq_eq] at e
      exact e.1
  · exact above_iff label d

theorem zeros_of_not_below {s release : List Nat} (agree : Pep440Agree release s)
    (short : s.length ≤ release.length) (h : cmpRelease s release ≠ .lt) :
    release = s ++ List.replicate (release.length - s.length) 0 := by
  induction s generalizing release with
  | nil =>
    have zeros : ∀ l : List Nat, cmpRelease [] l ≠ .lt → l = List.replicate l.length 0 := by
      intro l
      induction l with
      | nil => simp
      | cons y ys ih =>
        intro h
        simp only [cmpRelease, padCmp, padLeft] at h ih
        have zero : y = 0 := by
          cases y with
          | zero => rfl
          | succ n =>
            rw [Nat.compare_eq_lt.mpr (Nat.succ_pos n)] at h
            exact absurd rfl h
        subst zero
        rw [show compare 0 0 = Ordering.eq from rfl] at h
        have rest := ih (by simpa [padCmp] using h)
        rw [List.length_cons, List.replicate_succ, ← rest]
    simpa using zeros release h
  | cons x xs ih =>
    cases release with
    | nil => simp at short
    | cons y ys =>
      have e : y = x := agree (y, x) (by simp)
      subst e
      have rest : Pep440Agree ys xs := fun pair m => agree pair (by simp [m])
      simp only [cmpRelease, padCmp, Nat.compare_eq_eq.mpr, Ordering.then] at h
      have tail := ih rest (by simpa using short) h
      simp only [List.length_cons, Nat.add_sub_add_right, List.cons_append]
      rw [← tail]

theorem agree_of_dropLast {release s : List Nat} (agree : Pep440Agree release.dropLast s)
    (short : s.length < release.length) : Pep440Agree release s := by
  induction release generalizing s with
  | nil => simp at short
  | cons y ys ih =>
    cases s with
    | nil => simp [Pep440Agree]
    | cons x xs =>
      have nonEmpty : ys ≠ [] := by
        intro e
        subst e
        simp at short
      rw [List.dropLast_cons_of_ne_nil nonEmpty] at agree
      intro pair m
      rcases List.mem_cons.mp (List.zip_cons_cons ▸ m) with rfl | m
      · exact agree (y, x) (by simp)
      · exact ih (fun other inside => agree other (by simp [inside])) (by simpa using short)
          pair m

theorem agree_of_take {release s : List Nat} {n : Nat}
    (h : (s ++ List.replicate n 0).take release.length = release) : Pep440Agree release s := by
  induction release generalizing s n with
  | nil => simp [Pep440Agree]
  | cons y ys ih =>
    cases s with
    | nil => simp [Pep440Agree]
    | cons x xs =>
      simp only [List.cons_append, List.length_cons, List.take_succ_cons, List.cons.injEq] at h
      intro pair m
      rcases List.mem_cons.mp (List.zip_cons_cons ▸ m) with rfl | m
      · exact h.1.symm
      · exact ih h.2 pair m

theorem eq_take_of_agree {release s : List Nat} (agree : Pep440Agree release s)
    (long : release.length ≤ s.length) : s.take release.length = release := by
  induction release generalizing s with
  | nil => simp
  | cons y ys ih =>
    cases s with
    | nil => simp at long
    | cons x xs =>
      have e : y = x := agree (y, x) (by simp)
      have rest : Pep440Agree ys xs := fun pair m => agree pair (by simp [m])
      rw [List.length_cons, List.take_succ_cons, ih rest (by simpa using long), e]

theorem agree_iff_prefix {release s : List Nat} (long : release.length ≤ s.length) :
    Pep440Agree release s ↔ release <+: s := by
  rw [List.prefix_iff_eq_take]
  refine ⟨fun h => (eq_take_of_agree h long).symm, fun h => ?_⟩
  refine agree_of_take (n := 0) ?_
  simpa using h.symm

/-- `~=V` compares the zero-padded release with `V` without its last segment. -/
theorem compatible_iff {x bound : Version} (label : bound.localLabel = []) :
    Pep440InSpecifier x ⟨.tildeEqual, bound⟩ ↔
      cmpVersion (pep440Public x) bound ≠ .lt ∧ x.epoch = bound.epoch ∧
        (x.release ++ List.replicate bound.release.length 0).take (bound.release.length - 1) =
          bound.release.dropLast := by
  have length : bound.release.dropLast.length = bound.release.length - 1 :=
    List.length_dropLast
  simp only [Pep440InSpecifier, label, ite_true]
  constructor
  · rintro ⟨e, agree, above⟩
    refine ⟨above, e.symm, ?_⟩
    rcases Nat.lt_or_ge x.release.length (bound.release.length - 1) with short | long
    · have whole : Pep440Agree bound.release x.release :=
        agree_of_dropLast agree (by omega)
      have notBelow : cmpRelease x.release bound.release ≠ .lt := by
        intro lt
        refine above (version_of_release ?_ lt)
        exact e.symm
      have shape := zeros_of_not_below whole (by omega) notBelow
      rw [List.dropLast_eq_take]
      conv => rhs; rw [shape]
      have l : (x.release ++ List.replicate (bound.release.length - x.release.length) 0).length =
          bound.release.length := by
        simp only [List.length_append, List.length_replicate]
        omega
      rw [l, List.take_append, List.take_append, List.take_replicate, List.take_replicate]
      congr 2
      omega
    · rw [List.take_append_of_le_length long, ← length]
      exact eq_take_of_agree agree (by omega)
  · rintro ⟨above, e, taken⟩
    refine ⟨e.symm, ?_, above⟩
    rw [← length] at taken
    exact agree_of_take taken

/-! ## Poetry -/

theorem within_of {v r : Str} {x : Version} {lower upper : List Nat}
    (version : parseVersion v = some x)
    (parsed : parseRequirement r = some ⟨[[⟨.greaterThanEqual, releaseOnly 0 lower⟩,
      ⟨.lessThan, releaseOnly 0 upper⟩]]⟩) : Pep440Within v r x lower upper := by
  refine means_of version parsed ?_
  have label : ∀ l, (releaseOnly 0 l).localLabel = [] := fun _ => rfl
  simp only [Pep440InRequirement, exists_eq_left, List.mem_cons,
    List.not_mem_nil, or_false, forall_eq_or_imp, forall_eq]
  refine and_congr (by simp [Pep440InSpecifier, label]) ?_
  refine (below_iff (label upper)).trans (and_congr_right fun lt => ?_)
  have final : anyPrerelease (releaseOnly 0 upper) = false := rfl
  have epoch : x.epoch = 0 := Nat.le_zero.mp (epoch_le_of_lt (a := pep440Public x) lt)
  simp only [final, forall_const]
  refine not_congr ?_
  simp [Pep440PreReleaseOf, Pep440SameRelease, releaseOnly, epoch, and_comm]

/-- A clause of an operator that PEP 440 does not know, followed by release numbers. -/
theorem requirement_poetry {op : Char} {t : Str} {term : Term} {specifiers : List Specifier}
    (opQuiet : op ≠ ',' ∧ isSpace op = false ∧ op ≠ '|')
    (digit : ∃ c cs, t = c :: cs ∧ c.isDigit = true)
    (chars : ∀ c ∈ t, c.isDigit = true ∨ c = '.')
    (other : parseOperator ((op :: t).takeWhile isOperatorChar) = none)
    (parsed : parseTerm (op :: t) = some term) (into : term.specifiers = some specifiers) :
    parseRequirement (op :: t) = some ⟨[specifiers]⟩ := by
  have quiet : ∀ c ∈ op :: t, c ≠ ',' ∧ isSpace c = false ∧ c ≠ '|' := by
    intro c m
    rcases List.mem_cons.mp m with rfl | m
    · exact opQuiet
    · rcases chars c m with d | rfl
      · exact ⟨(digit_quiet d).2.1, (digit_quiet d).1, (digit_quiet d).2.2.1⟩
      · exact ⟨by decide, by decide, by decide⟩
  have word : (op :: t).all isClauseOperatorChar = false := by
    obtain ⟨c, cs, e, d⟩ := digit
    rw [e]
    simp [digit_not_clause d]
  refine parseRequirement_one (by simp) quiet word ?_ (by rw [parsed]; exact into)
  refine parseSpecifiers_other (by simp) (fun c m => (quiet c m).1) ?_
  have start : trimStart (op :: t) = op :: t :=
    List.dropWhile_cons_of_neg (by simp [opQuiet.2.1])
  rw [start]
  exact other

/-- `^t` or `~t` for release numbers `t`, once the upper bound is known. -/
theorem poetry_within {v : Str} {x : Version} (version : parseVersion v = some x)
    (a : Str) (others : List Str)
    (first : isNumeric a = true ∧ natOf a < 18446744073709551616)
    (rest : ∀ b ∈ others, isNumeric b = true ∧ natOf b < 18446744073709551616)
    (upper : List Nat) :
    let t := a ++ others.flatMap ('.' :: ·)
    let lower := natOf a :: others.map natOf
    (caretUpperBound (releaseOnly 0 lower) = some (releaseOnly 0 upper) →
      Pep440Within v ('^' :: t) x lower upper) ∧
    (tildeUpperBound (releaseOnly 0 lower) = some (releaseOnly 0 upper) →
      Pep440Within v ('~' :: t) x lower upper) := by
  intro t lower
  have parsed : parseVersion t = some (releaseOnly 0 lower) :=
    parsePattern_release a others first rest
  have numeric : ∀ b : Str, isNumeric b = true → ∀ c ∈ b, c.isDigit = true := by
    intro b h
    simp only [isNumeric, Bool.and_eq_true, List.all_eq_true] at h
    exact h.2
  have chars : ∀ c ∈ t, c.isDigit = true ∨ c = '.' := by
    intro c m
    rcases List.mem_append.mp m with m | m
    · exact .inl (numeric a first.1 c m)
    · obtain ⟨b, inside, m⟩ := List.mem_flatMap.mp m
      rcases List.mem_cons.mp m with rfl | m
      · exact .inr rfl
      · exact .inl (numeric b (rest b inside).1 c m)
  have digit : ∃ c cs, t = c :: cs ∧ c.isDigit = true := by
    cases a with
    | nil => exact absurd first.1 (by decide)
    | cons c cs => exact ⟨c, _, rfl, numeric _ first.1 c (List.mem_cons_self ..)⟩
  have trimmed : trim t = t := by
    apply trim_of_no_space
    intro c m
    rcases chars c m with d | rfl
    · exact (digit_quiet d).1
    · decide
  have whole : ∀ op : Char, isSpace op = false → trim (op :: t) = op :: t := by
    intro op h
    apply trim_of_no_space
    intro c m
    rcases List.mem_cons.mp m with rfl | m
    · exact h
    · rcases chars c m with d | rfl
      · exact (digit_quiet d).1
      · decide
  have noStar : ∀ op : Char, op ≠ '*' → (op :: t == ['*']) = false := by
    intro op h
    exact beq_false_of_ne fun bad => h (List.cons.inj bad).1
  have range : ∀ bound : Version, bound = releaseOnly 0 upper →
      boundedRange (releaseOnly 0 lower) bound =
        some [⟨.greaterThanEqual, releaseOnly 0 lower⟩, ⟨.lessThan, releaseOnly 0 upper⟩] := by
    intro bound h
    subst h
    rfl
  constructor
  · intro bound
    refine within_of version ?_
    have term : parseTerm ('^' :: t) = some (.caret (releaseOnly 0 lower)) := by
      unfold parseTerm
      dsimp only
      rw [whole '^' (by decide), noStar '^' (by decide)]
      simp only [Bool.false_eq_true, ite_false, trimmed, parsed]
      rfl
    have other : parseOperator (('^' :: t).takeWhile isOperatorChar) = none := by
      rw [List.takeWhile_cons_of_neg (by decide)]
      rfl
    refine requirement_poetry ⟨by decide, by decide, by decide⟩ digit chars other term ?_
    show (caretUpperBound _).bind _ = _
    rw [bound]
    exact range _ rfl
  · intro bound
    refine within_of version ?_
    obtain ⟨c, cs, e, d⟩ := digit
    have notEquals : (t.head? == some '=') = false := by
      rw [e]
      exact beq_false_of_ne fun bad => char_ne d (d := '=') (by decide) (Option.some.inj bad)
    have term : parseTerm ('~' :: t) = some (.tilde (releaseOnly 0 lower)) := by
      unfold parseTerm
      dsimp only
      rw [whole '~' (by decide), noStar '~' (by decide)]
      simp only [Bool.false_eq_true, ite_false, notEquals, trimmed, parsed]
      rfl
    have other : parseOperator (('~' :: t).takeWhile isOperatorChar) = none := by
      rw [e, List.takeWhile_cons_of_pos (by decide),
        List.takeWhile_cons_of_neg (by simp [digit_not_operator d])]
      decide
    refine requirement_poetry ⟨by decide, by decide, by decide⟩ ⟨c, cs, e, d⟩ chars other term ?_
    show (tildeUpperBound _).bind _ = _
    rw [bound]
    exact range _ rfl

end Pep440Lemmas

open Pep440Lemmas

theorem pep440TotalPreorder : Deps.Spec.pep440TotalPreorder :=
  total_version

theorem pep440TryCompare : Deps.Spec.pep440TryCompare := by
  intro a b o
  unfold Pep440.tryCompare
  cases parseVersion a <;> cases parseVersion b <;> simp

theorem pep440DocumentedOrder : Deps.Spec.pep440DocumentedOrder := by
  refine ⟨fun x y h => version_lt_of_epoch h, fun x y e h => version_of_release e h,
    fun head left right n m h => release_at head left right h, release_padded, ?_, ?_, ?_⟩
  · intro e r p q n m post post' dev dev'
    dsimp only
    simp only [version_of_suffix]
    have key : ∀ (pre : Prerelease) (post dev : Option Nat),
        suffixKey (pep440Of e r (some pre) post dev) =
          ⟨preRank pre.kind, pre.number, post, dev.getD 18446744073709551615⟩ :=
      fun _ _ _ => rfl
    have devOnly : suffixKey (pep440Of e r none none (some n)) = ⟨1, 0, none, n⟩ := rfl
    have devOnly' : suffixKey (pep440Of e r none none (some m)) = ⟨1, 0, none, m⟩ := rfl
    have final : suffixKey (pep440Of e r none none none) = ⟨5, 0, none, 0⟩ := rfl
    have posted : ∀ (n : Nat) (dev : Option Nat),
        suffixKey (pep440Of e r none (some n) dev) =
          ⟨6, 0, some n, dev.getD 18446744073709551615⟩ := by
      intro n dev
      cases dev <;> rfl
    have rank : ∀ kind, 1 < preRank kind ∧ preRank kind < 5 := by
      intro kind
      cases kind <;> decide
    have byRank : ∀ a b : SuffixKey, a.rank < b.rank → cmpSuffixKey a b = .lt := by
      intro a b h
      simp [cmpSuffixKey, Nat.compare_eq_lt.mpr h, Ordering.then]
    refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
    · rw [devOnly, key]
      exact byRank _ _ (rank p.kind).1
    · intro earlier
      rw [key, key]
      rcases earlier with ⟨a, b⟩ | ⟨a, b⟩ | ⟨a, b⟩ | ⟨same, lt⟩
      · exact byRank _ _ (by simp [a, b, preRank])
      · exact byRank _ _ (by simp [a, b, preRank])
      · exact byRank _ _ (by simp [a, b, preRank])
      · simp [cmpSuffixKey, same, Nat.compare_eq_lt.mpr lt, Ordering.then]
    · rw [key, final]
      exact byRank _ _ (rank p.kind).2
    · rw [final, posted]
      exact byRank _ _ (show (5 : Nat) < 6 by decide)
    · rw [key, key]
      simp [cmpSuffixKey, cmpOptionNat, Ordering.then]
    · intro lt
      rw [devOnly, devOnly', posted, posted]
      constructor <;>
        simp [cmpSuffixKey, cmpOptionNat, Nat.compare_eq_lt.mpr lt,
          Ordering.then]
    · intro small
      rw [key, key, posted, posted]
      constructor <;>
        simp [cmpSuffixKey, cmpOptionNat, Nat.compare_eq_lt.mpr small,
          Ordering.then]
  · intro x label more h
    have key : suffixKey { x with localLabel := label } =
        suffixKey { x with localLabel := label ++ more } := rfl
    simp [cmpVersion, key, total_release.refl, total_suffixKey.refl,
      local_longer label h, Ordering.then]
  · intro n m s
    exact ⟨rfl, fun h => Nat.compare_eq_lt.mpr h⟩

theorem pep440Denotation : Deps.Spec.pep440Denotation := by
  refine ⟨fun r v h => ?_, fun r accepted => ?_⟩
  · simp [Pep440.recognised, compiledMatches, compileRequirement, h]
  · obtain ⟨placeholder, bounded, requirement, parsed⟩ := accepted_parsed accepted
    refine ⟨requirement, parsed, fun v => ?_⟩
    have compile := compiled placeholder bounded parsed
    refine ⟨satisfies_iff parsed, fun l => ?_, fun l => ?_⟩
    · simp [compiles, compiledMatches, compile.1 l]
    · refine ⟨by simp [compiles, compile.2 l], ?_⟩
      unfold compiledMatches
      rw [compile.2 l]
      cases parseVersion v with
      | none => simp
      | some x => simp [requirement_contains_iff]

theorem pep440Exclusion : Deps.Spec.pep440Exclusion := by
  intro r accepted
  obtain ⟨placeholder, bounded, requirement, parsed⟩ := accepted_parsed accepted
  refine ⟨requirement, parsed, fun v => ?_⟩
  have compile := compiled placeholder bounded parsed
  have excluded : explicitlyExcluded v r = true ↔
      ¬Pep440HasLocal requirement ∧ ∃ x, parseVersion v = some x ∧
        requirement.explicitlyExcludes x = true := by
    unfold explicitlyExcluded
    by_cases l : Pep440HasLocal requirement
    · simp [compile.1 l, l]
    · rw [compile.2 l]
      cases parseVersion v with
      | none => simp
      | some x => simp [l]
  refine ⟨?_, fun free h => ?_⟩
  · rw [excluded]
    simp only [excludes_iff]
  · obtain ⟨_, x, version, h⟩ := excluded.mp h
    obtain ⟨branch, only⟩ := one_branch free parsed
    obtain ⟨spec, inside, _, out⟩ := (excludes_iff _ _).mp h
    rw [only] at inside
    rw [← Bool.not_eq_true, satisfies_iff parsed, version]
    rintro ⟨y, e, chosen, member, all⟩
    cases e
    rw [only, List.mem_singleton] at member
    subst member
    exact out (all spec (by simpa using inside))

theorem pep440DocumentedForms : Deps.Spec.pep440DocumentedForms := by
  constructor
  · intro v a b x va vb version ha hb
    dsimp only
    have la : va.localLabel = [] := (operand_shape ha).1
    have lb : vb.localLabel = [] := (operand_shape hb).1
    have plain : ∀ (operator : Str) (op : Operator), (∀ c ∈ operator, isOperatorChar c = true) →
        operator ≠ [] → parseOperator operator = some op → op ≠ .tildeEqual →
        ∀ meaning : Prop, (Pep440InSpecifier x ⟨op, va⟩ ↔ meaning) →
          Pep440Means v (operator ++ a) meaning := by
      intro operator op chars notEmpty parsed tilde meaning h
      exact means_of version
        (requirement_plain ha chars notEmpty parsed fun e => absurd e tilde)
        ((in_single _ _).trans h)
    refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
    · exact means_of version (requirement_bare ha)
        ((in_single _ _).trans (by simp [Pep440InSpecifier, la]))
    · exact plain ['=', '='] .equal (by decide) (by decide) (by decide) (by decide) _
        (by simp [Pep440InSpecifier, la])
    · exact plain ['!', '='] .notEqual (by decide) (by decide) (by decide) (by decide) _
        (by simp [Pep440InSpecifier, la])
    · exact plain ['>', '='] .greaterThanEqual (by decide) (by decide) (by decide) (by decide) _
        (by simp [Pep440InSpecifier, la])
    · exact plain ['<', '='] .lessThanEqual (by decide) (by decide) (by decide) (by decide) _
        (by simp [Pep440InSpecifier, la])
    · exact plain ['<'] .lessThan (by decide) (by decide) (by decide) (by decide) _
        (below_iff la)
    · intro small
      exact plain ['>'] .greaterThan (by decide) (by decide) (by decide) (by decide) _
        (above_weak la small)
    · intro accepted
      have long : 2 ≤ va.release.length := by
        refine Nat.le_of_not_lt fun short => ?_
        obtain ⟨_, _, requirement, parsed⟩ := accepted_parsed accepted
        have quiet := operand_quiet ha
        have spec : parseSpecifier (['~', '='] ++ a) = none := by
          rw [specifier_plain (op := .tildeEqual) ha (by decide) (by decide) (by decide)]
          unfold fromVersion
          rw [la]
          have l : decide (va.release.length < 2) = true := decide_eq_true short
          simp [l]
        have chars : ∀ c ∈ ['~', '='] ++ a, c ≠ ',' ∧ isSpace c = false ∧ c ≠ '|' ∧ c ≠ '*' := by
          intro c m
          rcases List.mem_append.mp m with m | m
          · simp at m
            rcases m with rfl | rfl <;> exact ⟨by decide, by decide, by decide, by decide⟩
          · exact ⟨(quiet c m).2.1, (quiet c m).1, (quiet c m).2.2.1, (quiet c m).2.2.2.2⟩
        have other : parseSpecifiers (['~', '='] ++ a) = none := by
          rw [parseSpecifiers_one (by simp) fun c m => (chars c m).1, spec]
          rfl
        have dot : stripDotStar (['~', '='] ++ a) = none := by
          unfold stripDotStar
          split
          next rest reversed =>
            have m : '*' ∈ ['~', '='] ++ a :=
              List.mem_reverse.mp (reversed ▸ List.mem_cons_self ..)
            exact absurd rfl (chars _ m).2.2.2
          next => rfl
        have bare : parseVersion (['~', '='] ++ a) = none := by
          have spaces : ('~' :: '=' :: a).dropWhile Pep440.isAsciiSpace = '~' :: '=' :: a :=
            List.dropWhile_cons_of_neg (by decide)
          have v : stripIgnoreCase ['v'] ('~' :: '=' :: a) = none := by
            simp [stripIgnoreCase]
          have head : parseHead ('~' :: '=' :: a) = none := by
            unfold parseHead parseNumber
            simp [show '~'.isDigit = false by decide]
          have pattern : parsePattern ('~' :: '=' :: a) = none := by
            unfold parsePattern
            dsimp only
            rw [spaces, v]
            simp [head]
          show parseVersion ('~' :: '=' :: a) = none
          unfold parseVersion
          rw [pattern]
        have term : parseTerm (['~', '='] ++ a) = none := by
          have plainTerm : parsePlainTerm (['~', '='] ++ a) = none := by
            unfold parsePlainTerm
            rw [dot, bare]
            simp only [Option.bind_none]
            show (parseSpecifier (['~', '='] ++ a)).map Term.specifier = none
            rw [spec]
            rfl
          unfold parseTerm
          dsimp only
          rw [trim_of_no_space fun c m => (chars c m).2.1,
            show (['~', '='] ++ a == ['*']) = false from rfl]
          exact plainTerm
        have word : (['~', '='] ++ a).all isClauseOperatorChar = false := by
          obtain ⟨c, cs, e, digit⟩ := operand_head ha
          rw [e]
          simp [digit_not_clause digit]
        have branch : parseBranch (['~', '='] ++ a) = none := by
          have h := parseBranch_one (s := ['~', '='] ++ a) (before := []) (after := []) (by simp)
            (fun c m => ⟨(chars c m).1, (chars c m).2.1⟩) word (.inl rfl) (.inl rfl)
          rw [List.nil_append, List.append_nil] at h
          rw [h, term]
          rfl
        have pipes : '|' ∉ ['~', '='] ++ a := fun m => (chars _ m).2.2.1 rfl
        unfold parseRequirement at parsed
        rw [other, trim_of_no_space fun c m => (chars c m).2.1, collapsePipes_free pipes,
          splitOnP_none fun c m => beq_false_of_ne (chars c m).2.2.1] at parsed
        simp only [List.mapM_cons, List.mapM_nil, branch] at parsed
        cases parsed
      exact means_of version
        (requirement_plain (operator := ['~', '=']) (op := .tildeEqual) ha (by decide)
          (by decide) (by decide) fun _ => long)
        ((in_single _ _).trans (compatible_iff la)) accepted
    · intro p q d
      have long : va.release.length ≤
          (x.release ++ List.replicate va.release.length 0).length := by
        rw [List.length_append, List.length_replicate]
        omega
      have prefixed : (va.epoch = x.epoch ∧ Pep440InSeries va.release x.release) ↔
          (x.epoch = va.epoch ∧
            va.release <+: x.release ++ List.replicate va.release.length 0) := by
        rw [Pep440InSeries, agree_iff_prefix long]
        exact and_congr_left fun _ => eq_comm
      constructor
      · refine means_of version
          (requirement_star (op := .equal) (star := .equalStar) ha p q d (by decide) (by decide)
            (by decide) (by decide) (by decide)) ((in_single _ _).trans ?_)
        exact prefixed
      · refine means_of version
          (requirement_star (op := .notEqual) (star := .notEqualStar) ha p q d (by decide)
            (by decide) (by decide) (by decide) (by decide)) ((in_single _ _).trans ?_)
        exact not_congr prefixed
    · refine means_of version (requirement_range ha hb) ?_
      simp only [Pep440InRequirement, exists_eq_left, List.mem_cons,
        List.not_mem_nil, or_false, forall_eq_or_imp, forall_eq]
      refine and_congr ?_ (below_iff lb)
      simp [Pep440InSpecifier, la]
    · refine means_of version (requirement_union ha hb) ?_
      simp [Pep440InRequirement, Pep440InSpecifier, la, lb]
  · intro v a b c x version ha hb hc
    dsimp only
    have small : ∀ {s : Str}, IsComponent s →
        isNumeric s = true ∧ natOf s < 18446744073709551616 :=
      fun h => ⟨h.1, Nat.lt_of_succ_lt h.2⟩
    have inc : ∀ {s : Str}, IsComponent s → Heuristic.increment (natOf s) = some (natOf s + 1) :=
      fun h => ite_eq_left h.2
    have one := poetry_within (x := x) version a [] (small ha) (by simp)
    have two := poetry_within (x := x) version a [b] (small ha) (by simpa using small hb)
    have three := poetry_within (x := x) version a [b, c] (small ha)
      (by simp [small hb, small hc])
    have text₁ : a ++ [].flatMap ('.' :: ·) = a := by simp
    have text₂ : a ++ [b].flatMap ('.' :: ·) = a ++ '.' :: b := by simp
    have text₃ : a ++ [b, c].flatMap ('.' :: ·) = dotted a b c := by simp [dotted]
    simp only [text₁, text₂, text₃, List.map_cons, List.map_nil] at one two three
    have positive : ∀ {n : Nat}, 0 < n → ∃ m, n = m + 1 := fun h => ⟨_, (Nat.sub_add_cancel h).symm⟩
    refine ⟨?_, fun major => ?_, fun zero => ?_, ?_, ?_, ?_⟩
    · exact (one [natOf a + 1]).1 (by simp [caretUpperBound, releaseOnly, inc ha])
    · obtain ⟨m, e⟩ := positive major
      have step : Heuristic.increment (m + 1) = some (m + 1 + 1) := e ▸ inc ha
      constructor
      · refine (two [natOf a + 1]).1 ?_
        simp [caretUpperBound, releaseOnly, e, step]
      · refine (three [natOf a + 1]).1 ?_
        simp [caretUpperBound, releaseOnly, e, step]
    · refine ⟨(two [0, natOf b + 1]).1 ?_, fun minor => (three [0, natOf b + 1]).1 ?_,
        fun none => (three [0, 0, natOf c + 1]).1 ?_⟩
      · simp [caretUpperBound, releaseOnly, zero, inc hb]
      · obtain ⟨m, e⟩ := positive minor
        have step : Heuristic.increment (m + 1) = some (m + 1 + 1) := e ▸ inc hb
        simp [caretUpperBound, releaseOnly, zero, e, step]
      · simp [caretUpperBound, releaseOnly, zero, none, inc hc]
    · exact (one [natOf a + 1]).2 (by simp [tildeUpperBound, releaseOnly, inc ha])
    · exact (two [natOf a, natOf b + 1]).2 (by simp [tildeUpperBound, releaseOnly, inc hb])
    · exact (three [natOf a, natOf b + 1]).2 (by simp [tildeUpperBound, releaseOnly, inc hb])

end Deps.Proofs
