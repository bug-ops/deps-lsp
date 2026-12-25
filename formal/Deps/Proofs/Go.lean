import Deps.Spec.Go
import Deps.Proofs.Order
import Deps.Proofs.Interval
import Deps.Proofs.Semver
import Deps.Proofs.Heuristic
import Deps.Proofs.RubyGems

/-!
# Proofs for `Deps.Spec.Go`
-/

namespace Deps.Proofs

open Deps.Model Deps.Spec

section GoOrder

theorem go_tryCompare_isSome (a b : Str) : (Go.tryCompare a b).isSome = true ↔
    (Go.strictSemver a).isSome = true ∧ (Go.strictSemver b).isSome = true := by
  unfold Go.tryCompare
  cases Go.strictSemver a <;> cases Go.strictSemver b <;> simp

theorem goTotalPreorder : Deps.Spec.goTotalPreorder := by
  refine ⟨fun a b => by simp only [go_tryCompare_isSome, and_self], ?_⟩
  have parses : ∀ a : GoVersion, (Go.strictSemver a.val).isSome = true :=
    fun a => ((go_tryCompare_isSome _ _).mp a.property).1
  refine ⟨_, fun a b => ?_,
    total_comap total_semver fun a : GoVersion => (Go.strictSemver a.val).get (parses a)⟩
  obtain ⟨x, hx⟩ := Option.isSome_iff_exists.mp (parses a)
  obtain ⟨y, hy⟩ := Option.isSome_iff_exists.mp (parses b)
  simp [Go.tryCompare, hx, hy]

theorem go_total_buildSegment : IsTotalPreorder Go.cmpBuildSegment := by
  let zeroes : Str → Str := List.dropWhile (· == '0')
  have N : IsTotalPreorder fun a b : Str =>
      (compare (zeroes a).length (zeroes b).length).then <|
        (cmpStr (zeroes a) (zeroes b)).then (compare a.length b.length) :=
    total_then (total_comap total_nat fun s : Str => (zeroes s).length) <|
      total_then (total_comap total_str zeroes) (total_comap total_nat List.length)
  have S := total_sum N total_str
  let f : Str → Str ⊕ Str := fun s => if s.all Char.isDigit then .inl s else .inr s
  have h : Go.cmpBuildSegment = fun a b =>
      sumCmp (fun x y => (compare (zeroes x).length (zeroes y).length).then <|
        (cmpStr (zeroes x) (zeroes y)).then (compare x.length y.length)) cmpStr (f a) (f b) := by
    funext a b
    simp only [Go.cmpBuildSegment, f, zeroes]
    cases a.all Char.isDigit <;> cases b.all Char.isDigit <;> rfl
  rw [h]
  exact total_comap S f

theorem go_total_build : IsTotalPreorder Go.cmpBuild :=
  total_comap (total_lex go_total_buildSegment) (splitOnP (· == '.'))

theorem goCompareTotalPreorder : Deps.Spec.goCompareTotalPreorder := by
  have parsed : IsTotalPreorder fun x y : Semver.Version =>
      (Semver.cmpVersion x y).then (Go.cmpBuild x.build y.build) :=
    total_then total_semver (total_comap go_total_build Semver.Version.build)
  let f : Str → Str ⊕ Semver.Version := fun s =>
    match Go.comparisonKey s with
    | some x => .inr x
    | none => .inl s
  have h : Go.compareVersions = fun a b =>
      sumCmp cmpStr (fun x y => (Semver.cmpVersion x y).then (Go.cmpBuild x.build y.build))
        (f a) (f b) := by
    funext a b
    simp only [Go.compareVersions, f]
    cases Go.comparisonKey a <;> cases Go.comparisonKey b <;> rfl
  refine ⟨h ▸ total_comap (total_sum total_str parsed) f, fun a b ha hb => ?_⟩
  obtain ⟨y, hy⟩ := Option.isSome_iff_exists.mp hb
  simp [Go.compareVersions, ha, hy]

end GoOrder

section GoShape

theorem go_strict_spec {a : Str} {x : Semver.Version} (h : Go.strictSemver a = some x) :
    ∃ rest m, GoMarker m ∧ a = 'v' :: rest ++ m ∧ Semver.parse rest = some x ∧ x.build = [] := by
  have split : ∃ core m, GoMarker m ∧ a = core ++ m ∧
      (if Go.incompatible.isSuffixOf a then a.take (a.length - Go.incompatible.length)
        else a) = core := by
    split
    · rename_i suffix
      obtain ⟨core, rfl⟩ := List.isSuffixOf_iff_suffix.mp suffix
      exact ⟨core, _, .inr rfl, rfl, by simp⟩
    · exact ⟨a, [], .inl rfl, by simp, rfl⟩
  obtain ⟨core, m, marker, whole, stripped⟩ := split
  unfold Go.strictSemver at h
  simp only [stripped] at h
  split at h
  · rename_i rest
    simp only [Option.filter_eq_some_iff] at h
    exact ⟨rest, m, marker, whole, h.1, by simpa using h.2⟩
  · cases h

theorem go_numericIdentifier_numeric {s : Str} {n : Nat} (h : Semver.numericIdentifier s = some n) :
    isNumeric s = true := by
  unfold Semver.numericIdentifier parseU64 at h
  split at h
  · cases h
  · split at h
    · rename_i both
      exact (Bool.and_eq_true_iff.mp both).1
    · cases h

/-- A version parsed without a pre-release and without a build has neither `+` nor `-` and starts
with a digit. -/
theorem go_parse_release {s : Str} {x : Semver.Version} (h : Semver.parse s = some x)
    (hp : x.pre = []) (hb : x.build = []) :
    (∀ c ∈ s, c ≠ '+') ∧ (∀ c ∈ s, c ≠ '-') ∧ ∃ d rest, s = d :: rest ∧ d.isDigit = true := by
  have plus : splitOnce '+' s = none := by
    cases e : splitOnce '+' s with
    | none => rfl
    | some pair =>
      obtain ⟨head, build⟩ := pair
      unfold Semver.parse at h
      simp only [e, Option.ite_none_left_eq_some] at h
      obtain ⟨_, builds, h⟩ := h
      split at h
      · cases h
        simp only [Option.getD_some] at hb
        subst hb
        have all : ∀ x ∈ splitOnP (· == '.') [], Semver.isBuildIdentifier x = true := by
          simpa using builds
        exact absurd (all [] (by decide)) (by decide)
      · cases h
  have dash : splitOnce '-' s = none := by
    cases e : splitOnce '-' s with
    | none => rfl
    | some pair =>
      obtain ⟨core, pre⟩ := pair
      unfold Semver.parse at h
      simp only [plus, e, Option.ite_none_left_eq_some] at h
      obtain ⟨_, _, h⟩ := h
      split at h
      · cases h
        exact absurd hp (by simpa using splitOnP_ne_nil _ pre)
      · cases h
  refine ⟨splitOnce_eq_none plus, splitOnce_eq_none dash, ?_⟩
  unfold Semver.parse at h
  simp only [plus, dash, Option.ite_none_left_eq_some] at h
  obtain ⟨_, _, h⟩ := h
  split at h
  · rename_i major minor patch parsed
    cases pieces : splitOnP (· == '.') s with
    | nil => exact absurd pieces (splitOnP_ne_nil _ s)
    | cons first rest =>
      rw [pieces, List.mapM_cons] at parsed
      cases number : Semver.numericIdentifier first with
      | none => simp [number] at parsed
      | some n =>
        have numeric := numeric_mem (go_numericIdentifier_numeric number)
        cases first with
        | nil => exact absurd rfl numeric.1
        | cons d t =>
          obtain ⟨s', rfl⟩ := splitOnP_first_piece pieces
          exact ⟨d, s', rfl, numeric.2 d (List.mem_cons_self ..)⟩
  · cases h

theorem go_stamp_dash {t : Str} (h : Go.isStampAndRevision t = true) : '-' ∈ t := by
  unfold Go.isStampAndRevision at h
  have h := (Bool.and_eq_true_iff.mp h).2
  split at h
  · rename_i rest e
    exact List.mem_of_mem_drop (e ▸ List.mem_cons_self ..)
  · cases h

theorem go_dropRun_mem {p : Char → Bool} {sep c : Char} {s r : Str}
    (h : Go.dropRun p sep s = some r) (hc : c ∈ r) : c ∈ s := by
  unfold Go.dropRun at h
  split at h
  · cases h
  split at h
  · rename_i d rest e
    split at h
    · cases h
      exact (List.dropWhile_sublist p).mem (e ▸ List.mem_cons_of_mem _ hc)
    · cases h
  · cases h

theorem go_zeroStamp_dash {t : Str} (h : Go.isZeroStamp t = true) : '-' ∈ t := by
  unfold Go.isZeroStamp at h
  split at h
  · exact List.mem_cons_of_mem _ (List.mem_cons_of_mem _ (go_stamp_dash h))
  · cases h

theorem go_segmentsStamp_dash {t : Str} (h : Go.isSegmentsZeroStamp t = true) : '-' ∈ t := by
  induction t with
  | nil => cases h
  | cons c cs ih =>
    simp only [Go.isSegmentsZeroStamp, Bool.and_eq_true, Bool.or_eq_true] at h
    rcases h.2 with h | h
    · exact List.mem_cons_of_mem _ (go_zeroStamp_dash h.2)
    · exact List.mem_cons_of_mem _ (ih h)

theorem go_pseudo_dash {s : Str} (h : Go.isPseudoVersion s = true) : '-' ∈ s := by
  unfold Go.isPseudoVersion at h
  split at h
  · split at h
    · cases h
    · rename_i rest found
      refine List.mem_cons_of_mem _ (go_dropRun_mem found ?_)
      rcases Bool.or_eq_true_iff.mp h with h | h
      · split at h
        · simp
        · cases h
      · cases tail : (Go.dropRun Go.isDecimal '.' rest).bind (Go.dropRun Go.isDecimal '-') with
        | none => simp [tail] at h
        | some t =>
          obtain ⟨middle, first, second⟩ := Option.bind_eq_some_iff.mp tail
          refine go_dropRun_mem first (go_dropRun_mem second ?_)
          rw [tail, Option.any_some] at h
          rcases Bool.or_eq_true_iff.mp h with h | h
          · exact go_zeroStamp_dash h
          · exact go_segmentsStamp_dash h
  · cases h

theorem go_not_pseudo {s : Str} (h : ∀ c ∈ s, c ≠ '-') : Go.isPseudoVersion s = false := by
  cases e : Go.isPseudoVersion s with
  | false => rfl
  | true => exact absurd rfl (h _ (go_pseudo_dash e))

theorem go_marker_no_dash {m : Str} (h : GoMarker m) : ∀ c ∈ m, c ≠ '-' := by
  rcases h with rfl | rfl <;> decide

end GoShape

section GoAgreement

theorem go_removeAll {r m : Str} (hr : ∀ c ∈ r, c ≠ '+') (hm : GoMarker m) :
    Go.removeAll Go.incompatible 0 (r ++ m) = r := by
  induction r with
  | nil => rcases hm with rfl | rfl <;> decide
  | cons c cs ih =>
    have other : ('+' == c) = false := beq_false_of_ne (hr c (List.mem_cons_self ..)).symm
    have mismatch : Go.incompatible.isPrefixOf (c :: (cs ++ m)) = false := by
      simp [Go.incompatible, List.isPrefixOf, other]
    simp [Go.removeAll, mismatch, ih fun x hx => hr x (List.mem_cons_of_mem _ hx)]

theorem go_parseCore_release {a : Str} {x : Semver.Version} (h : Go.strictSemver a = some x)
    (hp : x.pre = []) : Go.parseCore (Go.comparisonText a) = some x := by
  obtain ⟨rest, m, marker, rfl, parsed, build⟩ := go_strict_spec h
  obtain ⟨plus, dash, d, t, rfl, digit⟩ := go_parse_release parsed hp build
  have notPseudo : Go.isPseudoVersion ('v' :: (d :: t) ++ m) = false := by
    refine go_not_pseudo fun c hc => ?_
    rcases List.mem_append.mp hc with hc | hc
    · rcases List.mem_cons.mp hc with rfl | hc
      · decide
      · exact dash c hc
    · exact go_marker_no_dash marker c hc
  have notV : (d == 'v') = false := beq_false_of_ne (digit_ne digit (by decide))
  have text : Go.comparisonText ('v' :: (d :: t) ++ m) = d :: t := by
    have stripped : ('v' :: (d :: t) ++ m).dropWhile (· == 'v') = (d :: t) ++ m := by
      simp [notV]
    unfold Go.comparisonText Go.baseVersion
    rw [notPseudo, stripped, go_removeAll plus marker]
    rfl
  have trimmed : (d :: t).dropWhile (· == 'v') = d :: t := by simp [notV]
  have whole : (d :: t).takeWhile (· != '-') = d :: t := by
    have all : ∀ c ∈ d :: t, (c != '-') = true := fun c hc => bne_iff_ne.mpr (dash c hc)
    simpa using List.takeWhile_append_of_pos (l₂ := []) all
  rw [text]
  unfold Go.parseCore
  rw [trimmed, whole, parsed]

theorem goCompareAgreement : Deps.Spec.goCompareAgreement := by
  intro a b x y ha hb px py
  obtain ⟨_, _, _, _, _, bx⟩ := go_strict_spec ha
  obtain ⟨_, _, _, _, _, ybuild⟩ := go_strict_spec hb
  have noBuild : Go.cmpBuild [] [] = .eq := by decide
  simp [Go.tryCompare, Go.compareVersions, Go.comparisonKey, ha, hb, go_parseCore_release ha px,
    go_parseCore_release hb py, bx, ybuild, noBuild]

end GoAgreement

section GoNumerals

theorem go_foldl_digits (s : Str) (k : Nat) :
    s.foldl (fun n c => 10 * n + (c.toNat - '0'.toNat)) k = k * 10 ^ s.length + natOf s := by
  induction s generalizing k with
  | nil => simp [natOf]
  | cons c cs ih =>
    have tail : natOf (c :: cs) = (c.toNat - '0'.toNat) * 10 ^ cs.length + natOf cs := by
      rw [natOf, List.foldl_cons, ih]
      simp
    rw [List.foldl_cons, ih, tail, List.length_cons, Nat.pow_succ, Nat.add_mul, Nat.add_assoc,
      Nat.mul_comm 10 k, Nat.mul_assoc, Nat.mul_comm 10]

theorem go_natOf_cons (c : Char) (cs : Str) :
    natOf (c :: cs) = (c.toNat - 48) * 10 ^ cs.length + natOf cs := by
  have zero : '0'.toNat = 48 := by decide
  rw [natOf, List.foldl_cons, go_foldl_digits]
  simp [zero]

theorem go_natOf_lt {s : Str} (h : ∀ c ∈ s, c.isDigit = true) : natOf s < 10 ^ s.length := by
  induction s with
  | nil => decide
  | cons c cs ih =>
    have bounds := digit_bounds (h c (List.mem_cons_self ..))
    have rest := ih fun x hx => h x (List.mem_cons_of_mem _ hx)
    have head : (c.toNat - 48) * 10 ^ cs.length ≤ 9 * 10 ^ cs.length :=
      Nat.mul_le_mul_right _ (by omega)
    rw [go_natOf_cons, List.length_cons, Nat.pow_succ]
    omega

theorem go_cmpStr_same_length {a b : Str} (ha : ∀ c ∈ a, c.isDigit = true)
    (hb : ∀ c ∈ b, c.isDigit = true) (h : a.length = b.length) :
    cmpStr a b = compare (natOf a) (natOf b) := by
  induction a generalizing b with
  | nil =>
    cases b with
    | nil => decide
    | cons d ds => cases h
  | cons c cs ih =>
    cases b with
    | nil => cases h
    | cons d ds =>
      have length : cs.length = ds.length := by simpa using h
      have hcs := fun x hx => ha x (List.mem_cons_of_mem _ hx)
      have hds := fun x hx => hb x (List.mem_cons_of_mem _ hx)
      have lc := go_natOf_lt hcs
      have ld := go_natOf_lt hds
      rw [length] at lc
      have cb := digit_bounds (ha c (List.mem_cons_self ..))
      have db := digit_bounds (hb d (List.mem_cons_self ..))
      have step : cmpStr (c :: cs) (d :: ds) = (compare c.toNat d.toNat).then (cmpStr cs ds) := rfl
      rw [step, ih hcs hds length, go_natOf_cons, go_natOf_cons, length]
      rcases Nat.lt_trichotomy c.toNat d.toNat with lt | eq | gt
      · have step : (c.toNat - 48 + 1) * 10 ^ ds.length ≤ (d.toNat - 48) * 10 ^ ds.length :=
          Nat.mul_le_mul_right _ (by omega)
        rw [Nat.add_mul, Nat.one_mul] at step
        have whole : (c.toNat - 48) * 10 ^ ds.length + natOf cs <
            (d.toNat - 48) * 10 ^ ds.length + natOf ds := by omega
        rw [Nat.compare_eq_lt.mpr lt, Nat.compare_eq_lt.mpr whole]
        rfl
      · have shift : ∀ k a b : Nat, compare (k + a) (k + b) = compare a b := by
          intro k a b
          rcases Nat.lt_trichotomy a b with l | e | g
          · have l' : k + a < k + b := by omega
            rw [Nat.compare_eq_lt.mpr l, Nat.compare_eq_lt.mpr l']
          · subst e
            rw [Nat.compare_eq_eq.mpr rfl, Nat.compare_eq_eq.mpr rfl]
          · have g' : k + b < k + a := by omega
            rw [Nat.compare_eq_gt.mpr g, Nat.compare_eq_gt.mpr g']
        rw [eq, shift, Nat.compare_eq_eq.mpr rfl]
        rfl
      · have step : (d.toNat - 48 + 1) * 10 ^ ds.length ≤ (c.toNat - 48) * 10 ^ ds.length :=
          Nat.mul_le_mul_right _ (by omega)
        rw [Nat.add_mul, Nat.one_mul] at step
        have whole : (d.toNat - 48) * 10 ^ ds.length + natOf ds <
            (c.toNat - 48) * 10 ^ ds.length + natOf cs := by omega
        rw [Nat.compare_eq_gt.mpr gt, Nat.compare_eq_gt.mpr whole]
        rfl

theorem go_numeral_digits {s : Str} (h : isNumeric s = true) : ∀ c ∈ s, c.isDigit = true :=
  (numeric_mem h).2

/-- A longer numeral without a leading zero is the larger number. -/
theorem go_natOf_of_length_lt {a b : Str} (ha : isNumeric a = true) (hb : isNumeric b = true)
    (zero : b.head? = some '0' → b = ['0']) (h : a.length < b.length) : natOf a < natOf b := by
  cases b with
  | nil => cases h
  | cons d ds =>
    have positive : 0 < a.length := List.length_pos_iff.mpr (numeric_mem ha).1
    have nonzero : d ≠ '0' := by
      intro e
      subst e
      have := zero rfl
      rw [this] at h
      simp only [List.length_cons, List.length_nil] at h
      omega
    have bounds := digit_bounds (go_numeral_digits hb d (List.mem_cons_self ..))
    have head : d.toNat ≠ 48 := fun e => nonzero (Char.toNat_inj.mp (e.trans (by decide)))
    have low := go_natOf_lt (go_numeral_digits ha)
    have power : 10 ^ a.length ≤ 10 ^ ds.length :=
      Nat.pow_le_pow_right (by omega) (by simp only [List.length_cons] at h; omega)
    have lead : 1 * 10 ^ ds.length ≤ (d.toNat - 48) * 10 ^ ds.length :=
      Nat.mul_le_mul_right _ (by omega)
    rw [go_natOf_cons]
    omega

theorem go_numeric_order {a b : Str} (ha : isNumeric a = true) (hb : isNumeric b = true)
    (za : a.head? = some '0' → a = ['0']) (zb : b.head? = some '0' → b = ['0']) :
    (compare a.length b.length).then (cmpStr a b) = compare (natOf a) (natOf b) := by
  rcases Nat.lt_trichotomy a.length b.length with lt | eq | gt
  · rw [Nat.compare_eq_lt.mpr lt, Nat.compare_eq_lt.mpr (go_natOf_of_length_lt ha hb zb lt)]
    rfl
  · rw [Nat.compare_eq_eq.mpr eq, Ordering.then,
      go_cmpStr_same_length (go_numeral_digits ha) (go_numeral_digits hb) eq]
  · rw [Nat.compare_eq_gt.mpr gt, Nat.compare_eq_gt.mpr (go_natOf_of_length_lt hb ha za gt)]
    rfl

end GoNumerals

section GoText

/-- What follows the `v` of a canonical version. -/
def goBody (v : GoText) : Str :=
  Deps.Spec.dotted v.major v.minor v.patch ++
    if v.pre = [] then [] else '-' :: List.intercalate ['.'] v.pre

/-- The parsed form of a canonical version. -/
def goParsed (v : GoText) : Semver.Version :=
  ⟨natOf v.major, natOf v.minor, natOf v.patch, v.pre, []⟩

theorem go_text_eq (v : GoText) : v.text = 'v' :: goBody v := rfl

theorem go_join_cons (a b : Str) (r : List Str) :
    List.intercalate ['.'] (a :: b :: r) = a ++ '.' :: List.intercalate ['.'] (b :: r) := by
  simp [List.intercalate, List.intersperse]

theorem go_join_one (a : Str) : List.intercalate ['.'] [a] = a := by
  simp [List.intercalate, List.intersperse]

theorem go_mem_join {ids : List Str} {c : Char} (h : c ∈ List.intercalate ['.'] ids) :
    c = '.' ∨ ∃ id ∈ ids, c ∈ id := by
  induction ids with
  | nil => simp [List.intercalate, List.intersperse] at h
  | cons a r ih =>
    cases r with
    | nil =>
      rw [go_join_one] at h
      exact .inr ⟨a, List.mem_cons_self .., h⟩
    | cons b r =>
      rw [go_join_cons] at h
      rcases List.mem_append.mp h with h | h
      · exact .inr ⟨a, List.mem_cons_self .., h⟩
      rcases List.mem_cons.mp h with h | h
      · exact .inl h
      rcases ih h with h | ⟨id, mem, hc⟩
      · exact .inl h
      · exact .inr ⟨id, List.mem_cons_of_mem _ mem, hc⟩

theorem go_split_join {ids : List Str} (ne : ids ≠ [])
    (free : ∀ id ∈ ids, ∀ c ∈ id, (c == '.') = false) :
    splitOnP (· == '.') (List.intercalate ['.'] ids) = ids := by
  induction ids with
  | nil => exact absurd rfl ne
  | cons a r ih =>
    have ha := free a (List.mem_cons_self ..)
    cases r with
    | nil => rw [go_join_one, splitOnP_none (p := (· == '.')) ha]
    | cons b r =>
      rw [go_join_cons, splitOnP_first (p := (· == '.')) ha rfl,
        ih (List.cons_ne_nil _ _) fun id mem => free id (List.mem_cons_of_mem _ mem)]

theorem go_digit_no_dot {s : Str} (h : isNumeric s = true) : ∀ c ∈ s, (c == '.') = false :=
  fun c hc => beq_false_of_ne (digits_ne h (by decide) c hc)

theorem go_split_dotted {M m p : Str} (hM : isNumeric M = true) (hm : isNumeric m = true)
    (hp : isNumeric p = true) : splitOnP (· == '.') (Deps.Spec.dotted M m p) = [M, m, p] := by
  rw [Deps.Spec.dotted, List.append_assoc, List.cons_append,
    splitOnP_first (p := (· == '.')) (go_digit_no_dot hM) rfl,
    splitOnP_first (p := (· == '.')) (go_digit_no_dot hm) rfl,
    splitOnP_none (p := (· == '.')) (go_digit_no_dot hp)]

theorem go_dotted_plain {M m p : Str} (hM : isNumeric M = true) (hm : isNumeric m = true)
    (hp : isNumeric p = true) : ∀ c ∈ Deps.Spec.dotted M m p, c.isDigit = true ∨ c = '.' := by
  intro c hc
  simp only [Deps.Spec.dotted, List.mem_append, List.mem_cons] at hc
  rcases hc with (h | rfl | h) | rfl | h
  · exact .inl (go_numeral_digits hM c h)
  · exact .inr rfl
  · exact .inl (go_numeral_digits hm c h)
  · exact .inr rfl
  · exact .inl (go_numeral_digits hp c h)

theorem go_body_plain {v : GoText} (h : v.Canonical) : ∀ c ∈ goBody v, plainChar c = true := by
  intro c hc
  obtain ⟨hM, hm, hp, hpre⟩ := h
  rcases List.mem_append.mp hc with hc | hc
  · rcases go_dotted_plain hM.1 hm.1 hp.1 c hc with d | rfl
    · simp [plainChar, alnum_of_digit d]
    · decide
  · split at hc
    · cases hc
    rcases List.mem_cons.mp hc with rfl | hc
    · decide
    rcases go_mem_join hc with rfl | ⟨id, mem, hid⟩
    · decide
    rcases (hpre id mem).2.1 c hid with a | rfl
    · simp [plainChar, a]
    · decide

theorem go_plain_ne {c x : Char} (h : plainChar c = true) (hx : plainChar x = false) : c ≠ x := by
  rintro rfl
  rw [hx] at h
  cases h

theorem go_text_no_plus {v : GoText} (h : v.Canonical) : ∀ c ∈ v.text, c ≠ '+' := by
  intro c hc
  rw [go_text_eq] at hc
  rcases List.mem_cons.mp hc with rfl | hc
  · decide
  · exact go_plain_ne (go_body_plain h c hc) (by decide)

theorem go_numericIdentifier {s : Str} (h : GoNumeral s) :
    Semver.numericIdentifier s = some (natOf s) := by
  have zero : (s.head? == some '0' && decide (1 < s.length)) = false := by
    by_cases lead : s.head? = some '0'
    · rw [h.2.2 lead]
      decide
    · rw [beq_false_of_ne lead, Bool.false_and]
  simp [Semver.numericIdentifier, zero, parseU64, h.1, h.2.1]

theorem go_preIdentifier {s : Str} (h : GoIdentifier s) : Semver.isPreIdentifier s = true := by
  obtain ⟨ne, chars, zero⟩ := h
  have build : Semver.isBuildIdentifier s = true := by
    simp only [Semver.isBuildIdentifier, Bool.and_eq_true, Bool.not_eq_true',
      List.isEmpty_eq_false_iff, List.all_eq_true]
    refine ⟨ne, fun c hc => ?_⟩
    rcases chars c hc with a | rfl
    · simp [Semver.isIdentifierChar, a]
    · decide
  have leading : (isNumeric s && s.head? == some '0' && decide (1 < s.length)) = false := by
    cases numeric : isNumeric s with
    | false => rfl
    | true =>
      by_cases lead : s.head? = some '0'
      · rw [zero numeric lead]
        decide
      · rw [beq_false_of_ne lead]
        rfl
  simp [Semver.isPreIdentifier, build, leading]

theorem go_parse_body {v : GoText} (h : v.Canonical) :
    Semver.parse (goBody v) = some (goParsed v) := by
  have plain := go_body_plain h
  obtain ⟨hM, hm, hp, hpre⟩ := h
  have plus : splitOnce '+' (goBody v) = none :=
    splitOnce_none fun c hc => go_plain_ne (plain c hc) (by decide)
  have dash : ∀ c ∈ Deps.Spec.dotted v.major v.minor v.patch, c ≠ '-' := by
    intro c hc
    rcases go_dotted_plain hM.1 hm.1 hp.1 c hc with d | rfl
    · exact digit_ne d (by decide)
    · decide
  have numbers : (splitOnP (· == '.') (Deps.Spec.dotted v.major v.minor v.patch)).mapM
      Semver.numericIdentifier = some [natOf v.major, natOf v.minor, natOf v.patch] := by
    rw [go_split_dotted hM.1 hm.1 hp.1]
    simp [List.mapM_cons, go_numericIdentifier hM, go_numericIdentifier hm,
      go_numericIdentifier hp]
  unfold Semver.parse
  rw [plus]
  by_cases release : v.pre = []
  · have body : goBody v = Deps.Spec.dotted v.major v.minor v.patch := by simp [goBody, release]
    have core : splitOnce '-' (Deps.Spec.dotted v.major v.minor v.patch) = none :=
      splitOnce_none dash
    rw [body]
    simp [core, numbers, goParsed, release]
  · have body : goBody v =
        Deps.Spec.dotted v.major v.minor v.patch ++ '-' :: List.intercalate ['.'] v.pre := by
      simp [goBody, release]
    have core : splitOnce '-' (Deps.Spec.dotted v.major v.minor v.patch ++
        '-' :: List.intercalate ['.'] v.pre) =
          some (Deps.Spec.dotted v.major v.minor v.patch, List.intercalate ['.'] v.pre) :=
      splitOnce_first dash
    have pieces : splitOnP (· == '.') (List.intercalate ['.'] v.pre) = v.pre := by
      refine go_split_join release fun id mem c hc => beq_false_of_ne ?_
      rcases (hpre id mem).2.1 c hc with a | rfl
      · rintro rfl
        exact absurd a (by decide)
      · decide
    have valid : v.pre.all Semver.isPreIdentifier = true :=
      List.all_eq_true.mpr fun id mem => go_preIdentifier (hpre id mem)
    rw [body]
    simp [core, pieces, valid, numbers, goParsed]

theorem go_strict_text {v : GoText} {m : Str} (h : v.Canonical) (hm : GoMarker m) :
    Go.strictSemver (v.text ++ m) = some (goParsed v) := by
  have core : (if Go.incompatible.isSuffixOf (v.text ++ m) then
      (v.text ++ m).take ((v.text ++ m).length - Go.incompatible.length)
      else v.text ++ m) = v.text := by
    rcases hm with rfl | rfl
    · have none : Go.incompatible.isSuffixOf v.text = false := by
        cases e : Go.incompatible.isSuffixOf v.text with
        | false => rfl
        | true =>
          have mem : '+' ∈ v.text :=
            (List.isSuffixOf_iff_suffix.mp e).subset (by decide)
          exact absurd rfl (go_text_no_plus h _ mem)
      simp [none]
    · have found : Go.incompatible.isSuffixOf (v.text ++ Go.incompatible) = true :=
        List.isSuffixOf_iff_suffix.mpr (List.suffix_append ..)
      simp [found]
  unfold Go.strictSemver
  simp only [core]
  rw [go_text_eq]
  simp [go_parse_body h, goParsed]

theorem go_body_head {v : GoText} (h : v.Canonical) :
    ∃ d rest, goBody v = d :: rest ∧ d.isDigit = true := by
  have numeric := numeric_mem h.1.1
  cases e : v.major with
  | nil => exact absurd e numeric.1
  | cons d t =>
    rw [e] at numeric
    exact ⟨d, _, by simp only [goBody, Deps.Spec.dotted, e, List.cons_append]; rfl,
      numeric.2 d (List.mem_cons_self ..)⟩

theorem go_recognised_text {v : GoText} {m : Str} (h : v.Canonical) (hm : GoMarker m) :
    Go.recognised (v.text ++ m) = true := by
  have marker : ∀ c ∈ m, Go.isTokenChar c = true ∧ isSpace c = false := by
    rcases hm with rfl | rfl <;> decide
  have body : ∀ c ∈ goBody v ++ m, Go.isTokenChar c = true ∧ isSpace c = false := by
    intro c hc
    rcases List.mem_append.mp hc with hc | hc
    · have plain := go_body_plain h c hc
      refine ⟨?_, plainChar_not_space plain⟩
      simp only [plainChar, Bool.or_eq_true] at plain
      simp only [Go.isTokenChar, Bool.or_eq_true]
      rcases plain with (a | d) | d
      · simp [a]
      · simp [d]
      · simp [d]
    · exact marker c hc
  have trimmed : trim (v.text ++ m) = 'v' :: (goBody v ++ m) := by
    rw [go_text_eq, List.cons_append]
    refine trim_of_no_space fun c hc => ?_
    rcases List.mem_cons.mp hc with rfl | hc
    · decide
    · exact (body c hc).2
  obtain ⟨d, rest, start, digit⟩ := go_body_head h
  have all : (goBody v ++ m).all Go.isTokenChar = true :=
    List.all_eq_true.mpr fun c hc => (body c hc).1
  unfold Go.recognised
  rw [trimmed]
  simp only [all, Bool.and_true]
  simp [start, digit]

theorem go_identifier_order {a b : Str} (ha : GoIdentifier a) (hb : GoIdentifier b) :
    Semver.cmpIdentifier a b = goIdentifierPrecedence a b := by
  unfold Semver.cmpIdentifier goIdentifierPrecedence
  cases na : isNumeric a <;> cases nb : isNumeric b <;> simp only
  exact go_numeric_order na nb (ha.2.2 na) (hb.2.2 nb)

theorem go_lex_order {a b : List Str} (ha : ∀ id ∈ a, GoIdentifier id)
    (hb : ∀ id ∈ b, GoIdentifier id) :
    lexCmp Semver.cmpIdentifier a b = lexCmp goIdentifierPrecedence a b := by
  induction a generalizing b with
  | nil => cases b <;> rfl
  | cons x xs ih =>
    cases b with
    | nil => rfl
    | cons y ys =>
      simp only [lexCmp,
        go_identifier_order (ha x (List.mem_cons_self ..)) (hb y (List.mem_cons_self ..)),
        ih (fun id m => ha id (List.mem_cons_of_mem _ m))
          (fun id m => hb id (List.mem_cons_of_mem _ m))]

theorem go_precedence {v w : GoText} (hv : v.Canonical) (hw : w.Canonical) :
    Semver.cmpVersion (goParsed v) (goParsed w) = goPrecedence v w := by
  have pre : Semver.cmpPre v.pre w.pre = goPreReleasePrecedence v.pre w.pre := by
    have lex := go_lex_order hv.2.2.2 hw.2.2.2
    revert lex
    cases v.pre <;> cases w.pre <;> intro lex
    · rfl
    · rfl
    · rfl
    · simpa only [Semver.cmpPre, goPreReleasePrecedence] using lex
  simp only [Semver.cmpVersion, goPrecedence, goParsed, pre]

theorem go_tryCompare_text {v w : GoText} {m n : Str} (hv : v.Canonical) (hw : w.Canonical)
    (hm : GoMarker m) (hn : GoMarker n) :
    Go.tryCompare (v.text ++ m) (w.text ++ n) = some (goPrecedence v w) := by
  simp [Go.tryCompare, go_strict_text hv hm, go_strict_text hw hn, go_precedence hv hw]

end GoText

section GoPins

theorem go_satisfies_iff (v r : Str) : Go.satisfies v r = true ↔ GoExtends v r := by
  unfold Go.satisfies GoExtends
  rw [Bool.or_eq_true, beq_iff_eq, Bool.and_eq_true, List.isPrefixOf_iff_prefix]
  constructor
  · rintro (same | ⟨⟨suffix, rfl⟩, next⟩)
    · exact .inl same
    · rw [List.drop_left] at next
      cases suffix with
      | nil => exact .inl (List.append_nil _)
      | cons c rest => exact .inr ⟨c, rest, rfl, by simpa [or_assoc] using next⟩
  · rintro (same | ⟨c, rest, rfl, next⟩)
    · exact .inl same
    · exact .inr ⟨List.prefix_append .., by rw [List.drop_left]; simpa [or_assoc] using next⟩

/-- Two digit runs that each end before a non-digit are the same run. -/
theorem go_digit_run {a b x y : Str} (ha : ∀ c ∈ a, c.isDigit = true)
    (hb : ∀ c ∈ b, c.isDigit = true) (hx : ∀ c, x.head? = some c → c.isDigit = false)
    (hy : ∀ c, y.head? = some c → c.isDigit = false) (h : a ++ x = b ++ y) : a = b ∧ x = y := by
  have run : ∀ {a x : Str}, (∀ c ∈ a, c.isDigit = true) →
      (∀ c, x.head? = some c → c.isDigit = false) → (a ++ x).takeWhile Char.isDigit = a := by
    intro a x ha hx
    rw [List.takeWhile_append_of_pos ha]
    cases x with
    | nil => simp
    | cons c cs => simp [hx c rfl]
  have same : a = b := by rw [← run ha hx, h, run hb hy]
  subst same
  exact ⟨rfl, List.append_cancel_left h⟩

theorem go_release_text {v : GoText} (h : v.pre = []) :
    v.text = 'v' :: Deps.Spec.dotted v.major v.minor v.patch := by
  simp [go_text_eq, goBody, h]

theorem go_release_injective {v w : GoText} (hv : v.Canonical) (hw : w.Canonical)
    (rv : v.pre = []) (rw' : w.pre = []) (h : v.text = w.text) : v = w := by
  rw [go_release_text rv, go_release_text rw'] at h
  have split := congrArg (splitOnP (· == '.')) (List.cons.inj h).2
  rw [go_split_dotted hv.1.1 hv.2.1.1 hv.2.2.1.1,
    go_split_dotted hw.1.1 hw.2.1.1 hw.2.2.1.1] at split
  cases v
  cases w
  simp_all

/-- No canonical release continues another with a separator. -/
theorem go_release_not_extended {v w : GoText} {c : Char} {rest : Str} (hv : v.Canonical)
    (hw : w.Canonical) (rv : v.pre = []) (rw' : w.pre = []) (sep : c = '.' ∨ c = '-' ∨ c = '+') :
    v.text ≠ w.text ++ c :: rest := by
  intro h
  rw [go_release_text rv, go_release_text rw', List.cons_append] at h
  have h := (List.cons.inj h).2
  simp only [Deps.Spec.dotted, List.append_assoc, List.cons_append] at h
  have dot : ∀ (t : Str) c, ('.' :: t).head? = some c → c.isDigit = false := by
    intro t c hc
    cases hc
    decide
  obtain ⟨_, h⟩ := go_digit_run (go_numeral_digits hv.1.1) (go_numeral_digits hw.1.1)
    (dot _) (dot _) h
  obtain ⟨_, h⟩ := go_digit_run (go_numeral_digits hv.2.1.1) (go_numeral_digits hw.2.1.1)
    (dot _) (dot _) (List.cons.inj h).2
  have other : ∀ d, (c :: rest).head? = some d → d.isDigit = false := by
    intro d hd
    cases hd
    rcases sep with rfl | rfl | rfl <;> decide
  have h : v.patch ++ [] = w.patch ++ c :: rest := by
    rw [List.append_nil]
    exact (List.cons.inj h).2
  obtain ⟨_, h⟩ := go_digit_run (go_numeral_digits hv.2.2.1.1) (go_numeral_digits hw.2.2.1.1)
    (by simp) other h
  cases h

theorem go_release_satisfies {v w : GoText} {m : Str} (hv : v.Canonical) (hw : w.Canonical)
    (rv : v.pre = []) (rw' : w.pre = []) (hm : GoMarker m) :
    Go.satisfies (v.text ++ m) (w.text ++ m) = true ↔ v = w := by
  rw [go_satisfies_iff]
  constructor
  · rintro (same | ⟨c, rest, longer, sep⟩)
    · exact go_release_injective hv hw rv rw' (List.append_cancel_right same)
    · rcases hm with rfl | rfl
      · rw [List.append_nil, List.append_nil] at longer
        exact absurd longer (go_release_not_extended hv hw rv rw' sep)
      · have run : ∀ {u : GoText} (t : Str), u.Canonical →
            (u.text ++ (Go.incompatible ++ t)).takeWhile (· != '+') = u.text := by
          intro u t hu
          have head : (Go.incompatible ++ t).takeWhile (· != '+') = [] := rfl
          rw [List.takeWhile_append_of_pos
            fun c hc => bne_iff_ne.mpr (go_text_no_plus hu c hc), head, List.append_nil]
        have text : v.text = w.text := by
          have left := run (u := v) [] hv
          rw [List.append_nil] at left
          rw [longer, List.append_assoc, run _ hw] at left
          exact left.symm
        rw [text] at longer
        have lengths := congrArg List.length longer
        simp only [List.length_append, List.length_cons] at lengths
        omega
  · rintro rfl
    exact .inl rfl

theorem go_text_marker_no_dash {v : GoText} {m : Str} (h : v.Canonical) (release : v.pre = [])
    (hm : GoMarker m) : ∀ c ∈ v.text ++ m, c ≠ '-' := by
  intro c hc
  rcases List.mem_append.mp hc with hc | hc
  · rw [go_release_text release] at hc
    rcases List.mem_cons.mp hc with rfl | hc
    · decide
    rcases go_dotted_plain h.1.1 h.2.1.1 h.2.2.1.1 c hc with d | rfl
    · exact digit_ne d (by decide)
    · decide
  · exact go_marker_no_dash hm c hc

theorem go_release_compiles {w : GoText} {m : Str} (h : w.Canonical) (release : w.pre = [])
    (hm : GoMarker m) : Go.compiles (w.text ++ m) = true := by
  simp [Go.compiles, go_not_pseudo (go_text_marker_no_dash h release hm), go_strict_text h hm]

/-- A shorthand has one or two numbers, so it does not parse. -/
theorem go_shorthand {major minor : Str} (hM : GoNumeral major) (hm : GoNumeral minor) :
    Go.strictSemver ('v' :: major) = none ∧
      Go.strictSemver ('v' :: major ++ '.' :: minor) = none := by
  have rejected : ∀ s : Str, (∀ c ∈ s, c.isDigit = true ∨ c = '.') →
      (∀ a b c, (splitOnP (· == '.') s).mapM Semver.numericIdentifier ≠ some [a, b, c]) →
      Go.strictSemver ('v' :: s) = none := by
    intro s chars short
    have free : ∀ x : Char, x.isDigit = false → x ≠ '.' → x ≠ 'v' → ∀ c ∈ 'v' :: s, c ≠ x := by
      intro x digit dot v c hc
      rcases List.mem_cons.mp hc with rfl | hc
      · exact v.symm
      rcases chars c hc with d | rfl
      · exact digit_ne d digit
      · exact dot.symm
    have marker : Go.incompatible.isSuffixOf ('v' :: s) = false := by
      cases e : Go.incompatible.isSuffixOf ('v' :: s) with
      | false => rfl
      | true =>
        have mem : '+' ∈ 'v' :: s := (List.isSuffixOf_iff_suffix.mp e).subset (by decide)
        exact absurd rfl (free '+' (by decide) (by decide) (by decide) _ mem)
    have plus : splitOnce '+' s = none := splitOnce_none fun c hc =>
      free '+' (by decide) (by decide) (by decide) c (List.mem_cons_of_mem _ hc)
    have dash : splitOnce '-' s = none := splitOnce_none fun c hc =>
      free '-' (by decide) (by decide) (by decide) c (List.mem_cons_of_mem _ hc)
    have parsed : Semver.parse s = none := by
      unfold Semver.parse
      simp only [plus, dash, Option.map_none, Option.all_none, Bool.not_true, Bool.false_eq_true,
        ite_false]
    simp [Go.strictSemver, marker, parsed]
  have numberM := go_numeral_digits hM.1
  have numberm := go_numeral_digits hm.1
  constructor
  · refine rejected major (fun c hc => .inl (numberM c hc)) fun a b c => ?_
    rw [splitOnP_none (p := (· == '.')) (go_digit_no_dot hM.1)]
    simp [List.mapM_cons, go_numericIdentifier hM]
  · rw [List.cons_append]
    refine rejected _ (fun c hc => ?_) fun a b c => ?_
    · rcases List.mem_append.mp hc with hc | hc
      · exact .inl (numberM c hc)
      rcases List.mem_cons.mp hc with rfl | hc
      · exact .inr rfl
      · exact .inl (numberm c hc)
    · rw [splitOnP_first (p := (· == '.')) (go_digit_no_dot hM.1) rfl,
        splitOnP_none (p := (· == '.')) (go_digit_no_dot hm.1)]
      simp [List.mapM_cons, go_numericIdentifier hM, go_numericIdentifier hm]

end GoPins

section GoPseudo

theorem go_decimal_of_digit {c : Char} (h : c.isDigit = true) : Go.isDecimal c = true := by
  have bounds := digit_bounds h
  refine List.any_eq_true.mpr ⟨(48, 57), List.mem_cons_self .., ?_⟩
  simp [bounds]

theorem go_dropRun {p : Char → Bool} {sep : Char} {a b : Str} (ne : a ≠ [])
    (run : ∀ c ∈ a, p c = true) (stop : p sep = false) :
    Go.dropRun p sep (a ++ sep :: b) = some b := by
  have taken : (a ++ sep :: b).takeWhile p = a := by
    rw [List.takeWhile_append_of_pos run, List.takeWhile_cons_of_neg (by simp [stop]),
      List.append_nil]
  have dropped : (a ++ sep :: b).dropWhile p = sep :: b := by
    rw [List.dropWhile_append_of_pos run, List.dropWhile_cons_of_neg (by simp [stop])]
  simp [Go.dropRun, taken, dropped, ne]

theorem go_stamp_revision {stamp revision m : Str} (hs : GoStamp stamp) (hr : GoRevision revision)
    (hm : GoMarker m) : Go.isStampAndRevision (stamp ++ '-' :: revision ++ m) = true := by
  have taken : (stamp ++ '-' :: (revision ++ m)).take 14 = stamp := by
    rw [← hs.1, List.take_left]
  have dropped : (stamp ++ '-' :: (revision ++ m)).drop 14 = '-' :: (revision ++ m) := by
    rw [← hs.1, List.drop_left]
  have decimal : stamp.all Go.isDecimal = true := List.all_eq_true.mpr fun c hc =>
    go_decimal_of_digit (go_numeral_digits hs.2 c hc)
  have stop : m.takeWhile Char.isAlphanum = [] ∧ m.dropWhile Char.isAlphanum = m := by
    rcases hm with rfl | rfl <;> decide
  have run : (revision ++ m).takeWhile Char.isAlphanum = revision := by
    rw [List.takeWhile_append_of_pos hr.2, stop.1, List.append_nil]
  have rest : (revision ++ m).dropWhile Char.isAlphanum = m := by
    rw [List.dropWhile_append_of_pos hr.2, stop.2]
  unfold Go.isStampAndRevision
  rw [List.append_assoc, List.cons_append, taken, dropped]
  simp only [hs.1, decimal, run, rest, decide_true, Bool.true_and, Bool.and_eq_true,
    Bool.not_eq_true', List.isEmpty_eq_false_iff]
  refine ⟨hr.1, ?_⟩
  rcases hm with rfl | rfl <;> decide

theorem go_segments_stamp {q t : Str} (free : ∀ c ∈ q, c ≠ '+') (h : Go.isZeroStamp t = true) :
    Go.isSegmentsZeroStamp (q ++ '.' :: t) = true := by
  induction q with
  | nil => simp [Go.isSegmentsZeroStamp, h]
  | cons c cs ih =>
    have other : (c != '+') = true := bne_iff_ne.mpr (free c (List.mem_cons_self ..))
    simp [Go.isSegmentsZeroStamp, other, ih fun x hx => free x (List.mem_cons_of_mem _ hx)]

theorem go_join_zero {base : List Str} (ne : base ≠ []) (last : Str) :
    List.intercalate ['.'] (base ++ [['0'], last]) =
      List.intercalate ['.'] base ++ '.' :: '0' :: '.' :: last := by
  induction base with
  | nil => exact absurd rfl ne
  | cons a r ih =>
    cases r with
    | nil => simp [List.intercalate, List.intersperse]
    | cons b r =>
      have ih := ih (List.cons_ne_nil _ _)
      rw [List.cons_append, List.cons_append, go_join_cons, ← List.cons_append, ih,
        go_join_cons]
      simp

theorem go_pseudo_text {v : GoText} {stamp revision m : Str} (h : v.Canonical)
    (hs : GoStamp stamp) (hr : GoRevision revision) (form : GoPseudoForm v stamp revision)
    (hm : GoMarker m) : Go.isPseudoVersion (v.text ++ m) = true := by
  have major := numeric_mem h.1.1
  have minor := numeric_mem h.2.1.1
  have patch := numeric_mem h.2.2.1.1
  have nonempty : v.pre ≠ [] := by
    rcases form with ⟨_, _, e⟩ | ⟨base, e⟩ <;> simp [e]
  have text : v.text ++ m = 'v' :: (v.major ++ '.' :: (v.minor ++ '.' :: (v.patch ++
      '-' :: (List.intercalate ['.'] v.pre ++ m)))) := by
    simp [go_text_eq, goBody, Deps.Spec.dotted, nonempty]
  have first : Go.dropRun Char.isDigit '.' (v.major ++ '.' :: (v.minor ++ '.' :: (v.patch ++
      '-' :: (List.intercalate ['.'] v.pre ++ m)))) =
        some (v.minor ++ '.' :: (v.patch ++ '-' :: (List.intercalate ['.'] v.pre ++ m))) :=
    go_dropRun major.1 major.2 (by decide)
  rw [text]
  unfold Go.isPseudoVersion
  simp only [first]
  have stamped := go_stamp_revision hs hr hm
  have second : Go.dropRun Go.isDecimal '.' (v.minor ++ '.' :: (v.patch ++
      '-' :: (List.intercalate ['.'] v.pre ++ m))) =
        some (v.patch ++ '-' :: (List.intercalate ['.'] v.pre ++ m)) :=
    go_dropRun minor.1 (fun c hc => go_decimal_of_digit (minor.2 c hc)) (by decide)
  have third : Go.dropRun Go.isDecimal '-' (v.patch ++
      '-' :: (List.intercalate ['.'] v.pre ++ m)) = some (List.intercalate ['.'] v.pre ++ m) :=
    go_dropRun patch.1 (fun c hc => go_decimal_of_digit (patch.2 c hc)) (by decide)
  rw [second, Option.bind_some, third, Option.any_some]
  apply Bool.or_eq_true_iff.mpr
  rcases form with ⟨zeroMinor, zeroPatch, only⟩ | ⟨base, split⟩
  · left
    rw [zeroMinor, zeroPatch, only, go_join_one]
    exact stamped
  · right
    apply Bool.or_eq_true_iff.mpr
    have zero : Go.isZeroStamp ('0' :: '.' :: (stamp ++ '-' :: revision ++ m)) = true := stamped
    cases base with
    | nil =>
      left
      rw [split, List.nil_append, go_join_cons, go_join_one]
      simpa using zero
    | cons a r =>
      right
      have free : ∀ c ∈ List.intercalate ['.'] (a :: r), c ≠ '+' := by
        intro c hc
        rcases go_mem_join hc with rfl | ⟨id, mem, inId⟩
        · decide
        have identifier : GoIdentifier id :=
          h.2.2.2 id (split ▸ List.mem_append_left _ mem)
        rcases identifier.2.1 c inId with a | rfl
        · rintro rfl
          exact absurd a (by decide)
        · decide
      rw [split, go_join_zero (List.cons_ne_nil _ _), List.append_assoc]
      exact go_segments_stamp free zero

theorem go_lex_snoc (base : List Str) (s t : Str) :
    lexCmp goIdentifierPrecedence (base ++ [s]) (base ++ [t]) = goIdentifierPrecedence s t := by
  have refl : ∀ x, goIdentifierPrecedence x x = .eq := by
    intro x
    unfold goIdentifierPrecedence
    cases isNumeric x <;> simp only
    · exact total_str.refl x
    · exact Nat.compare_eq_eq.mpr rfl
  induction base with
  | nil => simp [lexCmp]
  | cons a r ih => simp [lexCmp, refl, ih]

theorem go_cmpStr_append {a b : Str} (x y : Str) (h : a.length = b.length) :
    cmpStr (a ++ x) (b ++ y) = (cmpStr a b).then (cmpStr x y) := by
  induction a generalizing b with
  | nil =>
    cases b with
    | nil => rfl
    | cons d ds => cases h
  | cons c cs ih =>
    cases b with
    | nil => cases h
    | cons d ds =>
      have step : ∀ (s t : Str), cmpStr (c :: s) (d :: t) =
          (compare c.toNat d.toNat).then (cmpStr s t) := fun _ _ => rfl
      rw [List.cons_append, List.cons_append, step, step, ih (by simpa using h),
        Ordering.then_assoc]

end GoPseudo

theorem goDenotation : Deps.Spec.goDenotation := by
  intro r v ⟨recognised, _⟩
  refine ⟨go_satisfies_iff v r, ?_, ?_, ?_⟩
  · have unparsed : Go.tryCompare r r = none ↔ Go.strictSemver r = none := by
      unfold Go.tryCompare
      cases Go.strictSemver r <;> simp
    unfold Go.compiledMatches Go.compiles
    rw [unparsed]
    cases Go.isPseudoVersion r <;> cases Go.strictSemver r <;> simp
  · intro b h
    unfold Go.compiledMatches at h
    split at h
    · exact (Option.some.inj h).symm
    · cases h
  · have keep : ∀ {p : Char → Bool} {s : Str}, '^' ∈ s → p '^' = false → '^' ∈ s.dropWhile p := by
      intro p s mem stop
      rw [← List.takeWhile_append_dropWhile (p := p) (l := s)] at mem
      rcases List.mem_append.mp mem with mem | mem
      · have := List.all_eq_true.mp (List.all_takeWhile (p := p) (l := s)) _ mem
        rw [stop] at this
        cases this
      · exact mem
    refine heuristicWithoutCaret .leftmostNonZero Go.satisfies r v fun caret => ?_
    have trimmed : '^' ∈ trim r := by
      have space : isSpace '^' = false := by decide
      exact List.mem_reverse.mpr (keep (List.mem_reverse.mpr (keep caret space)) space)
    unfold Go.recognised at recognised
    split at recognised
    · rename_i rest whole
      rw [whole] at trimmed
      have tokens := List.all_eq_true.mp (Bool.and_eq_true_iff.mp recognised).2
      rcases List.mem_cons.mp trimmed with other | mem
      · exact absurd other (by decide)
      · exact absurd (tokens _ mem) (by decide)
    · cases recognised

theorem goDocumentedForms : Deps.Spec.goDocumentedForms := by
  refine ⟨fun v m hv hm => go_recognised_text hv hm, ?_, ?_, ?_, ?_, ?_⟩
  · intro v w m hv hw rv rw' hm
    refine ⟨go_release_satisfies hv hw rv rw' hm, ?_⟩
    simp [Go.compiledMatches, go_release_compiles hw rw' hm]
  · intro v w m n hv hw hm hn
    exact go_tryCompare_text hv hw hm hn
  · intro x major minor hM hm
    have short := go_shorthand hM hm
    have long := short.2
    rw [List.cons_append] at long
    constructor <;> simp [Go.compiledMatches, Go.compiles, short.1, long]
  · intro x v stamp revision m hv hs hr form hm
    simp [Go.compiledMatches, Go.compiles, go_pseudo_text hv hs hr form hm]
  · intro v w stamp stamp' revision revision' base hv hw hs hs' _ _ major minor patch pv pw lt
    have order := go_tryCompare_text hv hw (.inl rfl) (.inl rfl)
    rw [List.append_nil, List.append_nil] at order
    have alnum : ∀ s r : Str, isNumeric (s ++ '-' :: r) = false := by
      intro s r
      cases e : isNumeric (s ++ '-' :: r) with
      | false => rfl
      | true =>
        exact absurd (go_numeral_digits e '-' (List.mem_append_right _ (List.mem_cons_self ..)))
          (by decide)
    have last : goIdentifierPrecedence (stamp ++ '-' :: revision)
        (stamp' ++ '-' :: revision') = .lt := by
      unfold goIdentifierPrecedence
      rw [alnum, alnum]
      simp only
      rw [go_cmpStr_append _ _ (hs.1.trans hs'.1.symm), lt]
      rfl
    have pre : goPreReleasePrecedence v.pre w.pre = .lt := by
      have lex := go_lex_snoc base (stamp ++ '-' :: revision) (stamp' ++ '-' :: revision')
      rw [last, ← pv, ← pw] at lex
      have nv : v.pre ≠ [] := by simp [pv]
      have nw : w.pre ≠ [] := by simp [pw]
      revert lex nv nw
      cases v.pre <;> cases w.pre <;> intro lex nv nw
      · exact absurd rfl nv
      · exact absurd rfl nv
      · exact absurd rfl nw
      · exact lex
    rw [order]
    simp only [goPrecedence, major, minor, patch, pre]
    simp

end Deps.Proofs
