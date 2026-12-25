import Deps.Spec.Swift
import Deps.Proofs.Semver

/-!
# Proofs for `Deps.Spec.Swift`
-/

namespace Deps.Proofs

open Deps.Model Deps.Model.Semver Deps.Model.Swift Deps.Spec

/-! ### The formatter's order -/

section Order

/-- VORD-010, the formatter's order. -/
theorem swiftTotalPreorder : Deps.Spec.swiftTotalPreorder := by
  refine ⟨fun a b => ?_, ?_, fun a b h => ?_⟩
  · unfold tryCompare
    cases parseTag a <;> cases parseTag b <;> simp
  · have same : (fun a b : SwiftVersionText => (tryCompare a.val b.val).getD .eq) =
        fun a b =>
          cmpVersion ((parseTag a.val).get a.property) ((parseTag b.val).get b.property) := by
      funext a b
      obtain ⟨x, hx⟩ := Option.isSome_iff_exists.mp a.property
      obtain ⟨y, hy⟩ := Option.isSome_iff_exists.mp b.property
      simp [tryCompare, hx, hy]
    rw [same]
    exact total_comap total_semver fun a : SwiftVersionText => (parseTag a.val).get a.property
  · have stripped : parseTag a = Semver.parse a := by
      cases a with
      | nil => rfl
      | cons c cs =>
        have other : c ≠ 'v' := fun e => h (by simp [e])
        unfold parseTag
        split
        · next heq => exact absurd (List.cons.inj heq).1 other
        · rfl
    unfold tryCompare
    rw [stripped]
    rfl

end Order

/-! ### `str::split` and `str::parse` -/

section Pieces

theorem swift_splitOnP_eq (p : Char → Bool) (s : Str) :
    splitOnP p s = s.takeWhile (fun c => !p c) ::
      (match s.dropWhile (fun c => !p c) with
        | [] => []
        | _ :: rest => splitOnP p rest) := by
  induction s with
  | nil => rfl
  | cons c cs ih =>
    cases h : p c
    · simp only [splitOnP, h, Bool.false_eq_true, ite_false, List.takeWhile_cons,
        List.dropWhile_cons, Bool.not_false, ite_true]
      rw [ih]
    · simp [splitOnP, h]

theorem swift_firstPiece (v : Str) :
    (splitOnP (· == '.') v).head? = some (swiftMajorText v) := by
  rw [swift_splitOnP_eq]
  rfl

theorem swift_majorPiece (v : Str) :
    (splitOnP (· == '.') v)[0]?.getD ['0'] = swiftMajorText v := by
  rw [swift_splitOnP_eq]
  simp [swiftMajorText, bne]

theorem swift_minorPiece (v : Str) :
    (splitOnP (· == '.') v)[1]?.getD ['0'] = swiftMinorText v := by
  have same : (fun c : Char => !(c == '.')) = fun c => c != '.' := rfl
  rw [swift_splitOnP_eq, same]
  unfold swiftMinorText
  split
  · next h => simp [h]
  · next d rest h =>
    simp only [h, List.getElem?_cons_succ]
    rw [← List.head?_eq_getElem?, swift_firstPiece]
    rfl

theorem swift_parseU64_lt {s : Str} {n : Nat} (h : parseU64 s = some n) :
    n < 18446744073709551616 := by
  unfold parseU64 at h
  split at h
  · next c =>
    simp only [Bool.and_eq_true, decide_eq_true_eq] at c
    cases h
    exact c.2
  · simp at h

theorem swift_parseU64Plus_lt {s : Str} {n : Nat} (h : Heuristic.parseU64Plus s = some n) :
    n < 18446744073709551616 := by
  unfold Heuristic.parseU64Plus at h
  split at h <;> exact swift_parseU64_lt h

theorem swift_nextMajor_eq (v : Str) :
    nextMajor v = (Heuristic.parseU64Plus (swiftMajorText v)).bind Heuristic.increment := by
  unfold nextMajor
  rw [swift_firstPiece]
  rfl

end Pieces

/-- VORD-012, `next_major`. -/
theorem swiftNextMajorNoOverflow : Deps.Spec.swiftNextMajorNoOverflow := by
  intro version major
  have eq : nextMajor version = major.bind Heuristic.increment := swift_nextMajor_eq version
  rw [eq]
  cases h : major with
  | none => simp
  | some n =>
    have small : n < 18446744073709551616 := swift_parseU64Plus_lt h
    simp only [Option.bind_some, Heuristic.increment]
    refine ⟨?_, fun bound hb => ?_⟩
    · split <;> simp <;> omega
    · split at hb
      · cases hb
        exact ⟨n, rfl, rfl, by assumption⟩
      · simp at hb

/-- VORD-012, `next_minor`. -/
theorem swiftNextMinorNoOverflow : Deps.Spec.swiftNextMinorNoOverflow := by
  intro major minor first second
  cases hf : first with
  | none =>
    have hf' : Heuristic.parseU64Plus major = none := hf
    simp [nextMinor, hf']
  | some M =>
    have hf' : Heuristic.parseU64Plus major = some M := hf
    cases hs : second with
    | none =>
      have hs' : Heuristic.parseU64Plus minor = none := hs
      simp [nextMinor, hf', hs']
    | some m =>
      have hs' : Heuristic.parseU64Plus minor = some m := hs
      have small : m < 18446744073709551616 := swift_parseU64Plus_lt hs'
      by_cases fits : m + 1 < 18446744073709551616
      · have inc : Heuristic.increment m = some (m + 1) := by simp [Heuristic.increment, fits]
        have notMax : m ≠ 18446744073709551615 := by omega
        have value : nextMinor major minor =
            some ((toString M).toList ++ '.' :: (toString (m + 1)).toList ++ ".0".toList) := by
          simp [nextMinor, hf', hs', inc]
        rw [value]
        refine ⟨by simp [notMax], fun upper h => ?_⟩
        exact ⟨M, m, rfl, rfl, fits, (Option.some.inj h).symm⟩
      · have inc : Heuristic.increment m = none := by simp [Heuristic.increment, fits]
        have isMax : m = 18446744073709551615 := by omega
        have value : nextMinor major minor = none := by simp [nextMinor, hf', hs', inc]
        rw [value]
        exact ⟨by simp [isMax], fun upper h => by simp at h⟩

/-- VORD-012, the requirement text. -/
theorem swiftBoundRequirement : Deps.Spec.swiftBoundRequirement := by
  intro lower ignored floor major
  have minor : minorBound lower =
      nextMinor (swiftMajorText lower) (swiftMinorText lower) := by
    simp only [minorBound, swift_majorPiece, swift_minorPiece]
  refine ⟨fun form hform => ⟨fun none => ?_, fun bound some => ⟨?_, ?_⟩⟩, fun none => ?_,
    fun upper some => ?_⟩
  · rcases hform with rfl | rfl <;> simp [boundRequirement, majorBound, none, boundedReq, floor]
  · obtain ⟨component, parsed, rfl, _⟩ :=
      (Deps.Proofs.swiftNextMajorNoOverflow lower).2 bound some
    simp [major, parsed]
  · rcases hform with rfl | rfl <;>
      simp [boundRequirement, majorBound, some, boundedReq, floor, List.append_assoc]
  · simp [boundRequirement, minor, none, boundedReq, floor]
  · simp [boundRequirement, minor, some, boundedReq, floor, List.append_assoc]

/-! ### `VersionReq` parsing and matching -/

section Matching

/-- What `semver` guarantees about a parsed comparator. -/
def SwiftWellFormed (c : Comparator) : Prop :=
  (c.minor = none → c.patch = none) ∧ (c.patch = none → c.pre = [])

theorem swift_parsePart_none {s t : Str} (h : parsePart s = some (none, false, t)) : t = s := by
  unfold parsePart at h
  split at h
  · split at h
    · simp at h
    · simp at h
  · simp at h
  · simp only [Option.some.injEq, Prod.mk.injEq, true_and] at h
    exact h.symm

theorem swift_parsePre_none {s t : Str} {pre : List Str} (h : parsePre none s = some (pre, t)) :
    pre = [] := by
  unfold parsePre at h
  split at h <;> simp_all

theorem swift_parseComparator_wellFormed {s t : Str} {c : Comparator}
    (h : parseComparator s = some (c, t)) : SwiftWellFormed c := by
  unfold parseComparator at h
  obtain ⟨op, text, hop⟩ : ∃ op text, parseOp s = (op, text) := ⟨_, _, rfl⟩
  simp only [hop, Option.bind_eq_bind, Option.bind_eq_some_iff] at h
  obtain ⟨⟨major, afterMajor⟩, -, ⟨minor, minorWild, afterMinor⟩, hminor,
    ⟨patch, patchWild, afterPatch⟩, hpatch, h⟩ := h
  simp only at hminor hpatch h
  split at h
  · simp at h
  · next guard =>
    simp only [Option.bind_eq_some_iff] at h
    obtain ⟨⟨pre, afterPre⟩, hpre, afterBuild, -, h⟩ := h
    simp only [Option.some.injEq, Prod.mk.injEq] at h
    obtain ⟨rfl, -⟩ := h
    refine ⟨fun noMinor => ?_, fun noPatch => ?_⟩
    · simp only at noMinor ⊢
      subst noMinor
      cases minorWild
      · have same := swift_parsePart_none hminor
        subst same
        rw [hminor] at hpatch
        simp only [Option.some.injEq, Prod.mk.injEq] at hpatch
        exact hpatch.1.symm
      · cases patch with
        | none => rfl
        | some p => simp at guard
    · simp only at noPatch ⊢
      subst noPatch
      exact swift_parsePre_none hpre

theorem swift_parseComparators_spec {fuel : Nat} {s : Str} {cs : List Comparator}
    (h : parseComparators fuel s = some cs) :
    cs.length ≤ fuel ∧ ∀ c ∈ cs, SwiftWellFormed c := by
  induction fuel generalizing s cs with
  | zero => simp [parseComparators] at h
  | succ fuel ih =>
    unfold parseComparators at h
    split at h
    · next c found =>
      cases h
      simpa using swift_parseComparator_wellFormed found
    · next c rest found =>
      simp only [Option.map_eq_some_iff] at h
      obtain ⟨others, hothers, rfl⟩ := h
      obtain ⟨len, wf⟩ := ih hothers
      refine ⟨by simpa using len, fun d hd => ?_⟩
      rcases List.mem_cons.mp hd with rfl | hd
      · exact swift_parseComparator_wellFormed found
      · exact wf d hd
    · simp at h

theorem swift_parseReq_spec {r : Str} {cs : List Comparator} (h : parseReq r = some cs) :
    cs.length ≤ 32 ∧ ∀ c ∈ cs, SwiftWellFormed c := by
  unfold parseReq at h
  split at h
  · simp at h
  · split at h
    · split at h
      · cases h; simp
      · simp at h
    · exact swift_parseComparators_spec h

theorem swift_matchesExact_iff {c : Comparator} (wf : SwiftWellFormed c) (v : Version) :
    matchesExact c v = true ↔ swiftCoreCmp v c = .eq ∧ v.pre = c.pre := by
  unfold matchesExact swiftCoreCmp
  cases hm : c.minor with
  | none =>
    simp [wf.1 hm]
  | some minor =>
    cases c.patch <;> simp [Ordering.then_eq_eq, and_assoc]

theorem swift_matchesGreater_iff {c : Comparator} (wf : SwiftWellFormed c) (v : Version) :
    matchesGreater c v = true ↔ swiftCoreCmp v c = .gt ∨
      (c.patch.isSome = true ∧ swiftCoreCmp v c = .eq ∧ cmpPre v.pre c.pre = .gt) := by
  unfold matchesGreater swiftCoreCmp
  cases hm : c.minor with
  | none => by_cases hM : v.major = c.major <;> simp [hM, wf.1 hm, Nat.compare_eq_gt]
  | some minor =>
    cases c.patch with
    | none =>
      by_cases hM : v.major = c.major <;> by_cases hmin : v.minor = minor <;>
        simp [hM, hmin, Ordering.then_eq_gt, Nat.compare_eq_gt]
    | some patch =>
      by_cases hM : v.major = c.major <;> by_cases hmin : v.minor = minor <;>
        by_cases hpat : v.patch = patch <;>
        simp [hM, hmin, hpat, Ordering.then_eq_gt, Ordering.then_eq_eq, Nat.compare_eq_gt]

theorem swift_matchesLess_iff {c : Comparator} (wf : SwiftWellFormed c) (v : Version) :
    matchesLess c v = true ↔ swiftCoreCmp v c = .lt ∨
      (c.patch.isSome = true ∧ swiftCoreCmp v c = .eq ∧ cmpPre v.pre c.pre = .lt) := by
  unfold matchesLess swiftCoreCmp
  cases hm : c.minor with
  | none => by_cases hM : v.major = c.major <;> simp [hM, wf.1 hm, Nat.compare_eq_lt]
  | some minor =>
    cases c.patch with
    | none =>
      by_cases hM : v.major = c.major <;> by_cases hmin : v.minor = minor <;>
        simp [hM, hmin, Ordering.then_eq_lt, Nat.compare_eq_lt]
    | some patch =>
      by_cases hM : v.major = c.major <;> by_cases hmin : v.minor = minor <;>
        by_cases hpat : v.patch = patch <;>
        simp [hM, hmin, hpat, Ordering.then_eq_lt, Ordering.then_eq_eq, Nat.compare_eq_lt]

theorem swift_then_ne_lt (a b : Ordering) :
    a.then b ≠ .lt ↔ a = .gt ∨ (a = .eq ∧ b ≠ .lt) := by
  cases a <;> simp [Ordering.then]

theorem swift_atLeast_iff (v : Version) (M m p : Nat) (pre : List Str) (build : Str) :
    cmpVersion v ⟨M, m, p, pre, build⟩ ≠ .lt ↔
      M < v.major ∨ (v.major = M ∧ (m < v.minor ∨ (v.minor = m ∧
        (p < v.patch ∨ (v.patch = p ∧ cmpPre v.pre pre ≠ .lt))))) := by
  simp only [cmpVersion, swift_then_ne_lt, Nat.compare_eq_gt, Nat.compare_eq_eq]

theorem swift_cmpPre_release (pre : List Str) : cmpPre pre [] ≠ .lt ↔ pre = [] := by
  cases pre <;> simp [cmpPre]

theorem swift_matchesImpl_iff {c : Comparator} (wf : SwiftWellFormed c) (v : Version) :
    matchesImpl c v = true ↔ InSwiftComparator v c := by
  have exactly := swift_matchesExact_iff wf v
  have above := swift_matchesGreater_iff wf v
  have below := swift_matchesLess_iff wf v
  unfold matchesImpl InSwiftComparator
  cases hop : c.op with
  | exact => exact exactly
  | wildcard => exact exactly
  | greater => exact above
  | greaterEq => simp only [Bool.or_eq_true, exactly, above]
  | less => exact below
  | lessEq => simp only [Bool.or_eq_true, exactly, below]
  | tilde =>
    obtain ⟨op, M, minor, patch, pre⟩ := c
    cases minor with
    | none =>
      have hp : patch = none := wf.1 rfl
      have hpre : pre = [] := wf.2 hp
      subst hp hpre
      have rel := swift_cmpPre_release v.pre
      by_cases hM : v.major = M <;>
        simp_all [matchesTilde, swiftCoreCmp]
    | some m =>
      cases patch with
      | none =>
        have hpre : pre = [] := wf.2 rfl
        subst hpre
        have rel := swift_cmpPre_release v.pre
        by_cases hM : v.major = M <;> by_cases hm : v.minor = m <;>
          simp_all [matchesTilde, swiftCoreCmp, Ordering.then_eq_eq]
      | some p =>
        simp only [swift_atLeast_iff]
        by_cases hM : v.major = M
        · by_cases hm : v.minor = m
          · by_cases hp : v.patch = p
            · simp [matchesTilde, hM, hm, hp]
            · simp [matchesTilde, hM, hm, hp]
          · have hm' : m ≠ v.minor := Ne.symm hm
            simp [matchesTilde, hM, hm, hm']
        · simp [matchesTilde, hM]
  | caret =>
    obtain ⟨op, M, minor, patch, pre⟩ := c
    cases minor with
    | none =>
      by_cases hM : v.major = M <;> simp [matchesCaret, hM]
    | some m =>
      cases patch with
      | none =>
        by_cases hM : v.major = M
        · by_cases hz : M = 0
          · subst hz
            simp [matchesCaret, hM]
            omega
          · have pos : 0 < M := Nat.pos_of_ne_zero hz
            simp [matchesCaret, hM, hz, pos]
        · simp [matchesCaret, hM]
      | some p =>
        simp only [swift_atLeast_iff]
        by_cases hM : v.major = M
        · have pre' : (cmpPre v.pre pre != .lt) = true ↔ cmpPre v.pre pre ≠ .lt := by simp
          by_cases hz : M = 0
          · by_cases hmz : m = 0
            · subst hz hmz
              by_cases hm : v.minor = 0
              · by_cases hp : v.patch = p
                · simp [matchesCaret, hM, hm, hp]
                · simp [matchesCaret, hM, hm, hp]
              · simp [matchesCaret, hM, hm]
            · have mpos : 0 < m := Nat.pos_of_ne_zero hmz
              subst hz
              by_cases hm : v.minor = m
              · by_cases hp : v.patch = p
                · simp [matchesCaret, hM, hm, hp, hmz, mpos]
                · simp [matchesCaret, hM, hm, hp, hmz, mpos]
              · simp [matchesCaret, hM, hm, hmz, mpos]
          · have pos : 0 < M := Nat.pos_of_ne_zero hz
            by_cases hm : v.minor = m
            · by_cases hp : v.patch = p
              · simp [matchesCaret, hM, hm, hp, hz, pos]
              · simp [matchesCaret, hM, hm, hp, hz, pos]
            · have hm' : m ≠ v.minor := Ne.symm hm
              simp [matchesCaret, hM, hm, hz, pos]
        · simp [matchesCaret, hM]

theorem swift_preCompatible_iff (c : Comparator) (v : Version) :
    preCompatible c v = true ↔ SwiftOptsIn v c := by
  simp only [preCompatible, SwiftOptsIn, Bool.and_eq_true, beq_iff_eq, Bool.not_eq_true',
    List.isEmpty_eq_false_iff]
  exact ⟨fun ⟨⟨⟨a, b⟩, c⟩, d⟩ => ⟨d, a, b, c⟩, fun ⟨d, a, b, c⟩ => ⟨⟨⟨a, b⟩, c⟩, d⟩⟩

theorem swift_matchesReq_iff {cs : List Comparator} (wf : ∀ c ∈ cs, SwiftWellFormed c)
    (v : Version) : matchesReq cs v = true ↔ SwiftAdmits cs v := by
  simp only [matchesReq, SwiftAdmits, Bool.and_eq_true, Bool.or_eq_true, List.all_eq_true,
    List.any_eq_true, List.isEmpty_iff, swift_preCompatible_iff]
  constructor
  · rintro ⟨all, pre⟩
    exact ⟨fun c hc => (swift_matchesImpl_iff (wf c hc) v).1 (all c hc), pre⟩
  · rintro ⟨all, pre⟩
    exact ⟨fun c hc => (swift_matchesImpl_iff (wf c hc) v).2 (all c hc), pre⟩

theorem swift_parse_v (text : Str) : Semver.parse ('v' :: text) = none := by
  have keep : ∀ sep : Char, sep ≠ 'v' → ∀ t : Str,
      splitOnce sep ('v' :: t) = (splitOnce sep t).map fun x => ('v' :: x.1, x.2) := by
    intro sep hsep t
    have h : ('v' == sep) = false := beq_false_of_ne (Ne.symm hsep)
    simp [splitOnce, h]
  have noNumber : ∀ core : Str,
      (splitOnP (· == '.') ('v' :: core)).mapM numericIdentifier = none := by
    intro core
    have other : ('v' == '.') = false := by decide
    have bad : ∀ t : Str, numericIdentifier ('v' :: t) = none := by
      intro t
      have digit : 'v'.isDigit = false := by decide
      simp [numericIdentifier, parseU64, isNumeric, digit]
    rw [swift_splitOnP_eq]
    simp [other, bad]
  have plus := keep '+' (by decide) text
  have minus := keep '-' (by decide)
  cases hs : splitOnce '+' text with
  | none =>
    cases ht : splitOnce '-' text with
    | none => simp [Semver.parse, plus, minus, hs, ht, noNumber]
    | some y => simp [Semver.parse, plus, minus, hs, ht, noNumber]
  | some x =>
    cases ht : splitOnce '-' x.1 with
    | none => simp [Semver.parse, plus, minus, hs, ht, noNumber]
    | some y => simp [Semver.parse, plus, minus, hs, ht, noNumber]

/-- VORD-010, the denotation. -/
theorem swiftDenotation : Deps.Spec.swiftDenotation := by
  intro r ⟨recognisedR, _⟩
  have parts : isPlaceholder r = false ∧ (parseReq r).isSome = true := by
    simpa [recognised] using recognisedR
  obtain ⟨plain, parses⟩ := parts
  obtain ⟨cs, hcs⟩ := Option.isSome_iff_exists.mp parses
  obtain ⟨len, wf⟩ := swift_parseReq_spec hcs
  refine ⟨cs, hcs, len, recognisedR, fun text => ⟨?_, ?_, ?_, ?_⟩⟩
  · cases hv : Semver.parse text with
    | none => simp [Swift.satisfies, plain, hv]
    | some v => simp [Swift.satisfies, plain, hv, hcs, swift_matchesReq_iff wf]
  · cases hv : Semver.parse text <;>
      simp [compiledMatches, Swift.satisfies, plain, hv, hcs]
  · simp [Swift.satisfies, plain, swift_parse_v]
  · simp [compiledMatches, plain, swift_parse_v, hcs]

end Matching

/-! ### The requirement texts of `Package.swift` forms -/

section Forms

theorem swift_digits {s : Str} (h : IsSwiftNumber s) : ∀ c ∈ s, c.isDigit = true := by
  have all := h.1
  simp only [isNumeric, Bool.and_eq_true, List.all_eq_true] at all
  exact all.2

theorem swift_nonempty {s : Str} (h : IsSwiftNumber s) :
    ∃ c cs, s = c :: cs ∧ c.isDigit = true := by
  cases s with
  | nil => simp [IsSwiftNumber, isNumeric] at h
  | cons c cs => exact ⟨c, cs, rfl, swift_digits h c (List.mem_cons_self ..)⟩

theorem swift_digit_ne {c d : Char} (h : c.isDigit = true) (other : d.isDigit = false) : c ≠ d := by
  intro e
  rw [e, other] at h
  simp at h

theorem swift_numericIdentifier {s : Str} (h : IsSwiftNumber s) :
    numericIdentifier s = some (natOf s) := by
  obtain ⟨num, small, zero⟩ := h
  have lead : (s.head? == some '0' && decide (1 < s.length)) = false := by
    cases hb : (s.head? == some '0') with
    | false => rfl
    | true =>
      simp only [beq_iff_eq] at hb
      simp [zero hb]
  simp [numericIdentifier, lead, parseU64, num, small]

theorem swift_dotted_eq (M m p rest : Str) :
    dotted M m p ++ rest = M ++ '.' :: (m ++ '.' :: (p ++ rest)) := by
  simp [dotted, List.append_assoc]

theorem swift_mem_dotted {M m p : Str} (hM : IsSwiftNumber M) (hm : IsSwiftNumber m)
    (hp : IsSwiftNumber p) : ∀ c ∈ dotted M m p, c.isDigit = true ∨ c = '.' := by
  intro c hc
  simp only [dotted, List.mem_append, List.mem_cons] at hc
  rcases hc with (h | h | h) | h | h
  · exact .inl (swift_digits hM c h)
  · exact .inr h
  · exact .inl (swift_digits hm c h)
  · exact .inr h
  · exact .inl (swift_digits hp c h)

theorem swift_parse_release {M m p : Str} (hM : IsSwiftNumber M) (hm : IsSwiftNumber m)
    (hp : IsSwiftNumber p) :
    Semver.parse (dotted M m p) = some ⟨natOf M, natOf m, natOf p, [], []⟩ := by
  have absent : ∀ sep : Char, sep.isDigit = false → sep ≠ '.' →
      splitOnce sep (dotted M m p) = none := by
    intro sep digit dot
    refine splitOnce_none fun c hc => ?_
    rcases swift_mem_dotted hM hm hp c hc with h | rfl
    · exact swift_digit_ne h digit
    · exact Ne.symm dot
  have free : ∀ s : Str, IsSwiftNumber s → ∀ c ∈ s, (c == '.') = false := fun s hs c hc =>
    beq_false_of_ne (swift_digit_ne (swift_digits hs c hc) (by decide))
  have pieces : splitOnP (· == '.') (dotted M m p) = [M, m, p] := by
    have shape : dotted M m p = M ++ '.' :: (m ++ '.' :: p) := by
      simp [dotted, List.append_assoc]
    rw [shape, splitOnP_first (free M hM) (by decide), splitOnP_first (free m hm) (by decide),
      splitOnP_none (free p hp)]
  have numbers : [M, m, p].mapM numericIdentifier = some [natOf M, natOf m, natOf p] := by
    simp [swift_numericIdentifier hM, swift_numericIdentifier hm, swift_numericIdentifier hp]
  unfold Semver.parse
  rw [absent '+' (by decide) (by decide)]
  simp only [absent '-' (by decide) (by decide), pieces, numbers]
  rfl

theorem swift_natOf_eq (s : Str) : natOf s = Nat.ofDigitChars 10 s 0 := rfl

theorem swift_digitChar_ne_zero : ∀ n < 10, 0 < n → Nat.digitChar n ≠ '0' := by decide

theorem swift_toDigits_head (n : Nat) (pos : 0 < n) : (Nat.toDigits 10 n).head? ≠ some '0' := by
  induction n using Nat.strongRecOn with
  | ind n ih =>
    by_cases small : n < 10
    · rw [Nat.toDigits_of_lt_base small]
      simpa using swift_digitChar_ne_zero n small pos
    · have lead := ih (n / 10) (by omega) (by omega)
      rw [Nat.toDigits_of_base_le (by decide) (by omega)]
      cases h : Nat.toDigits 10 (n / 10) with
      | nil => exact absurd h Nat.toDigits_ne_nil
      | cons d ds =>
        rw [h] at lead
        simpa using lead

/-- The decimal text of a `u64` is a version number with that value. -/
theorem swift_toString_number (n : Nat) (small : n < 18446744073709551616) :
    IsSwiftNumber (toString n).toList ∧ natOf (toString n).toList = n := by
  have text : (toString n).toList = Nat.toDigits 10 n := by simp [toString, Nat.repr]
  have value : natOf (Nat.toDigits 10 n) = n := by
    rw [swift_natOf_eq]
    exact Nat.ofDigitChars_toDigits (by decide) (by decide)
  rw [text]
  refine ⟨⟨?_, by rw [value]; exact small, fun head => ?_⟩, value⟩
  · simp only [isNumeric, Bool.and_eq_true, Bool.not_eq_true', List.isEmpty_eq_false_iff,
      List.all_eq_true]
    exact ⟨Nat.toDigits_ne_nil, fun c hc =>
      Nat.isDigit_of_mem_toDigits (by decide) (by decide) hc⟩
  · cases n with
    | zero => rfl
    | succ k => exact absurd head (swift_toDigits_head _ (Nat.succ_pos k))

theorem swift_parseNumber {s rest : Str} (h : IsSwiftNumber s)
    (stop : ∀ c, rest.head? = some c → c.isDigit = false) :
    parseNumber (s ++ rest) = some (natOf s, rest) := by
  have take : rest.takeWhile Char.isDigit = [] ∧ rest.dropWhile Char.isDigit = rest := by
    cases rest with
    | nil => simp
    | cons c cs => simp [stop c rfl]
  unfold parseNumber
  rw [List.takeWhile_append_of_pos (swift_digits h),
    List.dropWhile_append_of_pos (swift_digits h), take.1, take.2, List.append_nil,
    swift_numericIdentifier h]
  rfl

theorem swift_parsePart {s rest : Str} (h : IsSwiftNumber s)
    (stop : ∀ c, rest.head? = some c → c.isDigit = false) :
    parsePart ('.' :: (s ++ rest)) = some (some (natOf s), false, rest) := by
  obtain ⟨c, cs, rfl, digit⟩ := swift_nonempty h
  have plain : isWildcardChar c = false := by
    have a : c ≠ '*' := swift_digit_ne digit (by decide)
    have b : c ≠ 'x' := swift_digit_ne digit (by decide)
    have d : c ≠ 'X' := swift_digit_ne digit (by decide)
    simp [isWildcardChar, a, b, d]
  have number := swift_parseNumber h stop
  simp only [List.cons_append] at number
  simp [parsePart, plain, number]

/-- What may follow a comparator built from a `Package.swift` literal. -/
def SwiftTail (rest : Str) : Prop :=
  rest = [] ∨ ∃ t, rest = ',' :: t

theorem swift_parseComparator_release {s M m p rest : Str} {op : Op} (hM : IsSwiftNumber M)
    (hm : IsSwiftNumber m) (hp : IsSwiftNumber p) (tail : SwiftTail rest)
    (hop : parseOp s = (some op, dotted M m p ++ rest)) :
    parseComparator s = some (⟨op, natOf M, some (natOf m), some (natOf p), []⟩, rest) := by
  have spaces : skipSpaces (dotted M m p ++ rest) = dotted M m p ++ rest := by
    obtain ⟨c, cs, rfl, digit⟩ := swift_nonempty hM
    have other : (c == ' ') = false := beq_false_of_ne (swift_digit_ne digit (by decide))
    simp [skipSpaces, dotted, other]
  have dot : ∀ t : Str, ∀ c, ('.' :: t).head? = some c → c.isDigit = false := by
    intro t c hc
    simp only [List.head?_cons, Option.some.injEq] at hc
    subst hc
    decide
  have stop : ∀ c, rest.head? = some c → c.isDigit = false := by
    rcases tail with rfl | ⟨t, rfl⟩
    · simp
    · intro c hc
      simp only [List.head?_cons, Option.some.injEq] at hc
      subst hc
      decide
  have first := swift_parseNumber hM (rest := '.' :: (m ++ '.' :: (p ++ rest))) (dot _)
  have second := swift_parsePart hm (rest := '.' :: (p ++ rest)) (dot _)
  have third := swift_parsePart hp stop
  have pre : parsePre (some (natOf p)) rest = some ([], rest) := by
    rcases tail with rfl | ⟨t, rfl⟩ <;> rfl
  have build : skipBuild (some (natOf p)) rest = some rest := by
    rcases tail with rfl | ⟨t, rfl⟩ <;> rfl
  have trailing : skipSpaces rest = rest := by
    rcases tail with rfl | ⟨t, rfl⟩ <;> rfl
  unfold parseComparator
  simp only [hop, spaces]
  rw [swift_dotted_eq, first]
  simp [second, third, pre, build, trailing]

theorem swift_parseReq_one {s t : Str} {h : Char} {c : Comparator} (shape : s = h :: t)
    (space : (h == ' ') = false) (wild : isWildcardChar h = false)
    (found : parseComparator s = some (c, [])) : parseReq s = some [c] := by
  subst shape
  simp [parseReq, skipSpaces, space, wild, maxComparators, parseComparators, found]

theorem swift_parseReq_two {s t u : Str} {h : Char} {a b : Comparator} (shape : s = h :: t)
    (space : (h == ' ') = false) (wild : isWildcardChar h = false)
    (first : parseComparator s = some (a, ',' :: ' ' :: '<' :: u))
    (second : parseComparator ('<' :: u) = some (b, [])) : parseReq s = some [a, b] := by
  subst shape
  have skip : skipSpaces (' ' :: '<' :: u) = '<' :: u := rfl
  simp [parseReq, skipSpaces, space, wild, maxComparators, parseComparators, first]
  simp [skipSpaces] at skip
  simp [second]

/-- A character of a requirement that a `Package.swift` form builds from releases. -/
def SwiftFormChar (c : Char) : Prop :=
  c.isDigit = true ∨ c = '.' ∨ c = '>' ∨ c = '=' ∨ c = '<' ∨ c = ',' ∨ c = ' '

theorem swift_formChar_plain {c : Char} (h : SwiftFormChar c) :
    c ≠ '$' ∧ c ≠ '@' ∧ c ≠ '%' ∧ c ≠ '{' ∧ c ≠ '\\' := by
  rcases h with h | rfl | rfl | rfl | rfl | rfl | rfl
  · exact ⟨swift_digit_ne h (by decide), swift_digit_ne h (by decide),
      swift_digit_ne h (by decide), swift_digit_ne h (by decide), swift_digit_ne h (by decide)⟩
  all_goals decide

theorem swift_noInterpolation {s : Str} (h : ∀ c ∈ s, c ≠ '\\') : hasInterpolation s = false := by
  induction s with
  | nil => rfl
  | cons c cs ih =>
    have rest := ih fun x hx => h x (List.mem_cons_of_mem _ hx)
    have here := h c (List.mem_cons_self ..)
    unfold hasInterpolation
    split
    · rfl
    · next heq => exact absurd (List.cons.inj heq).1 here
    · next heq =>
      obtain ⟨-, rfl⟩ := List.cons.inj heq
      exact rest

theorem swift_notPlaceholder {s : Str} (h : ∀ c ∈ s, SwiftFormChar c) :
    isPlaceholder s = false := by
  have interpolation : hasInterpolation s = false :=
    swift_noInterpolation fun c hc => (swift_formChar_plain (h c hc)).2.2.2.2
  have template : hasPlaceholder s = false := by
    clear interpolation
    induction s with
    | nil => rfl
    | cons c cs ih =>
      have rest := ih fun x hx => h x (List.mem_cons_of_mem _ hx)
      have here := swift_formChar_plain (h c (List.mem_cons_self ..))
      have next : ∀ t, cs ≠ '%' :: t := fun t e =>
        (swift_formChar_plain (h '%' (by simp [e]))).2.2.1 rfl
      have at_ : placeholderAt (c :: cs) = false := by
        unfold placeholderAt
        rw [Bool.or_eq_false_iff]
        constructor
        · split <;> simp_all
        · split <;> simp_all
      simp [hasPlaceholder, at_, rest]
  simp [isPlaceholder, template, interpolation]

/-- The comparator a `Package.swift` form writes for one release. -/
def swiftRel (op : Op) (t : Heuristic.Triple) : Comparator :=
  ⟨op, t.major, some t.minor, some t.patch, []⟩

theorem swift_rel_wellFormed (op : Op) (t : Heuristic.Triple) : SwiftWellFormed (swiftRel op t) :=
  ⟨fun h => by simp [swiftRel] at h, fun _ => rfl⟩

theorem swift_rel_core (op : Op) (t x : Heuristic.Triple) :
    swiftCoreCmp ⟨x.major, x.minor, x.patch, [], []⟩ (swiftRel op t) = Heuristic.cmpTriple x t :=
  rfl

theorem swift_rel_ge (t x : Heuristic.Triple) :
    matchesImpl (swiftRel .greaterEq t) ⟨x.major, x.minor, x.patch, [], []⟩ = true ↔
      Heuristic.cmpTriple x t ≠ .lt := by
  rw [swift_matchesImpl_iff (swift_rel_wellFormed _ _)]
  simp only [InSwiftComparator, swift_rel_core]
  simp only [swiftRel, cmpPre]
  cases Heuristic.cmpTriple x t <;> simp

theorem swift_rel_lt (t x : Heuristic.Triple) :
    matchesImpl (swiftRel .less t) ⟨x.major, x.minor, x.patch, [], []⟩ = true ↔
      Heuristic.cmpTriple x t = .lt := by
  rw [swift_matchesImpl_iff (swift_rel_wellFormed _ _)]
  simp only [InSwiftComparator, swift_rel_core]
  simp only [swiftRel, cmpPre]
  cases Heuristic.cmpTriple x t <;> simp

theorem swift_rel_le (t x : Heuristic.Triple) :
    matchesImpl (swiftRel .lessEq t) ⟨x.major, x.minor, x.patch, [], []⟩ = true ↔
      Heuristic.cmpTriple x t ≠ .gt := by
  rw [swift_matchesImpl_iff (swift_rel_wellFormed _ _)]
  simp only [InSwiftComparator, swift_rel_core]
  simp only [swiftRel, cmpPre]
  cases Heuristic.cmpTriple x t <;> simp

theorem swift_cmpTriple_eq (x t : Heuristic.Triple) : Heuristic.cmpTriple x t = .eq ↔ x = t := by
  cases x
  cases t
  simp [Heuristic.cmpTriple, Ordering.then_eq_eq]

theorem swift_rel_eq (t x : Heuristic.Triple) :
    matchesImpl (swiftRel .exact t) ⟨x.major, x.minor, x.patch, [], []⟩ = true ↔ x = t := by
  rw [swift_matchesImpl_iff (swift_rel_wellFormed _ _), ← swift_cmpTriple_eq]
  simp only [InSwiftComparator, swift_rel_core]
  simp only [swiftRel]
  simp

theorem swift_cmpTriple_below_major (x : Heuristic.Triple) (n : Nat) :
    Heuristic.cmpTriple x ⟨n, 0, 0⟩ = .lt ↔ x.major < n := by
  simp [Heuristic.cmpTriple, Ordering.then_eq_lt, Nat.compare_eq_lt]

theorem swift_release_chars {M m p : Str} (hM : IsSwiftNumber M) (hm : IsSwiftNumber m)
    (hp : IsSwiftNumber p) : ∀ c ∈ dotted M m p, SwiftFormChar c := by
  intro c hc
  rcases swift_mem_dotted hM hm hp c hc with h | h
  · exact .inl h
  · exact .inr (.inl h)

theorem swift_zero : IsSwiftNumber ['0'] := by
  unfold IsSwiftNumber
  decide

theorem swift_parseOp_less {M m p : Str} (hM : IsSwiftNumber M) :
    parseOp ('<' :: dotted M m p) = (some .less, dotted M m p) := by
  obtain ⟨c, cs, rfl, digit⟩ := swift_nonempty hM
  have other : c ≠ '=' := swift_digit_ne digit (by decide)
  simp only [dotted, List.cons_append]
  unfold parseOp
  split <;> simp_all

theorem swift_parseOp_below {a : SwiftRelease} (ha : a.Valid) :
    parseOp ('<' :: a.text) = (some .less, a.text) :=
  swift_parseOp_less ha.1

/-- `>=a` is one comparator. -/
theorem swift_parseReq_floor {a : SwiftRelease} (ha : a.Valid) :
    parseReq ('>' :: '=' :: a.text) = some [swiftRel .greaterEq a.triple] := by
  obtain ⟨hM, hm, hp⟩ := ha
  refine swift_parseReq_one rfl (by decide) (by decide) ?_
  exact swift_parseComparator_release hM hm hp (.inl rfl) (by simp [SwiftRelease.text, parseOp])

/-- `>=a, <b` and `>=a, <=b` are two comparators. -/
theorem swift_parseReq_range {a b : SwiftRelease} (ha : a.Valid) (hb : b.Valid) {op : Op}
    {w : Str} (hop : parseOp ('<' :: w) = (some op, b.text)) :
    parseReq ('>' :: '=' :: (a.text ++ ',' :: ' ' :: '<' :: w)) =
      some [swiftRel .greaterEq a.triple, swiftRel op b.triple] := by
  obtain ⟨hM, hm, hp⟩ := ha
  obtain ⟨bM, bm, bp⟩ := hb
  refine swift_parseReq_two (u := w) rfl (by decide) (by decide) ?_ ?_
  · exact swift_parseComparator_release hM hm hp (.inr ⟨_, rfl⟩)
      (by simp [SwiftRelease.text, parseOp])
  · exact swift_parseComparator_release bM bm bp (.inl rfl)
      (by simpa [SwiftRelease.text] using hop)

theorem swift_satisfies_release {r : Str} {x : SwiftRelease} {cs : List Comparator}
    (hx : x.Valid) (chars : ∀ c ∈ r, SwiftFormChar c) (req : parseReq r = some cs) :
    Swift.satisfies x.text r = true ↔
      ∀ c ∈ cs, matchesImpl c
        ⟨x.triple.major, x.triple.minor, x.triple.patch, [], []⟩ = true := by
  have parsed : Semver.parse x.text =
      some ⟨x.triple.major, x.triple.minor, x.triple.patch, [], []⟩ :=
    swift_parse_release hx.1 hx.2.1 hx.2.2
  simp [Swift.satisfies, swift_notPlaceholder chars, parsed, req, matchesReq, List.all_eq_true]

theorem swift_floor_iff {a x : SwiftRelease} (ha : a.Valid) (hx : x.Valid) :
    Swift.satisfies x.text ('>' :: '=' :: a.text) = true ↔
      Heuristic.cmpTriple x.triple a.triple ≠ .lt := by
  have chars : ∀ c ∈ '>' :: '=' :: a.text, SwiftFormChar c := by
    have own := swift_release_chars ha.1 ha.2.1 ha.2.2
    simp only [List.forall_mem_cons]
    exact ⟨by simp [SwiftFormChar], by simp [SwiftFormChar], own⟩
  rw [swift_satisfies_release hx chars (swift_parseReq_floor ha)]
  simp [swift_rel_ge]

theorem swift_range_iff {a b x : SwiftRelease} (ha : a.Valid) (hb : b.Valid) (hx : x.Valid)
    {op : Op} {w : Str} (hop : parseOp ('<' :: w) = (some op, b.text))
    (hw : ∀ c ∈ w, SwiftFormChar c) :
    Swift.satisfies x.text ('>' :: '=' :: (a.text ++ ',' :: ' ' :: '<' :: w)) = true ↔
      Heuristic.cmpTriple x.triple a.triple ≠ .lt ∧
        matchesImpl (swiftRel op b.triple)
          ⟨x.triple.major, x.triple.minor, x.triple.patch, [], []⟩ = true := by
  have chars : ∀ c ∈ '>' :: '=' :: (a.text ++ ',' :: ' ' :: '<' :: w), SwiftFormChar c := by
    have own : ∀ c ∈ a.text, SwiftFormChar c := swift_release_chars ha.1 ha.2.1 ha.2.2
    simp only [List.forall_mem_cons, List.forall_mem_append]
    exact ⟨by simp [SwiftFormChar], by simp [SwiftFormChar], own, by simp [SwiftFormChar],
      by simp [SwiftFormChar], by simp [SwiftFormChar], hw⟩
  rw [swift_satisfies_release hx chars (swift_parseReq_range ha hb hop)]
  simp [swift_rel_ge]

theorem swift_release_major {a : SwiftRelease} (ha : a.Valid) :
    swiftMajorText a.text = a.major ∧ swiftMinorText a.text = a.minor := by
  have free : ∀ s : Str, IsSwiftNumber s → ∀ c ∈ s, (c != '.') = true := fun s hs c hc => by
    simpa using swift_digit_ne (swift_digits hs c hc) (by decide : '.'.isDigit = false)
  have shape : a.text = a.major ++ '.' :: (a.minor ++ '.' :: a.patch) := by
    simp [SwiftRelease.text, dotted, List.append_assoc]
  constructor
  · rw [shape]
    simp [swiftMajorText, List.takeWhile_append_of_pos (free _ ha.1)]
  · unfold swiftMinorText
    rw [shape, List.dropWhile_append_of_pos (free _ ha.1)]
    simp [swiftMajorText, List.takeWhile_append_of_pos (free _ ha.2.1)]

theorem swift_parseU64Plus_number {s : Str} (h : IsSwiftNumber s) :
    Heuristic.parseU64Plus s = some (natOf s) := by
  have plain : Heuristic.parseU64Plus s = parseU64 s := by
    obtain ⟨c, cs, rfl, digit⟩ := swift_nonempty h
    have other : c ≠ '+' := swift_digit_ne digit (by decide)
    unfold Heuristic.parseU64Plus
    split
    · next heq => exact absurd (List.cons.inj heq).1 other
    · rfl
  rw [plain]
  simp [parseU64, h.1, h.2.1]

end Forms

/-- VORD-010, the `Package.swift` forms. -/
theorem swiftDocumentedForms : Deps.Spec.swiftDocumentedForms := by
  intro a b x ha hb hx Holds atLeast
  obtain ⟨major, minor⟩ := swift_release_major ha
  have majorNumber := swift_parseU64Plus_number ha.1
  have minorNumber := swift_parseU64Plus_number ha.2.1
  have xSmall : x.triple.major < 18446744073709551616 := hx.1.2.1
  have aSmall : a.triple.major < 18446744073709551616 := ha.1.2.1
  have fromForm : Swift.satisfies x.text (boundedReq a.text (majorBound a.text)) = true ↔
      atLeast ∧ x.triple.major < a.triple.major + 1 := by
    have next : nextMajor a.text = Heuristic.increment a.triple.major := by
      rw [swift_nextMajor_eq, major, majorNumber]
      rfl
    by_cases fits : a.triple.major + 1 < 18446744073709551616
    · obtain ⟨number, value⟩ := swift_toString_number _ fits
      have bound : majorBound a.text =
          some ((toString (a.triple.major + 1)).toList ++ ['.', '0', '.', '0']) := by
        simp [majorBound, next, Heuristic.increment, fits]
      generalize (toString (a.triple.major + 1)).toList = d at number value bound
      have upper : (⟨d, ['0'], ['0']⟩ : SwiftRelease).Valid := ⟨number, swift_zero, swift_zero⟩
      have text : boundedReq a.text (majorBound a.text) =
          '>' :: '=' :: (a.text ++ ',' :: ' ' :: '<' ::
            (⟨d, ['0'], ['0']⟩ : SwiftRelease).text) := by
        rw [bound]
        simp [boundedReq, SwiftRelease.text, dotted, List.append_assoc]
      have triple : (⟨d, ['0'], ['0']⟩ : SwiftRelease).triple = ⟨a.triple.major + 1, 0, 0⟩ := by
        have zero : natOf ['0'] = 0 := by decide
        simp [SwiftRelease.triple, value, zero]
      rw [text, swift_range_iff ha upper hx (swift_parseOp_below upper)
        (swift_release_chars number swift_zero swift_zero), triple, swift_rel_lt,
        swift_cmpTriple_below_major]
    · have bound : majorBound a.text = none := by
        simp [majorBound, next, Heuristic.increment, fits]
      have text : boundedReq a.text (majorBound a.text) = '>' :: '=' :: a.text := by
        simp [bound, boundedReq]
      have below : x.triple.major < a.triple.major + 1 := by omega
      rw [text, swift_floor_iff ha hx]
      exact ⟨fun h => ⟨h, below⟩, fun h => h.1⟩
  refine ⟨fromForm, fromForm, fun fits => ?_, ?_, ?_, ?_⟩
  · have majorFits : a.triple.major < 18446744073709551616 := aSmall
    obtain ⟨first, firstValue⟩ := swift_toString_number _ majorFits
    obtain ⟨second, secondValue⟩ := swift_toString_number _ fits
    have bound : minorBound a.text = some ((toString a.triple.major).toList ++
        '.' :: (toString (a.triple.minor + 1)).toList ++ ['.', '0']) := by
      have inc : Heuristic.increment a.triple.minor = some (a.triple.minor + 1) := by
        simp [Heuristic.increment, fits]
      have pieces : minorBound a.text = nextMinor a.major a.minor := by
        simp only [minorBound, swift_majorPiece, swift_minorPiece, major, minor]
      have majorValue : Heuristic.parseU64Plus a.major = some a.triple.major := majorNumber
      have minorValue : Heuristic.parseU64Plus a.minor = some a.triple.minor := minorNumber
      rw [pieces]
      simp [nextMinor, majorValue, minorValue, inc]
    generalize (toString a.triple.major).toList = d at first firstValue bound
    generalize (toString (a.triple.minor + 1)).toList = e at second secondValue bound
    have upper : (⟨d, e, ['0']⟩ : SwiftRelease).Valid := ⟨first, second, swift_zero⟩
    have text : boundedReq a.text (minorBound a.text) =
        '>' :: '=' :: (a.text ++ ',' :: ' ' :: '<' :: (⟨d, e, ['0']⟩ : SwiftRelease).text) := by
      rw [bound]
      simp [boundedReq, SwiftRelease.text, dotted, List.append_assoc]
    have triple : (⟨d, e, ['0']⟩ : SwiftRelease).triple =
        ⟨a.triple.major, a.triple.minor + 1, 0⟩ := by
      have zero : natOf ['0'] = 0 := by decide
      simp [SwiftRelease.triple, firstValue, secondValue, zero]
    show Swift.satisfies x.text (boundedReq a.text (minorBound a.text)) = true ↔ _
    rw [text, swift_range_iff ha upper hx (swift_parseOp_below upper)
      (swift_release_chars first second swift_zero), triple, swift_rel_lt]
  · have chars : ∀ c ∈ '=' :: a.text, SwiftFormChar c := by
      have own : ∀ c ∈ a.text, SwiftFormChar c := swift_release_chars ha.1 ha.2.1 ha.2.2
      simp only [List.forall_mem_cons]
      exact ⟨by simp [SwiftFormChar], own⟩
    have req : parseReq ('=' :: a.text) = some [swiftRel .exact a.triple] := by
      refine swift_parseReq_one rfl (by decide) (by decide) ?_
      exact swift_parseComparator_release ha.1 ha.2.1 ha.2.2 (.inl rfl)
        (by simp [SwiftRelease.text, parseOp])
    show Swift.satisfies x.text ('=' :: a.text) = true ↔ _
    rw [swift_satisfies_release hx chars req]
    simp [swift_rel_eq]
  · have text : boundRequirement .halfOpen a.text b.text =
        '>' :: '=' :: (a.text ++ ',' :: ' ' :: '<' :: b.text) := by
      simp [boundRequirement, List.append_assoc]
    show Swift.satisfies x.text (boundRequirement .halfOpen a.text b.text) = true ↔ _
    rw [text, swift_range_iff ha hb hx (swift_parseOp_below hb)
      (swift_release_chars hb.1 hb.2.1 hb.2.2), swift_rel_lt]
  · have text : boundRequirement .closed a.text b.text =
        '>' :: '=' :: (a.text ++ ',' :: ' ' :: '<' :: ('=' :: b.text)) := by
      simp [boundRequirement, List.append_assoc]
    have chars : ∀ c ∈ '=' :: b.text, SwiftFormChar c := by
      have own : ∀ c ∈ b.text, SwiftFormChar c := swift_release_chars hb.1 hb.2.1 hb.2.2
      simp only [List.forall_mem_cons]
      exact ⟨by simp [SwiftFormChar], own⟩
    show Swift.satisfies x.text (boundRequirement .closed a.text b.text) = true ↔ _
    rw [text, swift_range_iff ha hb hx (op := .lessEq) (by simp [parseOp]) chars, swift_rel_le]

end Deps.Proofs
