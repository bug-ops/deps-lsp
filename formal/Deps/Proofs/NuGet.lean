import Deps.Spec.NuGet
import Deps.Proofs.Order
import Deps.Proofs.Interval

/-!
# Proofs for `Deps.Spec.NuGet`
-/

namespace Deps.Proofs

open Deps.Model Deps.Model.NuGet Deps.Spec

section Order

theorem total_nugetIdent : IsTotalPreorder cmpIdent := by
  have S := total_sum total_nat total_str
  let f : NuGet.Ident → Nat ⊕ Str := fun
    | .num n => .inl n
    | .alpha t => .inr t
  have h : cmpIdent = fun a b => sumCmp (fun x y : Nat => compare x y) cmpStr (f a) (f b) := by
    funext a b
    cases a <;> cases b <;> rfl
  rw [h]
  exact total_comap S f

theorem total_nugetPre : IsTotalPreorder cmpPre :=
  total_emptyTop (total_lex total_nugetIdent) rfl (fun _ _ => rfl) (fun _ _ => rfl)
    (fun _ _ _ _ => rfl)

theorem total_nugetVersion : IsTotalPreorder cmpVersion :=
  total_then (total_comap total_nat NuGet.Version.major) <|
    total_then (total_comap total_nat NuGet.Version.minor) <|
      total_then (total_comap total_nat NuGet.Version.patch) <|
        total_then (total_comap total_nat NuGet.Version.revision)
          (total_comap total_nugetPre NuGet.Version.pre)

theorem total_nuget : IsTotalPreorder compareVersions :=
  total_comap total_nugetVersion (parseWith asciiLower)

end Order

theorem nugetTotalPreorder : Deps.Spec.nugetTotalPreorder :=
  fun lower => total_comap total_nugetVersion (parseWith lower)

section Float

theorem floatMatches_iff (v : Str) (p : NuGet.Float) : floatMatches v p = true ↔ InFloat v p := by
  simp [floatMatches, InFloat, compareVersions, compareVersionsWith, parse, and_assoc,
    Option.any_eq_true]

end Float

theorem nugetFloatDenotation : Deps.Spec.nugetFloatDenotation := by
  intro r _ floating v denoted
  have iff : (parseFloat r).any (floatMatches v) = true ↔ denoted := by
    simp [denoted, Option.any_eq_true, floatMatches_iff]
  have compiled : (parseFloat r).map (floatMatches v) = some true ↔ denoted := by
    simp [denoted, Option.map_eq_some_iff, floatMatches_iff]
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · simpa [satisfies, floating] using iff
  · simpa [compiledMatches, floating] using compiled
  · simp [compiledMatches, floating]
  · simpa [alreadyResolvesTo, compiledMatches, floating] using compiled
  · simpa [upToDate, satisfies, floating] using iff

section Range

/-- Text led by a digit or `*` is a bare version: an inclusive floor. -/
theorem parseRange_bare {r : Str} {first : Char} {rest : Str} (h : trim r = first :: rest)
    (notBracket : first ≠ '[' ∧ first ≠ '(') :
    parseRange r =
      some (.interval (.incl ((majorStarFloor (first :: rest)).getD (first :: rest))) .open) := by
  simp [parseRange, h, notBracket, rangeFromEdges]

theorem numericLed_first {first : Char} {rest : Str}
    (h : isNumericLedVersion (first :: rest) = true) : first ≠ '[' ∧ first ≠ '(' := by
  simp only [isNumericLedVersion, Bool.and_eq_true, Bool.or_eq_true, beq_iff_eq] at h
  rcases h.1 with d | rfl
  · exact ⟨digit_ne d (by decide), digit_ne d (by decide)⟩
  · decide

theorem parseRange_recognised {r : Str} (h : recognised r = true) :
    ∃ range, parseRange r = some range := by
  simp only [recognised, Bool.or_eq_true, beq_iff_eq] at h
  rcases h with bare | group
  · cases t : trim r with
    | nil => rw [t] at bare; simp [isNumericLedVersion] at bare
    | cons first rest =>
      rw [t] at bare
      exact ⟨_, parseRange_bare t (numericLed_first bare)⟩
  · simp only [countIntervals, trim_trim, countFrom] at group
    split at group
    · simp at group
    rename_i tail taken
    have spaces : trimStart tail = [] := by
      split at group
      · assumption
      · obtain ⟨n, count, one⟩ := Option.map_eq_some_iff.mp group
        have := countFrom_pos count
        omega
      · simp at group
    obtain ⟨o, c, inner, shape, G⟩ :=
      takeGroup_spec compareVersions (by decide) taken
    have empty : tail = [] := by
      cases last : tail.getLast? with
      | none => exact List.getLast?_eq_none_iff.mp last
      | some x =>
        have solid : isSpace x = false := by
          refine trim_last (s := r) ?_
          rw [shape, List.getLast?_append, last]
          rfl
        have space : isSpace x = true := all_of_dropWhile_nil spaces x (List.mem_of_getLast? last)
        rw [solid] at space
        exact absurd space Bool.false_ne_true
    rw [empty, List.append_nil] at shape
    obtain ⟨range, parsed⟩ := G.parses
    have nb : (o != '[' && o != '(') = false := by
      rcases G.opener with rfl | rfl <;> decide
    exact ⟨range, by simp only [parseRange, shape, nb, Bool.false_eq_true, ite_false, parsed]⟩

theorem lowerBoundEquals_iff {r v : Str} {range : Range} (h : parseRange r = some range) :
    lowerBoundEquals r v = true ↔ IsLowerBound range v := by
  simp only [lowerBoundEquals, h]
  cases range with
  | exact t => simp [IsLowerBound]
  | empty => simp [IsLowerBound]
  | interval lower upper => cases lower <;> simp [IsLowerBound]

theorem upToDate_iff {r v : Str} {range : Range} (h : parseRange r = some range)
    (floating : isFloating r = false) : upToDate r v = true ↔ IsCurrent range v := by
  have inRange : satisfies v r = true ↔ InRange compareVersions v range := by
    simp [satisfies, floating, h, rangeContains_iff]
  have floor : ∀ b, (compareVersions b v != .lt) = true ↔ compareVersions v b ≠ .gt := fun b => by
    rw [bne_iff_ne]
    exact (le_iff_ge total_nuget v b).symm
  unfold upToDate floorOf
  rw [floating, h]
  cases range with
  | exact t => exact inRange
  | empty => exact inRange
  | interval lower upper =>
    cases lower <;> cases upper <;> first
      | exact inRange
      | exact floor _

end Range

theorem nugetRangeDenotation : Deps.Spec.nugetRangeDenotation := by
  intro r accepted floating
  obtain ⟨range, parsed⟩ := parseRange_recognised accepted.1
  refine ⟨range, parsed, fun v => ?_⟩
  intro denoted
  have contains : rangeContains compareVersions v range = true ↔ denoted :=
    rangeContains_iff ..
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · simpa [satisfies, floating, parsed] using contains
  · simpa [compiledMatches, floating, parsed] using contains
  · simp [compiledMatches, floating, parsed]
  · simpa [alreadyResolvesTo, floating] using lowerBoundEquals_iff parsed
  · exact upToDate_iff parsed floating

section Resolve

theorem foldl_higher (p : NuGet.Float) (l : List Str) (best : Option Str) :
    match l.foldl (higher p) best with
    | some v => (best = some v ∨ v ∈ l ∧ floatMatches v p = true) ∧
        (∀ b, best = some b → compareVersions b v ≠ .gt) ∧
        (∀ w ∈ l, floatMatches w p = true → compareVersions w v ≠ .gt)
    | none => best = none ∧ ∀ w ∈ l, floatMatches w p = false := by
  induction l generalizing best with
  | nil =>
    cases best with
    | none => simp
    | some b => simp [total_nuget.refl]
  | cons x xs ih =>
    have T := total_nuget
    have step := ih (higher p best x)
    rw [List.foldl_cons]
    generalize xs.foldl (higher p) (higher p best x) = result at step ⊢
    -- What one step keeps: the new best comes from the old one or from a matching `x`,
    -- and it is above both.
    have kept : (∀ u, higher p best x = some u →
          (best = some u ∨ u = x ∧ floatMatches x p = true) ∧
          (∀ b, best = some b → compareVersions b u ≠ .gt) ∧
          (floatMatches x p = true → compareVersions x u ≠ .gt)) ∧
        (higher p best x = none → best = none ∧ floatMatches x p = false) := by
      cases hm : floatMatches x p with
      | false =>
        have same : higher p best x = best := by simp [higher, hm]
        rw [same]
        refine ⟨fun u h => ⟨.inl h, fun b hb => ?_, by simp⟩, fun h => ⟨h, rfl⟩⟩
        rw [h] at hb
        cases hb
        rw [T.refl]; decide
      | true =>
        cases best with
        | none =>
          have same : higher p none x = some x := by simp [higher, hm]
          rw [same]
          refine ⟨fun u h => ?_, by simp⟩
          cases h
          exact ⟨.inr ⟨rfl, rfl⟩, by simp, fun _ => by rw [T.refl]; decide⟩
        | some b =>
          by_cases gt : compareVersions x b = .gt
          · have same : higher p (some b) x = some x := by simp [higher, hm, gt]
            rw [same]
            refine ⟨fun u h => ?_, by simp⟩
            cases h
            refine ⟨.inr ⟨rfl, rfl⟩, fun b' hb => ?_, fun _ => by rw [T.refl]; decide⟩
            cases hb
            rw [(gt_iff_lt T x b).mp gt]; decide
          · have same : higher p (some b) x = some b := by simp [higher, hm, gt]
            rw [same]
            refine ⟨fun u h => ?_, by simp⟩
            cases h
            refine ⟨.inl rfl, fun b' hb => ?_, fun _ => gt⟩
            cases hb
            rw [T.refl]; decide
    cases result with
    | none =>
      obtain ⟨gone, rest⟩ := step
      obtain ⟨hb, hx⟩ := kept.2 gone
      exact ⟨hb, fun w hw => by
        rcases List.mem_cons.mp hw with rfl | hw
        · exact hx
        · exact rest w hw⟩
    | some v =>
      obtain ⟨from_, above, rest⟩ := step
      cases hu : higher p best x with
      | none =>
        obtain ⟨hb, hx⟩ := kept.2 hu
        rw [hu] at from_
        refine ⟨.inr ?_, by simp [hb], fun w hw hm => ?_⟩
        · rcases from_ with h | ⟨mem, m⟩
          · cases h
          · exact ⟨List.mem_cons_of_mem _ mem, m⟩
        · rcases List.mem_cons.mp hw with rfl | hw
          · rw [hx] at hm
            exact absurd hm Bool.false_ne_true
          · exact rest w hw hm
      | some u =>
        obtain ⟨origin, overOld, overX⟩ := kept.1 u hu
        have uv : compareVersions u v ≠ .gt := above u hu
        refine ⟨?_, fun b hb => T.trans _ _ _ (overOld b hb) uv, fun w hw hm => ?_⟩
        · rcases from_ with h | ⟨mem, m⟩
          · rw [hu] at h
            cases h
            rcases origin with o | ⟨rfl, m⟩
            · exact .inl o
            · exact .inr ⟨List.mem_cons_self .., m⟩
          · exact .inr ⟨List.mem_cons_of_mem _ mem, m⟩
        · rcases List.mem_cons.mp hw with rfl | hw
          · exact T.trans _ _ _ (overX hm) uv
          · exact rest w hw hm

end Resolve

theorem nugetResolveFloatMax : Deps.Spec.nugetResolveFloatMax := by
  intro versions pattern
  unfold resolveFloat
  cases parsed : parseFloat pattern with
  | none => simp
  | some p =>
    have h := foldl_higher p versions none
    dsimp only
    generalize versions.foldl (higher p) none = result at h ⊢
    cases result with
    | none =>
      intro q hq w hw inside
      cases hq
      rw [← floatMatches_iff, h.2 w hw] at inside
      exact Bool.false_ne_true inside
    | some v =>
      obtain ⟨origin, _, above⟩ := h
      rcases origin with h | ⟨mem, m⟩
      · cases h
      exact ⟨p, rfl, mem, (floatMatches_iff v p).mp m,
        fun w hw inside => above w hw ((floatMatches_iff w p).mpr inside)⟩

section Documented

theorem stripLast_concat (r : Str) (c : Char) : stripLast c (r ++ [c]) = some r := by
  simp [stripLast]

theorem stripLast_of_last {r : Str} {c : Char} (h : r.getLast? ≠ some c) : stripLast c r = none := by
  unfold stripLast
  rw [List.getLast?_eq_head?_reverse] at h
  split
  · rename_i x rest e
    rw [e] at h
    simp at h
    simp [h]
  · rfl

/-- A bare plain version is an inclusive floor. -/
theorem satisfies_bare {a : Str} (ha : isPlain a = true)
    (lead : ∃ first rest, a = first :: rest ∧ first ≠ '[' ∧ first ≠ '(') (v : Str) :
    satisfies v a = true ↔ compareVersions v a ≠ .lt := by
  obtain ⟨first, rest, shape, nb⟩ := lead
  have noStar : a.contains '*' = false := by
    rw [List.contains_eq_mem, decide_eq_false_iff_not]
    exact fun mem => plain_not_mem ha (x := '*') (by decide) _ mem rfl
  have trimmed : trim a = first :: rest := by rw [plain_trim ha, shape]
  have floor : majorStarFloor a = none := by
    have : stripLast '*' (trim a) = none := by
      rw [plain_trim ha]
      exact stripLast_of_last fun h =>
        plain_not_mem ha (x := '*') (by decide) _ (List.mem_of_getLast? h) rfl
    simp [majorStarFloor, this]
  have floating : isFloating a = false := by
    unfold isFloating
    rw [noStar]
    rfl
  have parsed : parseRange a = some (.interval (.incl a) .open) := by
    rw [parseRange_bare trimmed nb, ← shape, floor]
    rfl
  simp [satisfies, floating, parsed, rangeContains, admitsAtOrBelow, admitsAtOrAbove]

theorem plain_lead {a : Str} (ha : isPlain a = true) :
    ∃ first rest, a = first :: rest ∧ first ≠ '[' ∧ first ≠ '(' := by
  obtain ⟨nonempty, all⟩ := plain_mem ha
  cases a with
  | nil => exact absurd rfl nonempty
  | cons first rest =>
    have p := all first (List.mem_cons_self ..)
    exact ⟨first, rest, rfl, plainChar_ne p (by decide), plainChar_ne p (by decide)⟩

/-- A group whose brackets and inside hold no `*` is evaluated as an interval. -/
theorem satisfies_group {o c : Char} {inner : Str} {range : Range} (ho : isOpener o)
    (hc : isCloser c) (noStar : '*' ∉ inner)
    (parsed : parseInterval compareVersions (o :: (inner ++ [c])) = some range) (v : Str) :
    satisfies v (o :: (inner ++ [c])) = true ↔ InRange compareVersions v range := by
  have floating : isFloating (o :: (inner ++ [c])) = false := by
    have : (o :: (inner ++ [c])).contains '*' = false := by
      rw [List.contains_eq_mem, decide_eq_false_iff_not]
      rcases ho with rfl | rfl <;> rcases hc with rfl | rfl <;> simp [noStar]
    unfold isFloating
    rw [this]
    rfl
  have nb : (o != '[' && o != '(') = false := by rcases ho with rfl | rfl <;> decide
  have range_ : parseRange (o :: (inner ++ [c])) = some range := by
    simp only [parseRange, trim_group ho hc, nb, Bool.false_eq_true, ite_false, parsed]
  simp [satisfies, floating, range_, rangeContains_iff]

theorem plain_no_star {a : Str} (ha : isPlain a = true) : '*' ∉ a :=
  fun mem => plain_not_mem ha (x := '*') (by decide) _ mem rfl

end Documented

theorem nugetDocumentedRanges : Deps.Spec.nugetDocumentedRanges := by
  intro v a b ha hb
  have sa := plain_no_star ha
  have sb := plain_no_star hb
  refine ⟨fun _ => satisfies_bare ha (plain_lead ha) v, fun _ => ?_, fun i _ => ?_,
    fun i _ => ?_, fun lt i j _ => ?_⟩
  · exact satisfies_group (.inl rfl) (.inl rfl) sa (parseInterval_pin _ ha) v
  · have parsed := parseInterval_minimum compareVersions ha i
    rw [minimumText_shape] at parsed ⊢
    rw [satisfies_group (opener_of i) (.inr rfl) (by simp [sa]) parsed]
    cases i <;> simp [InRange, AboveEdge, BelowEdge, NotBelow]
  · have parsed := parseInterval_maximum compareVersions hb i
    rw [maximumText_shape] at parsed ⊢
    rw [satisfies_group (.inr rfl) (closer_of i) (by simp [sb]) parsed]
    cases i <;> simp [InRange, AboveEdge, BelowEdge, NotAbove]
  · have parsed := parseInterval_between compareVersions ha hb lt i j
    rw [betweenText_shape] at parsed ⊢
    rw [satisfies_group (opener_of i) (closer_of j) (by simp [sa, sb]) parsed]
    cases i <;> cases j <;> simp [InRange, AboveEdge, BelowEdge, NotBelow, NotAbove]

section Star

theorem parseU64_numeric {s : Str} (numeric : isNumeric s = true)
    (small : natOf s < 18446744073709551616) : parseU64 s = some (natOf s) := by
  simp [parseU64, numeric, small]

/-- `major` followed by a suffix of digits, dots and stars is its own `trim`. -/
theorem trim_star {major suffix : Str} (h : isNumeric major = true)
    (solid : ∀ c ∈ suffix, isSpace c = false) : trim (major ++ suffix) = major ++ suffix :=
  trim_of_no_space fun c hc =>
    (List.mem_append.mp hc).elim (fun m => digit_not_space ((numeric_mem h).2 c m)) (solid c)

theorem isStrict_single {s : Str} (h : isNumeric s = true)
    (small : natOf s < 18446744073709551616) : isStrict s = true := by
  have noPlus : splitOnce '+' s = none := splitOnce_none (digits_ne h (by decide))
  have noDash : splitOnce '-' s = none := splitOnce_none (digits_ne h (by decide))
  have one : splitOnP (· == '.') s = [s] :=
    splitOnP_none fun c hc => beq_false_of_ne (digits_ne h (by decide) c hc)
  simp [isStrict, noPlus, noDash, one, parseU64_numeric h small]

theorem split_dot_zero {major : Str} (h : isNumeric major = true) :
    splitOnP (· == '.') (major ++ ['.', '0']) = [major, ['0']] := by
  rw [splitOnP_first (fun c hc => beq_false_of_ne (digits_ne h (by decide) c hc)) rfl]
  rfl

theorem parseFloat_dotStar {major : Str} (h : isNumeric major = true)
    (small : natOf major < 18446744073709551616) :
    parseFloat (major ++ ['.', '*']) =
      some { fixed := 1, label := none, floor := major ++ ['.', '0'] } := by
  have trimmed : trim (major ++ ['.', '*']) = major ++ ['.', '*'] :=
    trim_star h (by decide)
  obtain ⟨nonempty, digits⟩ := numeric_mem h
  have lead : ∀ rest, major ++ ['.', '*'] ≠ '*' :: rest := by
    intro rest e
    cases major with
    | nil => exact nonempty rfl
    | cons d ds =>
      simp at e
      exact digit_ne (digits d (List.mem_cons_self ..)) (by decide) e.1
  have strip : stripLast '*' (major ++ ['.', '*']) = some (major ++ ['.']) := by
    rw [show major ++ ['.', '*'] = (major ++ ['.']) ++ ['*'] by simp]
    exact stripLast_concat ..
  have noPlus : (major ++ ['.', '*']).contains '+' = false := by
    rw [List.contains_eq_mem, decide_eq_false_iff_not, List.mem_append]
    rintro (m | m)
    · exact digits_ne h (by decide) _ m rfl
    · simp at m
  have noStar : splitOnce '*' (major ++ ['.']) = none := splitOnce_none fun c hc =>
    (List.mem_append.mp hc).elim (digits_ne h (by decide) c) (by simp +contextual)
  have noDash : splitOnce '-' (major ++ ['.']) = none := splitOnce_none fun c hc =>
    (List.mem_append.mp hc).elim (digits_ne h (by decide) c) (by simp +contextual)
  have floor : major ++ ['.'] ++ ['0'] = major ++ ['.', '0'] := by simp
  have strict : isStrict (major ++ ['.', '0']) = true := by
    have noPlus : splitOnce '+' (major ++ ['.', '0']) = none := splitOnce_none fun c hc =>
      (List.mem_append.mp hc).elim (digits_ne h (by decide) c) (by
        intro m
        simp at m
        rcases m with rfl | rfl <;> decide)
    have noDash : splitOnce '-' (major ++ ['.', '0']) = none := splitOnce_none fun c hc =>
      (List.mem_append.mp hc).elim (digits_ne h (by decide) c) (by
        intro m
        simp at m
        rcases m with rfl | rfl <;> decide)
    have zero : parseU64 ['0'] = some 0 := by decide
    simp [isStrict, noPlus, noDash, split_dot_zero h, parseU64_numeric h small, zero]
  have notOne : (major ++ ['.', '*'] == ['*']) = false := beq_false_of_ne (lead _)
  have notTwo : (major ++ ['.', '*'] == ['*', '-', '*']) = false := beq_false_of_ne (lead _)
  simp only [parseFloat, trimmed, notOne, notTwo, Bool.false_eq_true, ite_false, strip, noPlus,
    noStar, noDash, floor, split_dot_zero h]
  simp [floatPattern, strict]

theorem parse_dot_zero {major : Str} (h : isNumeric major = true)
    (small : natOf major < 18446744073709551616) :
    parse (major ++ ['.', '0']) = ⟨natOf major, 0, 0, 0, []⟩ := by
  have trimmed : trim (major ++ ['.', '0']) = major ++ ['.', '0'] := trim_star h (by decide)
  have noPlus : (major ++ ['.', '0']).takeWhile (· != '+') = major ++ ['.', '0'] := by
    rw [List.takeWhile_append_of_pos fun c hc => bne_iff_ne.mpr (digits_ne h (by decide) c hc)]
    rfl
  have noDash : splitOnce '-' (major ++ ['.', '0']) = none := splitOnce_none fun c hc =>
    (List.mem_append.mp hc).elim (digits_ne h (by decide) c) (by
      intro m
      simp at m
      rcases m with rfl | rfl <;> decide)
  have zero : parseU64 ['0'] = some 0 := by decide
  simp [parse, parseWith, trimmed, noPlus, noDash, split_dot_zero h, parseU64_numeric h small,
    zero]

/-- Nothing without a pre-release label is below `M.0.0.0`. -/
theorem not_below_major (v : NuGet.Version) (pre : v.pre = []) (major : Nat)
    (same : v.major = major) : cmpVersion v ⟨major, 0, 0, 0, []⟩ ≠ .lt := by
  have ge : ∀ n : Nat, compare n 0 ≠ .lt := fun n h => by
    rw [Nat.compare_eq_lt] at h
    omega
  have equal : compare major major = .eq := total_nat.refl major
  simp only [cmpVersion, pre, same, equal, cmpPre, Ordering.then]
  intro h
  revert h
  cases e₁ : compare v.minor 0 with
  | lt => exact absurd e₁ (ge _)
  | gt => simp
  | eq =>
    cases e₂ : compare v.patch 0 with
    | lt => exact absurd e₂ (ge _)
    | gt => simp
    | eq =>
      cases e₃ : compare v.revision 0 with
      | lt => exact absurd e₃ (ge _)
      | gt => simp
      | eq => simp

end Star

theorem nugetDocumentedStar : Deps.Spec.nugetDocumentedStar := by
  intro v major numeric small
  refine ⟨fun _ => ?_, fun small' _ => ?_⟩
  · have floating : isFloating (major ++ ['.', '*']) = true := by
      have star : (major ++ ['.', '*']).contains '*' = true := by
        rw [List.contains_eq_mem]
        simp
      have noFloor : majorStarFloor (major ++ ['.', '*']) = none := by
        have strip : stripLast '*' (trim (major ++ ['.', '*'])) = some (major ++ ['.']) := by
          rw [trim_star numeric (by decide),
            show major ++ ['.', '*'] = (major ++ ['.']) ++ ['*'] by simp]
          exact stripLast_concat ..
        have dot : isNumeric (major ++ ['.']) = false := by
          have : ('.' : Char).isDigit = false := by decide
          simp [isNumeric, this]
        simp [majorStarFloor, strip, dot]
      simp only [isFloating, star, noFloor, Option.isNone_none, Bool.and_self]
    simp only [satisfies, floating, ite_true, parseFloat_dotStar numeric small, Option.any_some]
    rw [floatMatches_iff]
    have floor := parse_dot_zero numeric small
    unfold InFloat
    simp only [reduceCtorEq, false_and, exists_false, or_false, floor, NuGet.core,
      List.take_succ_cons, List.take_zero, List.cons.injEq, and_true]
    refine ⟨fun h => ⟨h.1, h.2.1⟩, fun h => ⟨h.1, h.2, ?_⟩⟩
    have : compareVersions v (major ++ ['.', '0']) =
        cmpVersion (parse v) (parse (major ++ ['.', '0'])) := rfl
    rw [this, floor]
    exact not_below_major _ h.1 _ h.2
  · have trimmed : trim (major ++ ['*']) = major ++ ['*'] := trim_star numeric (by decide)
    have numeric0 : isNumeric (major ++ ['0']) = true := by
      obtain ⟨_, digits⟩ := numeric_mem numeric
      have zero : ('0' : Char).isDigit = true := by decide
      simpa [isNumeric, zero] using digits
    have strict : isStrict (major ++ ['0']) = true := isStrict_single numeric0 small'
    have floor : majorStarFloor (major ++ ['*']) = some (major ++ ['0']) := by
      simp [majorStarFloor, trimmed, stripLast_concat, numeric, strict]
    have floating : isFloating (major ++ ['*']) = false := by
      simp [isFloating, floor]
    obtain ⟨first, rest, shape, isDigit⟩ :
        ∃ first rest, major ++ ['*'] = first :: rest ∧ first.isDigit = true := by
      obtain ⟨nonempty, digits⟩ := numeric_mem numeric
      cases major with
      | nil => exact absurd rfl nonempty
      | cons d ds => exact ⟨d, ds ++ ['*'], rfl, digits d (List.mem_cons_self ..)⟩
    have parsed : parseRange (major ++ ['*']) =
        some (.interval (.incl (major ++ ['0'])) .open) := by
      rw [parseRange_bare (by rw [trimmed, shape])
        ⟨digit_ne isDigit (by decide), digit_ne isDigit (by decide)⟩, ← shape, floor]
      rfl
    simp only [satisfies, floating, parsed, Bool.false_eq_true, ite_false, Option.any_some,
      rangeContains, admitsAtOrBelow, admitsAtOrAbove, Bool.and_true, bne_iff_ne, ne_eq]

end Deps.Proofs
